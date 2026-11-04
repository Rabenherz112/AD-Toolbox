#Requires -Version 5.1
<#
    DcRead.ps1 - Reads directory objects over LDAP and DC state (registry, WMI) over DCOM, without RSAT or WinRM.
    The network is touched only by Get-ADTDotNetNamingContext, Get-ADTDotNetDirectoryObject, Get-ADTDcomData, Get-ADTSysvolGpoFolder,
    and by Get-WinEvent in Get-ADTDcEvent
#>

function Get-ADTThreshold {
    <# A positive number from Thresholds in config\config.json, or the default #>
    param($Context, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][double]$Default)

    $config     = if ($Context) { $Context.Config }
    $thresholds = if ($config -and $config.PSObject.Properties['Thresholds']) { $config.Thresholds }
    if ($thresholds -and $thresholds.PSObject.Properties[$Name] -and $thresholds.$Name -gt 0) { return [double]$thresholds.$Name }
    return $Default
}

function Get-ADTDotNetNamingContext {
    <# The naming contexts a DC reports in its RootDSE. Throws when the DC cannot be asked #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [System.Management.Automation.PSCredential]$Credential
    )

    $path    = "LDAP://$Server/RootDSE"
    $rootDse = if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path, $Credential.UserName, $Credential.GetNetworkCredential().Password }
               else             { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path }
    try {
        $rootDse.psbase.RefreshCache()
        $read = { param($name) [string]$rootDse.psbase.Properties[$name].Value }
        [pscustomobject]@{
            Configuration = & $read 'configurationNamingContext'
            Domain        = & $read 'defaultNamingContext'
            Schema        = & $read 'schemaNamingContext'
            RootDomain    = & $read 'rootDomainNamingContext'
            # The NTDS Settings object of the DC that answered
            DsServiceName = & $read 'dsServiceName'
        }
    } finally {
        $rootDse.psbase.Dispose()
    }
}

function Get-ADTDotNetDirectoryObject {
    <#
        One LDAP search on one DC. Returns an object per entry with DistinguishedName and the requested properties:
        $null when not set, a single value, or an array. A 16-byte value comes back as a GUID. Throws when the DC cannot be asked
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$SearchBase,
        [string]$Filter = '(objectClass=*)',
        [string[]]$Properties = @(),
        [ValidateSet('Subtree','OneLevel','Base')][string]$Scope = 'Subtree',
        [System.Management.Automation.PSCredential]$Credential
    )

    $path  = "LDAP://$Server/$($SearchBase.Replace('/', '\/'))"
    $entry = if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path, $Credential.UserName, $Credential.GetNetworkCredential().Password }
             else             { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path }
    $searcher = New-Object System.DirectoryServices.DirectorySearcher -ArgumentList $entry, $Filter, ([string[]](@('distinguishedName') + $Properties))
    $searcher.PageSize    = 500
    $searcher.SearchScope = $Scope
    $found = $null
    try {
        $found = $searcher.FindAll()
        foreach ($hit in $found) {
            $row = [ordered]@{ DistinguishedName = [string]$hit.Properties['distinguishedname'][0] }
            foreach ($name in $Properties) {
                $values = @($hit.Properties[$name.ToLowerInvariant()] | ForEach-Object { if ($_ -is [byte[]] -and $_.Length -eq 16) { New-Object guid (, $_) } else { $_ } })
                $row[$name] = if ($values.Count -eq 0) { $null } elseif ($values.Count -eq 1) { $values[0] } else { $values }
            }
            [pscustomobject]$row
        }
    } finally {
        if ($found) { $found.Dispose() }
        $searcher.Dispose()
        $entry.psbase.Dispose()
    }
}

function Get-ADTDirectoryObject {
    <#
        LDAP search in one partition of the forest, on the first of the given DCs that answers. Never throws.
        -SearchBase searches under that distinguished name instead of under a partition.
        Returns Success / Server / NamingContext / Objects / Error
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Server,
        [ValidateSet('Configuration','Domain','Schema','RootDomain','DsServiceName')][string]$Partition = 'Configuration',
        # Left of the partition's distinguished name, e.g. 'CN=Sites'
        [string]$RelativeBase,
        [string]$SearchBase,
        [string]$Filter = '(objectClass=*)',
        [string[]]$Properties = @(),
        [ValidateSet('Subtree','OneLevel','Base')][string]$Scope = 'Subtree',
        [System.Management.Automation.PSCredential]$Credential
    )

    $lastError = 'No domain controller was available to ask.'
    foreach ($name in @($Server | Where-Object { $_ })) {
        $port = Test-ADTTcpPort -ComputerName $name -Port 389
        if (-not $port.Open) { $lastError = "$($name): TCP 389 $($port.Reason)"; continue }
        try {
            $common = @{ Server = $name; ErrorAction = 'Stop' }
            if ($Credential) { $common['Credential'] = $Credential }
            $nc   = Get-ADTDotNetNamingContext @common
            $base = if ($SearchBase) { $SearchBase } else { [string]$nc.$Partition }
            if (-not $base) { throw "$name did not return $Partition in its RootDSE." }
            if ($RelativeBase -and -not $SearchBase) { $base = "$RelativeBase,$base" }
            $objects = @(Get-ADTDotNetDirectoryObject @common -SearchBase $base -Filter $Filter -Properties $Properties -Scope $Scope)
            return [pscustomobject]@{ Success = $true; Server = $name; NamingContext = $nc; Objects = $objects; Error = $null }
        } catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $lastError = "$($name): $(([string]$ex.Message -replace '\s+', ' ').Trim())"
        }
    }
    [pscustomobject]@{ Success = $false; Server = $null; NamingContext = $null; Objects = @(); Error = $lastError }
}

function Get-ADTReadError {
    <# Message, Win32 code and Kind (AccessDenied, ServerDown, NotFound, Failed) of a failed read #>
    param([Parameter(Mandatory)]$ErrorRecord)

    $ex = $ErrorRecord.Exception
    while ($ex.InnerException) { $ex = $ex.InnerException }
    $code = $null
    # 0x8007nnnn carries a Win32 code, which the knowledge base can explain
    $hresult = [int]$ex.HResult
    if (($hresult -band 0xFFFF0000) -eq 0x80070000) { $code = $hresult -band 0xFFFF }
    elseif ($ex -is [System.ComponentModel.Win32Exception]) { $code = [int]$ex.NativeErrorCode }
    $native = if ($ex.PSObject.Properties['NativeErrorCode']) { [string]$ex.NativeErrorCode } else { '' }
    $kind = if ($code -eq 5 -or $ex -is [System.UnauthorizedAccessException] -or $native -eq 'AccessDenied')                                          { 'AccessDenied' }
            elseif ($code -in 1722, 1753)                                                                                                             { 'ServerDown' }
            elseif ($code -in 2, 3, 53, 67 -or $ex -is [System.Management.Automation.ItemNotFoundException] -or $ex -is [System.IO.DirectoryNotFoundException]) { 'NotFound' }
            else                                                                                                                                      { 'Failed' }
    [pscustomobject]@{ Error = ([string]$ex.Message -replace '\s+', ' ').Trim(); ErrorCode = $code; Kind = $kind }
}

function Get-ADTDcomData {
    <#
        Registry values (DWORD, under HKLM) and WMI rows of one DC in one DCOM session. Throws when the DC cannot be asked.
        -Registry @{ Key; Name }   -> .Registry['<Key>\<Name>'] = the value, or $null when it is not set
        -Query    @{ Name; Namespace; Class; Filter; Properties } -> .Query['<Name>'] = rows, or $null with the reason in .QueryError
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential,
        [hashtable[]]$Registry = @(),
        [hashtable[]]$Query = @(),
        [int]$TimeoutSec = 15
    )

    $open = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
    if ($Credential) { $open['Credential'] = $Credential }
    $session = New-CimSession @open
    try {
        $data = [pscustomobject]@{ Registry = @{}; Query = @{}; QueryError = @{} }
        foreach ($item in $Registry) {
            $answer = Invoke-CimMethod -CimSession $session -Namespace 'root\cimv2' -ClassName StdRegProv -MethodName GetDWORDValue -ErrorAction Stop `
                        -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = [string]$item.Key; sValueName = [string]$item.Name }
            # 1 and 2: the value or the key is not there
            if ($answer.ReturnValue -notin 0, 1, 2) { throw (New-Object System.ComponentModel.Win32Exception ([int]$answer.ReturnValue)) }
            $data.Registry["$($item.Key)\$($item.Name)"] = if ($answer.ReturnValue -eq 0) { [long]$answer.uValue } else { $null }
        }
        foreach ($item in $Query) {
            try {
                $params = @{ CimSession = $session; Namespace = [string]$item.Namespace; ClassName = [string]$item.Class; ErrorAction = 'Stop' }
                if ($item.Filter) { $params['Filter'] = [string]$item.Filter }
                $data.Query[[string]$item.Name] = @(Get-CimInstance @params | Select-Object -Property @($item.Properties))
            } catch {
                $data.Query[[string]$item.Name]      = $null
                $data.QueryError[[string]$item.Name] = ([string]$_.Exception.Message -replace '\s+', ' ').Trim()
            }
        }
        $data
    } finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

function Get-ADTDcState {
    <#
        Registry values and WMI rows of ONE DC over DCOM. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Registry / Query / QueryError.
        Kind: Ok, NameNotResolved, Unreachable (no answer on TCP 135), AccessDenied, ServerDown, NotFound, Failed
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential,
        [hashtable[]]$Registry = @(),
        [hashtable[]]$Query = @()
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Registry = @{}; Query = @{}; QueryError = @{} }

    $port = Test-ADTTcpPort -ComputerName $ComputerName -Port 135
    if (-not $port.Open) {
        $result.Kind  = if ($port.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP 135: $($port.Reason)$(if ($port.Message) { " - $($port.Message)" })"
        return $result
    }

    try {
        $params = @{ ComputerName = $ComputerName; Registry = $Registry; Query = $Query; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        $data = Get-ADTDcomData @params
    } catch {
        $failure = Get-ADTReadError -ErrorRecord $_
        $result.Error = $failure.Error; $result.ErrorCode = $failure.ErrorCode; $result.Kind = $failure.Kind
        return $result
    }

    $result.Registry   = $data.Registry
    $result.Query      = $data.Query
    $result.QueryError = $data.QueryError
    $result.Success    = $true
    $result.Kind       = 'Ok'
    return $result
}

function Get-ADTDcReadFailure {
    <# Cause and fix for a failed read of a DC that returned a Kind: Category / RootCause / Fix / Evidence / Remediation #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Result,
        [string]$ComputerName,
        [ValidateSet('Dcom','EventLog','Smb')][string]$Channel = 'Dcom'
    )

    if (-not $ComputerName) { $ComputerName = [string]$Result.ComputerName }
    $how = @{
        Dcom     = 'WMI over DCOM (TCP 135 and the dynamic RPC ports)'
        EventLog = 'the remote event log (RPC, firewall rule group "Remote Event Log Management")'
        Smb      = 'its SYSVOL share (SMB, TCP 445)'
    }[$Channel]
    $message  = if ($Result.Error) { ([string]$Result.Error -replace '\s+', ' ').Trim() } else { '' }
    $evidence = @("Target:  $ComputerName ($how)", "Failure: $($Result.Kind)")
    if ($Result.ErrorCode) { $evidence += "Code:    $($Result.ErrorCode)" }
    if ($message)          { $evidence += "Error:   $message" }

    $reference = $null
    switch ([string]$Result.Kind) {
        'NameNotResolved' {
            $rootCause = "The name $ComputerName did not resolve on this host, so the DC was never contacted."
            $fix       = "Resolve $ComputerName from this host. If the DC still exists, re-register its DNS records; if it was removed, clean up its metadata."
        }
        'Unreachable' {
            $rootCause = "$ComputerName did not answer for $how. The DC is switched off, or a firewall between this host and the DC blocks it."
            $fix       = "Check that $ComputerName is running and that the firewall lets this through, or run AD-Toolbox on a DC of that site."
        }
        'AccessDenied' {
            $rootCause = "$ComputerName refused the read over $how for the account AD-Toolbox runs as."
            $fix       = "Run AD-Toolbox as an account that administers $ComputerName."
        }
        'NotFound' {
            $rootCause = "$ComputerName answered, and what was asked for is not there$(if ($Channel -eq 'Smb') { ': the SYSVOL share or the Policies folder of the domain is missing' })."
            $fix       = $(if ($Channel -eq 'Smb') { "Check on $ComputerName that SYSVOL is shared ('net share') and that the folder of the domain holds a Policies folder." } else { "Check that $ComputerName is a domain controller and that the service behind this read is installed." })
        }
        default {
            $kb = if ($Result.ErrorCode) { Get-ADTKnowledge -Code $Result.ErrorCode -Target $ComputerName }
            if ($kb -and $kb.Known) {
                $rootCause = "Reading $ComputerName over $how failed with $($kb.Code) ($($kb.Title)). $($kb.RootCause)"
                $fix       = $kb.Fix
                $reference = $kb.Url
            } else {
                $rootCause = "Reading $ComputerName over $how failed$(if ($message) { ": $message" } else { ' and no error was reported.' })"
                $fix       = "Check that the firewall between this host and $ComputerName lets this through, or run AD-Toolbox on a DC."
            }
        }
    }

    [pscustomobject]@{
        Category    = [string]$Result.Kind
        RootCause   = $rootCause
        Fix         = $fix
        Evidence    = $evidence
        Remediation = @{ Text = $fix; Reference = $reference }
    }
}

function Get-ADTSysvolGpoFolder {
    <#
        The policy folders in the SYSVOL share of one DC, read over SMB. Throws when the share cannot be read.
        Returns one row per folder: Guid ('{...}') and Version (from GPT.INI; $null when the file is missing, unreadable or has no version)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Domain,
        [System.Management.Automation.PSCredential]$Credential
    )

    # A drive mapped with the credential opens the SMB session the UNC paths below then use
    $drive = $null
    if ($Credential) {
        $drive = New-PSDrive -Name ('ADT' + [guid]::NewGuid().ToString('N').Substring(0, 8)) -PSProvider FileSystem -Root "\\$ComputerName\SYSVOL" -Credential $Credential -Scope Script -ErrorAction Stop
    }
    try {
        $policies = "\\$ComputerName\SYSVOL\$Domain\Policies"
        foreach ($folder in @(Get-ChildItem -LiteralPath $policies -Directory -ErrorAction Stop | Where-Object { $_.Name -match '^\{[0-9A-Fa-f-]{36}\}$' })) {
            $version = $null
            try {
                foreach ($line in @(Get-Content -LiteralPath (Join-Path $folder.FullName 'GPT.INI') -ErrorAction Stop)) {
                    if ($line -match '^\s*Version\s*=\s*(\d+)\s*$') { $version = [long]$Matches[1]; break }
                }
            } catch { }
            [pscustomobject]@{ Guid = $folder.Name.ToUpperInvariant(); Version = $version }
        }
    } finally {
        if ($drive) { Remove-PSDrive -Name $drive.Name -Force -ErrorAction SilentlyContinue }
    }
}

function Get-ADTSysvolGpo {
    <# Policy folders in SYSVOL of ONE DC. Never throws. Returns ComputerName / Success / Kind / Error / ErrorCode / Folders (Kind as Get-ADTDcState; port 445) #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Domain,
        [System.Management.Automation.PSCredential]$Credential
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Folders = @() }
    $port = Test-ADTTcpPort -ComputerName $ComputerName -Port 445
    if (-not $port.Open) {
        $result.Kind  = if ($port.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP 445: $($port.Reason)$(if ($port.Message) { " - $($port.Message)" })"
        return $result
    }
    try {
        $params = @{ ComputerName = $ComputerName; Domain = $Domain; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        $result.Folders = @(Get-ADTSysvolGpoFolder @params)
    } catch {
        $failure = Get-ADTReadError -ErrorRecord $_
        $result.Error = $failure.Error; $result.ErrorCode = $failure.ErrorCode; $result.Kind = $failure.Kind
        return $result
    }
    $result.Success = $true
    $result.Kind    = 'Ok'
    return $result
}

function Get-ADTDcEvent {
    <#
        Events of one log of ONE DC by ID since -After, read from the remote event log. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Truncated / Events.
        Events: one row per ID with Id / Count / Newest / Oldest (UTC) / Message (of the newest, '' when it cannot be rendered)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][int[]]$Id,
        [Parameter(Mandatory)][datetime]$After,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$MaxEvents = 2000
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Truncated = $false; Events = @() }
    $port = Test-ADTTcpPort -ComputerName $ComputerName -Port 135
    if (-not $port.Open) {
        $result.Kind  = if ($port.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP 135: $($port.Reason)$(if ($port.Message) { " - $($port.Message)" })"
        return $result
    }

    $raw = @()
    try {
        $params = @{ ComputerName = $ComputerName; FilterHashtable = @{ LogName = $LogName; Id = $Id; StartTime = $After }; MaxEvents = $MaxEvents; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        $raw = @(Get-WinEvent @params)
    } catch {
        # A log without a match is an error for Get-WinEvent
        if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $failure = Get-ADTReadError -ErrorRecord $_
            $result.Error = $failure.Error; $result.ErrorCode = $failure.ErrorCode; $result.Kind = $failure.Kind
            return $result
        }
    }

    $result.Truncated = ($raw.Count -ge $MaxEvents)
    $result.Events = @(foreach ($group in @($raw | Group-Object Id)) {
        $sorted  = @($group.Group | Sort-Object TimeCreated -Descending)
        $message = ''
        try { if ($sorted[0].PSObject.Properties['Message']) { $message = ([string]$sorted[0].Message -replace '\s+', ' ').Trim() } } catch { }
        [pscustomobject]@{
            Id      = [int]$group.Name
            Count   = $sorted.Count
            Newest  = ([datetime]$sorted[0].TimeCreated).ToUniversalTime()
            Oldest  = ([datetime]$sorted[-1].TimeCreated).ToUniversalTime()
            Message = $message
        }
    })
    $result.Success = $true
    $result.Kind    = 'Ok'
    return $result
}

function Split-ADTDistinguishedName {
    <# The RDNs of a distinguished name, split at the commas that are not escaped #>
    param([string]$DistinguishedName)
    if (-not $DistinguishedName) { return @() }
    @([regex]::Split($DistinguishedName, '(?<!\\),'))
}

function Get-ADTRdnValue {
    <# 'CN=Site\, North' -> 'Site, North'. A deleted object keeps its name without the DEL:<guid> suffix #>
    param([string]$Rdn)
    ((($Rdn -replace '^[^=]+=', '') -replace '\\0ADEL:.*$', '') -replace '\\(.)', '$1')
}

function ConvertTo-ADTDnsDomain {
    <# 'DC=child,DC=contoso,DC=com' -> 'child.contoso.com' #>
    param([string]$DistinguishedName)
    (@(Split-ADTDistinguishedName $DistinguishedName | Where-Object { $_ -match '^DC=' } | ForEach-Object { Get-ADTRdnValue $_ }) -join '.')
}

function Get-ADTSiteTopology {
    <#
        Sites, site settings, server and NTDS Settings objects, connection objects, site links and subnets of the forest,
        read from CN=Sites on the first DC that answers. Never throws.
        Returns Success / Server / Error / Sites / SiteSettings / Servers / Dsas / Connections / SiteLinks / Subnets
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Server,
        [System.Management.Automation.PSCredential]$Credential
    )

    $classes = 'site', 'nTDSSiteSettings', 'server', 'nTDSDSA', 'nTDSDSARO', 'nTDSConnection', 'siteLink', 'subnet'
    $read = Get-ADTDirectoryObject -Server $Server -Credential $Credential -Partition Configuration -RelativeBase 'CN=Sites' `
                -Filter ('(|' + (@($classes | ForEach-Object { "(objectClass=$_)" }) -join '') + ')') `
                -Properties objectClass, objectCategory, objectGUID, options, dNSHostName, serverReference, bridgeheadTransportList, fromServer, enabledConnection, siteList, siteObject, 'msDS-HasDomainNCs', 'msDS-hasMasterNCs'
    $topology = [pscustomobject]@{ Success = $read.Success; Server = $read.Server; Error = $read.Error; Sites = @(); SiteSettings = @(); Servers = @(); Dsas = @(); Connections = @(); SiteLinks = @(); Subnets = @() }
    if (-not $read.Success) { return $topology }

    $name   = { param($dn, $index) Get-ADTRdnValue (@(Split-ADTDistinguishedName $dn)[$index]) }
    $parent = { param($dn) (@(Split-ADTDistinguishedName $dn) | Select-Object -Skip 1) -join ',' }
    $number = { param($value) if ($null -eq $value) { 0L } else { [long]$value } }

    foreach ($object in $read.Objects) {
        $class = @($object.objectClass)
        $dn    = [string]$object.DistinguishedName
        if ($class -contains 'nTDSConnection') {
            $from = [string]$object.fromServer
            $topology.Connections += [pscustomobject]@{
                DistinguishedName = $dn
                ToServer   = & $name $dn 2
                ToSite     = & $name $dn 4
                FromDn     = $from
                FromServer = if ($from) { & $name $from 1 } else { '' }
                # Bit 0x1: created by the KCC
                Generated  = [bool]((& $number $object.options) -band 0x1)
                Enabled    = ($object.enabledConnection -ne $false)
            }
        } elseif ($class -contains 'nTDSDSA' -or $class -contains 'nTDSDSARO') {
            $topology.Dsas += [pscustomobject]@{
                DistinguishedName = $dn
                Server   = & $name $dn 1
                Site     = & $name $dn 3
                ServerDn = & $parent $dn
                Options  = & $number $object.options
                Domain   = ConvertTo-ADTDnsDomain ([string](@($object.'msDS-HasDomainNCs'))[0])
                # An RODC has the class nTDSDSA as well; its category tells it apart
                ReadOnly = ($class -contains 'nTDSDSARO' -or "$($object.objectCategory)" -like 'CN=NTDS-DSA-RO,*')
                # The partitions this DC holds writable, application partitions included. Empty on an RODC
                MasterNCs   = @(@($object.'msDS-hasMasterNCs') | Where-Object { $_ } | ForEach-Object { [string]$_ })
                # What repadmin calls the DSA object GUID
                Guid        = "$($object.objectGUID)"
                DnsHostName = ''
                ComputerDn  = ''
            }
        } elseif ($class -contains 'nTDSSiteSettings') {
            $topology.SiteSettings += [pscustomobject]@{ Site = & $name $dn 1; Options = & $number $object.options }
        } elseif ($class -contains 'siteLink') {
            $topology.SiteLinks += [pscustomobject]@{ Name = & $name $dn 0; Sites = @(@($object.siteList) | Where-Object { $_ } | ForEach-Object { & $name ([string]$_) 0 }) }
        } elseif ($class -contains 'subnet') {
            $topology.Subnets += [pscustomobject]@{ Name = & $name $dn 0; Site = if ($object.siteObject) { & $name ([string]$object.siteObject) 0 } else { $null } }
        } elseif ($class -contains 'server') {
            $topology.Servers += [pscustomobject]@{
                DistinguishedName = $dn
                Name        = & $name $dn 0
                Site        = & $name $dn 2
                DnsHostName = "$($object.dNSHostName)"
                # The computer account of the DC in its domain
                ComputerDn  = "$($object.serverReference)"
                Bridgehead  = [bool]$object.bridgeheadTransportList
            }
        } elseif ($class -contains 'site') {
            $topology.Sites += [pscustomobject]@{ Name = & $name $dn 0; DistinguishedName = $dn }
        }
    }
    foreach ($dsa in $topology.Dsas) {
        $holder = @($topology.Servers | Where-Object { $_.DistinguishedName -eq $dsa.ServerDn })[0]
        if ($holder) { $dsa.DnsHostName = $holder.DnsHostName; $dsa.ComputerDn = $holder.ComputerDn }
    }
    return $topology
}
