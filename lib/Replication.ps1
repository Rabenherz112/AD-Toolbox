#Requires -Version 5.1
<#
    Replication.ps1 - Replication state of a DC over LDAP and RPC (.NET), without the ActiveDirectory module.
    Only the Get-ADTDotNet* functions and Test-ADTTcpPort touch .NET or the network
#>

# Microsoft: tombstoneLifetime <not set> means 60 days. A forest that uses 180 has that value written
$script:ADTDefaultTombstoneDays = 60

# DS_REPL_NBR_* as Microsoft documents them. An RODC also sets 0x400 and 0x1000, which are not documented
$script:ADTNeighborOptions = [ordered]@{
    Writable                  = 0x10
    SyncOnStartup             = 0x20
    ScheduledSync             = 0x40
    UseInterSiteTransport     = 0x80
    TwoWaySync                = 0x200
    ReturnObjectParents       = 0x800
    FullSyncInProgress        = 0x10000
    FullSyncNextPacket        = 0x20000
    NeverSynced               = 0x200000
    Preempted                 = 0x1000000
    IgnoreChangeNotifications = 0x4000000
    DisableScheduledSync      = 0x8000000
    CompressChanges           = 0x10000000
    NoChangeNotifications     = 0x20000000
    PartialAttributeSet       = 0x40000000
}

function Test-ADTTcpPort {
    <# Does this host answer on a TCP port. Returns Open / Reason (Open, NameNotResolved, Refused, Timeout, Failed) / Message #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutMs = 2000
    )

    $client = $null
    try {
        # The name is resolved first and on its own clock. A lookup can take ten seconds to fail when a DNS server of this host is down, and must not look like a DC that stays silent
        $lookupMs = 30000
        $lookup   = [System.Net.Dns]::GetHostAddressesAsync($ComputerName)
        if (-not $lookup.Wait($lookupMs)) {
            return [pscustomobject]@{ Open = $false; Reason = 'Timeout'; Message = "The name $ComputerName did not resolve within $lookupMs ms." }
        }
        $addresses = @($lookup.Result)
        if ($addresses.Count -eq 0) {
            return [pscustomobject]@{ Open = $false; Reason = 'NameNotResolved'; Message = "The name $ComputerName has no address." }
        }
        $ipv4    = @($addresses | Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork })
        $targets = [System.Net.IPAddress[]]$(if ($ipv4) { $ipv4 } else { $addresses })
        $client  = New-Object System.Net.Sockets.TcpClient -ArgumentList $targets[0].AddressFamily
        if ($client.ConnectAsync($targets, $Port).Wait($TimeoutMs) -and $client.Connected) {
            return [pscustomobject]@{ Open = $true; Reason = 'Open'; Message = $null }
        }
        return [pscustomobject]@{ Open = $false; Reason = 'Timeout'; Message = "No answer on TCP $Port within $TimeoutMs ms." }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $reason = 'Failed'
        if ($ex -is [System.Net.Sockets.SocketException]) {
            $reason = switch ([string]$ex.SocketErrorCode) {
                'HostNotFound'      { 'NameNotResolved' }
                'NoData'            { 'NameNotResolved' }
                'TryAgain'          { 'NameNotResolved' }
                'ConnectionRefused' { 'Refused' }
                'TimedOut'          { 'Timeout' }
                default             { 'Failed' }
            }
        }
        return [pscustomobject]@{ Open = $false; Reason = $reason; Message = $ex.Message }
    } finally {
        if ($client) { $client.Close() }
    }
}

function Get-ADTDotNetReplicationNeighbor {
    <# Inbound replication links of one DC as .NET returns them, times in local time. Throws when the DC cannot be asked #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential
    )

    $contextArgs = @([System.DirectoryServices.ActiveDirectory.DirectoryContextType]::DirectoryServer, $ComputerName)
    if ($Credential) { $contextArgs += $Credential.UserName, $Credential.GetNetworkCredential().Password }
    $context = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext -ArgumentList $contextArgs
    $dc = [System.DirectoryServices.ActiveDirectory.DomainController]::GetDomainController($context)
    try {
        foreach ($neighbor in $dc.GetAllReplicationNeighbors()) {
            # No name for a removed DC
            $source = $null
            try { $source = [string]$neighbor.SourceServer } catch { }
            [pscustomobject]@{
                PartitionName             = [string]$neighbor.PartitionName
                SourceServer              = $source
                SourceInvocationId        = $neighbor.SourceInvocationId
                LastSuccessfulSync        = $neighbor.LastSuccessfulSync
                LastAttemptedSync         = $neighbor.LastAttemptedSync
                LastSyncResult            = [int]$neighbor.LastSyncResult
                ConsecutiveFailureCount   = [int]$neighbor.ConsecutiveFailureCount
                TransportType             = [string]$neighbor.TransportType
                ReplicationNeighborOption = [long]$neighbor.ReplicationNeighborOption
            }
        }
    } finally {
        $dc.Dispose()
    }
}

function Get-ADTDotNetReplicationCursor {
    <#
        Up-to-dateness vector of every partition of one DC as .NET returns it, times in local time. Throws when the DC cannot be asked.
        A partition that cannot be read gives one row with Error set
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential
    )

    $contextArgs = @([System.DirectoryServices.ActiveDirectory.DirectoryContextType]::DirectoryServer, $ComputerName)
    if ($Credential) { $contextArgs += $Credential.UserName, $Credential.GetNetworkCredential().Password }
    $context = New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext -ArgumentList $contextArgs
    $dc = [System.DirectoryServices.ActiveDirectory.DomainController]::GetDomainController($context)
    try {
        foreach ($partition in @($dc.Partitions)) {
            try {
                foreach ($cursor in $dc.GetReplicationCursors([string]$partition)) {
                    # No name for a removed DC or a retired invocation ID
                    $source = $null
                    try { $source = [string]$cursor.SourceServer } catch { }
                    [pscustomobject]@{
                        PartitionName          = [string]$partition
                        SourceServer           = $source
                        SourceInvocationId     = $cursor.SourceInvocationId
                        UpToDatenessUsn        = [long]$cursor.UpToDatenessUsn
                        LastSuccessfulSyncTime = $cursor.LastSuccessfulSyncTime
                        Error                  = $null
                    }
                }
            } catch {
                $ex = $_.Exception
                while ($ex.InnerException) { $ex = $ex.InnerException }
                [pscustomobject]@{ PartitionName = [string]$partition; SourceServer = $null; SourceInvocationId = $null; UpToDatenessUsn = $null; LastSuccessfulSyncTime = $null; Error = [string]$ex.Message }
            }
        }
    } finally {
        $dc.Dispose()
    }
}

function Get-ADTDotNetTombstoneLifetime {
    <# tombstoneLifetime as one DC holds it, $null when not set. Throws when the DC cannot be asked #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [System.Management.Automation.PSCredential]$Credential
    )

    $open = {
        param($path)
        if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path, $Credential.UserName, $Credential.GetNetworkCredential().Password }
        else             { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path }
    }
    # psbase and RefreshCache: without them a failed bind returns $null or blames another member
    $rootDse = & $open "LDAP://$Server/RootDSE"
    try {
        $rootDse.psbase.RefreshCache()
        $configNc = [string]$rootDse.psbase.Properties['configurationNamingContext'].Value
        if (-not $configNc) { throw "The RootDSE of $Server did not return a configuration naming context." }
        $service = & $open "LDAP://$Server/CN=Directory Service,CN=Windows NT,CN=Services,$configNc"
        try {
            $service.psbase.RefreshCache()
            return $service.psbase.Properties['tombstoneLifetime'].Value
        } finally { $service.psbase.Dispose() }
    } finally {
        $rootDse.psbase.Dispose()
    }
}

function ConvertTo-ADTReplicationTime {
    <# Sync time as UTC; $null for a link that never replicated (year 1601) #>
    param($Value)

    if ($null -eq $Value) { return $null }
    $time = [datetime]$Value
    if ($time.Year -lt 1700) { return $null }
    return $time.ToUniversalTime()
}

function Get-ADTReplicationOptionText {
    <# Names of the option bits; unnamed bits as a hex number #>
    param([long]$Options)

    $names = @()
    $rest  = $Options
    foreach ($name in $script:ADTNeighborOptions.Keys) {
        $bit = [long]$script:ADTNeighborOptions[$name]
        if ($Options -band $bit) { $names += $name; $rest = $rest -band (-bnot $bit) }
    }
    if ($rest) { $names += ('0x{0:X}' -f $rest) }
    return ($names -join ', ')
}

function Invoke-ADTReplicationRead {
    <# Runs one of the .NET readers against ONE DC. Never throws. Returns ComputerName / Success / Kind / Error / ErrorCode / Rows #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Command,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$PortTimeoutMs = 2000
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Rows = @() }

    $port = Test-ADTTcpPort -ComputerName $ComputerName -Port 389 -TimeoutMs $PortTimeoutMs
    if (-not $port.Open) {
        $result.Kind  = if ($port.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP 389: $($port.Reason)$(if ($port.Message) { " - $($port.Message)" })"
        return $result
    }

    try {
        $params = @{ ComputerName = $ComputerName; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        $result.Rows = @(& $Command @params)
    } catch {
        # The innermost exception carries the type and the code
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        $type = $ex.GetType().Name
        $result.Error = $ex.Message
        if ($ex.PSObject.Properties['ErrorCode'] -and $ex.ErrorCode) { $result.ErrorCode = [int]$ex.ErrorCode }
        $result.Kind = switch -Regex ($type) {
            'ObjectNotFound'                              { 'NotFound';     break }
            'UnauthorizedAccess|Authentication|Security'  { 'AccessDenied'; break }
            'ServerDown'                                  { 'ServerDown';   break }
            default                                       { 'Failed' }
        }
        if ($result.ErrorCode -eq 5) { $result.Kind = 'AccessDenied' }
        return $result
    }

    $result.Success = $true
    $result.Kind    = 'Ok'
    return $result
}

function Get-ADTReplicationNeighbor {
    <#
        Inbound replication links of ONE DC. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Neighbors
        Kind:      Ok, NameNotResolved, Unreachable (no LDAP), NotFound (not a DC), AccessDenied, ServerDown (no RPC), Failed
        Neighbors: one row per partition and source. Times are UTC ($null = never), SourceServer '' = source not in the directory
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$PortTimeoutMs = 2000
    )

    $read   = Invoke-ADTReplicationRead -ComputerName $ComputerName -Credential $Credential -PortTimeoutMs $PortTimeoutMs -Command 'Get-ADTDotNetReplicationNeighbor'
    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $read.Success; Kind = $read.Kind; Error = $read.Error; ErrorCode = $read.ErrorCode; Neighbors = @() }
    if (-not $read.Success) { return $result }
    $raw = @($read.Rows)

    $result.Neighbors = @(foreach ($row in $raw) {
        $options = 0L
        try { $options = [long]$row.ReplicationNeighborOption } catch { }
        [pscustomobject]@{
            Partition           = [string]$row.PartitionName
            SourceServer        = [string]$row.SourceServer
            SourceInvocationId  = [string]$row.SourceInvocationId
            Result              = [int]$row.LastSyncResult
            ConsecutiveFailures = [int]$row.ConsecutiveFailureCount
            LastSuccess         = ConvertTo-ADTReplicationTime $row.LastSuccessfulSync
            LastAttempt         = ConvertTo-ADTReplicationTime $row.LastAttemptedSync
            Transport           = [string]$row.TransportType
            Options             = Get-ADTReplicationOptionText -Options $options
            Writable            = [bool]($options -band 0x10)
            NeverSynced         = [bool]($options -band 0x200000)
        }
    })
    return $result
}

function Get-ADTReplicationCursor {
    <#
        Up-to-dateness vector of ONE DC: how current it is with the changes made on every other DC, through any number of hops. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Cursors / PartitionErrors (Kind as Get-ADTReplicationNeighbor).
        Cursors: Partition / SourceServer ('' = not in the directory) / SourceInvocationId / Usn / LastSuccess (UTC, $null = never)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$PortTimeoutMs = 2000
    )

    $read   = Invoke-ADTReplicationRead -ComputerName $ComputerName -Credential $Credential -PortTimeoutMs $PortTimeoutMs -Command 'Get-ADTDotNetReplicationCursor'
    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $read.Success; Kind = $read.Kind; Error = $read.Error; ErrorCode = $read.ErrorCode; Cursors = @(); PartitionErrors = @() }
    if (-not $read.Success) { return $result }

    $result.PartitionErrors = @($read.Rows | Where-Object { $_.Error } | ForEach-Object { "$($_.PartitionName): $(([string]$_.Error -replace '\s+', ' ').Trim())" })
    $result.Cursors = @(foreach ($row in @($read.Rows | Where-Object { -not $_.Error })) {
        [pscustomobject]@{
            Partition          = [string]$row.PartitionName
            SourceServer       = [string]$row.SourceServer
            SourceInvocationId = [string]$row.SourceInvocationId
            Usn                = $row.UpToDatenessUsn
            LastSuccess        = ConvertTo-ADTReplicationTime $row.LastSuccessfulSyncTime
        }
    })
    return $result
}

function Get-ADTReplicationReadFailure {
    <# Cause and fix for a failed Get-ADTReplicationNeighbor or Get-ADTReplicationCursor result: Category / RootCause / Fix / Evidence / Remediation #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Result,
        [string]$ComputerName
    )

    if (-not $ComputerName) { $ComputerName = [string]$Result.ComputerName }
    $message  = if ($Result.Error) { ([string]$Result.Error -replace '\s+', ' ').Trim() } else { '' }
    $evidence = @("Target:  $ComputerName (LDAP on TCP 389, then the replication interface over RPC)", "Failure: $($Result.Kind)")
    if ($Result.ErrorCode) { $evidence += "Code:    $($Result.ErrorCode)" }
    if ($message)          { $evidence += "Error:   $message" }

    $reference = $null
    switch ([string]$Result.Kind) {
        'NameNotResolved' {
            $rootCause = "The name $ComputerName did not resolve on this host, so the DC was never contacted. Either this host asks a DNS server that does not hold the zone, or the host record of the DC is gone - which is also what a DC that was removed without cleaning up its metadata looks like."
            $fix       = "Resolve $ComputerName from this host. If the DC still exists, re-register its DNS records; if it was removed, clean up its metadata."
        }
        'Unreachable' {
            $rootCause = "$ComputerName resolved, and nothing answered on TCP 389 (LDAP). The DC is switched off, its directory service is not running, or a firewall between this host and the DC blocks LDAP."
            $fix       = "Check that $ComputerName is running and that Active Directory Domain Services is started. If it is, check the firewall between this host and the DC for TCP 389."
        }
        'NotFound' {
            $rootCause = "$ComputerName answers on the LDAP port, and .NET could not bind to it as a domain controller. Either the name belongs to a machine that is not a DC (a stale host record, a reused address), or the directory service on it is not ready."
            $fix       = "Check that $ComputerName resolves to the DC it names, and that the DC advertises (nltest /dsgetdc:<domain> /server:$ComputerName)."
        }
        'AccessDenied' {
            $rootCause = "$ComputerName refused to return its replication state to the account AD-Toolbox runs as. The connection worked; the account lacks the right to monitor replication on that DC."
            $fix       = "Run AD-Toolbox as an account that administers the domain of $ComputerName. With -Forest that means every domain in the forest."
        }
        default {
            $kb = if ($Result.ErrorCode) { Get-ADTKnowledge -Code $Result.ErrorCode -Target $ComputerName }
            if ($kb -and $kb.Known) {
                $rootCause = "$ComputerName answered over LDAP, and reading its replication state over RPC failed with $($kb.Code) ($($kb.Title)). $($kb.RootCause)"
                $fix       = $kb.Fix
                $reference = $kb.Url
            } elseif ([string]$Result.Kind -eq 'ServerDown') {
                $rootCause = "$ComputerName answered over LDAP, and its replication interface did not answer over RPC. A firewall that lets LDAP through and blocks TCP 135 or the dynamic RPC ports looks like this."
                $fix       = "Check TCP 135 and the dynamic RPC port range between this host and $ComputerName, or run AD-Toolbox on a DC."
            } else {
                $rootCause = "Reading the replication state of $ComputerName failed$(if ($message) { ": $message" } else { ' and no error was reported.' })"
                $fix       = "Run 'repadmin /showrepl $ComputerName' from this host to see the same request fail with the full error."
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

function Get-ADTTombstoneLifetime {
    <# Tombstone lifetime in days from the first DC that answers. Never throws. Returns Days / IsDefault / Source / Error; 60 when not set or not readable #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$Server,
        [System.Management.Automation.PSCredential]$Credential
    )

    $lastError = 'No domain controller was available to ask.'
    foreach ($name in @($Server | Where-Object { $_ })) {
        try {
            $params = @{ Server = $name; ErrorAction = 'Stop' }
            if ($Credential) { $params['Credential'] = $Credential }
            $value = Get-ADTDotNetTombstoneLifetime @params
            $days  = 0
            if ($null -ne $value -and [int]::TryParse([string]$value, [ref]$days) -and $days -gt 0) {
                return [pscustomobject]@{ Days = $days; IsDefault = $false; Source = $name; Error = $null }
            }
            return [pscustomobject]@{ Days = $script:ADTDefaultTombstoneDays; IsDefault = $true; Source = $name; Error = $null }
        } catch {
            $ex = $_.Exception
            while ($ex.InnerException) { $ex = $ex.InnerException }
            $lastError = "$($name): $(([string]$ex.Message -replace '\s+', ' ').Trim())"
        }
    }
    [pscustomobject]@{ Days = $script:ADTDefaultTombstoneDays; IsDefault = $true; Source = $null; Error = $lastError }
}
