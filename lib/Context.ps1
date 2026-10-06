#Requires -Version 5.1
<#
    Context.ps1 - Build the runtime $Context: discover the forest/domain/DCs/FSMO/sites
    and attach config + capability flags. This is the ONLY data gathered before modules
    run (targets + environment). All *diagnostic* data is still collected inside each module

    By default it discovers the current (or -Domain) domain. With -ScanForest it enumerates
    DCs across EVERY domain in the forest in one run; each DC is tagged with its .Domain

    Discovery prefers the ActiveDirectory module; falls back to System.DirectoryServices
    (.NET) so the toolkit still works on a DC without RSAT, and still produces a
    (mostly empty) context off-domain so that -List / menu work anywhere
#>

function Initialize-ADTContext {
    [CmdletBinding()]
    param(
        $Config,
        [hashtable]$Tools,
        [string]$Server,
        [string]$Domain,
        [System.Management.Automation.PSCredential]$Credential,
        [System.Management.Automation.PSCredential]$TestCredential,
        [switch]$ScanForest,
        [switch]$WhatIf
    )

    if (-not $Tools)  { $Tools  = Get-ADTTools }
    if (-not $Config) { $Config = @{} }

    $ctx = [ordered]@{
        Forest            = $null
        Domain            = $null
        DomainDN          = $null
        ForestRootDomain  = $null
        Domains           = @()
        DomainControllers = @()
        Fsmo              = [ordered]@{}
        Sites             = @()
        TargetServer      = $Server
        TargetDomain      = $Domain
        Credential        = $Credential
        TestCredential    = $TestCredential
        ScanForest        = [bool]$ScanForest
        Config            = $Config
        Tools             = $Tools
        WhatIf            = [bool]$WhatIf
        IsOnDC            = [bool]$Tools['IsOnDC']
        HasADModule       = [bool]$Tools['ActiveDirectory']
        DiscoveryMethod   = 'None'
        DiscoveryError    = $null
        StartTime         = (Get-Date)
    }

    try {
        if ($Tools['ActiveDirectory']) {
            Import-Module ActiveDirectory -ErrorAction Stop
            $ctx = Initialize-ADTContextFromModule -Context $ctx -Domain $Domain -Credential $Credential -ScanForest:$ScanForest
            $ctx.DiscoveryMethod = 'ActiveDirectory'
        }
        else {
            $ctx = Initialize-ADTContextFromDotNet -Context $ctx -Domain $Domain -Credential $Credential -ScanForest:$ScanForest
            $ctx.DiscoveryMethod = 'DotNet'
        }
    }
    catch {
        $ctx.DiscoveryError = $_.Exception.Message
        Write-ADTLog -Level Warn -Message "Domain discovery failed: $($_.Exception.Message). Toolkit will run with limited context."
    }

    # If a single -Server was supplied, narrow the target set to it
    if ($Server) {
        $match = @($ctx.DomainControllers | Where-Object { $_.Name -eq $Server -or $_.HostName -eq $Server -or $_.HostName -like "$Server.*" -or $_.IPv4 -eq $Server })
        if ($match.Count -gt 0) { $ctx.DomainControllers = $match }
        elseif (@($ctx.DomainControllers).Count -gt 0) {
            Write-ADTLog -Level Warn -Message "-Server '$Server' does not match any discovered DC; diagnostics will run against all $(@($ctx.DomainControllers).Count) DC(s)."
        }
    }

    return [pscustomobject]$ctx
}

function New-ADTDcObject {
    param(
        [string]$Name,
        [string]$HostName,
        [string]$Site,
        [string]$IPv4,
        [string]$OS,
        $IsGC,
        $IsRODC,
        [string]$DomainName,
        [string]$ObjectGuid
    )

    # A half-removed DC can come back without a host name, and an empty name makes remote cmdlets query this host instead
    if (-not $HostName -and $Name -and $DomainName) { $HostName = "$Name.$DomainName" }

    [pscustomobject]@{
        Name            = $Name
        HostName        = $HostName
        Site            = $Site
        IPv4            = $IPv4
        OperatingSystem = $OS
        IsGlobalCatalog = $IsGC
        IsRODC          = $IsRODC
        Domain          = $DomainName
        ObjectGuid      = $ObjectGuid
        IsReachable     = $null
    }
}

function Get-ADTDsaGuidMap {
    <# NTDS Settings DN -> objectGUID. That GUID names a DC's _msdcs CNAME, and Get-ADDomainController does not return it #>
    param(
        $DomainControllers,
        [string]$Server,
        [System.Management.Automation.PSCredential]$Credential
    )

    $map = @{}
    $dn  = "$($DomainControllers | ForEach-Object { $_.NTDSSettingsObjectDN } | Where-Object { $_ } | Select-Object -First 1)"
    $at  = $dn.IndexOf('CN=Sites,', [System.StringComparison]::OrdinalIgnoreCase)
    if ($at -lt 0) { return $map }

    $params = @{ LDAPFilter = '(objectClass=nTDSDSA)'; SearchBase = $dn.Substring($at); Server = $Server; ErrorAction = 'Stop' }
    if ($Credential) { $params['Credential'] = $Credential }
    try {
        foreach ($dsa in @(Get-ADObject @params)) { $map[[string]$dsa.DistinguishedName] = [string]$dsa.ObjectGUID }
    } catch {
        Write-ADTLog -Level Warn -Message "Could not read the DSA GUIDs from '$Server': $($_.Exception.Message)"
    }
    return $map
}

function Initialize-ADTContextFromModule {
    param(
        $Context,
        [string]$Domain,
        [System.Management.Automation.PSCredential]$Credential,
        [switch]$ScanForest
    )

    $common = @{}
    if ($Credential) { $common['Credential'] = $Credential }

    $domParams = @{} + $common
    if ($Domain) { $domParams['Server'] = $Domain }

    $dom    = Get-ADDomain @domParams -ErrorAction Stop
    $forest = Get-ADForest @domParams -ErrorAction SilentlyContinue

    $Context.Domain           = $dom.DNSRoot
    $Context.DomainDN         = $dom.DistinguishedName
    $Context.Forest           = if ($forest) { $forest.Name } else { $dom.Forest }
    $Context.ForestRootDomain = if ($forest) { $forest.RootDomain } else { $dom.Forest }
    $Context.Domains          = if ($forest) { @($forest.Domains) } else { @($dom.DNSRoot) }

    $Context.Fsmo = [ordered]@{
        PDCEmulator         = $dom.PDCEmulator
        RIDMaster           = $dom.RIDMaster
        InfrastructureMaster= $dom.InfrastructureMaster
        SchemaMaster        = if ($forest) { $forest.SchemaMaster } else { $null }
        DomainNamingMaster  = if ($forest) { $forest.DomainNamingMaster } else { $null }
    }

    # Which domains to enumerate DCs from
    $scanDomains = if ($ScanForest -and $forest) { @($forest.Domains) } else { @($dom.DNSRoot) }

    $dcs = @()
    foreach ($d in $scanDomains) {
        try {
            $dcParams = @{ Filter = '*'; Server = $d } + $common
            $found    = @(Get-ADDomainController @dcParams -ErrorAction Stop)
            $dsaGuids = Get-ADTDsaGuidMap -DomainControllers $found -Server $d -Credential $Credential
            foreach ($dc in $found) {
                $dcs += New-ADTDcObject -Name $dc.Name -HostName $dc.HostName -Site $dc.Site -IPv4 $dc.IPv4Address `
                        -OS $dc.OperatingSystem -IsGC $dc.IsGlobalCatalog -IsRODC $dc.IsReadOnly -DomainName $d `
                        -ObjectGuid $dsaGuids[[string]$dc.NTDSSettingsObjectDN]
            }
        } catch {
            Write-ADTLog -Level Warn -Message "Could not enumerate DCs for domain '$d': $($_.Exception.Message)"
        }
    }
    $Context.DomainControllers = $dcs
    $Context.Sites = @($dcs | Select-Object -ExpandProperty Site -Unique)
    return $Context
}

function Initialize-ADTContextFromDotNet {
    param(
        $Context,
        [string]$Domain,
        [System.Management.Automation.PSCredential]$Credential,
        [switch]$ScanForest
    )

    $dom = if ($Domain -or $Credential) {
        $dirArgs = @('Domain')
        if ($Domain)     { $dirArgs += $Domain }
        if ($Credential) { $dirArgs += $Credential.UserName, $Credential.GetNetworkCredential().Password }
        [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain((New-Object System.DirectoryServices.ActiveDirectory.DirectoryContext -ArgumentList $dirArgs))
    } else {
        [System.DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    }
    $forest = $dom.Forest

    $Context.Domain           = $dom.Name
    $Context.Forest           = $forest.Name
    $Context.ForestRootDomain = $forest.RootDomain.Name
    $Context.Domains          = @($forest.Domains | ForEach-Object { $_.Name })

    try {
        $Context.Fsmo = [ordered]@{
            PDCEmulator          = ($dom.PdcRoleOwner).Name
            RIDMaster            = ($dom.RidRoleOwner).Name
            InfrastructureMaster = ($dom.InfrastructureRoleOwner).Name
            SchemaMaster         = ($forest.SchemaRoleOwner).Name
            DomainNamingMaster   = ($forest.NamingRoleOwner).Name
        }
    } catch { }

    $scanDomains = if ($ScanForest) { @($forest.Domains) } else { @($dom) }

    $dcs = @()
    foreach ($d in $scanDomains) {
        try {
            foreach ($dc in $d.DomainControllers) {
                # IPAddress is whatever the resolver lists first, which is often the IPv6 address
                $ipv4 = [string]$dc.IPAddress
                if ($ipv4 -notmatch '^\d+(\.\d+){3}$') {
                    $ipv4 = try {
                        [string]([System.Net.Dns]::GetHostAddresses($dc.Name) | Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1)
                    } catch { '' }
                }
                $dcs += New-ADTDcObject -Name (($dc.Name -split '\.')[0]) -HostName $dc.Name -Site $dc.SiteName `
                        -IPv4 $ipv4 -OS $dc.OSVersion -IsGC $null -IsRODC $null -DomainName $d.Name
            }
        } catch { }
    }
    $Context.DomainControllers = $dcs
    $Context.Sites = @($dcs | Select-Object -ExpandProperty Site -Unique)
    return $Context
}

function Get-ADTDomainControllerSet {
    <# Get the DC set of ONE domain, plus whether that set is known to be complete #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [string]$Domain
    )

    if (-not $Domain) { $Domain = $Context.Domain }

    # A fresh enumeration is immune to -Server narrowing, so prefer it over the context object
    if ($Context.HasADModule -and $Domain) {
        try {
            Import-Module ActiveDirectory -ErrorAction Stop
            $params = @{ Filter = '*'; Server = $Domain; ErrorAction = 'Stop' }
            if ($Context.Credential) { $params['Credential'] = $Context.Credential }
            $found    = @(Get-ADDomainController @params)
            $dsaGuids = Get-ADTDsaGuidMap -DomainControllers $found -Server $Domain -Credential $Context.Credential
            $dcs = @($found | ForEach-Object {
                New-ADTDcObject -Name $_.Name -HostName $_.HostName -Site $_.Site -IPv4 $_.IPv4Address `
                    -OS $_.OperatingSystem -IsGC $_.IsGlobalCatalog -IsRODC $_.IsReadOnly -DomainName $Domain `
                    -ObjectGuid $dsaGuids[[string]$_.NTDSSettingsObjectDN]
            })
            if ($dcs.Count -gt 0) {
                return [pscustomobject]@{
                    DomainControllers = $dcs
                    IsComplete        = $true
                    Source            = "Get-ADDomainController -Server $Domain ($($dcs.Count) DC(s))"
                }
            }
        } catch {
            Write-ADTLog -Level Debug -Message "Could not re-enumerate DCs for '$Domain': $($_.Exception.Message)"
        }
    }

    # Fall back to what discovery already found, scoped to this domain. That set is only the whole domain when discovery was not narrowed to a single -Server target
    $scoped = @($Context.DomainControllers | Where-Object { -not $_.Domain -or $_.Domain -eq $Domain })
    [pscustomobject]@{
        DomainControllers = $scoped
        IsComplete        = (-not $Context.TargetServer -and $scoped.Count -gt 0)
        Source            = $(if ($Context.TargetServer) {
                                "context narrowed to -Server '$($Context.TargetServer)'"
                            } else {
                                "$($Context.DiscoveryMethod) discovery ($($scoped.Count) DC(s))"
                            })
    }
}
