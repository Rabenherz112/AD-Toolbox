#Requires -Version 5.1
<#
    Diagnostic: Leftovers of Removed Domain Controllers

    What a DC leaves behind when it is removed without cleanup: FSMO roles that point at it, an NTDS Settings object whose
    name no longer resolves, connection objects that pull from it, and server objects without NTDS Settings.
    Read over LDAP (lib/DcRead.ps1): no RSAT or AD Web Services needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-stale-dc-metadata'
    Name              = 'Leftovers of Removed Domain Controllers'
    Area              = 'Replication'
    Synopsis          = 'FSMO roles, NTDS Settings, connections and server objects that belong to a DC that no longer exists'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        $servers = @($Context.DomainControllers | ForEach-Object { [string]$_.HostName } | Where-Object { $_ })
        if (-not $servers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Forest' -Title 'No DCs discovered to look for leftovers of removed DCs')
        }

        $topology = Get-ADTSiteTopology -Server $servers -Credential $Context.Credential
        if (-not $topology.Success) {
            return (New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'The server and NTDS Settings objects could not be read' `
                -Evidence @("Asked:   $($servers -join ', ') (LDAP on TCP 389, CN=Sites in the configuration partition)", "Error:   $($topology.Error)") `
                -RootCause 'None of the discovered DCs returned the server objects over LDAP.' `
                -Impact 'Leftovers of removed DCs are unverified.' `
                -Remediation 'Check that this host reaches a DC on TCP 389 and that the account may read the configuration partition.')
        }

        $cleanupDoc = 'https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup'
        $source     = "Source:  $($topology.Server), CN=Sites of the configuration partition"
        $findings   = @()
        $stale      = 0
        $known      = @($topology.Dsas | ForEach-Object { ([string]$_.DistinguishedName).ToLowerInvariant() })

        # FSMO role owners. The two DNS partitions exist only where DNS is integrated, so a failed read of those is no finding
        $roles = @(
            @{ Role = 'schema master';        Scope = 'the forest'; Target = 'Forest'; Server = $servers; Partition = 'Schema' }
            @{ Role = 'domain naming master'; Scope = 'the forest'; Target = 'Forest'; Server = $servers; Partition = 'Configuration'; Base = 'CN=Partitions' }
            @{ Role = 'infrastructure master of ForestDnsZones'; Scope = 'the forest'; Target = 'Forest'; Server = $servers; Partition = 'RootDomain'; Base = 'CN=Infrastructure,DC=ForestDnsZones'; Optional = $true }
        )
        foreach ($group in @($Context.DomainControllers | Where-Object { $_.Domain -and $_.HostName } | Group-Object Domain)) {
            $domainServers = @($group.Group | ForEach-Object { [string]$_.HostName })
            $roles += @{ Role = 'PDC emulator';          Scope = $group.Name; Target = $group.Name; Server = $domainServers; Partition = 'Domain' }
            $roles += @{ Role = 'RID master';            Scope = $group.Name; Target = $group.Name; Server = $domainServers; Partition = 'Domain'; Base = 'CN=RID Manager$,CN=System' }
            $roles += @{ Role = 'infrastructure master'; Scope = $group.Name; Target = $group.Name; Server = $domainServers; Partition = 'Domain'; Base = 'CN=Infrastructure' }
            $roles += @{ Role = 'infrastructure master of DomainDnsZones'; Scope = $group.Name; Target = $group.Name; Server = $domainServers; Partition = 'Domain'; Base = 'CN=Infrastructure,DC=DomainDnsZones'; Optional = $true }
        }
        $unread  = @()
        $checked = 0
        foreach ($role in $roles) {
            $params = @{ Server = $role.Server; Partition = $role.Partition; Scope = 'Base'; Properties = @('fSMORoleOwner') }
            if ($role.Base)          { $params['RelativeBase'] = $role.Base }
            if ($Context.Credential) { $params['Credential'] = $Context.Credential }
            $read = Get-ADTDirectoryObject @params
            if (-not $read.Success -or @($read.Objects).Count -eq 0) {
                if (-not $role.Optional) { $unread += "$($role.Role) of $($role.Scope): $(if ($read.Error) { $read.Error } else { 'the object was not returned' })" }
                continue
            }
            $checked++
            $owner = [string]$read.Objects[0].fSMORoleOwner
            if ($owner -and $owner -notmatch '\\0ADEL:' -and $known -contains $owner.ToLowerInvariant()) { continue }
            $stale++
            $isDns = ($role.Role -like '*DnsZones')
            $findings += New-ADTFinding -Severity High -Area Replication -Target $role.Target `
                -Title "The $($role.Role) of $($role.Scope) points at a domain controller that does not exist" `
                -Evidence @("Source:        $($read.Server)", "Object:        $($read.Objects[0].DistinguishedName)", "fSMORoleOwner: $(if ($owner) { $owner } else { '(empty)' })") `
                -RootCause "The role owner is $(if ($owner -match '\\0ADEL:') { 'a deleted NTDS Settings object' } elseif ($owner) { 'an NTDS Settings object that is not in the directory' } else { 'not set' }). The DC that held the role was removed, by force or by metadata cleanup, without the role being moved first." `
                -Impact $(if ($isDns) { 'Operations that need the infrastructure master of this partition fail. Microsoft documents adprep /rodcprep as one of them.' } else { "Nothing in $($role.Scope) can reach the $($role.Role), so what only that role holder does is not done." }) `
                -Remediation $(if ($isDns) {
                    @{ Text = 'Set fSMORoleOwner of this object to the NTDS Settings object (dsServiceName) of a running DC that holds the partition, for example with ADSI Edit or the script in the linked article.'
                       Reference = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/error-run-adprep-rodcprep-command' }
                } else {
                    "Seize the role on a running DC: Move-ADDirectoryServerOperationMasterRole -Force, or 'roles' in ntdsutil."
                })
        }
        if ($unread) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Some FSMO role owners could not be read' -Evidence $unread `
                -RootCause 'The object that stores the role owner was not returned over LDAP.' `
                -Impact 'Whether these roles point at an existing DC is unverified.' `
                -Remediation "Run 'netdom query fsmo' on a DC of the domain."
        }

        # NTDS Settings objects of the scanned domains whose host name is missing or does not resolve
        $scanned = @($Context.DomainControllers | ForEach-Object { [string]$_.Domain } | Where-Object { $_ } | Select-Object -Unique)
        $probed  = 0
        foreach ($dsa in @($topology.Dsas | Where-Object { -not $_.Domain -or -not $scanned -or $scanned -contains $_.Domain })) {
            $server   = @($topology.Servers | Where-Object { $_.DistinguishedName -eq $dsa.ServerDn })[0]
            $hostName = if ($server) { [string]$server.DnsHostName } else { '' }
            $reason   = $null
            if (-not $hostName) { $reason = 'Its server object has no DNS host name (dNSHostName is empty).' }
            else {
                $probed++
                $port = Test-ADTTcpPort -ComputerName $hostName -Port 389
                if ($port.Reason -eq 'NameNotResolved') { $reason = "The name $hostName does not resolve from this host." }
            }
            if (-not $reason) { continue }
            $stale++
            $findings += New-ADTFinding -Severity Medium -Area Replication -Target $dsa.Server `
                -Title "$($dsa.Server) is registered as a domain controller and cannot be found" `
                -Evidence @($source, "Object:  $($dsa.DistinguishedName)", "Host:    $(if ($hostName) { $hostName } else { '(none)' })", "Result:  $reason") `
                -RootCause "$reason The directory still lists $($dsa.Server) in site $($dsa.Site) as a DC. That is how a DC looks that was removed without cleanup. A DC that exists and lost its DNS records looks the same from here." `
                -Impact "The KCC keeps building connections to $($dsa.Server), and its partners log replication errors for a DC that is not there." `
                -Remediation @{ Text = "If $($dsa.Server) no longer exists, clean up its metadata: delete its computer account in Active Directory Users and Computers, which removes the rest, or use ntdsutil metadata cleanup. If it exists, re-register its DNS records."; Reference = $cleanupDoc }
        }

        $orphaned = @($topology.Connections | Where-Object { -not $_.FromDn -or $_.FromDn -match '\\0ADEL:' -or $known -notcontains ([string]$_.FromDn).ToLowerInvariant() })
        if ($orphaned) {
            $stale++
            $findings += New-ADTFinding -Severity Medium -Area Replication -Target 'Forest' `
                -Title 'Replication connections pull from a source that no longer exists' `
                -Evidence (@($source) + @($orphaned | ForEach-Object { "$($_.ToServer) (site $($_.ToSite)) <- $(if ($_.FromDn) { $_.FromDn } else { '(no source)' })" })) `
                -RootCause 'The source of these connection objects is a deleted or missing NTDS Settings object. The KCC removes such connections itself when it created them; connections created by hand stay.' `
                -Impact 'The destination keeps trying a source that is not there.' `
                -Remediation @{ Text = 'Delete these connection objects in Active Directory Sites and Services, then finish the metadata cleanup of the removed DC.'; Reference = $cleanupDoc }
        }

        $parents = @($topology.Dsas | ForEach-Object { ([string]$_.ServerDn).ToLowerInvariant() })
        $empty   = @($topology.Servers | Where-Object { $parents -notcontains ([string]$_.DistinguishedName).ToLowerInvariant() })
        if ($empty) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Server objects without NTDS Settings are left in Sites' `
                -Evidence (@($source) + @($empty | ForEach-Object { "$($_.Name) (site $($_.Site))$(if ($_.DnsHostName) { ", $($_.DnsHostName)" })" })) `
                -RootCause 'A server object without an NTDS Settings object below it does not stand for a DC. It is what remains after a DC was demoted or its metadata was cleaned up.' `
                -Impact 'No effect on replication. The old names stay visible in Active Directory Sites and Services.' `
                -Remediation @{ Text = 'Delete each of these server objects in Active Directory Sites and Services, provided nothing is below it.'; Reference = $cleanupDoc }
        }

        if ($stale -eq 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Forest' `
                -Title 'No leftovers of removed domain controllers were found' `
                -Evidence @($source,
                    "Roles:       $checked FSMO role owner(s) point at an existing DC",
                    "DCs:         $(@($topology.Dsas).Count) NTDS Settings object(s), $probed host name(s) resolved",
                    "Connections: $(@($topology.Connections).Count), each with an existing source",
                    "Servers:     $(@($topology.Servers).Count) server object(s), $($empty.Count) without NTDS Settings")
        }
        return $findings
    }
}
