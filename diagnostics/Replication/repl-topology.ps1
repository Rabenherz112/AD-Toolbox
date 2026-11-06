#Requires -Version 5.1
<#
    Diagnostic: Replication Topology

    The objects the KCC builds replication from: automatic topology generation per site, sites with DCs that are in no
    site link, connection objects created by hand or disabled, preferred bridgehead servers, subnets without a site.
    Read from CN=Sites over LDAP (lib/DcRead.ps1): no RSAT or AD Web Services needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-topology'
    Name              = 'Replication Topology'
    Area              = 'Replication'
    Synopsis          = 'Sites, site links and connection objects: disabled KCC, unlinked sites, manual connections, bridgeheads'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        $servers = @($Context.DomainControllers | ForEach-Object { [string]$_.HostName } | Where-Object { $_ })
        if (-not $servers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Forest' -Title 'No DCs discovered to read the replication topology from')
        }

        $topology = Get-ADTSiteTopology -Server $servers -Credential $Context.Credential
        if (-not $topology.Success) {
            return (New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'The replication topology could not be read' `
                -Evidence @("Asked:   $($servers -join ', ') (LDAP on TCP 389, CN=Sites in the configuration partition)", "Error:   $($topology.Error)") `
                -RootCause 'None of the discovered DCs returned the site and connection objects over LDAP.' `
                -Impact 'Sites, site links and connection objects are unverified.' `
                -Remediation 'Check that this host reaches a DC on TCP 389 and that the account may read the configuration partition.')
        }

        $source   = "Source:  $($topology.Server), CN=Sites of the configuration partition"
        $kccDoc   = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/troubleshoot-event-id-1311-messages'
        $findings = @()
        $serious  = 0
        $dcSites  = @($topology.Dsas | ForEach-Object { $_.Site } | Select-Object -Unique)

        # Automatic topology generation, in sites that have DCs
        foreach ($settings in @($topology.SiteSettings | Where-Object { $dcSites -contains $_.Site })) {
            foreach ($toggle in @(
                @{ Bit = 0x1;  Flag = 'IS_AUTO_TOPOLOGY_DISABLED'
                   Title  = "The KCC does not build the replication topology inside site $($settings.Site)"
                   Effect = "The KCC creates and removes no connection objects between the DCs of $($settings.Site). A DC added to the site gets no partner by itself, and connections to a DC that was removed stay." }
                @{ Bit = 0x10; Flag = 'IS_INTER_SITE_AUTO_TOPOLOGY_DISABLED'
                   Title  = "The KCC does not build the replication topology between site $($settings.Site) and other sites"
                   Effect = "No DC of $($settings.Site) creates connection objects to other sites. When a bridgehead fails, nothing replaces its connections." }
            )) {
                if (-not ($settings.Options -band $toggle.Bit)) { continue }
                $serious++
                $findings += New-ADTFinding -Severity Medium -Area Replication -Target $settings.Site -Title $toggle.Title `
                    -Evidence @($source, "Object:  NTDS Site Settings of $($settings.Site), options = $($settings.Options) (0x$('{0:X}' -f $settings.Options)), which contains $($toggle.Flag)", "DCs:     $(@($topology.Dsas | Where-Object { $_.Site -eq $settings.Site } | ForEach-Object { $_.Server }) -join ', ')") `
                    -RootCause "An administrator switched the automatic topology generation off for this site. That is done on purpose in a few large hub-and-spoke designs, and otherwise is a leftover of troubleshooting." `
                    -Impact $toggle.Effect `
                    -Remediation "If the connections of this site are not maintained by hand on purpose, switch it back on: repadmin /siteoptions $($topology.Server) /site:$($settings.Site) -$($toggle.Flag)"
            }
        }

        # A site with DCs needs a site link, once a second site has DCs
        if ($dcSites.Count -gt 1) {
            $linked = @($topology.SiteLinks | Where-Object { @($_.Sites).Count -ge 2 } | ForEach-Object { $_.Sites } | Select-Object -Unique)
            foreach ($site in @($dcSites | Where-Object { $linked -notcontains $_ })) {
                $serious++
                $findings += New-ADTFinding -Severity High -Area Replication -Target $site `
                    -Title "Site $site has domain controllers and is in no site link" `
                    -Evidence @($source, "DCs:     $(@($topology.Dsas | Where-Object { $_.Site -eq $site } | ForEach-Object { $_.Server }) -join ', ')", "Links:   $(@($topology.SiteLinks | ForEach-Object { "$($_.Name) ($(@($_.Sites) -join ', '))" }) -join '; ')") `
                    -RootCause "The KCC connects sites along site links. No site link with a second site lists $site, so the KCC has no path between its DCs and the rest of the forest." `
                    -Impact "The DCs of $site do not replicate with the other sites, and the KCC logs event 1311." `
                    -Remediation @{ Text = "Add $site to a site link in Active Directory Sites and Services (Inter-Site Transports > IP)."; Reference = $kccDoc }
            }
        }

        $describe = { param($connection) "$($connection.ToServer) <- $(if ($connection.FromServer) { $connection.FromServer } else { $connection.FromDn }) (site $($connection.ToSite))" }

        $manual = @($topology.Connections | Where-Object { -not $_.Generated })
        if ($manual) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Replication connections were created by hand' `
                -Evidence (@($source) + @($manual | ForEach-Object { & $describe $_ })) `
                -RootCause 'These connection objects are not marked as generated by the KCC: somebody created or changed them. Microsoft: "The KCC does not make changes to manual or modified connection objects."' `
                -Impact 'They stay as they are when the topology changes, also when their source is no longer a good choice. A manual connection is not a fault by itself.' `
                -Remediation @{ Text = 'Keep the ones that exist for a reason. Delete the others in Active Directory Sites and Services; the KCC then creates what is needed.'; Reference = 'https://learn.microsoft.com/windows-server/identity/ad-ds/get-started/replication/active-directory-replication-concepts' }
        }

        $disabled = @($topology.Connections | Where-Object { -not $_.Enabled })
        if ($disabled) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Replication connections are disabled' `
                -Evidence (@($source) + @($disabled | ForEach-Object { & $describe $_ })) `
                -RootCause 'enabledConnection is FALSE on these connection objects, so they are not used for replication.' `
                -Impact 'The destination does not pull from that source over this connection. If it is its only connection, it does not replicate at all.' `
                -Remediation 'Enable or delete them in Active Directory Sites and Services.'
        }

        $bridgeheads = @($topology.Servers | Where-Object { $_.Bridgehead })
        if ($bridgeheads) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Preferred bridgehead servers are set' `
                -Evidence (@($source) + @($bridgeheads | ForEach-Object { "$($_.Name) (site $($_.Site))" })) `
                -RootCause 'These servers are marked as preferred bridgehead (bridgeheadTransportList is set). The KCC then uses only them for replication between sites instead of choosing a bridgehead itself.' `
                -Impact 'Microsoft lists preferred bridgeheads that are offline as a cause of event 1311: replication between the sites then depends on these servers.' `
                -Remediation @{ Text = 'Microsoft strongly recommends not to define preferred bridgehead servers. Remove the setting on the server object (properties, transports) unless a firewall design needs it.'; Reference = $kccDoc }
        }

        $unassigned = @($topology.Subnets | Where-Object { -not $_.Site })
        if ($unassigned) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'Subnets are not assigned to a site' `
                -Evidence (@($source) + @($unassigned | ForEach-Object { $_.Name })) `
                -RootCause 'These subnet objects have no site (siteObject is empty), typically because their site was deleted.' `
                -Impact 'A computer with an address in such a subnet is not matched to a site through it.' `
                -Remediation 'Assign each subnet to a site in Active Directory Sites and Services, or delete the subnet.'
        }

        if ($serious -eq 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Forest' `
                -Title 'The KCC builds the replication topology, and every site with domain controllers is linked' `
                -Evidence @($source,
                    "Sites:       $(@($topology.Sites).Count), $($dcSites.Count) with domain controllers",
                    "DCs:         $(@($topology.Dsas).Count)",
                    "Connections: $(@($topology.Connections).Count), $($manual.Count) created by hand, $($disabled.Count) disabled",
                    "Site links:  $(@($topology.SiteLinks).Count)",
                    "Subnets:     $(@($topology.Subnets).Count), $($unassigned.Count) without a site")
        }
        return $findings
    }
}
