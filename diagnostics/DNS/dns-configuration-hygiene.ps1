#Requires -Version 5.1
<#
    Diagnostic: DNS Configuration Hygiene

    Flags DNS settings that SHOULD be configured but are commonly forgotten:
      * AD-integrated zones (especially the zone the DCs live in) accepting NONSECURE dynamic updates - any host can overwrite records, including DC records (spoofing risk). Reverse zones count too, at Low
      * No DNS server in the domain actually running the scavenging sweep - stale records accumulate forever
      * Zone aging disabled on a zone that DOES accept dynamic updates - scavenging cannot age out records without it
      * A file-based (standard) primary zone accepting dynamic updates - those can never be made "Secure only"
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'dns-configuration-hygiene'
    Name              = 'DNS Configuration Hygiene'
    Area              = 'DNS'
    Synopsis          = 'Secure dynamic updates, scavenging, and zone aging best practices'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @('DnsServer')

    Run = {
        param($Context)

        # DnsServer is loaded centrally by the engine (declared via Requires)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DCs discovered to check')
        }
        # The zones the DCs register in - _msdcs holds the locator records and counts too
        $dcZones  = @(@($Context.DomainControllers | ForEach-Object { $_.Domain }) + $Context.Domain + "_msdcs.$($Context.ForestRootDomain)" | Where-Object { $_ })
        $findings = @()

        # Zones that exist for the DNS service itself - aging/scavenging is meaningless on them
        $systemZones = @('TrustAnchors','RootHints','.')
        $serverState  = @()   # every writable DC we could query
        $unreachable  = @()   # writable DCs that did not answer (NOT silently dropped)
        $noDnsRole    = @()   # writable DCs without the DNS Server role - nothing to check there
        foreach ($dc in $Context.DomainControllers) {
            if ($dc.IsRODC) { continue }
            try {
                $scv = Get-DnsServerScavenging -ComputerName $dc.HostName -ErrorAction Stop
                $interval = if ($null -ne $scv.ScavengingInterval) { [timespan]$scv.ScavengingInterval } else { [timespan]::Zero }
                $serverState += [pscustomobject]@{
                    Name     = $dc.Name
                    HostName = $dc.HostName
                    Domain   = [string]$dc.Domain
                    State    = [bool]$scv.ScavengingState
                    Interval = $interval
                    LastScavenge = $scv.LastScavengeTime
                    Sweeps   = ($interval.TotalHours -gt 0)
                }
            } catch {
                $unreachable += [pscustomobject]@{ DC = $dc.Name; HostName = $dc.HostName; Error = Get-ADTErrorText $_ }
            }
        }
        if ($serverState.Count -eq 0) {
            return @($findings + (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title 'No writable DNS servers responded for configuration review' `
                -Evidence @($unreachable | Select-Object DC, Error) `
                -RootCause 'None of the writable DCs answered a DNS server query, so zone and scavenging settings were not reviewed. The errors show whether they are not DNS servers or could not be reached.' `
                -Remediation 'If these DCs do run DNS, fix the cause shown in the errors and re-run.'))
        }
        # A DC without the role fails the query just like one that is down, so ask those DCs for the service itself
        if ($unreachable.Count -gt 0) {
            $roleRows  = @(Invoke-ADTRemote -ComputerName @($unreachable | ForEach-Object { $_.HostName }) -ScriptBlock {
                [pscustomobject]@{ HasDns = [bool](Get-Service -Name DNS -ErrorAction SilentlyContinue) }
            })
            $roleless    = @($roleRows | Where-Object { $_.Success -and -not $_.Result.HasDns } | ForEach-Object { $_.ComputerName })
            $noDnsRole   = @($unreachable | Where-Object { $_.HostName -in $roleless })
            $unreachable = @($unreachable | Where-Object { $_.HostName -notin $roleless })
        }
        if ($noDnsRole.Count -gt 0) {
            $findings += New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title "$($noDnsRole.Count) DC(s) do not run the DNS Server role; DNS configuration not checked there" `
                -Evidence @("Not checked: $(@($noDnsRole.DC) -join ', ')", 'Service:     DNS is not installed') `
                -RootCause 'There is no DNS Server service on these DCs. That is a valid design when DNS is hosted elsewhere.' `
                -Remediation 'Nothing to do unless these DCs are expected to serve DNS.'
        }
        if ($unreachable.Count -gt 0) {
            $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' `
                -Title "Could not read the DNS configuration of $($unreachable.Count) DC(s)" `
                -Evidence @($unreachable | Select-Object DC, Error) `
                -RootCause 'The DNS server RPC/CIM query failed, so these servers were not included in the scavenging assessment.' `
                -Impact 'Whether these servers scavenge is unknown, so "nobody scavenges" or "too many servers scavenge" may be wrong - treat the scavenging verdict as partial.' `
                -Remediation 'Confirm the DNS Server role and remote management are reachable on these DCs, then re-run.'
        }

        # Zone-level: read from every server, because file-based zones only exist where they are hosted.
        # Replicated copies of one zone are reviewed once; copies in different domains, and every file-based one, are zones of their own
        $agingZones  = @()   # zones with aging enabled, as entries of $zones
        $agingUnread = @()   # zones whose aging could not be read - unverified, not healthy
        $zones       = @()
        $zonesUnread = @()
        $seenZones   = @{}
        foreach ($server in $serverState) {
            try {
                $serverZones = @(Get-DnsServerZone -ComputerName $server.HostName -ErrorAction Stop | Where-Object {
                    $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $systemZones -notcontains $_.ZoneName
                })
                foreach ($zone in $serverZones) {
                    $isShared = $zone.IsDsIntegrated -and [string]$zone.ReplicationScope -in 'Forest','Custom'
                    $place    = if (-not $zone.IsDsIntegrated) { $server.Name } elseif ($isShared) { [string]$zone.ReplicationScope } else { $server.Domain }
                    $copyKey  = "$($zone.ZoneName)|$([bool]$zone.IsDsIntegrated)|$place"
                    if ($seenZones.ContainsKey($copyKey)) { continue }
                    $seenZones[$copyKey] = $true
                    $zones += [pscustomobject]@{ Zone = $zone; Name = [string]$zone.ZoneName; Server = $server.HostName; Domain = $server.Domain; Shared = $isShared; Place = $place }
                }
            } catch {
                $zonesUnread += [pscustomobject]@{ DC = $server.Name; Error = Get-ADTErrorText $_ }
            }
        }
        if ($zonesUnread.Count -gt 0) {
            $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' -Title "Could not read zone configuration from $(@($zonesUnread.DC) -join ', ')" `
                -Evidence $zonesUnread `
                -RootCause 'Get-DnsServerZone failed on these servers, so secure-update and aging settings were not reviewed on zones that only they host.' `
                -Impact 'Nonsecure dynamic updates and disabled aging on those zones are invisible to this check - treat them as unverified, not healthy.' `
                -Remediation 'Fix the error shown and re-run; the zones of the servers that answered were still reviewed.'
        }

        foreach ($entry in $zones) {
            $zone      = $entry.Zone
            $reference = $entry.Server
            $isDcZone  = $zone.ZoneName -in $dcZones
            # The actions take a zone name and use the first server hosting it, which is the wrong copy when the name exists twice
            $isTwin    = @($zones | Where-Object { $_.Name -eq $entry.Name }).Count -gt 1
            $twinNote  = if ($isTwin) { " ($($entry.Place))" } else { '' }

            if ($zone.DynamicUpdate -eq 'NonsecureAndSecure') {
                $sev = if ($isDcZone) { 'High' } elseif ($zone.IsReverseLookupZone) { 'Low' } else { 'Medium' }
                $zoneEvidence = @(
                    "Zone:          $($zone.ZoneName)$(if ($isDcZone) { ' (the DCs register here)' })"
                    "DynamicUpdate: $($zone.DynamicUpdate)"
                    "AD-integrated: $([bool]$zone.IsDsIntegrated)$(if (-not $zone.IsDsIntegrated -and $zone.ZoneFile) { " (zone file $($zone.ZoneFile))" })"
                    "Read from:     $reference"
                )
                if ($zone.IsDsIntegrated) {
                    $findings += New-ADTFinding -Severity $sev -Area DNS -Target $zone.ZoneName `
                        -Title "Zone '$($zone.ZoneName)' accepts NONSECURE dynamic updates$twinNote" `
                        -Evidence $zoneEvidence `
                        -RootCause ('The zone allows unauthenticated dynamic updates' + $(if ($isDcZone) { ' - and this is the zone the DCs register in, so any host could overwrite DC records.' } else { '.' })) `
                        -Impact 'Record spoofing / hijack of host (and potentially DC locator) records.' `
                        -Remediation $(if ($isTwin) {
                            "Several zones have this name, so set this copy directly: Set-DnsServerPrimaryZone -ComputerName $reference -Name $($zone.ZoneName) -DynamicUpdate Secure"
                        } else {
                            @{ Text = 'Set the zone dynamic updates to "Secure only".'; ActionId = 'set-dns-secure-updates' }
                        })
                } else {
                    $findings += New-ADTFinding -Severity $sev -Area DNS -Target $zone.ZoneName `
                        -Title "File-based zone '$($zone.ZoneName)' accepts dynamic updates and cannot be made secure$twinNote" `
                        -Evidence $zoneEvidence `
                        -RootCause 'The zone is a standard (file-based) primary, so secure dynamic update is not available - any host can register or overwrite records in it.' `
                        -Impact 'Record spoofing / hijack of host records, with no way to restrict updates while the zone stays file-based.' `
                        -Remediation 'Convert the zone to AD-integrated and then set dynamic updates to "Secure only", or turn dynamic updates off if the zone is maintained by hand.'
                }
            }

            # Aging only matters where records are registered dynamically. Reverse zones are left out: stale PTR records do far less harm
            if ($zone.DynamicUpdate -ne 'None' -and -not $zone.IsReverseLookupZone) {
                try {
                    $aging = Get-DnsServerZoneAging -ComputerName $reference -Name $zone.ZoneName -ErrorAction Stop
                    if ($aging.AgingEnabled) {
                        $agingZones += $entry
                    } else {
                        $sev = if ($isDcZone) { 'Medium' } else { 'Low' }
                        $findings += New-ADTFinding -Severity $sev -Area DNS -Target $zone.ZoneName `
                            -Title "Aging is not enabled on zone '$($zone.ZoneName)'$twinNote" `
                            -Evidence @(
                                "Zone:              $($zone.ZoneName)$(if ($isDcZone) { ' (the DCs register here)' })"
                                "AgingEnabled:      $($aging.AgingEnabled)"
                                "DynamicUpdate:     $($zone.DynamicUpdate)"
                                "RefreshInterval:   $($aging.RefreshInterval)"
                                "NoRefreshInterval: $($aging.NoRefreshInterval)"
                                "ScavengeServers:   $(if ($aging.ScavengeServers) { @($aging.ScavengeServers) -join ', ' } else { '(any scavenging server)' })"
                                "Read from:         $reference"
                            ) `
                            -RootCause 'The zone accepts dynamic updates but record aging is off, so registered records never carry a refreshable timestamp and scavenging can never remove them once stale.' `
                            -Impact 'Stale host records accumulate and can misdirect clients to decommissioned hosts.' `
                            -Remediation $(if ($isTwin) {
                                "Several zones have this name, so set this copy directly: Set-DnsServerZoneAging -ComputerName $reference -Name $($zone.ZoneName) -Aging `$true"
                            } else {
                                @{ Text = 'Enable aging on the zone alongside a designated scavenging server.'; ActionId = 'enable-dns-scavenging' }
                            })
                    }
                } catch {
                    $agingUnread += [pscustomobject]@{ Zone = $zone.ZoneName; Server = $reference; Error = Get-ADTErrorText $_ }
                }
            }
        }

        if ($agingUnread.Count -gt 0) {
            $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' `
                -Title "Could not read aging settings for $($agingUnread.Count) zone(s)" `
                -Evidence $agingUnread `
                -RootCause "Get-DnsServerZoneAging failed for these zones, so whether their records can ever be scavenged was not checked." `
                -Impact 'Disabled aging on these zones is invisible to this check - treat them as unverified, not healthy.' `
                -Remediation 'Fix the error shown and re-run.'
        }

        # One row per server: which one sweeps, how often, and when it last did
        $stateRows = { param($servers)
            @($servers | ForEach-Object {
                [pscustomobject]@{
                    DC           = $_.Name
                    Interval     = $(if ($_.Interval.TotalHours -gt 0) { [string]$_.Interval } else { 'off' })
                    LastScavenge = $(if ($_.LastScavenge) { [string]$_.LastScavenge } else { 'never' })
                }
            })
        }
        # A server only sweeps zones it hosts, so every domain needs a scavenging server for its own zones
        $anyScavenger = @($serverState | Where-Object { $_.Sweeps }).Count -gt 0
        $domainNames  = @($serverState | ForEach-Object { $_.Domain } | Select-Object -Unique)
        foreach ($domainName in $domainNames) {
            $domainServers = @($serverState | Where-Object { $_.Domain -eq $domainName })
            $scavengers    = @($domainServers | Where-Object { $_.Sweeps })
            $scavTarget    = if ($domainNames.Count -gt 1) { $domainName } else { 'Domain' }
            $scavDomain    = if ($domainNames.Count -gt 1) { "domain $domainName" } else { 'the domain' }

            if ($scavengers.Count -gt 0) {
                $findings += New-ADTFinding -Severity OK -Area DNS -Target $scavTarget -Title "DNS scavenging is performed by $($scavengers.Count) server(s)" -Evidence (& $stateRows $domainServers)

                $neverRan = @($scavengers | Where-Object { -not $_.LastScavenge })
                $stalled  = @($scavengers | Where-Object {
                    $_.LastScavenge -and $_.LastScavenge -lt (Get-Date).Add(-$_.Interval).Add(-$_.Interval).Add(-$_.Interval)
                })
                if ($neverRan.Count -eq $scavengers.Count) {
                    # Right after enabling this is normal, and nothing tells when it was enabled
                    $findings += New-ADTFinding -Severity Info -Area DNS -Target $scavTarget `
                        -Title 'Scavenging is configured but no server has recorded a sweep yet' `
                        -Evidence (& $stateRows $neverRan) `
                        -RootCause 'A scavenging interval is set, but no sweep has been recorded. That is normal until the first interval has passed after scavenging was enabled; this check cannot see when that was.' `
                        -Remediation 'Nothing to do if scavenging was enabled recently. Otherwise check the DNS event log on that server for scavenging events (2501/2502).'
                }
                elseif (($stalled.Count + $neverRan.Count) -eq $scavengers.Count) {
                    $findings += New-ADTFinding -Severity Low -Area DNS -Target $scavTarget `
                        -Title 'Scavenging is configured but has not run recently on any server' `
                        -Evidence (& $stateRows $scavengers) `
                        -RootCause 'A scavenging interval is set but the last recorded sweep is far older than that interval, so the timer is not completing.' `
                        -Impact 'Scavenging looks configured but stale records are not actually being removed.' `
                        -Remediation 'Check the DNS event log on that server for scavenging events (2501/2502) and confirm the zones have aging enabled - a sweep with nothing to do still records a time.'
                }

                if ($scavengers.Count -gt 2) {
                    $findings += New-ADTFinding -Severity Info -Area DNS -Target $scavTarget `
                        -Title "Scavenging is enabled on $($scavengers.Count) DNS servers" `
                        -Evidence (& $stateRows $scavengers) `
                        -RootCause 'Every enabled server sweeps the same AD-replicated zones independently.' `
                        -Impact 'Not harmful, but it makes "which server deleted this record" much harder to answer from the DNS event logs.' `
                        -Remediation 'Consider designating one or two scavenging servers, or restricting it per zone with Set-DnsServerZoneAging -ScavengeServers.'
                }
            }
            else {
                # Forest-wide zones are swept by a scavenging server of any domain. Reverse zones do not count here either, see the aging check
                $ownZones = @($zones | Where-Object { $_.Domain -eq $domainName -and -not $_.Shared -and -not $_.Zone.IsReverseLookupZone -and $_.Zone.DynamicUpdate -ne 'None' })
                $unread   = @($domainServers | Where-Object { $_.Name -in @($zonesUnread | ForEach-Object { $_.DC }) })
                if ($anyScavenger -and $ownZones.Count -eq 0 -and $unread.Count -eq 0) { continue }

                $waiting = @($agingZones | Where-Object { if ($_.Shared) { -not $anyScavenger } else { $_.Domain -eq $domainName } } | ForEach-Object { $_.Name } | Select-Object -Unique)
                $findings += New-ADTFinding -Severity $(if ($waiting.Count -gt 0) { 'Medium' } else { 'Low' }) -Area DNS -Target $scavTarget `
                    -Title "No DNS server in $scavDomain performs scavenging" `
                    -Evidence (& $stateRows $domainServers) `
                    -RootCause "Server-level scavenging is off on every writable DNS server of $scavDomain that answered, so nothing ever runs the sweep that deletes stale/tombstoned records. $(if ($waiting.Count) { "$($waiting.Count) zone(s) already have aging enabled and are waiting for a sweep: $($waiting -join ', ')." } elseif ($anyScavenger) { 'None of the forward zones stored only in this domain has aging enabled either.' } else { 'No forward zone has aging enabled either.' })" `
                    -Impact 'Stale records accumulate (e.g. old DC/host A records) and can misdirect clients.' `
                    -Remediation @{
                        Text     = "Enable scavenging on ONE designated DNS server of $scavDomain (the PDC emulator is the usual choice) rather than on every DC, and enable aging on the zones that take dynamic updates."
                        ActionId = 'enable-dns-scavenging'
                    }
            }
        }

        return $findings
    }
}
