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
        $references   = [ordered]@{}   # domain -> the DC its zones are read from
        $serverState  = @()   # every writable DC we could query
        $unreachable  = @()   # writable DCs that did not answer (NOT silently dropped)
        foreach ($dc in $Context.DomainControllers) {
            if ($dc.IsRODC) { continue }
            try {
                $scv = Get-DnsServerScavenging -ComputerName $dc.HostName -ErrorAction Stop
                $interval = if ($null -ne $scv.ScavengingInterval) { [timespan]$scv.ScavengingInterval } else { [timespan]::Zero }
                $serverState += [pscustomobject]@{
                    Name     = $dc.Name
                    HostName = $dc.HostName
                    State    = [bool]$scv.ScavengingState
                    Interval = $interval
                    LastScavenge = $scv.LastScavengeTime
                    Sweeps   = ($interval.TotalHours -gt 0)
                }
                if (-not $references.Contains([string]$dc.Domain)) { $references[[string]$dc.Domain] = $dc.HostName }
            } catch {
                $unreachable += [pscustomobject]@{ DC = $dc.Name; HostName = $dc.HostName; Error = Get-ADTErrorText $_ }
            }
        }
        if ($references.Count -eq 0) {
            return @($findings + (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title 'No writable DNS servers responded for configuration review' `
                -Evidence @($unreachable | Select-Object DC, Error) `
                -RootCause 'None of the writable DCs answered a DNS server query, so zone and scavenging settings were not reviewed. The errors show whether they are not DNS servers or could not be reached.' `
                -Remediation 'If these DCs do run DNS, fix the cause shown in the errors and re-run.'))
        }
        if ($unreachable.Count -gt 0) {
            $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' `
                -Title "Could not read the DNS configuration of $($unreachable.Count) DC(s)" `
                -Evidence @($unreachable | Select-Object DC, Error) `
                -RootCause 'The DNS server RPC/CIM query failed, so these servers were not included in the scavenging assessment.' `
                -Impact 'Whether these servers scavenge is unknown, so "nobody scavenges" or "too many servers scavenge" may be wrong - treat the scavenging verdict as partial.' `
                -Remediation 'Confirm the DNS Server role and remote management are reachable on these DCs, then re-run.'
        }

        # Zone-level (read once per domain; AD-integrated zones replicate)
        $agingZones  = @()
        $agingUnread = @()   # zones whose aging could not be read - unverified, not healthy
        $zones       = @()
        $zoneServer  = @{}   # zone name -> the DC it was read from
        foreach ($reference in $references.Values) {
            try {
                $serverZones = @(Get-DnsServerZone -ComputerName $reference -ErrorAction Stop | Where-Object {
                    $_.ZoneType -eq 'Primary' -and -not $_.IsAutoCreated -and $systemZones -notcontains $_.ZoneName
                })
                foreach ($zone in $serverZones) {
                    if ($zoneServer.ContainsKey($zone.ZoneName)) { continue }
                    $zoneServer[$zone.ZoneName] = $reference
                    $zones += $zone
                }
            } catch {
                $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' -Title "Could not read zone configuration from $reference" `
                    -Evidence @("Server:  $reference", "Command: Get-DnsServerZone", "Error:   $(Get-ADTErrorText $_)") `
                    -RootCause "The zone list could not be read from $reference, so secure-update and aging settings were not reviewed on its zones." `
                    -Impact 'Nonsecure dynamic updates and disabled aging are invisible to this check - treat zone hygiene as unverified, not healthy.' `
                    -Remediation 'Fix the error shown and re-run; the scavenging review below still used the servers that answered.'
            }
        }

        foreach ($zone in $zones) {
            $reference = $zoneServer[$zone.ZoneName]
            $isDcZone  = $zone.ZoneName -in $dcZones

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
                        -Title "Zone '$($zone.ZoneName)' accepts NONSECURE dynamic updates" `
                        -Evidence $zoneEvidence `
                        -RootCause ('The zone allows unauthenticated dynamic updates' + $(if ($isDcZone) { ' - and this is the zone the DCs register in, so any host could overwrite DC records.' } else { '.' })) `
                        -Impact 'Record spoofing / hijack of host (and potentially DC locator) records.' `
                        -Remediation @{
                            Text     = 'Set the zone dynamic updates to "Secure only".'
                            ActionId = 'set-dns-secure-updates'
                        }
                } else {
                    $findings += New-ADTFinding -Severity $sev -Area DNS -Target $zone.ZoneName `
                        -Title "File-based zone '$($zone.ZoneName)' accepts dynamic updates and cannot be made secure" `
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
                        $agingZones += $zone.ZoneName
                    } else {
                        $sev = if ($isDcZone) { 'Medium' } else { 'Low' }
                        $findings += New-ADTFinding -Severity $sev -Area DNS -Target $zone.ZoneName `
                            -Title "Aging is not enabled on zone '$($zone.ZoneName)'" `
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
                            -Remediation @{
                                Text     = 'Enable aging on the zone alongside a designated scavenging server.'
                                ActionId = 'enable-dns-scavenging'
                            }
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
        $scavengers = @($serverState | Where-Object { $_.Sweeps })

        if ($scavengers.Count -gt 0) {
            $findings += New-ADTFinding -Severity OK -Area DNS -Target 'Domain' -Title "DNS scavenging is performed by $($scavengers.Count) server(s)" -Evidence (& $stateRows $serverState)

            $stalled = @($scavengers | Where-Object {
                (-not $_.LastScavenge) -or ($_.LastScavenge -lt (Get-Date).Add(-$_.Interval).Add(-$_.Interval).Add(-$_.Interval))
            })
            if ($stalled.Count -eq $scavengers.Count) {
                $findings += New-ADTFinding -Severity Low -Area DNS -Target 'Domain' `
                    -Title 'Scavenging is configured but has not run recently on any server' `
                    -Evidence (& $stateRows $stalled) `
                    -RootCause 'A scavenging interval is set but the last recorded sweep is far older than that interval (or has never happened), so the timer is not completing.' `
                    -Impact 'Scavenging looks configured but stale records are not actually being removed.' `
                    -Remediation 'Check the DNS event log on that server for scavenging events (2501/2502) and confirm the zones have aging enabled - a sweep with nothing to do still records a time.'
            }

            if ($scavengers.Count -gt 2) {
                $findings += New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                    -Title "Scavenging is enabled on $($scavengers.Count) DNS servers" `
                    -Evidence (& $stateRows $scavengers) `
                    -RootCause 'Every enabled server sweeps the same AD-replicated zones independently.' `
                    -Impact 'Not harmful, but it makes "which server deleted this record" much harder to answer from the DNS event logs.' `
                    -Remediation 'Consider designating one or two scavenging servers, or restricting it per zone with Set-DnsServerZoneAging -ScavengeServers.'
            }
        }
        else {
            $sev = if ($agingZones.Count -gt 0) { 'Medium' } else { 'Low' }
            $findings += New-ADTFinding -Severity $sev -Area DNS -Target 'Domain' `
                -Title 'No DNS server in the domain performs scavenging' `
                -Evidence (& $stateRows $serverState) `
                -RootCause "Server-level scavenging is off on every writable DNS server that answered, so nothing ever runs the sweep that deletes stale/tombstoned records. $(if ($agingZones.Count) { "$($agingZones.Count) zone(s) already have aging enabled and are waiting for a sweep: $($agingZones -join ', ')." } else { 'No zone has aging enabled either.' })" `
                -Impact 'Stale records accumulate (e.g. old DC/host A records) and can misdirect clients.' `
                -Remediation @{
                    Text     = 'Enable scavenging on ONE designated DNS server (the PDC emulator is the usual choice) rather than on every DC, and enable aging on the zones that take dynamic updates.'
                    ActionId = 'enable-dns-scavenging'
                }
        }

        return $findings
    }
}
