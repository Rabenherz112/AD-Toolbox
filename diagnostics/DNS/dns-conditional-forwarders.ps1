#Requires -Version 5.1
<#
    Diagnostic: DNS Conditional Forwarders

    Conditional forwarders send one namespace to a specific set of DNS servers:
      * A forwarded zone whose target servers do not answer at all (the zone is dead)
      * A target that answers but is not serving the zone (forwarding to the wrong server)
      * A conditional forwarder with no target servers configured
      * An AD-integrated conditional forwarder that has not reached every DC
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'dns-conditional-forwarders'
    Name              = 'DNS Conditional Forwarders'
    Area              = 'DNS'
    Synopsis          = 'Have each DC look up every conditionally forwarded zone through its target servers'
    Writes            = $false
    IncludeInFullTest = $true

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DCs discovered to check')
        }

        # Runs ON each DC: reads the LOCAL conditional forwarders, then queries each target for the zone it is supposed to be serving
        $probeOnDC = {
            $report = [pscustomobject]@{ DnsService = $null; DnsModule = $false; Zones = @(); Error = $null }
            # Tells "this DC is not a DNS server" apart from "its DNS server could not be read"
            $svc = Get-Service -Name DNS -ErrorAction SilentlyContinue
            if (-not $svc) { return $report }
            $report.DnsService = [string]$svc.Status
            # Checked directly: the import error that would otherwise say so is localized
            $report.DnsModule  = [bool](Get-Module -ListAvailable -Name DnsServer)
            try {
                if (-not (Get-Module -Name DnsServer)) { Import-Module DnsServer -ErrorAction Stop }
                $forwarderZones = @(Get-DnsServerZone -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Forwarder' })
                $zoneReports = @()
                foreach ($zone in $forwarderZones) {
                    $targetIps   = @($zone.MasterServers | ForEach-Object { [string]$_ } | Where-Object { $_ })   # strings or IPAddress objects
                    $probeResults = @()
                    foreach ($targetIp in $targetIps) {
                        $timer = [System.Diagnostics.Stopwatch]::StartNew()
                        try {
                            # SOA for the zone itself: proves the target actually serves this zone
                            $answers = @(Resolve-DnsName -Name $zone.ZoneName -Type SOA -Server $targetIp -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
                            $timer.Stop()
                            # A server without the zone can answer with the SOA of a parent zone
                            $soa = @($answers | Where-Object { $_.Type -eq 'SOA' -and ([string]$_.Name).TrimEnd('.') -eq ([string]$zone.ZoneName).TrimEnd('.') })
                            if ($soa.Count -gt 0) {
                                $probeResults += [pscustomobject]@{ IP = $targetIp; Result = 'Resolved'; ElapsedMs = $timer.ElapsedMilliseconds; Detail = 'returned SOA' }
                            } else {
                                $probeResults += [pscustomobject]@{ IP = $targetIp; Result = 'NoZoneData'; ElapsedMs = $timer.ElapsedMilliseconds; Detail = 'answered but returned no SOA for this zone' }
                            }
                        } catch {
                            $timer.Stop()
                            # A DNS response code (server failure, no such name, refused, ...) is an answer: the path works, the target does not serve the zone
                            $code = $_.Exception.NativeErrorCode
                            $kind = if (($code -ge 9001 -and $code -le 9018) -or $code -eq 9501) { 'NoZoneData' } else { 'Failed' }
                            $probeResults += [pscustomobject]@{ IP = $targetIp; Result = $kind; ElapsedMs = $timer.ElapsedMilliseconds; Detail = $_.Exception.Message }
                        }
                    }
                    $zoneReports += [pscustomobject]@{
                        ZoneName     = [string]$zone.ZoneName
                        Targets      = $targetIps
                        Results      = $probeResults
                        DsIntegrated = [bool]$zone.IsDsIntegrated
                        Scope        = [string]$zone.ReplicationScope
                    }
                }
                $report.Zones = $zoneReports
            } catch {
                # The cause of a DnsServer error is only in its id ('WIN32 1722,Get-DnsServerZone')
                $report.Error = "$($_.Exception.Message) [$($_.FullyQualifiedErrorId)]"
            }
            $report
        }

        $remoteRows = Invoke-ADTRemote -ComputerName @($Context.DomainControllers | ForEach-Object { $_.HostName }) -ScriptBlock $probeOnDC

        $rowByHost = @{}
        foreach ($remoteRow in $remoteRows) { $rowByHost[[string]$remoteRow.ComputerName] = $remoteRow }

        $findings   = @()
        $checkedDCs = @()          # DCs whose conditional forwarders we actually read
        $domainOf   = @{}          # checked DC -> its domain
        $zoneByName = @{}          # zone name -> list of per-DC reports, for the cross-DC view
        $listZones  = "Get-DnsServerZone | Where-Object ZoneType -eq Forwarder | Select-Object ZoneName, IsDsIntegrated, MasterServers"

        foreach ($dc in $Context.DomainControllers) {
            $row = $rowByHost[$dc.HostName]

            # An unreachable DC is unchecked, not healthy
            if (-not $row -or -not $row.Success) {
                $fail = Get-ADTRemoteFailure -Row $row -ComputerName $dc.HostName
                $findings += New-ADTFinding -Severity Low -Area DNS -Target $dc.Name `
                    -Title "Conditional forwarders on $($dc.Name) could not be checked" `
                    -Evidence $fail.Evidence `
                    -RootCause $fail.RootCause `
                    -Impact 'Dead conditional forwarders on this DC are invisible to this check - treat it as unverified, not healthy.' `
                    -Remediation $fail.Remediation
                continue
            }

            $dcReport = $row.Result
            # Not a DNS server: nothing to check, and it must not count towards "missing on N DC(s)" below
            if (-not $dcReport.DnsService) {
                $findings += New-ADTFinding -Severity Info -Area DNS -Target $dc.Name `
                    -Title "$($dc.Name) does not run the DNS Server role; conditional forwarders not checked" `
                    -Evidence @("Target:  $($dc.HostName)", 'Service: DNS is not installed') `
                    -RootCause 'There is no DNS Server service on this DC, so it has no conditional forwarders to test. That is a valid design when DNS is hosted elsewhere.' `
                    -Remediation 'Nothing to do unless this DC is expected to serve DNS.'
                continue
            }
            if ($dcReport.Error) {
                $probeFail = Get-ADTProbeFailure -Message ([string]$dcReport.Error) -ComputerName $dc.HostName `
                    -Command $listZones -Feature 'RSAT-DNS-Server' -ServiceName 'DNS' -ServiceStatus $dcReport.DnsService `
                    -ModuleMissing:(-not $dcReport.DnsModule)
                $findings += New-ADTFinding -Severity Low -Area DNS -Target $dc.Name `
                    -Title "Could not read conditional forwarders on $($dc.Name)" -Evidence $probeFail.Evidence `
                    -RootCause $probeFail.RootCause `
                    -Impact 'Dead conditional forwarders on this DC are invisible to this check - treat it as unverified, not healthy.' `
                    -Remediation $probeFail.Remediation
                continue
            }

            $checkedDCs += $dc.Name
            $domainOf[$dc.Name] = $dc.Domain
            foreach ($zoneReport in @($dcReport.Zones)) {
                $name = [string]$zoneReport.ZoneName
                if (-not $zoneByName.ContainsKey($name)) { $zoneByName[$name] = @() }
                $zoneByName[$name] += [pscustomobject]@{ DC = $dc.Name; Report = $zoneReport }
            }
        }

        if ($checkedDCs.Count -eq 0) { return $findings }
        if ($zoneByName.Count -eq 0) {
            return @($findings + (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title "No conditional forwarders are configured on $($checkedDCs.Count) checked DC(s)" `
                -Evidence (@($checkedDCs) -join ', ')))
        }

        # A DC that gets no answer for ANY zone it forwards is one broken DC. A target that answers without serving the zone proves the path works, so those stay findings of the zone
        $heldZonesByDC = @{}   # DC -> zones it forwards (that have targets configured)
        $deadZonesByDC = @{}   # DC -> those zones where no target answered
        foreach ($name in $zoneByName.Keys) {
            foreach ($entry in @($zoneByName[$name])) {
                $targets = @($entry.Report.Targets)
                if ($targets.Count -eq 0) { continue }   # no-target zones are their own finding
                if (-not $heldZonesByDC.ContainsKey($entry.DC)) { $heldZonesByDC[$entry.DC] = @() }
                $heldZonesByDC[$entry.DC] += $name
                if (@($entry.Report.Results | Where-Object { $_.Result -eq 'Failed' }).Count -eq $targets.Count) {
                    if (-not $deadZonesByDC.ContainsKey($entry.DC)) { $deadZonesByDC[$entry.DC] = @() }
                    $deadZonesByDC[$entry.DC] += $name
                }
            }
        }
        # Needs at least two zones to be a pattern
        $collapsedDCs = @($heldZonesByDC.Keys | Where-Object {
            $heldZonesByDC[$_].Count -ge 2 -and
            $deadZonesByDC.ContainsKey($_) -and
            $deadZonesByDC[$_].Count -eq $heldZonesByDC[$_].Count
        })

        foreach ($deadDC in ($collapsedDCs | Sort-Object)) {
            $deadZones  = @($deadZonesByDC[$deadDC] | Sort-Object)
            $everywhere = ($collapsedDCs.Count -eq $checkedDCs.Count)
            # Every target of every zone, so the failure pattern (all timeouts, or all refusals) is visible
            $rows = @(foreach ($zn in $deadZones) {
                $rep = @($zoneByName[$zn] | Where-Object { $_.DC -eq $deadDC })[0].Report
                foreach ($r in @($rep.Results)) {
                    [pscustomobject]@{ Zone = $zn; Target = $r.IP; Result = $r.Result; ElapsedMs = $r.ElapsedMs; Detail = $r.Detail }
                }
            })
            $findings += New-ADTFinding -Severity $(if ($everywhere) { 'High' } else { 'Medium' }) -Area DNS -Target $deadDC `
                -Title "$deadDC cannot resolve any of its $($deadZones.Count) conditionally forwarded zones" `
                -Evidence $rows `
                -RootCause "No target of any conditional forwarder on $deadDC answered. When one DC fails for all of them, the cause is that DC's path to the target servers rather than the zones themselves." `
                -Impact $(if ($everywhere) {
                    'No DC can resolve any conditionally forwarded namespace - forwarding is broken domain-wide.'
                } else {
                    "Clients using $deadDC cannot resolve any of these namespaces; the other DCs resolve them normally."
                }) `
                -Remediation "Check network reachability from $deadDC to the forwarder target servers - firewall, routing, or site egress - before changing any zone configuration."
        }

        # One finding per zone, aggregated across DCs
        foreach ($zoneName in ($zoneByName.Keys | Sort-Object)) {
            $perDC       = @($zoneByName[$zoneName])
            $resultRows  = { param($entries)
                @(foreach ($e in @($entries)) { foreach ($r in @($e.Results)) {
                    [pscustomobject]@{ DC = $e.DC; Target = $r.IP; Result = $r.Result; ElapsedMs = $r.ElapsedMs; Detail = $r.Detail }
                } })
            }

            $noTargets = @($perDC | Where-Object { @($_.Report.Targets).Count -eq 0 })
            if ($noTargets.Count -gt 0) {
                # Another DC that does forward this zone shows what the targets should be
                $peer = @($perDC | Where-Object { @($_.Report.Targets).Count -gt 0 } | Select-Object -First 1)
                $findings += New-ADTFinding -Severity Medium -Area DNS -Target $zoneName `
                    -Title "Conditional forwarder '$zoneName' has no target servers on $($noTargets.Count) DC(s)" `
                    -Evidence @(
                        "Zone:          $zoneName"
                        "No targets on: $(@($noTargets.DC) -join ', ')"
                        $(if ($peer.Count -gt 0) { "Targets on $($peer[0].DC): $(@($peer[0].Report.Targets) -join ', ')" })
                    ) `
                    -RootCause 'The forwarder zone exists but lists no servers to forward to, so queries for this namespace can never be answered through it.' `
                    -Impact "Names under '$zoneName' do not resolve on those DCs." `
                    -Remediation 'Set the target DNS servers on the conditional forwarder, or delete the zone if it is obsolete.'
            }

            # Reachability differs per DC
            $brokenPerDC = @()
            foreach ($entry in ($perDC | Where-Object { @($_.Report.Targets).Count -gt 0 -and $_.DC -notin $collapsedDCs })) {
                $failed = @($entry.Report.Results | Where-Object { $_.Result -ne 'Resolved' })
                if ($failed.Count -gt 0) {
                    $brokenPerDC += [pscustomobject]@{
                        DC      = $entry.DC
                        Failed  = $failed
                        Total   = @($entry.Report.Targets).Count
                        Results = @($entry.Report.Results)
                    }
                }
            }

            $nameDCs = { param($dcNames)
                if (@($dcNames).Count -le 3) { @($dcNames) -join ', ' } else { "$(@($dcNames).Count) of $($perDC.Count) DC(s)" }
            }

            # Severity follows breadth first, then depth
            $deadOnDC     = @($brokenPerDC | Where-Object { $_.Failed.Count -eq $_.Total })
            $degradedOnDC = @($brokenPerDC | Where-Object { $_.Failed.Count -lt $_.Total })

            if ($deadOnDC.Count -gt 0) {
                $everywhere = ($deadOnDC.Count -eq @($perDC | Where-Object { $_.DC -notin $collapsedDCs }).Count)
                $findings += New-ADTFinding -Severity $(if ($everywhere) { 'High' } else { 'Medium' }) -Area DNS -Target $zoneName `
                    -Title "Conditional forwarder '$zoneName' does not resolve at all from $(& $nameDCs @($deadOnDC.DC))" `
                    -Evidence (& $resultRows $deadOnDC) `
                    -RootCause "Every server '$zoneName' forwards to either did not answer, or answered without serving the zone." `
                    -Impact $(if ($everywhere) {
                        "The '$zoneName' namespace does not resolve anywhere in the domain - the forwarded zone is dead."
                    } else {
                        "Clients using $(& $nameDCs @($deadOnDC.DC)) cannot resolve names under '$zoneName'; other DCs still can."
                    }) `
                    -Remediation 'Confirm the target servers are correct, reachable from the affected DCs, and authoritative for this zone - a target reachable from one site is often firewalled from another.'
            }

            if ($degradedOnDC.Count -gt 0) {
                $findings += New-ADTFinding -Severity Low -Area DNS -Target $zoneName `
                    -Title "Conditional forwarder '$zoneName' has unreachable target(s) from $(& $nameDCs @($degradedOnDC.DC))" `
                    -Evidence (& $resultRows $degradedOnDC) `
                    -RootCause "Some of the servers '$zoneName' forwards to did not answer or do not serve it, but at least one still does." `
                    -Impact "Names under '$zoneName' still resolve, but every query that hits a dead target costs a timeout first, and the redundancy is gone." `
                    -Remediation 'Remove or replace the unreachable target servers on this conditional forwarder.'
            }

            # An AD-integrated conditional forwarder should exist everywhere, a local one should not
            $missingOn    = @($checkedDCs | Where-Object { $_ -notin @($perDC.DC) })
            $dsIntegrated = @($perDC | Where-Object { $_.Report.DsIntegrated })
            $scopes       = @($dsIntegrated | ForEach-Object { [string]$_.Report.Scope } | Where-Object { $_ } | Select-Object -Unique)
            # Domain scope stops at the domain boundary, so with -Forest the other domains are not missing it
            # A custom partition only reaches the DCs enlisted in it, so absence elsewhere proves nothing
            $notInCustom = @()
            if ($scopes.Count -gt 0 -and @($scopes | Where-Object { $_ -notin 'Domain','Legacy','Custom' }).Count -eq 0) {
                if ($scopes -contains 'Custom') { $notInCustom = $missingOn }
                $holders   = @($dsIntegrated | Where-Object { [string]$_.Report.Scope -ne 'Custom' } | ForEach-Object { $domainOf[$_.DC] })
                $missingOn = @($missingOn | Where-Object { $domainOf[$_] -in $holders })
            }
            if ($notInCustom.Count -gt 0 -and $missingOn.Count -eq 0) {
                $findings += New-ADTFinding -Severity Info -Area DNS -Target $zoneName `
                    -Title "Conditional forwarder '$zoneName' is in a custom partition and not on every DC" `
                    -Evidence @(
                        "Zone:           $zoneName (AD-integrated, custom scope)"
                        "Present on:     $(@($perDC.DC) -join ', ')"
                        "Not present on: $(@($notInCustom) -join ', ')"
                    ) `
                    -RootCause 'The forwarder is stored in a custom application partition, which only replicates to the DNS servers enlisted in it. This check does not read the enlistment, so it cannot tell a deliberate absence from a replication fault.' `
                    -Remediation 'Nothing to do if these DCs are not enlisted on purpose. Get-DnsServerDirectoryPartition on each DC shows its enlistment.'
            }
            if ($missingOn.Count -gt 0) {
                if ($dsIntegrated.Count -gt 0) {
                    $findings += New-ADTFinding -Severity Medium -Area DNS -Target $zoneName `
                        -Title "AD-integrated conditional forwarder '$zoneName' is missing on $($missingOn.Count) DC(s)" `
                        -Evidence @(
                            "Zone:              $zoneName"
                            "Replication scope: $(if ($scopes) { $scopes -join ', ' } else { 'unknown' })"
                            "Present on:        $(@($perDC.DC) -join ', ')"
                            "Missing on:        $(@($missingOn) -join ', ')"
                        ) `
                        -RootCause 'The forwarder zone is AD-integrated, so it should replicate to every DC, but some do not have it - replication has not converged or the replication scope excludes them.' `
                        -Impact "Those DCs resolve '$zoneName' by normal recursion instead of forwarding, which may fail or reach the wrong servers." `
                        -Remediation @{
                            Text     = 'Check the zone replication scope, then let AD replication converge or force it.'
                            ActionId = 'force-replication'
                        }
                } else {
                    $findings += New-ADTFinding -Severity Low -Area DNS -Target $zoneName `
                        -Title "Conditional forwarder '$zoneName' is defined locally on only $($perDC.Count) of $($checkedDCs.Count) DC(s)" `
                        -Evidence @(
                            "Zone:           $zoneName (not AD-integrated)"
                            "Present on:     $(@($perDC.DC) -join ', ')"
                            "Not present on: $(@($missingOn) -join ', ')"
                        ) `
                        -RootCause 'The forwarder zone is not AD-integrated, so it exists only on the servers where it was created. Its absence elsewhere is expected rather than a replication fault.' `
                        -Impact "DCs without it resolve '$zoneName' by normal recursion, so the namespace behaves differently depending on which DC a client asks." `
                        -Remediation 'Make the conditional forwarder AD-integrated so every DC uses it, or confirm the inconsistency is deliberate.'
                }
            }
        }

        if (-not ($findings | Where-Object { $_.Rank -ge 2 })) {
            $findings += New-ADTFinding -Severity OK -Area DNS -Target 'Domain' `
                -Title "All $($zoneByName.Count) conditional forwarder(s) resolvable from $($checkedDCs.Count) DC(s)" `
                -Evidence (($zoneByName.Keys | Sort-Object) -join ', ')
        }
        return $findings
    }
}
