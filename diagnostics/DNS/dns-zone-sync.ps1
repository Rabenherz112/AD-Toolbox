#Requires -Version 5.1
<#
    Diagnostic: DNS Zone Synchronization

    Compares the zone inventory across every DC DNS server to catch DNS sync problems:
        * An AD-INTEGRATED zone present on some DNS servers but missing on others (replication-scope or not-converged)
        * A local file-based primary zone, which does not replicate via AD at all
        * The same zone name served AD-integrated on some servers and file-based on others
        * Replication-scope mismatches for the same zone
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'dns-zone-sync'
    Name              = 'DNS Zone Synchronization'
    Area              = 'DNS'
    Synopsis          = 'Compare AD-integrated zone presence/scope across all DNS servers'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @('DnsServer')

    Run = {
        param($Context)

        # DnsServer is loaded centrally by the engine (declared via Requires)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DCs discovered to check')
        }

        # Zones of the DNS service itself. TrustAnchors is an ordinary AD-integrated primary to Get-DnsServerZone, not an auto-created one
        $systemZones = @('TrustAnchors','RootHints','.')

        # Collect Primary forward zones from each DC that runs DNS
        $servers     = @()
        $notAnswered = @()   # not a DNS server, or unreachable - either way NOT compared, and the report has to say so
        foreach ($dc in $Context.DomainControllers) {
            try {
                $zones = @(Get-DnsServerZone -ComputerName $dc.HostName -ErrorAction Stop | Where-Object { $_.ZoneType -eq 'Primary' -and -not $_.IsReverseLookupZone -and -not $_.IsAutoCreated -and $systemZones -notcontains $_.ZoneName })
                $servers += [pscustomobject]@{ DC = $dc.Name; HostName = $dc.HostName; Domain = $dc.Domain; Zones = $zones }
            } catch {
                $notAnswered += [pscustomobject]@{ DC = $dc.Name; Error = Get-ADTErrorText $_ }
            }
        }
        if ($servers.Count -lt 1) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DNS servers responded' `
                -Evidence $notAnswered `
                -RootCause 'None of the DCs answered DNS server queries (DnsServer RPC/CIM), so no zone inventory could be compared. The errors show whether they are not DNS servers or could not be reached.' `
                -Remediation 'If these DCs do run DNS, fix the cause shown in the errors and re-run.')
        }

        $findings = @()
        if ($notAnswered.Count -gt 0) {
            $findings += New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title "$($notAnswered.Count) DC(s) did not answer DNS zone queries and were not compared" `
                -Evidence $notAnswered `
                -RootCause 'The zone inventory could not be read from these DCs - usually because they do not run the DNS Server role, otherwise because the query failed (see the errors).' `
                -Impact 'A zone missing on one of these servers would not be reported by this check.' `
                -Remediation 'Nothing to do for DCs that are not DNS servers. For the others, fix the cause shown in the error and re-run.'
        }

        $allZoneNames = @($servers | ForEach-Object { $_.Zones.ZoneName } | Sort-Object -Unique)

        foreach ($zn in $allZoneNames) {
            $present = @($servers | Where-Object { $_.Zones.ZoneName -contains $zn })
            $missing = @($servers | Where-Object { $_.Zones.ZoneName -notcontains $zn })

            # Inspect the zone instances that DO exist, keeping the DC each one came from
            $instances = foreach ($s in $present) {
                [pscustomobject]@{ DC = $s.DC; Domain = $s.Domain; Zone = ($s.Zones | Where-Object ZoneName -eq $zn | Select-Object -First 1) }
            }
            $dsInst   = @($instances | Where-Object { $_.Zone.IsDsIntegrated })
            $fileInst = @($instances | Where-Object { -not $_.Zone.IsDsIntegrated })

            # A domain-scoped zone only replicates to the DCs of its own domain, so with -Forest the other domains are not missing it
            $scopes   = @($dsInst | ForEach-Object { [string]$_.Zone.ReplicationScope } | Sort-Object -Unique)
            $expected = $servers.Count
            if ($scopes.Count -gt 0 -and @($scopes | Where-Object { $_ -notin 'Domain','Legacy' }).Count -eq 0) {
                $missing  = @($missing | Where-Object { $_.Domain -in @($dsInst.Domain) })
                $expected = $present.Count + $missing.Count
            }

            # Classify the zone BEFORE judging its absence elsewhere
            if ($fileInst.Count -gt 0 -and $dsInst.Count -eq 0) {
                $hosts = (@($fileInst.DC) -join ', ')
                $copies = if ($fileInst.Count -gt 1) { " Each hosting server keeps its own independent copy, so they drift apart silently." } else { '' }
                $findings += New-ADTFinding -Severity Medium -Area DNS -Target $zn `
                    -Title "Zone '$zn' is a local file-based zone on $hosts" `
                    -Evidence @(
                        "Zone:           $zn (file-based primary)"
                        "Hosted on:      $hosts"
                        "Zone file:      $(@($fileInst | ForEach-Object { "$($_.DC)=$($_.Zone.ZoneFile)" }) -join ', ')"
                        "Not present on: $(if ($missing.Count) { (@($missing.DC) -join ', ') + ' (expected for a local zone)' } else { '-' })"
                    ) `
                    -RootCause 'This is a standard (file-based) primary stored on the hosting server''s disk instead of in AD, so it exists only where it is hosted. Its absence on the other DNS servers is expected and is NOT an AD replication failure.' `
                    -Impact ('The zone does not replicate: it is a single point of failure, clients querying any other DNS server cannot resolve the namespace, and it cannot enforce secure dynamic updates.' + $copies) `
                    -Remediation 'Convert the zone to AD-integrated so it replicates with AD and can enforce secure dynamic updates. If it is deliberately local, confirm that only clients pointed at the hosting server need it.'
            }
            elseif ($fileInst.Count -gt 0) {
                # same zone name served from AD on some servers and from a local file on others
                $findings += New-ADTFinding -Severity High -Area DNS -Target $zn `
                    -Title "Zone '$zn' exists as both an AD-integrated and a file-based primary" `
                    -Evidence @(
                        "Zone:             $zn"
                        "AD-integrated on: $(@($dsInst | ForEach-Object { "$($_.DC) ($($_.Zone.ReplicationScope))" }) -join ', ')"
                        "File-based on:    $(@($fileInst | ForEach-Object { "$($_.DC) ($($_.Zone.ZoneFile))" }) -join ', ')"
                    ) `
                    -RootCause 'The same zone name is served from AD on some DNS servers and from a local zone file on others. The two copies are unrelated and diverge silently.' `
                    -Impact 'Resolution depends on which DNS server a client happens to ask, and updates written to one copy never reach the other.' `
                    -Remediation 'Decide which copy is authoritative, delete the other, and keep the zone AD-integrated.'
            }
            # All instances AD-integrated: now absence elsewhere really does mean replication/scope
            elseif ($missing.Count -gt 0) {
                $findings += New-ADTFinding -Severity High -Area DNS -Target $zn `
                    -Title "Zone '$zn' is missing on $($missing.Count) of $expected DNS server(s)" `
                    -Evidence @(
                        "Zone:       $zn (AD-integrated)"
                        "Present on: $(@($dsInst | ForEach-Object { "$($_.DC) ($($_.Zone.ReplicationScope): $($_.Zone.DirectoryPartitionName))" }) -join ', ')"
                        "Missing on: $(@($missing.DC) -join ', ')"
                    ) `
                    -RootCause 'The zone is AD-integrated and exists on some DNS servers but not others - AD replication of the zone partition has not converged, or the zone replication scope excludes those DCs.' `
                    -Impact 'Clients using a DNS server that lacks the zone get resolution failures for that namespace.' `
                    -Remediation @{
                        Text     = 'Confirm the zone is AD-integrated with the right replication scope (Forest/Domain), then let AD replication converge or force it.'
                        ActionId = 'force-replication'
                    }
            }

            # Replication scope is an AD-integrated concept, so only compare those instances
            if ($scopes.Count -gt 1) {
                $findings += New-ADTFinding -Severity Medium -Area DNS -Target $zn `
                    -Title "Zone '$zn' has inconsistent replication scope across DNS servers" `
                    -Evidence @($dsInst | ForEach-Object {
                        [pscustomobject]@{ DC = $_.DC; ReplicationScope = [string]$_.Zone.ReplicationScope; Partition = [string]$_.Zone.DirectoryPartitionName }
                    }) `
                    -RootCause 'The same zone reports different replication scopes on different servers. An AD-integrated zone lives in exactly one partition, so this usually means two copies of the zone exist in two partitions.' `
                    -Impact 'Which copy a DNS server loads - and which one receives dynamic updates - depends on the partitions that server holds, so records can differ between servers.' `
                    -Remediation 'Set a single, intended replication scope for the zone.'
            }
        }

        if (-not ($findings | Where-Object { $_.Rank -ge 2 })) {
            $findings += New-ADTFinding -Severity OK -Area DNS -Target 'Domain' `
                -Title "All $($allZoneNames.Count) primary zone(s) consistent across $($servers.Count) DNS server(s)" `
                -Evidence @(
                    "Compared:     $(@($servers.DC) -join ', ')"
                    "Zones:        $($allZoneNames -join ', ')"
                    $(if ($notAnswered.Count) { "Not compared: $(@($notAnswered.DC) -join ', ')" })
                )
        }
        return $findings
    }
}
