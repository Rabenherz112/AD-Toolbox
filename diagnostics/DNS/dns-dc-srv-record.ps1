#Requires -Version 5.1
<#
    Diagnostic: DC Locator / SRV Record Integrity

    Resolves the DNS records AD depends on and pinpoints missing/stale ones:
      * the domain _ldap/_kerberos SRV records (presence)
      * orphaned LDAP SRV targets (point at hosts that are not DCs)
      * DCs missing from the LDAP SRV set (incomplete Netlogon registration)
      * every DC's A record (duplicate/stale registrations)
      * each DC's GUID._msdcs CNAME (presence, and that it names this DC)
    A lookup the DNS server never answered proves nothing about the record, so those are reported together as unverified
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'dns-dc-srv-record'
    Name              = 'DC Locator / SRV Record Integrity'
    Area              = 'DNS'
    Synopsis          = 'Resolve the SRV/A/_msdcs records DCs rely on; flag missing/stale/orphaned ones'
    Writes            = $false
    IncludeInFullTest = $true

    Run = {
        param($Context)

        if (-not $Context.Domain) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'Domain unknown - cannot check DC locator/SRV records')
        }
        $domain = $Context.Domain
        $forest = if ($Context.Forest) { $Context.Forest } else { $domain }
        $findings = @()

        # Errors are kept per query: "the record does not exist" and "the DNS server never answered" are different findings
        $dnsErrors  = @{}
        $unanswered = @{}
        $noAnswer   = New-Object System.Collections.ArrayList   # one row per lookup nobody answered
        $resolveDns = {
            param($Name, $Type)
            # A name without this record type answers with the zone SOA instead of an error, and SRV answers can carry A records along
            try { return @(Resolve-DnsName -Name $Name -Type $Type -DnsOnly -NoHostsFile -ErrorAction Stop | Where-Object { $_.Type -eq $Type }) }
            catch {
                $text = ($_.Exception.Message -replace '\s+', ' ').Trim()
                $dnsErrors["$Name|$Type"] = $text
                # 9003 (no such name) and 9501 (no such record) are answers; any other code (timeout, SERVFAIL, refused, no route) means nobody answered.
                # The message is localized, so it only decides when there is no code
                $code = $_.Exception.NativeErrorCode
                $unanswered["$Name|$Type"] = if ($code) { $code -notin 9003, 9501 } else { $text -match 'timeout|timed out|server failure|no response' }
                if ($unanswered["$Name|$Type"]) { [void]$noAnswer.Add([pscustomobject]@{ Record = $Name; Type = $Type; Error = $text }) }
                return $null
            }
        }

        # Every "missing" verdict below is only as good as the zone copy this host's resolver answered from
        $resolverIps = @()
        try {
            $resolverIps = @(Get-DnsClientServerAddress -ErrorAction Stop | ForEach-Object { $_.ServerAddresses } |
                             Where-Object { $_ -and $_ -notlike 'fec0:*' } | Select-Object -Unique)
        } catch { }
        $resolverLine = "Resolver: $(if ($resolverIps) { $resolverIps -join ', ' } else { 'unknown' }) (this host's DNS client)"

        $normalizeHost = {
            param($Name)
            if (-not $Name) { return '' }
            return ([string]$Name).TrimEnd('.').ToLowerInvariant()
        }

        # Every name a DC may legitimately appear under in an SRV NameTarget
        $dcNames = {
            param($DC, $DomainName)
            @(
                (& $normalizeHost $DC.HostName)
                (& $normalizeHost $DC.Name)
                (& $normalizeHost "$($DC.Name).$DomainName")
            ) | Where-Object { $_ } | Select-Object -Unique
        }

        # 1) Domain-wide locator SRV records, for every domain in scope
        $scopeDomains = @(@($domain) + @($Context.DomainControllers | ForEach-Object { $_.Domain }) + $(if ($Context.ScanForest) { $Context.Domains }) | Where-Object { $_ } | Select-Object -Unique)
        foreach ($scopeDomain in $scopeDomains) {
            $domainTarget = if ($scopeDomain -eq $domain) { 'Domain' } else { $scopeDomain }
            $dcSet     = Get-ADTDomainControllerSet -Context $Context -Domain $scopeDomain
            $domainDCs = @($dcSet.DomainControllers)

            $srvChecks = @(
                @{ Name = "_ldap._tcp.dc._msdcs.$scopeDomain";     Label = 'LDAP DC locator';        Severity = 'Critical'; CheckMembership = $true;  MembershipSeverity = 'High' },
                @{ Name = "_kerberos._tcp.dc._msdcs.$scopeDomain"; Label = 'Kerberos KDC locator';   Severity = 'High';     CheckMembership = $false; MembershipSeverity = $null }
            )
            # One record for the whole forest
            if ($scopeDomain -eq $domain) {
                $srvChecks += @{ Name = "_gc._tcp.$forest"; Label = 'Global Catalog locator'; Severity = 'High'; CheckMembership = $false; MembershipSeverity = $null }
            }
            foreach ($srvCheck in $srvChecks) {
                $srvRecords = & $resolveDns $srvCheck.Name 'SRV'
                if ($unanswered["$($srvCheck.Name)|SRV"]) { continue }
                if (-not $srvRecords) {
                    $err = $dnsErrors["$($srvCheck.Name)|SRV"]
                    $findings += New-ADTFinding -Severity $srvCheck.Severity -Area DNS -Target $domainTarget `
                        -Title "$($srvCheck.Label) SRV record missing: $($srvCheck.Name)" `
                        -Evidence @("Record:   $($srvCheck.Name) (SRV)", "Error:    $(if ($err) { $err } else { 'no SRV records in the answer' })", $resolverLine) `
                        -RootCause "The SRV record $($srvCheck.Name) did not resolve from this host's DNS." `
                        -Impact 'Clients/DCs cannot locate the service; logons, replication topology, or GC lookups fail.' `
                        -Remediation @{
                            Text     = 'Ensure DCs register their SRV records (restart Netlogon) and that this host queries an AD DNS server.'
                            ActionId = 'register-dc-dns'
                        }
                    continue
                }

                if (-not $srvCheck.CheckMembership) {
                    $findings += New-ADTFinding -Severity OK -Area DNS -Target $domainTarget `
                        -Title "$($srvCheck.Label) SRV present ($(@($srvRecords).Count) record(s))" `
                        -Evidence @("Targets: $(@($srvRecords | Where-Object { $_.Type -eq 'SRV' } | ForEach-Object { ([string]$_.NameTarget).TrimEnd('.') } | Select-Object -Unique) -join ', ')")
                    continue
                }

                $targets = @($srvRecords | Where-Object { $_.Type -eq 'SRV' } |
                                ForEach-Object { & $normalizeHost $_.NameTarget } |
                                Where-Object { $_ } | Select-Object -Unique)

                # Calling a target orphaned, or a DC unregistered, is only valid against every DC in the domain
                if ($domainDCs.Count -eq 0 -or -not $dcSet.IsComplete) {
                    $findings += New-ADTFinding -Severity Info -Area DNS -Target $domainTarget `
                        -Title "$($srvCheck.Label) SRV present, but its targets were not compared against the DC list" `
                        -Evidence @("Targets: $($targets -join ', ')", "DC list: $($dcSet.Source)") `
                        -RootCause 'Flagging orphaned or missing SRV targets needs the full DC list for this domain, and this run does not have one - the DC list was narrowed to a single -Server target, or discovery returned no DCs for this domain.' `
                        -Impact 'The record exists, but a demoted DC still listed here, or a live DC that never registered, would go unnoticed.' `
                        -Remediation 'Re-run without -Server, or from a host with the ActiveDirectory RSAT module, to compare SRV targets against every DC in the domain.'
                    continue
                }

                $ownerByName = @{}
                foreach ($dc in $domainDCs) {
                    foreach ($n in (& $dcNames $dc $scopeDomain)) { $ownerByName[$n] = $dc }
                }

                $orphans    = @($targets | Where-Object { -not $ownerByName.ContainsKey($_) })
                $registered = @{}
                foreach ($t in $targets) {
                    if ($ownerByName.ContainsKey($t)) { $registered[$ownerByName[$t].HostName] = $true }
                }
                # RODCs only ever register site-specific records (MS-ADTS 6.3.2.3), so they are checked against their own site below
                $genericDCs = @($domainDCs | Where-Object { -not $_.IsRODC })
                $missingDCs = @($genericDCs | Where-Object { -not $registered.ContainsKey($_.HostName) })

                if ($orphans.Count -gt 0) {
                    $orphanList = ($orphans -join ', ')
                    $findings += New-ADTFinding -Severity $srvCheck.MembershipSeverity -Area DNS -Target $domainTarget `
                        -Title "$($srvCheck.Label) SRV has $($orphans.Count) orphaned target(s)" `
                        -Evidence @(
                            "Record:      $($srvCheck.Name) (SRV)"
                            "Orphans:     $orphanList"
                            "All targets: $($targets -join ', ')"
                            "DC list:     $($dcSet.Source)"
                            $resolverLine
                        ) `
                        -RootCause "$orphanList $(if ($orphans.Count -eq 1) { 'is listed as a NameTarget' } else { 'are listed as NameTargets' }) on $($srvCheck.Name) but $(if ($orphans.Count -eq 1) { 'does' } else { 'do' }) not match any domain controller in this domain - usually a demoted or renamed DC whose records were never scavenged." `
                        -Impact 'Clients may try to authenticate or locate services on a dead host and fail or time out.' `
                        -Remediation @{
                            Text     = "Delete the SRV records pointing at $orphanList (or enable scavenging/aging so they expire), then restart Netlogon on the live DCs to re-register."
                            ActionId = 'register-dc-dns'
                        }
                }

                if ($missingDCs.Count -gt 0) {
                    $missingList = @($missingDCs | ForEach-Object { $_.HostName }) -join ', '
                    # .NET discovery cannot tell which DCs are RODCs
                    $rodcNote = if (@($missingDCs | Where-Object { $null -eq $_.IsRODC }).Count -gt 0) {
                        ' This run could not tell which DCs are RODCs; an RODC never registers this record, so its absence would be normal.'
                    } else { '' }

                    $findings += New-ADTFinding -Severity $srvCheck.MembershipSeverity -Area DNS -Target $domainTarget `
                        -Title "$($missingDCs.Count) DC(s) missing from $($srvCheck.Label) SRV" `
                        -Evidence @(
                            "Record:      $($srvCheck.Name) (SRV)"
                            "Missing:     $missingList"
                            "SRV targets: $($targets -join ', ')"
                            "DC list:     $($dcSet.Source)"
                            $resolverLine
                        ) `
                        -RootCause ("$missingList $(if ($missingDCs.Count -eq 1) { 'does' } else { 'do' }) not appear as $(if ($missingDCs.Count -eq 1) { 'a NameTarget' } else { 'NameTargets' }) on $($srvCheck.Name) - either Netlogon registration is incomplete there, or the zone copy this host's resolver answered from has not converged." + $rodcNote) `
                        -Impact "Clients will not discover $missingList via the DNS locator; load is skewed onto the remaining DCs and the missing ones look ""down"" to DNS-based discovery." `
                        -Remediation @{
                            Text     = "On $missingList restart Netlogon (or run nltest /dsregdns) and confirm dynamic updates succeed on the zone. If the same query against another DNS server does list $(if ($missingDCs.Count -eq 1) { 'it' } else { 'them' }), the fault is zone replication rather than registration."
                            ActionId = 'register-dc-dns'
                        }
                }

                if ($orphans.Count -eq 0 -and $missingDCs.Count -eq 0) {
                    $findings += New-ADTFinding -Severity OK -Area DNS -Target $domainTarget `
                        -Title "$($srvCheck.Label) SRV present and targets match all $($genericDCs.Count) $(if ($genericDCs.Count -ne $domainDCs.Count) { 'writable ' })DC(s)" `
                        -Evidence @("Targets: $($targets -join ', ')", "DC list: $($dcSet.Source)")
                }
            }

            # RODCs: the locator record of their own site is the one their clients use
            foreach ($dc in @($domainDCs | Where-Object { $_.IsRODC -and $_.Site })) {
                $siteRecord  = "_ldap._tcp.$($dc.Site)._sites.dc._msdcs.$scopeDomain"
                $siteTargets = @(& $resolveDns $siteRecord 'SRV' | ForEach-Object { & $normalizeHost $_.NameTarget } | Where-Object { $_ } | Select-Object -Unique)
                if (@(& $dcNames $dc $scopeDomain | Where-Object { $_ -in $siteTargets }).Count -gt 0) { continue }
                if ($unanswered["$siteRecord|SRV"]) { continue }
                $err = $dnsErrors["$siteRecord|SRV"]
                $findings += New-ADTFinding -Severity High -Area DNS -Target $dc.Name `
                    -Title "RODC $($dc.Name) is missing from the LDAP locator SRV of its site" `
                    -Evidence @(
                        "Record:      $siteRecord (SRV)"
                        "SRV targets: $(if ($siteTargets) { $siteTargets -join ', ' } else { '(none)' })"
                        $(if ($err) { "Error:       $err" })
                        $resolverLine
                    ) `
                    -RootCause "$($dc.HostName) is not listed for site $($dc.Site). An RODC has a writable DC register this record for it, so either that request failed or the zone has not converged." `
                    -Impact "Clients in site $($dc.Site) do not find their local RODC and authenticate against a DC in another site." `
                    -Remediation @{
                        Text     = "Restart Netlogon on $($dc.HostName) and confirm it can reach a writable DC."
                        ActionId = 'register-dc-dns'
                    }
            }
        }

        # 2) Per-DC A records and the GUID._msdcs CNAME
        foreach ($dc in $Context.DomainControllers) {
            $aRecords = & $resolveDns $dc.HostName 'A'
            if ($unanswered["$($dc.HostName)|A"]) { }   # reported once, below
            elseif (-not $aRecords) {
                $err = $dnsErrors["$($dc.HostName)|A"]
                $findings += New-ADTFinding -Severity High -Area DNS -Target $dc.Name `
                    -Title "DC A record does not resolve: $($dc.HostName)" `
                    -Evidence @(
                        "Name:       $($dc.HostName) (A)"
                        "Error:      $(if ($err) { $err } else { 'no A records in the answer' })"
                        "AD reports: $(if ($dc.IPv4) { $dc.IPv4 } else { '(no address)' })"
                        $resolverLine
                    ) `
                    -RootCause "Host record for $($dc.HostName) did not resolve." `
                    -Impact 'This DC cannot be located by name; replication/auth to it will fail.' `
                    -Remediation @{
                        Text     = 'Re-register the DC host record (ipconfig /registerdns) and check the forward zone.'
                        ActionId = 'register-dc-dns'
                    }
            }
            else {
                $resolvedIps = @($aRecords | Where-Object { $_.Type -eq 'A' -and $_.IPAddress } |
                                    ForEach-Object { [string]$_.IPAddress } | Select-Object -Unique)

                # The address left behind by an IP change is the stale registration that actually breaks things
                if ($resolvedIps.Count -gt 1) {
                    $findings += New-ADTFinding -Severity High -Area DNS -Target $dc.Name `
                        -Title "$($dc.HostName) resolves to $($resolvedIps.Count) addresses" `
                        -Evidence @("DNS A:      $($resolvedIps -join ', ')", $(if ($dc.IPv4) { "AD reports: $($dc.IPv4)" }), $resolverLine) `
                        -RootCause 'The DC host name has more than one A record. Unless this DC is deliberately multi-homed, the extra addresses are registrations left behind by an IP change that dynamic updates never scavenged.' `
                        -Impact 'Clients and replication partners round-robin across every listed address, so a share of connections goes to an address that no longer answers - intermittent failures that look host-specific.' `
                        -Remediation @{
                            Text     = 'Delete the A records that do not match the address configured on the DC, then re-register DNS on it. If the DC really is multi-homed, restrict DNS registration to the domain-facing NIC.'
                            ActionId = 'register-dc-dns'
                        }
                }
                elseif ($dc.IPv4 -and $resolvedIps.Count -eq 1 -and $resolvedIps[0] -ne $dc.IPv4) {
                    $findings += New-ADTFinding -Severity Medium -Area DNS -Target $dc.Name `
                        -Title "DC A record and AD disagree on the address of $($dc.Name)" `
                        -Evidence @("DNS A:      $($resolvedIps -join ', ')", "AD reports: $($dc.IPv4)", $resolverLine) `
                        -RootCause 'The A record this host resolves and the address AD reports for the DC differ. Both are ultimately read from DNS, so the disagreement means two resolvers (or two cache entries) answered differently for the same name.' `
                        -Impact 'Clients reach different addresses for this DC depending on which resolver they ask, so connectivity to it is inconsistent across the network.' `
                        -Remediation @{
                            Text     = 'Compare both answers against the IP actually configured on the DC (dc-dns-client-settings reports it), delete whichever record is stale, then re-register DNS on the DC.'
                            ActionId = 'register-dc-dns'
                        }
                }
            }

            # DSA GUID is in the context object; this can only be checked if the ActiveDirectory discovery path is used, so this check is skipped under .NET discovery
            if ($dc.ObjectGuid) {
                $msdcsCname = "$($dc.ObjectGuid)._msdcs.$forest"
                $cnameRecords = & $resolveDns $msdcsCname 'CNAME'
                $cnameHosts   = @($cnameRecords | ForEach-Object { & $normalizeHost $_.NameHost } | Where-Object { $_ } | Select-Object -Unique)
                if ($unanswered["$msdcsCname|CNAME"]) { }   # reported once, below
                elseif (-not $cnameRecords) {
                    $err = $dnsErrors["$msdcsCname|CNAME"]
                    $findings += New-ADTFinding -Severity High -Area DNS -Target $dc.Name `
                        -Title "Missing _msdcs CNAME for $($dc.Name)" `
                        -Evidence @(
                            "Record:   $msdcsCname (CNAME)"
                            "Expected: $($dc.HostName)"
                            "Error:    $(if ($err) { $err } else { 'no CNAME in the answer' })"
                            $resolverLine
                        ) `
                        -RootCause "The DSA GUID alias $msdcsCname did not resolve - other DCs cannot find this DC as a replication source." `
                        -Impact 'Replication FROM this DC fails with error 8524 (DNS lookup failure).' `
                        -Remediation @{
                            Text     = "On $($dc.HostName) restart Netlogon to re-register _msdcs records; verify _msdcs.$forest delegation/zone."
                            ActionId = 'register-dc-dns'
                        }
                }
                elseif ($cnameHosts.Count -gt 0 -and @(& $dcNames $dc $dc.Domain | Where-Object { $_ -in $cnameHosts }).Count -eq 0) {
                    $findings += New-ADTFinding -Severity High -Area DNS -Target $dc.Name `
                        -Title "_msdcs CNAME of $($dc.Name) points to another host" `
                        -Evidence @(
                            "Record:    $msdcsCname (CNAME)"
                            "Points to: $($cnameHosts -join ', ')"
                            "Expected:  $($dc.HostName)"
                            $resolverLine
                        ) `
                        -RootCause "The DSA GUID alias $msdcsCname exists but does not name $($dc.HostName) - usually a record left behind when the DC was renamed." `
                        -Impact 'Replication partners look this DC up by that alias, so they contact the wrong host and replication FROM this DC fails.' `
                        -Remediation @{
                            Text     = "Delete the stale alias, then restart Netlogon on $($dc.HostName) to register it again."
                            ActionId = 'register-dc-dns'
                        }
                }
            }
        }

        if ($noAnswer.Count -gt 0) {
            $findings += New-ADTFinding -Severity Medium -Area DNS -Target 'Domain' `
                -Title 'Some DC records could not be verified because the DNS server did not answer' `
                -Evidence (@($noAnswer | ForEach-Object { "$($_.Record) ($($_.Type)): $($_.Error)" }) + $resolverLine) `
                -RootCause "The DNS server this host uses did not answer these lookups (timeout, server failure or refusal), so whether the records exist is unknown. This is a fault of the resolver or the path to it, not proof of a missing record." `
                -Impact 'Missing or stale records among these would go unnoticed - treat them as unverified, not healthy. This host itself may be unable to locate a DC.' `
                -Remediation 'Check that the DNS servers listed as resolver are reachable from this host and serve the AD zones, then re-run.'
        }

        $noGuid = @($Context.DomainControllers | Where-Object { -not $_.ObjectGuid })
        if ($noGuid.Count -gt 0) {
            $findings += New-ADTFinding -Severity Info -Area DNS -Target 'Domain' `
                -Title "_msdcs CNAME was not checked for $($noGuid.Count) DC(s)" `
                -Evidence @("Not checked: $(@($noGuid | ForEach-Object { $_.HostName }) -join ', ')", "Discovery:   $($Context.DiscoveryMethod)") `
                -RootCause 'The alias is named after the DSA GUID of the DC, and that GUID could not be read. It is only available when discovery uses the ActiveDirectory module.' `
                -Impact 'A missing replication alias on these DCs would go unnoticed.' `
                -Remediation 'Re-run from a host with the ActiveDirectory RSAT module.'
        }
        return $findings
    }
}
