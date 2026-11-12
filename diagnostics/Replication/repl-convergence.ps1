#Requires -Version 5.1
<#
    Diagnostic: Replication Convergence

    How current every DC is with the changes made on every other DC, from its up-to-dateness vector. That value counts
    changes that arrived through other DCs as well, so it shows a DC that is behind although its own partner links work.
    Only a DC that holds a partition writable can change it, so entries for other DCs (left by a global catalog that once
    was the source) are not compared.
    Late: older than Thresholds.ReplicationLatencyHours (default 12).
    Read over LDAP and RPC with .NET (lib/Replication.ps1): no RSAT, AD Web Services or WinRM needed. Nothing is written
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-convergence'
    Name              = 'Replication Convergence'
    Area              = 'Replication'
    Synopsis          = 'Whether the changes of every DC have reached every other DC, through any number of hops'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Domain' -Title 'No DCs discovered to check convergence')
        }

        $latencyHours = Get-ADTThreshold -Context $Context -Name 'ReplicationLatencyHours' -Default 12
        $formatTime   = { param($time) $time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' }
        $formatAge    = {
            param($hours)
            if ($hours -lt 1) { "$([int]($hours * 60)) min" } elseif ($hours -lt 48) { "$([int]$hours) h" } else { "$([int][math]::Floor($hours / 24)) days" }
        }

        $nameByHost = @{}
        foreach ($dc in $Context.DomainControllers) { if ($dc.HostName) { $nameByHost[[string]$dc.HostName] = [string]$dc.Name } }

        $findings = @()
        $read     = @()
        foreach ($dc in $Context.DomainControllers) {
            $params = @{ ComputerName = [string]$dc.HostName }
            if ($Context.Credential) { $params['Credential'] = $Context.Credential }
            $state = Get-ADTReplicationCursor @params
            if (-not $state.Success) {
                $fail = Get-ADTReplicationReadFailure -Result $state -ComputerName $dc.HostName
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $dc.Name `
                    -Title "Up-to-dateness of $($dc.Name) could not be read" `
                    -Evidence $fail.Evidence -RootCause $fail.RootCause `
                    -Impact "How current $($dc.Name) is with the other DCs is unknown. Whether its own changes reached the others is still checked on their side." `
                    -Remediation $fail.Remediation
                continue
            }
            if ($state.PartitionErrors) {
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $dc.Name `
                    -Title "Up-to-dateness of some partitions of $($dc.Name) could not be read" `
                    -Evidence $state.PartitionErrors `
                    -RootCause "$($dc.Name) returned its up-to-dateness vector for some partitions and an error for these." `
                    -Impact 'These partitions are not part of the comparison.' `
                    -Remediation "Run 'repadmin /showutdvec $($dc.HostName) <partition>' to see the same request."
            }
            $read += [pscustomobject]@{ DC = $dc; Cursors = @($state.Cursors) }
        }
        if ($read.Count -eq 0) { return $findings }

        $tombstone = Get-ADTTombstoneLifetime -Server @($read | ForEach-Object { [string]$_.DC.HostName }) -Credential $Context.Credential
        $limits    = "Limits:  in sync longer than $latencyHours h ago counts as late; tombstone lifetime $($tombstone.Days) days"
        $now       = [datetime]::UtcNow

        # Which DC holds which partition writable. A vector also keeps entries for sources that cannot change the partition
        $topology = Get-ADTSiteTopology -Server @($read | ForEach-Object { [string]$_.DC.HostName }) -Credential $Context.Credential
        if (-not $topology.Success) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target 'Forest' `
                -Title 'The partitions of the domain controllers could not be read, so convergence was not compared' `
                -Evidence @("Error:   $($topology.Error)") `
                -RootCause 'The up-to-dateness vectors were read, and the NTDS Settings objects that say which DC holds which partition writable were not returned over LDAP.' `
                -Impact 'Without them an old entry for a global catalog cannot be told from a real delay, so nothing is reported.' `
                -Remediation 'Check that the account may read CN=Sites in the configuration partition.'
            return $findings
        }
        $masters  = @{}
        $readOnly = @()
        foreach ($dsa in @($topology.Dsas | Where-Object { $_.DnsHostName })) {
            $masters[[string]$dsa.DnsHostName] = @($dsa.MasterNCs)
            if ($dsa.ReadOnly) { $readOnly += [string]$dsa.DnsHostName }
        }

        # Newest entry per destination, source and partition. Sources without a name are removed DCs or retired database IDs
        $skipped = 0
        $rows = @(foreach ($entry in $read) {
            $dest = [string]$entry.DC.HostName
            foreach ($pair in @($entry.Cursors | Where-Object { $_.SourceServer -and $_.SourceServer -ne $dest -and $_.LastSuccess } | Group-Object Partition, SourceServer)) {
                $newest = @($pair.Group | Sort-Object LastSuccess -Descending)[0]
                $source = [string]$newest.SourceServer
                if ($masters.ContainsKey($source) -and $masters[$source] -notcontains [string]$newest.Partition) { $skipped++; continue }
                $age    = ($now - $newest.LastSuccess).TotalHours
                [pscustomobject]@{
                    Dest        = $dest
                    DestName    = [string]$entry.DC.Name
                    Source      = $source
                    SourceName  = if ($nameByHost[$source]) { $nameByHost[$source] } else { ($source -split '\.')[0] }
                    Partition   = [string]$newest.Partition
                    LastSuccess = $newest.LastSuccess
                    AgeHours    = $age
                    Late        = ($age -gt $latencyHours)
                }
            }
        })

        if ($rows.Count -eq 0) {
            $findings += New-ADTFinding -Severity Info -Area Replication -Target 'Domain' `
                -Title 'No other domain controller appears in the up-to-dateness vectors' `
                -Evidence @($read | ForEach-Object { "$($_.DC.Name): $($_.Cursors.Count) entry(ies), none for another DC that is in the directory" }) `
                -RootCause 'The checked DCs record no changes from another existing DC. That is the case in a forest with a single DC.'
            return $findings
        }

        # One line per destination and source, oldest first: the oldest entry, and which partitions are late when not all are
        $describe = {
            param($group)
            foreach ($pair in @($group | Group-Object Dest, Source | Sort-Object { ($_.Group | Measure-Object AgeHours -Maximum).Maximum } -Descending)) {
                $late   = @($pair.Group | Sort-Object AgeHours -Descending)
                $all    = @($rows | Where-Object { $_.Dest -eq $late[0].Dest -and $_.Source -eq $late[0].Source })
                $which  = if ($late.Count -lt $all.Count) { ": $(@($late | ForEach-Object { $_.Partition }) -join '; ')" } else { '' }
                "$($late[0].DestName) <- $($late[0].Source) | late in $($late.Count) of $($all.Count) partition(s)$which | last in sync $(& $formatTime $late[0].LastSuccess) ($(& $formatAge $late[0].AgeHours) ago)"
            }
        }
        $report   = {
            param([string]$Scope, $Group)
            $first   = $Group[0]
            $expired = @($Group | Where-Object { $_.AgeHours -gt $tombstone.Days * 24 }).Count
            $who = switch ($Scope) {
                'Destination' {
                    @{ Target = $first.DestName; Title = "$($first.DestName) has not received the changes of any other DC for over $latencyHours hours"
                       Cause  = "$($first.DestName) is late for every source it knows, so the fault is on $($first.DestName): it was switched off or cut off, or inbound replication is disabled on it."
                       Impact = "$($first.DestName) answers its clients with data that is at least that old." }
                }
                'Source' {
                    @{ Target = $first.SourceName; Title = "No checked DC has received the changes of $($first.SourceName) for over $latencyHours hours"
                       Cause  = "Every checked DC is late for $($first.SourceName), so the fault is on $($first.SourceName): it is switched off, outbound replication is disabled on it, or it was removed and its metadata is still in the directory."
                       Impact = "Whatever was changed on $($first.SourceName) since then exists only there." }
                }
                default {
                    @{ Target = $first.DestName; Title = "$($first.DestName) has not received the changes of $($first.SourceName) for over $latencyHours hours"
                       Cause  = "$($first.DestName) is late for $($first.SourceName) and current for other sources, and other DCs are current for $($first.SourceName). Somewhere on the path between the two a link is failing or scheduled less often than the limit."
                       Impact = "Changes made on $($first.SourceName) are not visible on $($first.DestName) yet." }
                }
            }
            New-ADTFinding -Severity $(if ($expired) { 'Critical' } elseif ($Scope -eq 'Pair') { 'Medium' } else { 'High' }) -Area Replication -Target $who.Target -Title $who.Title `
                -Evidence (@($limits) + @(& $describe @($Group | Where-Object { $_.Late }))) `
                -RootCause "$($who.Cause) The time comes from the up-to-dateness vector, which also counts changes that arrived through other DCs." `
                -Impact "$($who.Impact)$(if ($expired) { " $expired of these are older than the tombstone lifetime: the DC that is behind can hold objects the others have deleted and forgotten." })" `
                -Remediation "Check the failing links with the check 'repl-partner-status' and the DC state with 'repl-dc-state'. If the delay is intended (site link schedule), raise Thresholds.ReplicationLatencyHours in config\config.json.$(if ($expired) { ' Do not force replication past the tombstone lifetime before lingering objects are removed.' })"
        }

        $rest = @($rows | Where-Object { $_.Late })
        foreach ($dest in @($rest | ForEach-Object { $_.Dest } | Select-Object -Unique)) {
            $all = @($rows | Where-Object { $_.Dest -eq $dest })
            if (@($all | Where-Object { -not $_.Late }).Count -eq 0 -and @($all | ForEach-Object { $_.Source } | Select-Object -Unique).Count -ge 2) {
                $findings += & $report 'Destination' $all
                $rest      = @($rest | Where-Object { $_.Dest -ne $dest })
            }
        }
        foreach ($source in @($rest | ForEach-Object { $_.Source } | Select-Object -Unique)) {
            $all = @($rows | Where-Object { $_.Source -eq $source })
            if (@($all | Where-Object { -not $_.Late }).Count -eq 0 -and @($all | ForEach-Object { $_.Dest } | Select-Object -Unique).Count -ge 2) {
                $findings += & $report 'Source' @($rest | Where-Object { $_.Source -eq $source })
                $rest      = @($rest | Where-Object { $_.Source -ne $source })
            }
        }
        foreach ($pair in @($rest | Group-Object Dest, Source)) { $findings += & $report 'Pair' @($pair.Group) }

        # A writable DC that no other DC has an entry for. Only when the names of the vectors match the discovered names at all
        $sources = @($rows | ForEach-Object { $_.Source } | Select-Object -Unique)
        $silent  = 0
        if (@($Context.DomainControllers | Where-Object { $sources -contains [string]$_.HostName }).Count) {
            foreach ($dc in @($Context.DomainControllers | Where-Object { $masters.ContainsKey([string]$_.HostName) -and $readOnly -notcontains [string]$_.HostName -and $sources -notcontains [string]$_.HostName })) {
                $others = @($read | Where-Object { $_.DC.HostName -ne $dc.HostName })
                if (-not $others) { continue }
                $silent++
                $findings += New-ADTFinding -Severity Medium -Area Replication -Target $dc.Name `
                    -Title "No checked DC has a record of changes from $($dc.Name)" `
                    -Evidence @("Asked:   $(@($others | ForEach-Object { $_.DC.Name }) -join ', ')", "Entries: none with $($dc.HostName) as the source, in any partition") `
                    -RootCause "$($dc.Name) is a writable DC, and the up-to-dateness vectors of the other DCs hold no entry for it. Its changes never arrived anywhere: it was promoted moments ago, or outbound replication has been disabled on it since it was promoted." `
                    -Impact "Whatever is changed on $($dc.Name) exists only there." `
                    -Remediation "Check the check 'repl-dc-state' for disabled outbound replication on $($dc.Name), and 'repadmin /showrepl $($dc.HostName)'."
            }
        }

        if (@($rows | Where-Object { $_.Late }).Count -eq 0 -and $silent -eq 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Domain' `
                -Title "All $($read.Count) checked DC(s) have the changes of every other DC from the last $latencyHours hours" `
                -Evidence (@($limits) + @($read | ForEach-Object {
                    $hostName = [string]$_.DC.HostName
                    $mine     = @($rows | Where-Object { $_.Dest -eq $hostName })
                    $oldest   = @($mine | Sort-Object AgeHours -Descending)[0]
                    "$($_.DC.Name): $(@($mine | ForEach-Object { $_.Source } | Select-Object -Unique).Count) source DC(s) in $(@($mine | ForEach-Object { $_.Partition } | Select-Object -Unique).Count) partition(s)$(if ($oldest) { ", oldest $(& $formatAge $oldest.AgeHours) ago ($($oldest.SourceName), $($oldest.Partition))" })"
                }) + @("Skipped: $skipped entry(ies) whose source does not hold the partition writable"))
        }
        return $findings
    }
}
