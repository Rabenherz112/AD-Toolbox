#Requires -Version 5.1
<#
    Diagnostic: Replication Partner Status

    Inbound replication links of every DC: failing links, links past the tombstone lifetime, links quiet for longer than
    Thresholds.ReplicationLatencyHours (default 12), links to a source that is not in the directory, DCs without links.
    Read over LDAP and RPC with .NET (lib/Replication.ps1): no RSAT, AD Web Services or WinRM needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-partner-status'
    Name              = 'Replication Partner Status'
    Area              = 'Replication'
    Synopsis          = 'Inbound replication links of every DC: failures, time since the last success, tombstone lifetime'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Domain' -Title 'No DCs discovered to check replication')
        }

        $latencyHours = 12
        $thresholds   = if ($Context.Config -and $Context.Config.PSObject.Properties['Thresholds']) { $Context.Config.Thresholds }
        if ($thresholds -and $thresholds.PSObject.Properties['ReplicationLatencyHours'] -and $thresholds.ReplicationLatencyHours -gt 0) {
            $latencyHours = [double]$thresholds.ReplicationLatencyHours
        }

        $formatTime = { param($time) if ($time) { $time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' } else { 'never' } }
        $formatAge  = {
            param($hours)
            if ($hours -lt 1)      { "$([int]($hours * 60)) min" }
            elseif ($hours -lt 48) { "$([int]$hours) h" }
            else                   { "$([int][math]::Floor($hours / 24)) days" }
        }

        $nameByHost = @{}
        foreach ($dc in $Context.DomainControllers) { if ($dc.HostName) { $nameByHost[[string]$dc.HostName] = [string]$dc.Name } }

        # A DC that cannot be read is unverified, not healthy
        $findings = @()
        $read     = @()
        foreach ($dc in $Context.DomainControllers) {
            $params = @{ ComputerName = [string]$dc.HostName }
            if ($Context.Credential) { $params['Credential'] = $Context.Credential }
            $state = Get-ADTReplicationNeighbor @params
            if (-not $state.Success) {
                $fail = Get-ADTReplicationReadFailure -Result $state -ComputerName $dc.HostName
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $dc.Name `
                    -Title "Replication state of $($dc.Name) could not be read" `
                    -Evidence $fail.Evidence `
                    -RootCause $fail.RootCause `
                    -Impact "Whether $($dc.Name) replicates is unknown - treat it as unverified, not healthy. What its partners pull from it is still checked on their side." `
                    -Remediation $fail.Remediation
                continue
            }
            $read += [pscustomobject]@{ DC = $dc; Neighbors = @($state.Neighbors) }
        }
        if ($read.Count -eq 0) { return $findings }

        $tombstone     = Get-ADTTombstoneLifetime -Server @($read | ForEach-Object { [string]$_.DC.HostName }) -Credential $Context.Credential
        $tombstoneText = "$($tombstone.Days) days" + $(
            if ($tombstone.Error)         { " (assumed, the value could not be read: $($tombstone.Error))" }
            elseif ($tombstone.IsDefault) { ' (not set in the forest, which means 60 days)' }
            else                          { '' })
        $limits = "Limits:  last success older than $latencyHours h counts as late; tombstone lifetime $tombstoneText"

        $now   = [datetime]::UtcNow
        $links = @(foreach ($entry in $read) {
            foreach ($neighbor in $entry.Neighbors) {
                $sourceHost = [string]$neighbor.SourceServer
                $ageHours   = if ($neighbor.LastSuccess) { ($now - $neighbor.LastSuccess).TotalHours } else { $null }
                $failing    = ($neighbor.Result -ne 0 -and $neighbor.Result -ne 8477)   # 8477: in progress
                $linkState  = if (-not $sourceHost)                                              { 'Orphaned' }
                              elseif ($null -ne $ageHours -and $ageHours -gt $tombstone.Days * 24) { 'Expired' }
                              elseif ($failing)                                                  { 'Failing' }
                              elseif ($null -eq $ageHours)                                       { 'Pending' }
                              elseif ($ageHours -gt $latencyHours)                               { 'Idle' }
                              else                                                               { 'Healthy' }
                [pscustomobject]@{
                    Dest        = [string]$entry.DC.HostName
                    DestName    = [string]$entry.DC.Name
                    SourceKey   = $sourceHost
                    SourceName  = if (-not $sourceHost) { $null } elseif ($nameByHost[$sourceHost]) { $nameByHost[$sourceHost] } else { ($sourceHost -split '\.')[0] }
                    SourceText  = if ($sourceHost) { $sourceHost } else { "invocation ID $($neighbor.SourceInvocationId)" }
                    Partition   = [string]$neighbor.Partition
                    Result      = [int]$neighbor.Result
                    Failures    = [int]$neighbor.ConsecutiveFailures
                    LastSuccess = $neighbor.LastSuccess
                    AgeHours    = $ageHours
                    State       = $linkState
                }
            }
        })

        $describe = {
            param($link)
            $status = if ($link.Result) { "error $($link.Result), $($link.Failures) in a row" } else { 'no error' }
            $age    = if ($null -ne $link.AgeHours) { " ($(& $formatAge $link.AgeHours) ago)" } else { '' }
            "$($link.DestName) <- $($link.SourceText) | $($link.Partition) | $status | last success $(& $formatTime $link.LastSuccess)$age"
        }

        # All links INTO a DC: the fault is on that DC. All links FROM a DC: on the source. Otherwise: that pair
        $counted = @($links | Where-Object { $_.State -notin 'Orphaned','Pending' })
        $groupByScope = {
            param([string]$State)
            $groups = @()
            $rest   = @($counted | Where-Object { $_.State -eq $State })
            foreach ($dest in @($rest | ForEach-Object { $_.Dest } | Select-Object -Unique)) {
                $all = @($counted | Where-Object { $_.Dest -eq $dest })
                if (@($all | Where-Object { $_.State -ne $State }).Count -eq 0 -and @($all | ForEach-Object { $_.SourceKey } | Select-Object -Unique).Count -ge 2) {
                    $groups += [pscustomobject]@{ Scope = 'Destination'; Links = $all }
                    $rest    = @($rest | Where-Object { $_.Dest -ne $dest })
                }
            }
            foreach ($source in @($rest | ForEach-Object { $_.SourceKey } | Select-Object -Unique)) {
                $all = @($counted | Where-Object { $_.SourceKey -eq $source })
                if (@($all | Where-Object { $_.State -ne $State }).Count -eq 0 -and @($all | ForEach-Object { $_.Dest } | Select-Object -Unique).Count -ge 2) {
                    $groups += [pscustomobject]@{ Scope = 'Source'; Links = @($rest | Where-Object { $_.SourceKey -eq $source }) }
                    $rest    = @($rest | Where-Object { $_.SourceKey -ne $source })
                }
            }
            foreach ($pair in @($rest | Group-Object Dest, SourceKey)) {
                $groups += [pscustomobject]@{ Scope = 'Pair'; Links = @($pair.Group) }
            }
            return $groups
        }

        $pairHint = {
            param($link)
            $others = @($counted | Where-Object { $_.Dest -eq $link.Dest -and $_.SourceKey -ne $link.SourceKey })
            if (@($others | Where-Object { $_.State -eq 'Healthy' }).Count) { "$($link.DestName) replicates from its other partners, which points at $($link.SourceName) or at the path between the two." }
            elseif ($others.Count -eq 0)                                    { "$($link.DestName) has no other partner to compare with, so either side can be at fault." }
            else                                                            { "The other links of $($link.DestName) have problems of their own, which the other findings list." }
        }

        # Past the tombstone lifetime
        foreach ($group in @(& $groupByScope 'Expired')) {
            $first = $group.Links[0]
            $kb    = Get-ADTKnowledge -Code 8614
            $who   = switch ($group.Scope) {
                'Destination' {
                    @{ Target = $first.DestName; Title = "$($first.DestName) has not replicated from any partner for longer than the tombstone lifetime"
                       Cause  = "Every inbound link of $($first.DestName) last succeeded more than $($tombstone.Days) days ago, so $($first.DestName) is the DC that fell behind - typically one that was switched off or cut off for that long." }
                }
                'Source' {
                    @{ Target = $first.SourceName; Title = "No partner has replicated from $($first.SourceName) for longer than the tombstone lifetime"
                       Cause  = "Every DC that pulls from $($first.SourceName) last succeeded more than $($tombstone.Days) days ago, so $($first.SourceName) is the DC that fell behind, or it no longer exists and was never removed from the directory." }
                }
                default {
                    @{ Target = $first.DestName; Title = "$($first.DestName) has not replicated from $($first.SourceName) for longer than the tombstone lifetime"
                       Cause  = "$($first.DestName) last pulled from $($first.SourceName) more than $($tombstone.Days) days ago. $(& $pairHint $first)" }
                }
            }
            $findings += New-ADTFinding -Severity Critical -Area Replication -Target $who.Target -Title $who.Title `
                -Evidence (@($limits) + @($group.Links | ForEach-Object { & $describe $_ })) `
                -RootCause "$($who.Cause) A deletion is only remembered for the tombstone lifetime. After that the DC that fell behind still holds objects the rest of the forest has deleted and forgotten (lingering objects)." `
                -Impact 'The partners refuse to replicate with the stale DC (error 8614). Overriding that without removing the lingering objects first can copy deleted objects back into the forest.' `
                -Remediation @{
                    Text      = "Do not force replication across these links. If the DC that fell behind is still needed, remove its lingering objects first (repadmin /removelingeringobjects, with /advisory_mode to report only). Only then let it replicate once with the registry value 'Allow Replication With Divergent and Corrupt Partner', and remove that value again. Otherwise demote it forcibly and promote it again, which loses the changes made only on that DC. If it is gone for good, clean up its metadata."
                    Reference = $kb.Url
                }
        }

        # Failing links
        foreach ($group in @(& $groupByScope 'Failing')) {
            $first = $group.Links[0]
            # 1256 only says that another link of the same source failed, so any other code is explained first
            $codes = @($group.Links | Group-Object Result | Sort-Object @{ Expression = { $_.Name -eq '1256' } }, @{ Expression = 'Count'; Descending = $true }, @{ Expression = { [int]$_.Name } })
            $kb    = Get-ADTKnowledge -Code ([int]$codes[0].Name) -Target $(if ($group.Scope -eq 'Destination') { $first.Dest } else { $first.SourceKey })
            $shown = @($codes | ForEach-Object { [int]$_.Name } | Sort-Object)
            $label = if ($shown.Count -eq 1) { "error $($shown[0])" } else { "errors $($shown -join ', ')" }
            $who   = switch ($group.Scope) {
                'Destination' {
                    @{ Target = $first.DestName; Title = "$($first.DestName) cannot replicate from any of its partners ($label)"
                       Cause  = "Every inbound link of $($first.DestName) is failing, from $(@($group.Links | ForEach-Object { $_.SourceKey } | Select-Object -Unique).Count) different sources, so the fault is on $($first.DestName) or on its side of the network rather than on one partner."
                       Impact = "$($first.DestName) receives no changes at all and serves increasingly outdated data to its clients." }
                }
                'Source' {
                    @{ Target = $first.SourceName; Title = "No partner can replicate from $($first.SourceName) ($label)"
                       Cause  = "Every checked DC that pulls from $($first.SourceName) is failing, so the fault is on $($first.SourceName) or on the way to it rather than on one destination."
                       Impact = "Changes made on $($first.SourceName) reach no other DC. If it is down for good, its partners keep trying until its metadata is cleaned up." }
                }
                default {
                    @{ Target = $first.DestName; Title = "$($first.DestName) cannot replicate from $($first.SourceName) ($label)"
                       Cause  = "$($first.DestName) (the destination) fails to pull from $($first.SourceName) (the source). $(& $pairHint $first)"
                       Impact = "Changes do not flow from $($first.SourceName) to $($first.DestName) directly. They may still arrive through other DCs, more slowly." }
                }
            }
            $late = @($group.Links | Where-Object { $null -eq $_.AgeHours -or $_.AgeHours -gt $latencyHours })
            $more = if ($codes.Count -gt 1) { ' The explanation is for error ' + $kb.Code + '; the evidence lists the code of each link.' } else { '' }
            $findings += New-ADTFinding -Severity $(if ($late.Count) { 'High' } else { 'Medium' }) -Area Replication -Target $who.Target -Title $who.Title `
                -Evidence (@("Error:   $($kb.Code) - $($kb.Title)", $limits) + @($group.Links | ForEach-Object { & $describe $_ })) `
                -RootCause "$($who.Cause) $($kb.RootCause)$more" `
                -Impact "$($who.Impact) $($kb.Impact)" `
                -Remediation @{ Text = $kb.Fix; ActionId = $kb.Action; Reference = $kb.Url }
        }

        # Quiet links
        foreach ($group in @($links | Where-Object { $_.State -eq 'Idle' } | Group-Object Dest)) {
            $first = $group.Group[0]
            $findings += New-ADTFinding -Severity Medium -Area Replication -Target $first.DestName `
                -Title "$($first.DestName) has replication links without an error that have not replicated for over $latencyHours hours" `
                -Evidence (@($limits) + @($group.Group | ForEach-Object { & $describe $_ })) `
                -RootCause "These links of $($first.DestName) report no error, and their last success is older than $latencyHours hours. A link stays quiet that long when nothing asks it to replicate: inbound replication is disabled on $($first.DestName), $($first.DestName) was switched off until recently, or the site link schedule and interval are longer than the limit." `
                -Impact "$($first.DestName) is behind on these partitions by at least that long, and nothing reports it as an error." `
                -Remediation "Check 'repadmin /options $($first.Dest)' for DISABLE_INBOUND_REPL, and the schedule and interval of the site link between the two sites. If the interval is intended, raise Thresholds.ReplicationLatencyHours in config\config.json."
        }

        # Source not in the directory
        foreach ($group in @($links | Where-Object { $_.State -eq 'Orphaned' } | Group-Object Dest)) {
            $first = $group.Group[0]
            $findings += New-ADTFinding -Severity Medium -Area Replication -Target $first.DestName `
                -Title "$($first.DestName) has replication links to a source that is not in the directory" `
                -Evidence @($group.Group | ForEach-Object { & $describe $_ }) `
                -RootCause "$($first.DestName) still holds links whose source cannot be found by its invocation ID. Usually that source is a DC that was removed. For a short time it can also be a DC that was just restored from a backup, which gives it a new invocation ID." `
                -Impact "The KCC normally removes such links within minutes. While they stay, $($first.DestName) keeps trying a source that is not there, and the leftovers of the removed DC are still in the directory." `
                -Remediation @{
                    Text      = "If the source was removed, clean up its metadata (delete its server object in Active Directory Sites and Services, or ntdsutil metadata cleanup), then run 'repadmin /kcc $($first.Dest)'."
                    Reference = 'https://learn.microsoft.com/windows-server/identity/ad-ds/deploy/ad-ds-metadata-cleanup'
                }
        }

        # DCs without any inbound link
        $isolated = 0
        foreach ($entry in @($read | Where-Object { $_.Neighbors.Count -eq 0 })) {
            $alone = (@($Context.DomainControllers).Count -le 1 -and @($Context.Domains).Count -le 1)
            if ($alone) { $alone = (@((Get-ADTDomainControllerSet -Context $Context -Domain $entry.DC.Domain).DomainControllers).Count -le 1) }
            if ($alone) {
                $findings += New-ADTFinding -Severity Info -Area Replication -Target $entry.DC.Name `
                    -Title "$($entry.DC.Name) is the only domain controller, so it has no replication partner" `
                    -Evidence @("Target:  $($entry.DC.HostName)", 'Links:   0 for every partition') `
                    -RootCause 'A forest with a single DC has nothing to replicate with. Every change exists once, on this DC.' `
                    -Remediation 'Nothing to fix in replication. A second DC is what protects the directory against the loss of this one.'
                continue
            }
            $isolated++
            $findings += New-ADTFinding -Severity High -Area Replication -Target $entry.DC.Name `
                -Title "$($entry.DC.Name) has no inbound replication links" `
                -Evidence @("Target:  $($entry.DC.HostName)", 'Links:   0 for every partition') `
                -RootCause "$($entry.DC.Name) answered and holds no replication link for any partition, although the forest has other DCs. The KCC has not built connections to it: the DC was promoted moments ago, the KCC is disabled, or its server object sits in a site that no site link connects." `
                -Impact "$($entry.DC.Name) receives no changes from any other DC." `
                -Remediation "Run 'repadmin /kcc $($entry.DC.HostName)' and check the Directory Service event log of $($entry.DC.Name) for KCC events (1311, 1865). Check that its site is part of a site link."
        }

        # Coverage
        if (@($links | Where-Object { $_.State -notin 'Healthy','Pending' }).Count -eq 0 -and $isolated -eq 0 -and @($read | Where-Object { $_.Neighbors.Count -gt 0 }).Count -gt 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Domain' `
                -Title "All $($links.Count) inbound replication link(s) on $($read.Count) checked DC(s) are healthy" `
                -Evidence (@($limits) + @($read | ForEach-Object {
                    $name   = [string]$_.DC.Name
                    $mine   = @($links | Where-Object { $_.DestName -eq $name })
                    $oldest = @($mine | Where-Object { $null -ne $_.AgeHours } | Sort-Object AgeHours -Descending | Select-Object -First 1)
                    $new    = @($mine | Where-Object { $_.State -eq 'Pending' }).Count
                    "$($name): $($mine.Count) link(s) from $(@($mine | ForEach-Object { $_.SourceKey } | Select-Object -Unique).Count) source(s)" +
                        $(if ($oldest.Count) { ", oldest success $(& $formatAge $oldest[0].AgeHours) ago" }) +
                        $(if ($new) { ", $new not replicated yet" })
                }))
        }
        return $findings
    }
}
