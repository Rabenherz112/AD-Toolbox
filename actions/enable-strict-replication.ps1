#Requires -Version 5.1
<#
    Action: Enable Strict Replication Consistency

    Sets 'Strict Replication Consistency' to 1 on the DCs in scope: the registry value that 'repadmin /regkey <DC> +strict'
    sets, written over DCOM so that it also reaches DCs without WinRM. A strict DC refuses a change to an object it has
    deleted and forgotten, and stops replicating that partition from that source (event 1988) instead of re-creating it.

    Microsoft's order is to remove lingering objects first, then enable strict replication. A DC that logged event 1388
    (it re-created such an object) in the last Thresholds.ReplicationEventDays days is therefore left alone, and so is a
    DC whose event log cannot be read.

    Linked from repl-dc-state
#>
@{
    Kind              = 'Action'
    Id                = 'enable-strict-replication'
    Name              = 'Enable Strict Replication Consistency'
    Area              = 'Replication'
    Synopsis          = 'Set Strict Replication Consistency to 1 on the DCs in scope (what repadmin /regkey +strict sets)'
    # With lingering objects in the forest, a strict DC stops inbound replication of that partition from that source
    RiskLevel         = 'Disruptive'
    RequiresElevation = $true
    Requires          = @()

    Run = {
        param($Context, $Target)

        $key   = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $value = 'Strict Replication Consistency'
        $doc   = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-1388-1988'
        $days  = Get-ADTThreshold -Context $Context -Name 'ReplicationEventDays' -Default 7
        $shown = { param($number) if ($null -eq $number) { 'not set' } else { [string]$number } }

        $Target = [string]($Target | Select-Object -First 1)
        $dcs    = @(Select-ADTTargetDc -Context $Context -Target $Target -AllowAll)
        if ($dcs.Count -eq 0) {
            if ($Target -and $Target -notin 'Forest', 'Domain') {
                return (New-ADTFinding -Severity Info -Area Replication -Target $Target -Title "'$Target' is not a known domain controller" `
                    -RootCause 'The target matches neither the name nor the host name of a discovered DC.' -Impact 'Nothing was changed.' `
                    -Remediation 'Use a DC name from the report, or leave the target empty for all discovered DCs. A DC of another domain is only known with -Forest or -Domain.')
            }
            return (New-ADTFinding -Severity Error -Area Replication -Target 'Domain' -Title 'No DC available to target' `
                -RootCause 'No DC was discovered and none was supplied via -Server.')
        }

        $common = @{}
        if ($Context.Credential) { $common['Credential'] = $Context.Credential }
        $manual   = "On the DC or from a host with repadmin: 'repadmin /regkey <DC> +strict'."
        $findings = @()
        $already  = @()
        $pending  = @()
        foreach ($dc in $dcs) {
            $name  = [string]$dc.Name
            $state = Get-ADTDcState @common -ComputerName $dc.HostName -Registry @(@{ Key = $key; Name = $value })
            if (-not $state.Success) {
                $fail = Get-ADTDcReadFailure -Result $state -ComputerName $dc.HostName -Channel Dcom
                $findings += New-ADTFinding -Severity Medium -Area Replication -Target $name `
                    -Title "Strict replication consistency could not be read on $name" `
                    -Evidence $fail.Evidence -RootCause $fail.RootCause `
                    -Impact "Nothing was changed on $name." -Remediation @{ Text = "$($fail.Fix) Or set it by hand: $manual"; Reference = $doc }
                continue
            }
            $current = $state.Registry["$key\$value"]
            if ($current -eq 1) { $already += $name; continue }

            # Microsoft's order: lingering objects first. Event 1388 means this DC re-created one
            $events = Get-ADTDcEvent @common -ComputerName $dc.HostName -LogName 'Directory Service' -Id 1388 -After (Get-Date).AddDays(-$days)
            if (-not $events.Success) {
                $fail = Get-ADTDcReadFailure -Result $events -ComputerName $dc.HostName -Channel EventLog
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $name `
                    -Title "Strict replication consistency was not enabled on $name`: its event log could not be read" `
                    -Evidence (@("Value:   $(& $shown $current)") + $fail.Evidence) `
                    -RootCause "Before the change the action looks for event 1388 on the DC, which says that it holds or received lingering objects. $($fail.RootCause)" `
                    -Impact "Nothing was changed on $name." `
                    -Remediation @{ Text = "$($fail.Fix) Or check the Directory Service log of $name for events 1388 and 1988 yourself and set the value by hand: $manual"; Reference = $doc }
                continue
            }
            $lingering = @($events.Events | Where-Object { $_.Id -eq 1388 })[0]
            if ($lingering) {
                $findings += New-ADTFinding -Severity Medium -Area Replication -Target $name `
                    -Title "Strict replication consistency was not enabled on $name`: it logged event 1388" `
                    -Evidence @("Value:   $(& $shown $current)", "Event:   1388, $($lingering.Count) time(s) in the last $days day(s), newest $($lingering.Newest.ToString('yyyy-MM-dd HH:mm')) UTC") `
                    -RootCause "Event 1388 says that $name received a change to an object it had already deleted, and created the object again. The forest holds lingering objects." `
                    -Impact "Nothing was changed on $name. Enabled now, strict replication would stop inbound replication from every source that still sends such objects." `
                    -Remediation @{ Text = "Remove the lingering objects first (Microsoft: Lingering Object Liquidator or 'repadmin /removelingeringobjects'), then run this action again. The action 'find-lingering-objects' shows which DCs hold some."; Reference = $doc }
                continue
            }
            $pending += [pscustomobject]@{ Dc = $dc; Name = $name; Before = $current }
        }

        $scope = if ($dcs.Count -eq 1) { [string]$dcs[0].Name } else { 'Forest' }
        if ($already) {
            $findings += New-ADTFinding -Severity Info -Area Replication -Target $scope `
                -Title "Strict replication consistency was already enabled on $($already.Count) domain controller(s)" `
                -Evidence ($already -join ', ') -RootCause 'The value is 1 there.' -Impact 'Nothing was changed on them.'
        }
        if ($pending.Count -eq 0) { return $findings }

        if ($Context.WhatIf) {
            return ($findings + (New-ADTFinding -Severity Info -Area Replication -Target $scope `
                -Title "WhatIf: would enable strict replication consistency on $($pending.Count) domain controller(s)" `
                -Evidence (@("Registry: HKLM\$key\$value = 1") + @($pending | ForEach-Object { "$($_.Name): now $(& $shown $_.Before)" })) `
                -RootCause 'No change made (WhatIf)'))
        }

        $changed = @()
        foreach ($item in $pending) {
            $name  = $item.Name
            $write = Set-ADTDcRegistryValue @common -ComputerName $item.Dc.HostName -Key $key -Name $value -Value 1
            # Read back: the value is what counts, not the answer to the write
            $after = if ($write.Success) { Get-ADTDcState @common -ComputerName $item.Dc.HostName -Registry @(@{ Key = $key; Name = $value }) }
            if ($write.Success -and $after.Success -and $after.Registry["$key\$value"] -eq 1) {
                $changed += "$name`: $(& $shown $item.Before) -> 1"
                continue
            }
            $failed = if (-not $write.Success) { $write } else { $after }
            $fail   = Get-ADTDcReadFailure -Result $failed -ComputerName $item.Dc.HostName -Channel Dcom
            $reason = if (-not $write.Success) { "The value could not be written. $($fail.RootCause)" }
                      elseif (-not $after.Success) { "The value was written, and reading it back failed. $($fail.RootCause)" }
                      else { "The write was accepted, and the value read back is $(& $shown $after.Registry["$key\$value"])." }
            $findings += New-ADTFinding -Severity Medium -Area Replication -Target $name `
                -Title "Strict replication consistency could not be set on $name" `
                -Evidence (@("Before:  $(& $shown $item.Before)") + @(if (-not $failed.Success) { $fail.Evidence })) `
                -RootCause $reason -Impact "$name still re-creates objects that the other DCs have deleted and forgotten." `
                -Remediation @{ Text = "Set it by hand: $manual"; Reference = $doc }
        }
        if ($changed) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target $scope `
                -Title "Strict replication consistency enabled on $($changed.Count) domain controller(s)" `
                -Evidence (@("Registry: HKLM\$key\$value") + $changed) `
                -RootCause 'The value was set to 1 and read back.' `
                -Impact "These DCs now refuse lingering objects: if a source sends one, inbound replication of that partition from that source stops with event 1988 until the object is removed. Microsoft does not say whether the DC must be restarted for the value to apply." `
                -Remediation @{ Text = "Nothing to do. To undo: 'repadmin /regkey <DC> -strict', or delete the value where it was not set before."; Reference = $doc }
        }
        return $findings
    }
}
