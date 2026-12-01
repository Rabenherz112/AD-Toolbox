#Requires -Version 5.1
<#
    Action: Find Lingering Objects on One DC (scan only)

    Compares every partition of one DC with a reference DC that holds the partition writable, using
    'repadmin /removelingeringobjects <DC> <reference GUID> <partition> /advisory_mode'. Advisory mode removes nothing: the
    DC writes what it found to its Directory Service log, and the action reads the count from there (event 1942).

    It is an action and not a check because every run makes two DCs compare a whole partition and adds entries to the event
    log. Removing what it finds is not part of AD-Toolbox: Microsoft's preferred tool for that is Lingering Object Liquidator.

    How a run is judged comes from recorded runs: event 1938 marks the start and 1942 the summary, both name the reference
    DC and not the partition. So the partitions are scanned one after the other, and a run without its 1942 counts as not
    confirmed. A reference DC is used only when its own inbound replication of that partition shows no failure.

    Linked from repl-partner-status (error 8606) and repl-event-signals (event 1988)
#>
@{
    Kind              = 'Action'
    Id                = 'find-lingering-objects'
    Name              = 'Find Lingering Objects on One DC (scan only)'
    Area              = 'Replication'
    Synopsis          = 'Compare one DC with a reference DC per partition (repadmin /removelingeringobjects /advisory_mode); removes nothing'
    RiskLevel         = 'LowImpact'
    RequiresElevation = $true
    Requires          = @('repadmin')

    Run = {
        param($Context, $Target)

        $doc    = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-1388-1988'
        $common = @{}
        if ($Context.Credential) { $common['Credential'] = $Context.Credential }

        $Target = [string]($Target | Select-Object -First 1)
        if (-not $Target -or $Target -in 'Forest', 'Domain') {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Domain' -Title 'Name the domain controller to scan for lingering objects' `
                -RootCause 'A scan compares every partition of one DC with another DC. The action never picks the DC itself.' -Impact 'Nothing was scanned.' `
                -Remediation 'Pass the DC with -Server, or type its name when the menu asks for the target.')
        }
        $dc = @(Select-ADTTargetDc -Context $Context -Target $Target)
        if ($dc.Count -ne 1) {
            return (New-ADTFinding -Severity Info -Area Replication -Target $Target -Title "'$Target' is not a known domain controller" `
                -RootCause 'The target matches neither the name nor the host name of exactly one discovered DC.' -Impact 'Nothing was scanned.' `
                -Remediation 'Use a DC name from the report. A DC of another domain is only known with -Forest or -Domain.')
        }
        $name     = [string]$dc[0].Name
        $hostName = [string]$dc[0].HostName
        $unread   = {
            param($title, $evidence, $cause, $fix)
            New-ADTFinding -Severity Low -Area Replication -Target $name -Title $title -Evidence $evidence -RootCause $cause `
                -Impact "$name was not scanned." -Remediation @{ Text = $fix; Reference = $doc }
        }

        # --- Which partitions, and against whom -----------------------------------------------------
        $topology = Get-ADTSiteTopology @common -Server (@($hostName) + @($Context.DomainControllers | ForEach-Object { [string]$_.HostName }) | Select-Object -Unique)
        if (-not $topology.Success) {
            return (& $unread "The domain controllers around $name could not be read" @("Error:   $($topology.Error)") `
                'The NTDS Settings objects under CN=Sites say which DC holds which partition writable. They were not returned over LDAP.' `
                'Check that the account may read the configuration partition, then run the action again.')
        }
        $own  = @($topology.Dsas | Where-Object { $_.DnsHostName -eq $hostName })[0]
        # A global catalog and a read-only DC hold more partitions than the ones they can change
        $mine = Get-ADTDirectoryObject @common -Server @($hostName) -Partition DsServiceName -Scope Base -Properties hasPartialReplicaNCs, 'msDS-hasFullReplicaNCs'
        if (-not $own -or -not $mine.Success -or @($mine.Objects).Count -eq 0) {
            return (& $unread "The partitions of $name could not be read" @("Target:  $hostName", "Error:   $(if ($mine.Error) { $mine.Error } else { 'no NTDS Settings object was found for this host name' })") `
                "The partitions a DC holds are listed on its NTDS Settings object, which is read from $name itself over LDAP." `
                'Check LDAP access to the DC, then run the action again.')
        }
        $partitions = @(@($own.MasterNCs) + @($mine.Objects[0].hasPartialReplicaNCs) + @($mine.Objects[0].'msDS-hasFullReplicaNCs') | Where-Object { $_ } | ForEach-Object { [string]$_ } | Select-Object -Unique)

        $pdc      = if ($Context.PSObject.Properties['Fsmo'] -and $Context.Fsmo) { [string]$Context.Fsmo['PDCEmulator'] }
        $inbound  = @{}
        $runs     = @()
        $skipped  = @()
        foreach ($partition in $partitions) {
            # The PDC emulator first, then DCs of the same site, then by name
            $candidates = @($topology.Dsas | Where-Object { $_.Guid -and $_.DnsHostName -and $_.DnsHostName -ne $hostName -and $_.MasterNCs -contains $partition } |
                Sort-Object @{ Expression = { $_.DnsHostName -ne $pdc } }, @{ Expression = { $_.Site -ne $own.Site } }, Server)
            if ($candidates.Count -eq 0) { $skipped += "$partition | no other DC holds it writable"; continue }
            $reference = $null
            foreach ($candidate in $candidates) {
                $key = [string]$candidate.DnsHostName
                if (-not $inbound.ContainsKey($key)) { $inbound[$key] = Get-ADTReplicationNeighbor @common -ComputerName $key }
                # Microsoft asks for an up-to-date reference: one whose own inbound links for the partition are failing is not
                $failing = @($inbound[$key].Neighbors | Where-Object { $_.Partition -eq $partition -and ($_.Result -ne 0 -or $_.ConsecutiveFailures -gt 0) })
                if ($inbound[$key].Success -and $failing.Count -eq 0) { $reference = $candidate; break }
            }
            if (-not $reference) { $skipped += "$partition | none of the $($candidates.Count) DC(s) that hold it writable could be shown to be up to date"; continue }
            $runs += [pscustomobject]@{ Partition = $partition; Reference = [string]$reference.Server; ReferenceHost = [string]$reference.DnsHostName; Guid = [string]$reference.Guid; Count = $null; Note = '' }
        }
        if ($runs.Count -eq 0) {
            return (New-ADTFinding -Severity Info -Area Replication -Target $name -Title "No partition of $name could be compared with another domain controller" `
                -Evidence (@("Partitions on $($name): $($partitions.Count)") + $skipped) `
                -RootCause 'A scan needs a second DC that holds the partition writable and replicates it without errors.' -Impact 'Nothing was scanned.' `
                -Remediation @{ Text = "Fix the replication of the reference DCs first (check 'repl-partner-status')."; Reference = $doc })
        }

        if ($Context.WhatIf) {
            return (New-ADTFinding -Severity Info -Area Replication -Target $name -Title "WhatIf: would scan $($runs.Count) partition(s) of $name for lingering objects" `
                -Evidence (@($runs | ForEach-Object { "$($_.Partition) | reference $($_.Reference)" }) + @($skipped | ForEach-Object { "Not scanned: $_" })) `
                -RootCause 'No scan made (WhatIf)')
        }

        $mark = Get-ADTDcEventMark @common -ComputerName $hostName -LogName 'Directory Service' -Id 1938, 1942, 1946
        if (-not $mark.Success) {
            $fail = Get-ADTDcReadFailure -Result $mark -ComputerName $hostName -Channel EventLog
            return (& $unread "The Directory Service event log of $name could not be read" $fail.Evidence `
                "The result of a scan is only in the event log of the scanned DC (event 1942). $($fail.RootCause)" $fail.Fix)
        }

        # --- One partition after the other: the summary event names the reference DC, not the partition ----
        foreach ($run in $runs) {
            Write-ADTLog -Level Info -Message "  $name`: comparing $($run.Partition) with $($run.Reference)"
            $global:LASTEXITCODE = 0
            $out  = @(repadmin /removelingeringobjects $hostName $run.Guid $run.Partition /advisory_mode 2>&1 | ForEach-Object { [string]$_ } | Where-Object { $_.Trim() })
            $code = $LASTEXITCODE
            $guid = $run.Guid
            $fromReference = { param($logged) "$(@($logged.Data)[0])" -like "$guid*" }.GetNewClosure()
            $summary = Wait-ADTDcEvent @common -Mark $mark -Id 1942 -TimeoutSec 60 -PollSec 3 -Where $fromReference
            $count = 0
            if ($summary.Found -and [int]::TryParse("$(@($summary.Event.Data)[1])", [ref]$count)) {
                $run.Count = $count
                $mark.RecordId = $summary.Event.RecordId; $mark.Time = $summary.Event.Time
            } else {
                $said = if ($out) { ($out | Select-Object -First 3) -join ' / ' } else { 'no output' }
                $run.Note = "repadmin exit $code - $said$(if ($summary.Error) { " | event log: $($summary.Error)" })"
            }
        }

        $line    = { param($run) "$($run.Partition) | reference $($run.Reference) | $(if ($null -eq $run.Count) { 'not confirmed' } else { "$($run.Count) lingering object(s)" })" }
        $found   = @($runs | Where-Object { $_.Count -gt 0 })
        $open    = @($runs | Where-Object { $null -eq $_.Count })
        $clean   = @($runs | Where-Object { $_.Count -eq 0 })
        $skipTxt = @($skipped | ForEach-Object { "Not scanned: $_" })
        $findings = @()
        if ($found) {
            $total = ($found | Measure-Object -Property Count -Sum).Sum
            $findings += New-ADTFinding -Severity High -Area Replication -Target $name `
                -Title "$name holds lingering objects" `
                -Evidence (@("Total:   $total object(s) in $($found.Count) of $($runs.Count) scanned partition(s)") + @($runs | ForEach-Object { & $line $_ }) + $skipTxt + @("Details: event 1946 in the Directory Service log of $name, one per object")) `
                -RootCause "$name holds objects that the reference DC does not: they were deleted elsewhere while $name could not replicate, and the deletion was forgotten after the tombstone lifetime." `
                -Impact "With strict replication consistency these objects block inbound replication from $name on other DCs (event 1988, error 8606). Without it they are re-created across the forest (event 1388)." `
                -Remediation @{
                    Text      = "Review the objects in event 1946, then remove them. Microsoft's preferred tool is Lingering Object Liquidator; otherwise run the same command without /advisory_mode per partition, for example: $(@($found | Select-Object -First 1 | ForEach-Object { "repadmin /removelingeringobjects $hostName $($_.Guid) $($_.Partition)" })). A DC that was offline for nearly the tombstone lifetime is better demoted and promoted again."
                    Reference = $doc
                }
        }
        if ($open) {
            $findings += New-ADTFinding -Severity Low -Area Replication -Target $name `
                -Title "The scan of some partitions of $name could not be confirmed" `
                -Evidence @($open | ForEach-Object { "$($_.Partition) | reference $($_.Reference) | $($_.Note)" }) `
                -RootCause "repadmin was started, and $name did not log the summary (event 1942) for that reference DC within a minute. The scan failed, is still running, or the account lacks the right: the configuration and schema partitions need Enterprise Admins." `
                -Impact 'Whether these partitions hold lingering objects is unknown.' `
                -Remediation @{ Text = "Look at the repadmin output above and at events 1938 and 1942 in the Directory Service log of $name, then run the action again."; Reference = $doc }
        }
        if (-not $found -and $clean) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target $name `
                -Title "No lingering objects were found on $name" `
                -Evidence (@("Scanned: $($clean.Count) partition(s), each against one reference DC") + @($runs | ForEach-Object { & $line $_ }) + $skipTxt) `
                -RootCause "For every scanned partition $name logged event 1942 with a count of 0." `
                -Impact "The comparison is against one reference DC per partition. An object that this reference holds as well would not be found."
        }
        return $findings
    }
}
