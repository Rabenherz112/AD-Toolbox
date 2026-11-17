#Requires -Version 5.1
<#
    Diagnostic: Replication Warning Events

    Looks in the Directory Service and DFS Replication logs of every DC for the events that announce serious replication
    trouble (USN rollback, lingering objects, tombstone lifetime, KCC topology, name resolution, stopped SYSVOL replication)
    in the last Thresholds.ReplicationEventDays days (default 7). The events and their meaning are in lib/Knowledge.ps1.
    Read from the remote event log over RPC: no WinRM needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-event-signals'
    Name              = 'Replication Warning Events'
    Area              = 'Replication'
    Synopsis          = 'Events on every DC that announce USN rollback, lingering objects, topology or SYSVOL replication trouble'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Domain' -Title 'No DCs discovered to read event logs from')
        }

        $days  = Get-ADTThreshold -Context $Context -Name 'ReplicationEventDays' -Default 7
        $after = (Get-Date).AddDays(-$days)
        $now   = [datetime]::UtcNow
        $stamp = { param($time) $time.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture) + ' UTC' }
        $ago   = {
            param($time)
            $hours = ($now - $time).TotalHours
            if ($hours -lt 1) { "$([int]($hours * 60)) min ago" } elseif ($hours -lt 48) { "$([int]$hours) h ago" } else { "$([int][math]::Floor($hours / 24)) days ago" }
        }

        $findings = @()
        $clean    = @()
        $hits     = 0
        foreach ($dc in $Context.DomainControllers) {
            $name   = [string]$dc.Name
            $failed = @()
            $mine   = 0
            foreach ($log in 'Directory Service', 'DFS Replication') {
                $known = @(Get-ADTEventKnowledge -LogName $log)
                $ids   = @($known | ForEach-Object { [int]$_.Id })
                # 2214: the recovery that event 2213 waits for has finished
                if ($log -eq 'DFS Replication') { $ids += 2214 }

                $params = @{ ComputerName = [string]$dc.HostName; LogName = $log; Id = $ids; After = $after }
                if ($Context.Credential) { $params['Credential'] = $Context.Credential }
                $read = Get-ADTDcEvent @params
                if (-not $read.Success) { $failed += [pscustomobject]@{ Log = $log; Result = $read }; continue }

                foreach ($logged in @($read.Events | Sort-Object Id)) {
                    $kb = @($known | Where-Object { $_.Id -eq $logged.Id })[0]
                    if (-not $kb) { continue }
                    if ($logged.Id -eq 2213) {
                        $recovered = @($read.Events | Where-Object { $_.Id -eq 2214 -and $_.Newest -gt $logged.Newest })
                        if ($recovered) { continue }
                    }
                    $mine++
                    $evidence = @(
                        "Log:     $log on $($dc.HostName)"
                        "Count:   $($logged.Count) in the last $days day(s)$(if ($read.Truncated) { ' (the read stopped at its limit, there may be more)' })"
                        "Newest:  $(& $stamp $logged.Newest) ($(& $ago $logged.Newest))"
                        "Oldest:  $(& $stamp $logged.Oldest)"
                    )
                    if ($logged.Message) { $evidence += "Text:    $(if ($logged.Message.Length -gt 500) { $logged.Message.Substring(0, 500) + ' ...' } else { $logged.Message })" }
                    $findings += New-ADTFinding -Severity $kb.Severity -Area Replication -Target $name `
                        -Title "$name logged event $($logged.Id): $($kb.Title)" `
                        -Evidence $evidence `
                        -RootCause "$($kb.RootCause) The event says what happened at that time, not whether it still applies: compare the newest entry with the other replication checks." `
                        -Impact $kb.Impact `
                        -Remediation @{ Text = $kb.Fix; ActionId = $kb.Action; Reference = $kb.Url }
                }
            }

            $hits += $mine
            if ($failed) {
                $fail = Get-ADTDcReadFailure -Result $failed[0].Result -ComputerName $dc.HostName -Channel EventLog
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $name `
                    -Title "Event logs of $name could not be read" `
                    -Evidence (@("Logs:    $(@($failed | ForEach-Object { $_.Log }) -join ', ')") + $fail.Evidence) `
                    -RootCause $fail.RootCause `
                    -Impact "Whether $name logged replication warnings is unknown - treat it as unverified, not clean." `
                    -Remediation $fail.Remediation
            } elseif ($mine -eq 0) {
                $clean += "$($name): Directory Service and DFS Replication read, none of the events found"
            }
        }

        if ($hits -eq 0 -and $clean.Count -gt 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Domain' `
                -Title "No replication warning events on $($clean.Count) checked DC(s) in the last $days day(s)" `
                -Evidence (@("Events:  $(@(Get-ADTEventKnowledge | ForEach-Object { $_.Id } | Sort-Object) -join ', ')") + $clean)
        }
        return $findings
    }
}
