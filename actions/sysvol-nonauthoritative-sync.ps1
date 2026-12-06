#Requires -Version 5.1
<#
    Action: Re-synchronise SYSVOL of One DC (non-authoritative)

    Microsoft's procedure for a DC whose DFSR-replicated SYSVOL is broken or too old (event 4012): switch its SYSVOL
    subscription off, let DFS Replication notice (event 4114), switch it on again, and let the DC fetch SYSVOL anew from a
    partner (events 4614, then 4604). The DC's own copy is replaced by the partner's.

    It works on one DC, which must be named, and refuses unless another writable DC of the same domain shares SYSVOL and
    replicates it normally. It refuses on a read-only DC, which Microsoft's procedure does not cover, and on a DC marked
    as the authoritative copy. If the DC does not confirm the first half, the subscription is switched on again.
    It waits up to Thresholds.SysvolSyncWaitMinutes (10) for each event; 4114 is given at most five minutes.

    Where it differs from the article, which works with ADSI Edit and dfsrdiag:
      * The attribute is written on the DC itself and DFS Replication is told to read its configuration from that DC, so
        nothing has to replicate through the domain first.
      * DFS Replication is told through WMI (DfsrConfig.PollDsNow) and not with 'dfsrdiag pollad', which is installed
        separately. Everything goes over LDAP, DCOM and the remote event log, so no WinRM is needed.

    Linked from sysvol-dfsr-state and repl-event-signals (event 4012)
#>
@{
    Kind              = 'Action'
    Id                = 'sysvol-nonauthoritative-sync'
    Name              = 'Re-synchronise SYSVOL of One DC (non-authoritative)'
    Area              = 'SYSVOL'
    Synopsis          = 'Make one DC fetch SYSVOL anew from a healthy partner (msDFSR-Enabled FALSE, poll, TRUE, poll)'
    # The DC's own SYSVOL copy is replaced. Microsoft: the procedure assumes that deleted or overwritten data can be restored
    RiskLevel         = 'HighRisk'
    RequiresElevation = $true
    Requires          = @()

    Run = {
        param($Context, $Target)

        $doc      = 'https://learn.microsoft.com/troubleshoot/windows-server/group-policy/force-authoritative-non-authoritative-synchronization'
        $shareDoc = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/troubleshoot-missing-sysvol-and-netlogon-shares'
        $states   = @{ 0 = 'Uninitialized'; 1 = 'Initialized'; 2 = 'Initial Sync'; 3 = 'Auto Recovery'; 4 = 'Normal'; 5 = 'In Error' }
        $waitMin  = Get-ADTThreshold -Context $Context -Name 'SysvolSyncWaitMinutes' -Default 10
        $common   = @{}
        if ($Context.Credential) { $common['Credential'] = $Context.Credential }

        $Target = [string]($Target | Select-Object -First 1)
        if (-not $Target -or $Target -in 'Forest', 'Domain') {
            return (New-ADTFinding -Severity Info -Area SYSVOL -Target 'Domain' -Title 'Name the domain controller whose SYSVOL is to be re-synchronised' `
                -RootCause 'This action works on one DC and never picks one itself.' -Impact 'Nothing was changed.' `
                -Remediation 'Pass the DC with -Server, or type its name when the menu asks for the target.')
        }
        $dc = @(Select-ADTTargetDc -Context $Context -Target $Target)
        if ($dc.Count -ne 1) {
            return (New-ADTFinding -Severity Info -Area SYSVOL -Target $Target -Title "'$Target' is not a known domain controller" `
                -RootCause 'The target matches neither the name nor the host name of exactly one discovered DC.' -Impact 'Nothing was changed.' `
                -Remediation 'Use a DC name from the report. A DC of another domain is only known with -Forest or -Domain.')
        }
        $name     = [string]$dc[0].Name
        $hostName = [string]$dc[0].HostName
        # Every stop before the first write has the same shape
        $refuse = {
            param($severity, $title, $evidence, $cause, $fix, $reference = $doc)
            New-ADTFinding -Severity $severity -Area SYSVOL -Target $name -Title $title -Evidence $evidence -RootCause $cause `
                -Impact "Nothing was changed on $name." -Remediation @{ Text = $fix; Reference = $reference }
        }
        $sysvolQueries = @(
            @{ Name = 'Folder';  Namespace = 'root\MicrosoftDFS'; Class = 'DfsrReplicatedFolderInfo'; Filter = "ReplicatedFolderName='SYSVOL Share'"; Properties = 'ReplicatedFolderName', 'State' }
            @{ Name = 'Share';   Namespace = 'root\cimv2'; Class = 'Win32_Share';   Filter = "Name='SYSVOL' OR Name='NETLOGON'"; Properties = 'Name' }
            @{ Name = 'Service'; Namespace = 'root\cimv2'; Class = 'Win32_Service'; Filter = "Name='DFSR' OR Name='NtFrs'";      Properties = 'Name', 'State', 'StartMode' }
        )
        $describe = {
            param($state)
            if (-not $state.Success) { return "not readable ($($state.Kind))" }
            $folder  = @($state.Query['Folder'])[0]
            $service = @($state.Query['Service'] | Where-Object { $_.Name -eq 'DFSR' })[0]
            $shared  = @($state.Query['Share'] | ForEach-Object { [string]$_.Name }) -contains 'SYSVOL'
            "SYSVOL $(if ($shared) { 'shared' } else { 'not shared' }), DFSR service $(if ($service) { $service.State } else { 'not installed' }), state $(if ($folder) { "$($folder.State) ($($states[[int]$folder.State]))" } else { 'no SYSVOL folder' })"
        }
        $isHealthy = {
            param($state)
            $state.Success -and (@($state.Query['Share'] | ForEach-Object { [string]$_.Name }) -contains 'SYSVOL') -and
                (@($state.Query['Folder'])[0].State -eq 4) -and (@($state.Query['Service'] | Where-Object { $_.Name -eq 'DFSR' })[0].State -eq 'Running')
        }

        # --- What must be true before anything is changed -------------------------------------------
        $topology = Get-ADTSiteTopology @common -Server (@($hostName) + @($Context.DomainControllers | ForEach-Object { [string]$_.HostName }) | Select-Object -Unique)
        if (-not $topology.Success) {
            return (& $refuse 'Medium' "The domain controllers around $name could not be read" @("Error:   $($topology.Error)") `
                'The NTDS Settings objects under CN=Sites say which DCs belong to the domain and which are read-only. They were not returned over LDAP.' `
                'Check that the account may read the configuration partition, then run the action again.')
        }
        $own = @($topology.Dsas | Where-Object { $_.DnsHostName -eq $hostName })[0]
        if (-not $own -or -not $own.ComputerDn) {
            return (& $refuse 'Medium' "$name was not found among the domain controllers of the forest" @("Source:  $($topology.Server), CN=Sites of the configuration partition", "Looked for: $hostName") `
                "No NTDS Settings object belongs to a server object with the host name $hostName, or that server object does not name its computer account (serverReference)." `
                'Check the server object of the DC in Active Directory Sites and Services.')
        }
        if ($own.ReadOnly) {
            return (& $refuse 'Info' "$name is a read-only domain controller, which this action does not handle" @("Target:  $hostName", 'Type:    read-only DC') `
                "Microsoft's procedure does not cover read-only DCs, and the subscription object of an RODC can only be changed on a writable DC and must then replicate to it." `
                "Follow Microsoft's procedure by hand: change msDFSR-Enabled on a writable DC, wait for replication to $name, then run 'dfsrdiag pollad' there.")
        }
        $partners = @($topology.Dsas | Where-Object { $_.Domain -eq $own.Domain -and -not $_.ReadOnly -and $_.DnsHostName -and $_.DnsHostName -ne $hostName })
        if ($partners.Count -eq 0) {
            return (& $refuse 'Info' "$name is the only writable domain controller of $($own.Domain)" @("Domain:  $($own.Domain)", 'Other writable DCs: none') `
                'A non-authoritative synchronisation fetches SYSVOL from another DC of the domain. There is none, so the DC would wait for a partner forever.' `
                "With one DC, SYSVOL is restored from a backup or initialised as the authoritative copy (msDFSR-Options = 1), as the article describes. That is not done by this action.")
        }
        $partnerLines = @()
        $healthy      = @()
        foreach ($partner in $partners) {
            $state = Get-ADTDcState @common -ComputerName $partner.DnsHostName -Query $sysvolQueries
            $partnerLines += "Partner: $($partner.Server) - $(& $describe $state)"
            if (& $isHealthy $state) { $healthy += [string]$partner.Server }
        }
        if ($healthy.Count -eq 0) {
            return (& $refuse 'Medium' "No other domain controller of $($own.Domain) has a healthy SYSVOL to synchronise $name from" $partnerLines `
                "A partner counts as healthy when it shares SYSVOL, its DFS Replication service runs and its SYSVOL folder is in the state Normal. None of the $($partners.Count) other writable DC(s) is." `
                'Repair one DC first. If SYSVOL is broken on every DC of the domain, Microsoft prescribes the authoritative synchronisation, started from the DC with the best copy. That is not done by this action.' $shareDoc)
        }

        $before = Get-ADTDcState @common -ComputerName $hostName -Query $sysvolQueries
        if (-not $before.Success) {
            $fail = Get-ADTDcReadFailure -Result $before -ComputerName $hostName -Channel Dcom
            return (& $refuse 'Medium' "DFS Replication on $name could not be reached" $fail.Evidence `
                "The action tells DFS Replication on the DC to read its configuration, over WMI. $($fail.RootCause)" $fail.Fix)
        }
        if (@($before.Query['Service'] | Where-Object { $_.Name -eq 'DFSR' })[0].State -ne 'Running') {
            return (& $refuse 'Medium' "The DFS Replication service is not running on $name" @("Target:  $hostName - $(& $describe $before)") `
                'A stopped service neither notices that its subscription was switched off nor fetches SYSVOL again.' `
                "Start the DFS Replication service on $name and look at its event log first; then run the action again if SYSVOL is still not in the normal state.")
        }

        $read = Get-ADTDirectoryObject @common -Server @($hostName) -SearchBase $own.ComputerDn -Filter '(objectClass=msDFSR-Subscription)' -Properties 'msDFSR-Enabled', 'msDFSR-Options', 'msDFSR-RootPath'
        if (-not $read.Success) {
            return (& $refuse 'Medium' "The DFS Replication subscriptions of $name could not be read" @("Error:   $($read.Error)") `
                "The subscription objects sit under the computer account of the DC and are read from $name itself over LDAP." 'Check LDAP access to the DC, then run the action again.')
        }
        # A DC can hold more replicated folders than SYSVOL. Only this one is touched
        $subscription = @($read.Objects | Where-Object { [string]$_.DistinguishedName -like 'CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings,*' })
        if ($subscription.Count -ne 1) {
            return (& $refuse 'Medium' "$name has no DFS Replication subscription for SYSVOL" @("Looked under: $($own.ComputerDn)", "Subscriptions found: $(@($read.Objects).Count), for SYSVOL: $($subscription.Count)") `
                "The object 'CN=SYSVOL Subscription,CN=Domain System Volume,CN=DFSR-LocalSettings' under the computer account is missing. The domain still replicates SYSVOL with the File Replication Service, or the DFSR configuration of this DC is damaged." `
                'This procedure is for SYSVOL replicated by DFS Replication only.' $shareDoc)
        }
        $dn      = [string]$subscription[0].DistinguishedName
        $resume  = ($subscription[0].'msDFSR-Enabled' -eq $false)
        $options = if ($null -eq $subscription[0].'msDFSR-Options') { 0 } else { [long]$subscription[0].'msDFSR-Options' }
        $facts   = @("Target:  $hostName - $(& $describe $before)", "Object:  $dn", "Now:     msDFSR-Enabled = $($subscription[0].'msDFSR-Enabled'), msDFSR-Options = $options, folder $($subscription[0].'msDFSR-RootPath')") + $partnerLines
        if ($options -band 1) {
            return (& $refuse 'Medium' "$name is marked as the authoritative SYSVOL copy" $facts `
                'msDFSR-Options = 1 on the subscription makes the DC the source of an authoritative synchronisation. Somebody has started that procedure.' `
                "Finish or undo the authoritative synchronisation as the article describes before treating $name as a DC to be overwritten.")
        }

        $ids  = 4114, 4602, 4604, 4614
        $mark = Get-ADTDcEventMark @common -ComputerName $hostName -LogName 'DFS Replication' -Id $ids
        if (-not $mark.Success) {
            $fail = Get-ADTDcReadFailure -Result $mark -ComputerName $hostName -Channel EventLog
            return (& $refuse 'Medium' "The DFS Replication event log of $name could not be read" $fail.Evidence `
                "The action knows that each half of the procedure worked only from the events the DC logs (4114, 4614, 4604). $($fail.RootCause)" $fail.Fix)
        }

        if ($Context.WhatIf) {
            return (New-ADTFinding -Severity Info -Area SYSVOL -Target $name -Title "WhatIf: would re-synchronise SYSVOL of $name from another domain controller" `
                -Evidence ($facts + @("Healthy: $($healthy -join ', ')", $(if ($resume) { 'Steps:   subscription is already off - poll, switch on, poll, wait for events 4614 and 4604' } else { 'Steps:   switch off, poll, wait for event 4114, switch on, poll, wait for events 4614 and 4604' }))) `
                -RootCause 'No change made (WhatIf)')
        }

        # --- The procedure --------------------------------------------------------------------------
        $log  = New-Object System.Collections.Generic.List[string]
        $note = { param($text) $log.Add("$(Get-Date -Format 'HH:mm:ss') $text"); Write-ADTLog -Level Info -Message "  $name`: $text" }
        $set  = { param($enabled) Set-ADTDirectoryAttribute @common -Server $hostName -DistinguishedName $dn -Attribute 'msDFSR-Enabled' -Value $enabled }
        # DFS Replication reads its configuration from the DC that was just written to
        $poll = {
            $answer = Invoke-ADTDcMethod @common -ComputerName $hostName -Namespace 'root\MicrosoftDFS' -Class 'DfsrConfig' -Method 'PollDsNow' -Arguments @{ DcDnsName = $hostName }
            [pscustomobject]@{ Ok = ($answer.Success -and $answer.Value -eq 0); Text = if ($answer.Success) { "PollDsNow returned $($answer.Value)" } else { "PollDsNow failed: $($answer.Error)" } }
        }
        $byHand   = "Set msDFSR-Enabled to TRUE on '$dn' and run 'dfsrdiag pollad' on $name."
        # Back to where it started. $true when SYSVOL replication is switched on again
        $rollback = {
            $back = & $set $true
            & $note $(if ($back.Success) { 'msDFSR-Enabled set back to TRUE' } else { "msDFSR-Enabled could NOT be set back to TRUE: $($back.Error)" })
            if ($back.Success) { & $note (& $poll).Text }
            $back.Success
        }
        $stopped = {
            param($title, $cause)
            if (& $rollback) {
                New-ADTFinding -Severity High -Area SYSVOL -Target $name -Title $title -Evidence ($facts + $log) -RootCause $cause `
                    -Impact "The subscription was switched on again, so SYSVOL on $name is configured as before. Its content was not re-synchronised." `
                    -Remediation @{ Text = "Check the DFS Replication event log of $name, then run the action again or follow the article by hand."; Reference = $doc }
            } else {
                New-ADTFinding -Severity Critical -Area SYSVOL -Target $name -Title "SYSVOL replication on $name is switched off and could not be switched on again" `
                    -Evidence ($facts + $log) -RootCause "$cause Switching the subscription back on failed as well." `
                    -Impact "$name does not replicate SYSVOL until msDFSR-Enabled is TRUE again." -Remediation @{ Text = $byHand; Reference = $doc }
            }
        }

        if ($resume) {
            & $note 'msDFSR-Enabled is already FALSE: continuing with the second half'
            & $note (& $poll).Text
        } else {
            $off = & $set $false
            if (-not $off.Success) {
                return (New-ADTFinding -Severity High -Area SYSVOL -Target $name -Title "The SYSVOL re-synchronisation of $name was not started" `
                    -Evidence ($facts + "Error:   $($off.Error)") -RootCause "msDFSR-Enabled could not be set to FALSE on the subscription object ($($off.Kind))." `
                    -Impact "Nothing was changed on $name." -Remediation @{ Text = "Run AD-Toolbox as a domain administrator of $($own.Domain), or follow the article by hand."; Reference = $doc })
            }
            & $note 'msDFSR-Enabled set to FALSE'
            $told = & $poll
            & $note $told.Text
            if (-not $told.Ok) { return (& $stopped "The SYSVOL re-synchronisation of $name was stopped: DFS Replication could not be told to read its configuration" "The subscription was switched off, and the call that makes DFS Replication on $name notice it failed.") }
            $gone = Wait-ADTDcEvent @common -Mark $mark -Id 4114 -TimeoutSec ([int]([math]::Min($waitMin, 5) * 60))
            if (-not $gone.Found) {
                & $note "no event 4114 after $($gone.WaitedSec) s$(if ($gone.Error) { " (event log: $($gone.Error))" })"
                return (& $stopped "The SYSVOL re-synchronisation of $name was stopped: DFS Replication did not confirm that the subscription is off" "Event 4114, with which DFS Replication confirms that it stopped replicating the folder, did not appear on $name.")
            }
            & $note 'event 4114: DFS Replication stopped replicating SYSVOL'
            $mark.RecordId = $gone.Event.RecordId; $mark.Time = $gone.Event.Time
        }

        $on = & $set $true
        if (-not $on.Success) {
            & $note "msDFSR-Enabled could NOT be set to TRUE: $($on.Error)"
            return (New-ADTFinding -Severity Critical -Area SYSVOL -Target $name -Title "SYSVOL replication on $name is switched off and could not be switched on again" `
                -Evidence ($facts + $log) -RootCause "The first half of the procedure worked, and msDFSR-Enabled could not be set back to TRUE ($($on.Kind))." `
                -Impact "$name does not replicate SYSVOL until msDFSR-Enabled is TRUE again." -Remediation @{ Text = $byHand; Reference = $doc })
        }
        & $note 'msDFSR-Enabled set to TRUE'
        $told = & $poll
        & $note $told.Text
        if (-not $told.Ok) {
            return (New-ADTFinding -Severity Medium -Area SYSVOL -Target $name -Title "SYSVOL of $name is switched on again, and DFS Replication was not told" `
                -Evidence ($facts + $log) -RootCause "The subscription is on again in the directory. The call that makes DFS Replication on $name read it failed." `
                -Impact 'DFS Replication reads its configuration by itself every hour by default, and starts the synchronisation then.' `
                -Remediation @{ Text = "Run 'dfsrdiag pollad' on $name, then the check 'sysvol-dfsr-state' until SYSVOL is in the normal state."; Reference = $doc })
        }

        # 4614: waiting for the first synchronisation. 4604: done. 4602 would be the authoritative case. Data field 2 names the folder
        $forSysvol = { param($logged) @($logged.Data).Count -lt 3 -or $logged.Data[2] -eq 'SYSVOL Share' }
        $started   = Wait-ADTDcEvent @common -Mark $mark -Id 4614, 4604, 4602 -Where $forSysvol -TimeoutSec ([int]($waitMin * 60))
        $finished  = $null
        if ($started.Found) {
            & $note "event $($started.Event.Id)$(if (@($started.Event.Data).Count -gt 6) { ", partner $($started.Event.Data[6])" })"
            if ($started.Event.Id -eq 4614) {
                $mark.RecordId = $started.Event.RecordId; $mark.Time = $started.Event.Time
                $finished = Wait-ADTDcEvent @common -Mark $mark -Id 4604, 4602 -Where $forSysvol -TimeoutSec ([int]($waitMin * 60))
                if ($finished.Found) { & $note "event $($finished.Event.Id)" }
            } else {
                $finished = $started
            }
        }
        $last  = if ($finished -and $finished.Found) { $finished.Event } elseif ($started.Found) { $started.Event }
        $check = "Run the check 'sysvol-dfsr-state' for $name."
        if ($last -and $last.Id -eq 4604) {
            return (New-ADTFinding -Severity OK -Area SYSVOL -Target $name -Title "SYSVOL of $name was re-synchronised" -Evidence ($facts + $log) `
                -RootCause "DFS Replication on $name fetched SYSVOL anew from a partner and logged event 4604." `
                -Impact "What $name held and the partner did not is in the ConflictAndDeleted and PreExisting folders of its SYSVOL, as far as DFS Replication kept it." `
                -Remediation @{ Text = "$check It should show the state Normal and both shares."; Reference = $doc })
        }
        if ($last -and $last.Id -eq 4602) {
            return (New-ADTFinding -Severity Medium -Area SYSVOL -Target $name -Title "SYSVOL of $name was initialised as the primary copy, not from a partner" -Evidence ($facts + $log) `
                -RootCause "DFS Replication logged event 4602, which belongs to the authoritative case, although the subscription is not marked authoritative." `
                -Impact "The content of SYSVOL on $name was not replaced by a partner's. Whether the DCs of the domain agree is open." `
                -Remediation @{ Text = "$check Then compare the DCs with the check 'sysvol-gpo-consistency'."; Reference = $doc })
        }
        if ($last) {
            return (New-ADTFinding -Severity Low -Area SYSVOL -Target $name -Title "SYSVOL of $name is in its first synchronisation" -Evidence ($facts + $log) `
                -RootCause "DFS Replication logged event 4614 and not yet 4604 within $waitMin minute(s). With a large SYSVOL or a slow link that is normal." `
                -Impact "$name does not share SYSVOL until the synchronisation has finished." `
                -Remediation @{ Text = "$check It shows 'Initial Sync' until event 4604 is logged. Raise Thresholds.SysvolSyncWaitMinutes in config\config.json to make the action wait longer."; Reference = $doc })
        }
        & $note "no event 4614 or 4604 after $($started.WaitedSec) s$(if ($started.Error) { " (event log: $($started.Error))" })"
        New-ADTFinding -Severity Medium -Area SYSVOL -Target $name -Title "DFS Replication on $name has not started the SYSVOL synchronisation" -Evidence ($facts + $log) `
            -RootCause "The subscription is on again and DFS Replication was told, and neither event 4614 nor 4604 appeared within $waitMin minute(s)." `
            -Impact "Whether $name replicates SYSVOL is open." `
            -Remediation @{ Text = "$check Look at the DFS Replication event log of $name for what it logged instead."; Reference = $doc }
    }
}
