#Requires -Version 5.1
<#
    Diagnostic: SYSVOL Replication State

    Per DC: the SYSVOL and NETLOGON shares, the DFS Replication service, the DFSR state of the SYSVOL folder,
    and whether DFSR waits for a manual resume after an unclean shutdown.
    Read with WMI and the registry over DCOM (lib/DcRead.ps1): no RSAT or WinRM needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'sysvol-dfsr-state'
    Name              = 'SYSVOL Replication State'
    Area              = 'SYSVOL'
    Synopsis          = 'Per DC: SYSVOL and NETLOGON shares, DFS Replication service and the replication state of SYSVOL'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area SYSVOL -Target 'Domain' -Title 'No DCs discovered to check SYSVOL replication')
        }

        $netlogon = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
        $dfsr     = 'SYSTEM\CurrentControlSet\Services\DFSR\Parameters'
        $syncDoc  = 'https://learn.microsoft.com/troubleshoot/windows-server/group-policy/force-authoritative-non-authoritative-synchronization'
        $shareDoc = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/troubleshoot-missing-sysvol-and-netlogon-shares'
        # DfsrReplicatedFolderInfo.State
        $states   = @{ 0 = 'Uninitialized'; 1 = 'Initialized'; 2 = 'Initial Sync'; 3 = 'Auto Recovery'; 4 = 'Normal'; 5 = 'In Error' }

        $findings = @()
        $healthy  = @()
        $problems = 0
        foreach ($dc in $Context.DomainControllers) {
            $name   = [string]$dc.Name
            $params = @{ ComputerName = [string]$dc.HostName }
            if ($Context.Credential) { $params['Credential'] = $Context.Credential }
            $state = Get-ADTDcState @params `
                -Registry @(@{ Key = $netlogon; Name = 'SysVolReady' }, @{ Key = $dfsr; Name = 'StopReplicationOnAutoRecovery' }) `
                -Query @(
                    @{ Name = 'Folder';  Namespace = 'root\MicrosoftDFS'; Class = 'DfsrReplicatedFolderInfo'; Filter = "ReplicatedFolderName='SYSVOL Share'"; Properties = 'ReplicatedFolderName', 'State' }
                    @{ Name = 'Share';   Namespace = 'root\cimv2'; Class = 'Win32_Share';   Filter = "Name='SYSVOL' OR Name='NETLOGON'"; Properties = 'Name' }
                    @{ Name = 'Service'; Namespace = 'root\cimv2'; Class = 'Win32_Service'; Filter = "Name='DFSR' OR Name='NtFrs'";      Properties = 'Name', 'State', 'StartMode' }
                )
            if (-not $state.Success) {
                $fail = Get-ADTDcReadFailure -Result $state -ComputerName $dc.HostName -Channel Dcom
                $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name `
                    -Title "SYSVOL state of $name could not be read" `
                    -Evidence $fail.Evidence -RootCause $fail.RootCause `
                    -Impact "Whether $name shares and replicates SYSVOL is unknown - treat it as unverified, not healthy." `
                    -Remediation $fail.Remediation
                continue
            }

            $before   = $problems
            $ready    = $state.Registry["$netlogon\SysVolReady"]
            $services = @($state.Query['Service'])
            $service  = { param($which) $row = @($services | Where-Object { $_.Name -eq $which })[0]; if ($row) { "$($row.State)/$($row.StartMode)" } else { 'not installed' } }
            $facts    = @("Target:   $($dc.HostName)", "Services: DFSR $(& $service 'DFSR'), NtFrs $(& $service 'NtFrs')", "Registry: SysVolReady = $(if ($null -eq $ready) { 'not set' } else { $ready })")

            # Shares
            if ($null -eq $state.Query['Share']) {
                $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name -Title "The shares of $name could not be listed" `
                    -Evidence ($facts + "Error:    $($state.QueryError['Share'])") -RootCause "$name answered over DCOM and did not return its shares." `
                    -Impact "Whether $name shares SYSVOL and NETLOGON is unknown." -Remediation "Run 'net share' on $name."
            } else {
                $shared  = @($state.Query['Share'] | ForEach-Object { [string]$_.Name })
                $missing = @('SYSVOL', 'NETLOGON' | Where-Object { $shared -notcontains $_ })
                if ($missing) {
                    $problems++
                    $findings += New-ADTFinding -Severity High -Area SYSVOL -Target $name `
                        -Title "$name does not share SYSVOL and NETLOGON" `
                        -Evidence ($facts + "Shares:   missing $($missing -join ' and ')$(if ($shared) { ", present $($shared -join ' and ')" })") `
                        -RootCause "A DC shares SYSVOL and NETLOGON once the first synchronisation of SYSVOL has finished. On $name that has not happened or was undone: the initial sync never completed, or SYSVOL replication is in an error state." `
                        -Impact "$name cannot hand out Group Policy or logon scripts, and a DC without these shares does not work as a logon server." `
                        -Remediation @{ Text = "Check the DFS Replication state of SYSVOL on $name (the other findings of this check and the DFS Replication event log). If the DC is stuck, synchronise its SYSVOL non-authoritatively."; Reference = $shareDoc }
                }
            }

            # Replication of the folder
            $folder = $state.Query['Folder']
            if ($null -eq $folder) {
                $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name -Title "The DFS Replication state of $name could not be read" `
                    -Evidence ($facts + "Error:    $($state.QueryError['Folder'])") `
                    -RootCause "$name answered over DCOM and the DFS Replication WMI provider did not. The DFS Replication service is stopped or not installed, or the provider is busy." `
                    -Impact "Whether SYSVOL on $name replicates is unknown." -Remediation "Check the DFS Replication service on $name, then run 'dfsrdiag replicationstate' there."
            } elseif (@($folder).Count -eq 0) {
                $problems++
                $findings += New-ADTFinding -Severity Medium -Area SYSVOL -Target $name `
                    -Title "SYSVOL on $name is not replicated by DFS Replication" `
                    -Evidence ($facts + 'DFSR:     no replicated folder named "SYSVOL Share"') `
                    -RootCause "DFS Replication on $name has no SYSVOL folder. Either the domain still replicates SYSVOL with the File Replication Service (FRS), or the DFSR migration of this DC is not finished." `
                    -Impact 'Windows Server 2016 is the last version that supports FRS: newer DCs cannot join a domain that still uses it.' `
                    -Remediation @{ Text = "Run 'dfsrmig /getglobalstate' and 'dfsrmig /getmigrationstate' on the PDC emulator. If the domain is still on FRS, migrate SYSVOL to DFS Replication."; Reference = 'https://learn.microsoft.com/windows-server/storage/dfs-replication/migrate-sysvol-to-dfsr' }
            } else {
                $value = [int]@($folder)[0].State
                if ($value -ne 4) {
                    $problems++
                    $text = if ($states.ContainsKey($value)) { $states[$value] } else { 'unknown' }
                    $detail = switch ($value) {
                        2       { "$name is still doing its first synchronisation of SYSVOL. That is normal right after promotion and a problem when it stays this way: the DC waits for a partner it cannot reach." }
                        3       { "DFS Replication on $name is checking its database after an unclean shutdown. It returns to normal by itself unless the DC is set to wait for a manual resume." }
                        5       { "DFS Replication on $name stopped replicating SYSVOL with an error. The DFS Replication event log names it, for example event 4012 after the DC was disconnected for too long." }
                        default { "DFS Replication on $name has not started replicating SYSVOL." }
                    }
                    $findings += New-ADTFinding -Severity $(if ($value -in 2, 3) { 'Medium' } else { 'High' }) -Area SYSVOL -Target $name `
                        -Title "SYSVOL replication on $name is not in the normal state" `
                        -Evidence ($facts + "DFSR:     state $value ($text) for 'SYSVOL Share'; 4 (Normal) is expected") `
                        -RootCause $detail `
                        -Impact "Changes to Group Policy and scripts do not reach $name, or its own copy is not handed out yet." `
                        -Remediation @{
                            Text      = "Read the newest errors in the DFS Replication event log of $name. For state 5 Microsoft's fix is a non-authoritative synchronisation of SYSVOL on this DC (action 'sysvol-nonauthoritative-sync'); authoritative only when every DC of the domain is in this state."
                            ActionId  = $(if ($value -eq 5) { 'sysvol-nonauthoritative-sync' })
                            Reference = $syncDoc
                        }
                }
                if (@($services | Where-Object { $_.Name -eq 'DFSR' -and $_.State -ne 'Running' }).Count) {
                    $problems++
                    $findings += New-ADTFinding -Severity High -Area SYSVOL -Target $name `
                        -Title "The DFS Replication service is not running on $name" -Evidence $facts `
                        -RootCause "SYSVOL on $name is replicated by DFS Replication, and the service is $(& $service 'DFSR')." `
                        -Impact "SYSVOL on $name does not replicate in either direction while the service is stopped." `
                        -Remediation "Start the DFS Replication service on $name and set it to start automatically. Look in the System and DFS Replication event logs for why it stopped."
                }
            }

            if ($state.Registry["$dfsr\StopReplicationOnAutoRecovery"] -eq 1) {
                $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name `
                    -Title "DFS Replication on $name waits for a manual resume after an unclean shutdown" `
                    -Evidence ($facts + "Registry: HKLM\$dfsr\StopReplicationOnAutoRecovery = 1") `
                    -RootCause "With this value at 1, DFS Replication stops after a crash or power loss and logs event 2213 instead of recovering by itself." `
                    -Impact "After an unclean shutdown SYSVOL on $name stays unreplicated until somebody notices event 2213 and resumes it." `
                    -Remediation @{ Text = 'Set StopReplicationOnAutoRecovery to 0, which Microsoft lists as the setting for domain controllers.'; Reference = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/dfsr-event-id-2213' }
            }
            if ($problems -eq $before -and $null -ne $folder -and $null -ne $state.Query['Share']) { $healthy += "$($name): shares present, DFSR state 4 (Normal), service $(& $service 'DFSR')" }
        }

        if ($problems -eq 0 -and $healthy.Count -gt 0) {
            $findings += New-ADTFinding -Severity OK -Area SYSVOL -Target 'Domain' `
                -Title "SYSVOL is shared and replicates normally on all $($healthy.Count) checked DC(s)" -Evidence $healthy
        }
        return $findings
    }
}
