#Requires -Version 5.1
<#
    Diagnostic: Replication State of Each DC

    Per DC: 'Dsa Not Writable' (Windows switched replication off), disabled inbound or outbound replication in the options
    of its own NTDS Settings object, and strict replication consistency.
    Registry over DCOM, options over LDAP from the DC itself (lib/DcRead.ps1): no RSAT or WinRM needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'repl-dc-state'
    Name              = 'Replication State of Each DC'
    Area              = 'Replication'
    Synopsis          = 'Per DC: replication switched off by Windows or by an administrator, strict replication consistency'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area Replication -Target 'Domain' -Title 'No DCs discovered to check the replication state')
        }

        $key       = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
        $reference = (Get-ADTKnowledge -Code 8456).Url
        # Microsoft documents these four values of 'Dsa Not Writable'
        $reasons   = @{ 1 = 'forest version incompatibility'; 2 = 'not enough disk space'; 4 = 'USN rollback'; 8 = 'corrupt up-to-dateness vector' }

        $findings = @()
        $strict   = @()
        $summary  = @()
        $blocked  = 0
        foreach ($dc in $Context.DomainControllers) {
            $name   = [string]$dc.Name
            $common = @{}
            if ($Context.Credential) { $common['Credential'] = $Context.Credential }
            $parts  = @()

            $state = Get-ADTDcState @common -ComputerName $dc.HostName -Registry @(@{ Key = $key; Name = 'Dsa Not Writable' }, @{ Key = $key; Name = 'Strict Replication Consistency' })
            if (-not $state.Success) {
                $fail = Get-ADTDcReadFailure -Result $state -ComputerName $dc.HostName -Channel Dcom
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $name `
                    -Title "Replication settings in the registry of $name could not be read" `
                    -Evidence $fail.Evidence -RootCause $fail.RootCause `
                    -Impact "Whether Windows switched replication off on $name, and whether strict replication consistency is on, is unknown." `
                    -Remediation $fail.Remediation
            } else {
                $notWritable = $state.Registry["$key\Dsa Not Writable"]
                if ($notWritable) {
                    $blocked++
                    $why = @(1, 2, 4, 8 | Where-Object { [long]$notWritable -band $_ } | ForEach-Object { $reasons[$_] })
                    if (-not $why) { $why = @('a value Microsoft does not document') }
                    $findings += New-ADTFinding -Severity Critical -Area Replication -Target $name `
                        -Title "Windows has switched replication off on $name" `
                        -Evidence @("Target:   $($dc.HostName)", "Registry: HKLM\$key\Dsa Not Writable = $notWritable ($($why -join ', '))") `
                        -RootCause "Windows set 'Dsa Not Writable' on $name by itself: $($why -join ', '). While it is set, $name neither sends nor receives changes, and Windows pauses Netlogon on it." `
                        -Impact "$name does not replicate. What it holds drifts away from the other DCs for as long as this lasts." `
                        -Remediation @{
                            Text      = "Find the cause before anything is switched back on: events 2103 (USN rollback), 1393 (disk full) and 2881 (corrupt up-to-dateness vector) in the Directory Service log of $name. Disk space: free it. USN rollback: follow Microsoft's recovery, which ends in demoting the DC or restoring a backup. Corrupt vector: demote the DC and promote it again. Do not clear the registry value by hand."
                            Reference = $reference
                        }
                }
                $value   = $state.Registry["$key\Strict Replication Consistency"]
                $strict += [pscustomobject]@{ Name = $name; Value = $value }
                $parts  += "Dsa Not Writable $(if ($notWritable) { $notWritable } else { 'not set' })"
            }

            # The copy on the DC itself: with outbound replication off, the other DCs never learn of the change
            $own = Get-ADTDirectoryObject @common -Server @([string]$dc.HostName) -Partition DsServiceName -Scope Base -Properties options, objectCategory
            if (-not $own.Success -or @($own.Objects).Count -eq 0) {
                $findings += New-ADTFinding -Severity Low -Area Replication -Target $name `
                    -Title "Replication options of $name could not be read" `
                    -Evidence @("Target:  $($dc.HostName) (LDAP on TCP 389, its own NTDS Settings object)", "Error:   $(if ($own.Error) { $own.Error } else { 'the object was not returned' })") `
                    -RootCause "$name did not return its NTDS Settings object over LDAP." `
                    -Impact "Whether inbound or outbound replication is disabled on $name is unknown." `
                    -Remediation "Check that $name answers on TCP 389 from this host, or run 'repadmin /options $($dc.HostName)'."
            } else {
                $options = if ($null -eq $own.Objects[0].options) { 0L } else { [long]$own.Objects[0].options }
                $shown   = "options = $options (0x$('{0:X}' -f $options))"
                # A read-only DC never replicates outbound and carries that bit by design
                $isRodc  = ("$($own.Objects[0].objectCategory)" -like 'CN=NTDS-DSA-RO,*')
                foreach ($direction in @(
                    @{ Bit = 0x2; Word = 'Inbound';  Flag = 'DISABLE_INBOUND_REPL';  Effect = "$name receives no changes from any other DC." }
                    @{ Bit = 0x4; Word = 'Outbound'; Flag = 'DISABLE_OUTBOUND_REPL'; Effect = "Changes made on $name reach no other DC." }
                )) {
                    if (-not ($options -band $direction.Bit) -or ($isRodc -and $direction.Bit -eq 0x4)) { continue }
                    $blocked++
                    $findings += New-ADTFinding -Severity High -Area Replication -Target $name `
                        -Title "$($direction.Word) replication is disabled on $name" `
                        -Evidence @("Target:  $($dc.HostName)", "Object:  $($own.Objects[0].DistinguishedName)", "Value:   $shown, which contains $($direction.Flag)") `
                        -RootCause "The NTDS Settings object of $name carries $($direction.Flag). Windows sets it together with 'Dsa Not Writable' when it switches replication off by itself. Otherwise an administrator set it with repadmin /options, for example during maintenance, and it was never removed." `
                        -Impact $direction.Effect `
                        -Remediation @{
                            Text      = "If this is not intended: first make sure Windows did not set it (finding about 'Dsa Not Writable', events 2103, 1393 and 2881 on $name). Then remove it with 'repadmin /options $($dc.HostName) -$($direction.Flag)'."
                            Reference = $reference
                        }
                }
                $parts += "$shown$(if ($isRodc) { ', read-only DC' })"
            }
            if ($parts) { $summary += "$($name): $($parts -join '; ')" }
        }

        # Strict replication consistency: one finding for the forest
        $weak = @($strict | Where-Object { $_.Value -ne 1 })
        if ($weak) {
            $disabled = @($weak | Where-Object { $null -ne $_.Value })
            $findings += New-ADTFinding -Severity $(if ($disabled) { 'Medium' } else { 'Low' }) -Area Replication -Target 'Forest' `
                -Title 'Strict replication consistency is not enabled on every domain controller' `
                -Evidence (@('Registry: HKLM\' + $key + '\Strict Replication Consistency') + @($strict | ForEach-Object {
                    "$($_.Name): $(if ($null -eq $_.Value) { 'not set' } elseif ($_.Value -eq 1) { '1 (enabled)' } else { "$($_.Value) (disabled)" })" })) `
                -RootCause "With the value 1 a DC refuses a change to an object it has already deleted and forgotten, and stops replicating that partition from that source (event 1988). With 0 it fetches the whole object and creates it again (event 1388), which spreads a deleted object through the forest. Microsoft recommends 1 on all DCs and does not document what a missing value means, so a DC without the value is listed here as well." `
                -Impact 'A DC that was offline for longer than the tombstone lifetime can bring deleted objects back on the DCs listed as disabled or not set.' `
                -Remediation @{
                    Text      = "Enable it with the action 'enable-strict-replication', or with 'repadmin /regkey <DC> +strict' ('*' instead of the name for all DCs). If events 1388 or 1988 exist, remove the lingering objects first."
                    ActionId  = 'enable-strict-replication'
                    Reference = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-1388-1988'
                }
        }

        if ($blocked -eq 0 -and $summary.Count -gt 0) {
            $findings += New-ADTFinding -Severity OK -Area Replication -Target 'Domain' `
                -Title "Replication is switched on on all $($summary.Count) checked DC(s)" -Evidence $summary
        }
        return $findings
    }
}
