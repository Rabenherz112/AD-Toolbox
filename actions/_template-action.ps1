#Requires -Version 5.1
<#
    TEMPLATE - Action module

    Copy to actions/<id>.ps1, name the file after the Id, and replace the example change. Files whose
    name starts with '_' are skipped by discovery

    This is a working example which clears the DNS client cache on one or more DCs and intended to show the patterns the other actions follow

    How the engine treats an action (lib/Invoke.ps1, lib/Confirm.ps1)
      * Everything in diagnostics/_template-diagnostic.ps1 about loading, $Context, the helpers and New-ADTFinding applies here too
      * To change something on a DC without WinRM use lib/DcWrite.ps1. Each returns .Success .Kind .Error and never throws:
          Select-ADTTargetDc            the discovered DC(s) that $Target names
          Set-ADTDcRegistryValue        one DWORD value under HKLM, over DCOM
          Invoke-ADTDcMethod            a static WMI method, over DCOM: .Value is its return value
          Set-ADTDirectoryAttribute     one attribute of one object, over LDAP on that DC
          Get-ADTDcEventMark / Wait-ADTDcEvent   take a mark before the change, then wait for the event that confirms it
      * Before Run is called the engine asks for confirmation according to RiskLevel, and Run is only called once that passed. Run itself never asks
      * An action is started three ways, and $Target is filled differently in each: CLI, Actions menu, and After a report the menu offers a finding's Remediation.ActionId
      * -Server also narrows $Context.DomainControllers to that DC
      * Never Read-Host inside Run. It cannot tell the menu from an unattended -Force run, where a prompt hangs forever. Take input from $Target
      * -WhatIf lets an action through the confirmation gate, so checking $Context.WhatIf in Run is the ONLY thing that keeps a WhatIf run from changing anything
      * Report the outcome as findings: OK for a change that was made, a failure at the severity of the problem it was meant to fix (the existing actions use High), Info when there was nothing to do
#>
@{
    # --- Required -----------------------------------------------------------------------------------

    Kind              = 'Action'
    # Unique across all modules and the same as the file name. It is what -Run and a finding's Remediation.ActionId refer to
    Id                = 'template-action'
    # Display name in the Actions menu, the log and the confirmation prompt
    Name              = 'Template Action'
    # ...and Run, at the bottom

    # --- Optional -----------------------------------------------------------------------------------

    # Menu group. Actions sit directly in actions/, so there is no folder to default from - always set it
    Area              = 'Template'
    # One line shown under the Name in the Actions menu
    Synopsis          = 'Clear the DNS client cache on a DC (template: shows every key and the usual patterns)'
    # The confirmation gate (lib/Confirm.ps1). Default for an action: 'Disruptive'
    #                  menu                         CLI
    #   ReadOnly       no confirmation              no confirmation
    #   LowImpact      y/N                          -Force or -NoConfirm
    #   Disruptive     warning, then y/N            -Force
    #   HighRisk       type the action Id           -Force and -IUnderstand
    # Pick it by the worst realistic outcome on a production DC, not the usual one
    RiskLevel         = 'LowImpact'
    # Documents that the change needs administrative rights. The engine records it but does not enforce it yet;
    # add 'Elevated' to Requires to refuse to run un-elevated on this host
    RequiresElevation = $true
    # Tool keys that must be available on this host - same list as in diagnostics/_template-diagnostic.ps1
    Requires          = @()

    Run = {
        param($Context, $Target)

        # $Target can be $null, '' or an array - reduce it to one string
        $Target = [string]($Target | Select-Object -First 1)

        # Resolve the target before doing anything. It is free text, so match it against what discovery found
        if ($Target) {
            $dcs = @($Context.DomainControllers | Where-Object { $_.Name -eq $Target -or $_.HostName -eq $Target })
            if ($dcs.Count -eq 0) {
                return (New-ADTFinding -Severity Info -Area Template -Target $Target `
                    -Title "'$Target' is not a known domain controller" `
                    -Evidence @("Known DCs: $(@($Context.DomainControllers | ForEach-Object { $_.Name }) -join ', ')") `
                    -Remediation 'Run the action again with one of the DC names above.')
            }
        } else {
            # No target: pick a sensible default and make the findings say which DCs it hit.
            # Here that is every DC in scope; actions that should touch one DC default to the PDC emulator
            $dcs = @($Context.DomainControllers)
        }
        if ($dcs.Count -eq 0) {
            return (New-ADTFinding -Severity Error -Area Template -Target 'Domain' -Title 'No DC available to target' `
                -RootCause 'No DC was discovered and none was given via -Server or the target prompt.')
        }

        # -WhatIf: say exactly what would change, then stop
        if ($Context.WhatIf) {
            return (New-ADTFinding -Severity Info -Area Template -Target $(if ($dcs.Count -eq 1) { $dcs[0].Name } else { 'Domain' }) `
                -Title "WhatIf: would clear the DNS client cache on $($dcs.Count) DC(s)" `
                -Evidence @($dcs | ForEach-Object { $_.HostName }) `
                -RootCause 'No change made (WhatIf).')
        }

        # Runs ON each DC - the same rules as a diagnostic probe: self-contained, errors caught and returned
        $changeOnDC = {
            $result = [pscustomobject]@{ EntriesBefore = $null; EntriesAfter = $null; Error = $null }
            try {
                $result.EntriesBefore = @(Get-DnsClientCache -ErrorAction Stop).Count
                Clear-DnsClientCache -ErrorAction Stop
                $result.EntriesAfter  = @(Get-DnsClientCache -ErrorAction Stop).Count
            } catch {
                $result.Error = $_.Exception.Message
            }
            $result
        }

        $remoteRows = Invoke-ADTRemote -ComputerName @($dcs | ForEach-Object { $_.HostName }) -ScriptBlock $changeOnDC
        $rowByHost  = @{}
        foreach ($remoteRow in $remoteRows) { $rowByHost[[string]$remoteRow.ComputerName] = $remoteRow }

        $findings = @()
        foreach ($dc in $dcs) {
            $row = $rowByHost[$dc.HostName]

            # Remoting failed: the change did NOT happen
            if (-not $row -or -not $row.Success) {
                $fail = Get-ADTRemoteFailure -Row $row -ComputerName $dc.HostName
                $findings += New-ADTFinding -Severity High -Area Template -Target $dc.Name `
                    -Title "Could not clear the DNS client cache on $($dc.Name)" `
                    -Evidence $fail.Evidence `
                    -RootCause $fail.RootCause `
                    -Impact "$($dc.Name) keeps answering from its old cache until the entries expire." `
                    -Remediation $fail.Remediation
                continue
            }

            # Connected, but the change failed on the DC itself
            if ($row.Result.Error) {
                $probeFail = Get-ADTProbeFailure -Message ([string]$row.Result.Error) -ComputerName $dc.HostName -Command 'Clear-DnsClientCache'
                $findings += New-ADTFinding -Severity High -Area Template -Target $dc.Name `
                    -Title "Could not clear the DNS client cache on $($dc.Name)" `
                    -Evidence $probeFail.Evidence `
                    -RootCause $probeFail.RootCause `
                    -Impact "$($dc.Name) keeps answering from its old cache until the entries expire." `
                    -Remediation $probeFail.Remediation
                continue
            }

            # Done: say what changed, and how to confirm that the problem which led here is gone
            $findings += New-ADTFinding -Severity OK -Area Template -Target $dc.Name `
                -Title "DNS client cache cleared on $($dc.Name)" `
                -Evidence @("Entries before: $($row.Result.EntriesBefore)", "Entries after:  $($row.Result.EntriesAfter)") `
                -RootCause "$($dc.Name) dropped its cached DNS answers and resolves every name afresh." `
                -Impact 'Re-run the diagnostic that pointed here to confirm the problem is gone.'
        }
        return $findings
    }
}
