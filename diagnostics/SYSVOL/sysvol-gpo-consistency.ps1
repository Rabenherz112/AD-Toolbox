#Requires -Version 5.1
<#
    Diagnostic: Group Policy Consistency

    Compares every Group Policy object as the directory of each DC has it (versionNumber) with its folder in SYSVOL of
    that DC (Version in GPT.INI), and the DCs of a domain with each other. GPOs changed in the last 60 minutes are left
    out, because the two parts replicate separately and differ for a while after a change.
    Directory over LDAP, SYSVOL over SMB (lib/DcRead.ps1): no RSAT or GPMC needed
#>
@{
    Kind              = 'Diagnostic'
    Id                = 'sysvol-gpo-consistency'
    Name              = 'Group Policy Consistency'
    Area              = 'SYSVOL'
    Synopsis          = 'Group Policy objects: directory against SYSVOL on every DC, and the DCs of a domain against each other'
    Writes            = $false
    IncludeInFullTest = $true
    Requires          = @()

    Run = {
        param($Context)

        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area SYSVOL -Target 'Domain' -Title 'No DCs discovered to compare Group Policy objects on')
        }

        $graceMinutes = 60
        $maxLines     = 30
        $statusDoc    = 'https://learn.microsoft.com/previous-versions/windows/it-pro/windows-server-2012-r2-and-2012/jj134176(v=ws.11)'
        # Upper 16 bits: user settings. Lower 16 bits: computer settings
        $show    = { param($version) if ($null -eq $version) { 'no version' } else { "$version (user $([long]$version -shr 16), computer $([long]$version -band 0xFFFF))" } }
        $shorten = { param([object[]]$lines) if ($lines.Count -le $maxLines) { $lines } else { @($lines | Select-Object -First $maxLines) + "... and $($lines.Count - $maxLines) more" } }
        # The directory returns whenChanged without a time zone, so both readings count
        $isRecent = {
            param($changed)
            if (-not $changed) { return $false }
            $time = [datetime]$changed
            ([math]::Min([math]::Abs(([datetime]::UtcNow - $time).TotalMinutes), [math]::Abs(([datetime]::Now - $time).TotalMinutes)) -lt $graceMinutes)
        }

        $findings = @()
        foreach ($group in @($Context.DomainControllers | Group-Object { if ($_.Domain) { [string]$_.Domain } else { [string]$Context.Domain } })) {
            $domain = [string]$group.Name
            $rows   = @()
            foreach ($dc in $group.Group) {
                $name   = [string]$dc.Name
                $common = @{}
                if ($Context.Credential) { $common['Credential'] = $Context.Credential }
                $row = [pscustomobject]@{ Name = $name; Directory = $null; Sysvol = $null }

                $read = Get-ADTDirectoryObject @common -Server @([string]$dc.HostName) -Partition Domain -RelativeBase 'CN=Policies,CN=System' `
                            -Filter '(objectClass=groupPolicyContainer)' -Scope OneLevel -Properties name, displayName, versionNumber, whenChanged
                if ($read.Success) {
                    $row.Directory = @{}
                    foreach ($object in $read.Objects) { $row.Directory[([string]$object.name).ToUpperInvariant()] = $object }
                } else {
                    $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name `
                        -Title "Group Policy objects could not be read from the directory of $name" `
                        -Evidence @("Target:  $($dc.HostName) (LDAP on TCP 389, CN=Policies,CN=System of $domain)", "Error:   $($read.Error)") `
                        -RootCause "$name did not return its Group Policy objects over LDAP." `
                        -Impact "The Group Policy objects on $name are not compared." `
                        -Remediation "Check that $name answers on TCP 389 from this host."
                }

                $share = Get-ADTSysvolGpo @common -ComputerName $dc.HostName -Domain $domain
                if ($share.Success) {
                    $row.Sysvol = @{}
                    foreach ($folder in $share.Folders) { $row.Sysvol[[string]$folder.Guid] = $folder.Version }
                } else {
                    $fail = Get-ADTDcReadFailure -Result $share -ComputerName $dc.HostName -Channel Smb
                    $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $name `
                        -Title "SYSVOL of $name could not be read" `
                        -Evidence (@("Path:    \\$($dc.HostName)\SYSVOL\$domain\Policies") + $fail.Evidence) `
                        -RootCause $fail.RootCause `
                        -Impact "The policy folders on $name are not compared." `
                        -Remediation $fail.Remediation
                }
                $rows += $row
            }

            $withDirectory = @($rows | Where-Object { $null -ne $_.Directory })
            $withSysvol    = @($rows | Where-Object { $null -ne $_.Sysvol })
            if (-not $withDirectory) { continue }

            $guids   = @($withDirectory | ForEach-Object { $_.Directory.Keys } | Select-Object -Unique | Sort-Object)
            $label   = @{}
            $recent  = @()
            foreach ($guid in $guids) {
                $copies = @($withDirectory | Where-Object { $_.Directory.ContainsKey($guid) } | ForEach-Object { $_.Directory[$guid] })
                $title  = @($copies | ForEach-Object { [string]$_.displayName } | Where-Object { $_ })[0]
                $label[$guid] = if ($title) { "$title $guid" } else { $guid }
                if (@($copies | Where-Object { & $isRecent $_.whenChanged }).Count) { $recent += $guid }
            }
            $settled = @($guids | Where-Object { $recent -notcontains $_ })

            $noFolder = @(); $mismatch = @(); $apart = @()
            foreach ($guid in $settled) {
                $lacking = @($rows | Where-Object { $null -ne $_.Directory -and $null -ne $_.Sysvol -and $_.Directory.ContainsKey($guid) -and -not $_.Sysvol.ContainsKey($guid) } | ForEach-Object { $_.Name })
                if ($lacking) { $noFolder += "$($label[$guid]): no folder on $($lacking -join ', ')" }

                foreach ($row in @($rows | Where-Object { $null -ne $_.Directory -and $null -ne $_.Sysvol -and $_.Directory.ContainsKey($guid) -and $_.Sysvol.ContainsKey($guid) })) {
                    $inDirectory = $row.Directory[$guid].versionNumber
                    $inSysvol    = $row.Sysvol[$guid]
                    if ("$inDirectory" -ne "$inSysvol") { $mismatch += "$($label[$guid]) on $($row.Name): directory $(& $show $inDirectory), SYSVOL $(& $show $inSysvol)" }
                }

                $directoryView = @($withDirectory | ForEach-Object { "$($_.Name)=$(if ($_.Directory.ContainsKey($guid)) { $_.Directory[$guid].versionNumber } else { 'missing' })" })
                $sysvolView    = @($withSysvol | Where-Object { $_.Sysvol.ContainsKey($guid) } | ForEach-Object { "$($_.Name)=$(if ($null -eq $_.Sysvol[$guid]) { 'no version' } else { $_.Sysvol[$guid] })" })
                $differs = { param($view) @($view | ForEach-Object { ($_ -split '=', 2)[1] } | Select-Object -Unique).Count -gt 1 }
                if ((& $differs $directoryView) -or (& $differs $sysvolView)) {
                    $apart += "$($label[$guid]): directory $($directoryView -join ', '); SYSVOL $(if ($sysvolView) { $sysvolView -join ', ' } else { 'not read' })"
                }
            }

            # Folders nobody's directory knows. A DC whose directory could not be read is compared with the others
            $stray = @(foreach ($guid in @($withSysvol | ForEach-Object { $_.Sysvol.Keys } | Select-Object -Unique | Sort-Object)) {
                if ($guids -contains $guid) { continue }
                "$($guid): on $(@($withSysvol | Where-Object { $_.Sysvol.ContainsKey($guid) } | ForEach-Object { $_.Name }) -join ', ')"
            })

            $scope = "Checked: $($withDirectory.Count) directory copy(ies) and $($withSysvol.Count) SYSVOL copy(ies) of $domain, $($guids.Count) Group Policy object(s), $($recent.Count) left out as changed in the last $graceMinutes minutes"
            if ($noFolder) {
                $findings += New-ADTFinding -Severity Medium -Area SYSVOL -Target $domain `
                    -Title "Group Policy objects of $domain have no folder in SYSVOL" `
                    -Evidence (@($scope) + (& $shorten $noFolder)) `
                    -RootCause 'The directory of these DCs lists the Group Policy object, and their SYSVOL has no folder for it. SYSVOL replication has not delivered the folder, or it was deleted by hand.' `
                    -Impact 'A client that reads the policy from one of these DCs cannot apply it and logs a Group Policy error.' `
                    -Remediation "Check SYSVOL replication to the DCs named above (check 'sysvol-dfsr-state'). If the folder is missing on every DC, restore the Group Policy object from a backup or delete it."
            }
            if ($mismatch) {
                $findings += New-ADTFinding -Severity Medium -Area SYSVOL -Target $domain `
                    -Title "Group Policy versions of $domain differ between the directory and SYSVOL" `
                    -Evidence (@($scope) + (& $shorten $mismatch)) `
                    -RootCause "A Group Policy object has one version number in the directory and one in GPT.INI in SYSVOL, and every change raises both. The directory part travels with AD replication and the SYSVOL part with DFS Replication, so the two differ for a while after a change. These were last changed more than $graceMinutes minutes ago and still differ on the same DC." `
                    -Impact 'What a client applies from such a DC is not the state the directory describes. Microsoft: a difference can be a replication delay, and can also point at a problem with Group Policy.' `
                    -Remediation @{ Text = "Check AD replication and SYSVOL replication to the DCs named above. The Status tab of the domain in the Group Policy Management Console ('Detect Now') shows the same comparison."; Reference = $statusDoc }
            }
            if ($apart) {
                $findings += New-ADTFinding -Severity Medium -Area SYSVOL -Target $domain `
                    -Title "Group Policy objects of $domain differ between domain controllers" `
                    -Evidence (@($scope) + (& $shorten $apart)) `
                    -RootCause "The DCs of $domain hold different versions of the same Group Policy object, in the directory, in SYSVOL or in both, and the object was last changed more than $graceMinutes minutes ago. Replication between these DCs is late or stopped for the part that differs." `
                    -Impact 'Which settings a computer gets depends on the DC it happens to ask.' `
                    -Remediation @{ Text = "Where the directory versions differ, check AD replication (check 'repl-partner-status'). Where the SYSVOL versions differ, check SYSVOL replication (check 'sysvol-dfsr-state')."; Reference = $statusDoc }
            }
            if ($stray) {
                $findings += New-ADTFinding -Severity Low -Area SYSVOL -Target $domain `
                    -Title "SYSVOL of $domain holds policy folders without a Group Policy object" `
                    -Evidence (@($scope) + (& $shorten $stray)) `
                    -RootCause 'These folders under Policies belong to no Group Policy object that the directory returned. Usually the object was deleted and its folder stayed. Two other cases look the same: a Group Policy object created moments ago, and one that the account AD-Toolbox runs as may not read.' `
                    -Impact 'No client reads them. They use space and are replicated to every DC.' `
                    -Remediation "Look for each GUID under CN=Policies,CN=System as a domain administrator of that domain (ADSI Edit, or the Group Policy Management Console). Only when no object exists: back the folder up, then delete it from SYSVOL on one DC."
            }
            if (-not $noFolder -and -not $mismatch -and -not $apart -and $withSysvol) {
                $findings += New-ADTFinding -Severity OK -Area SYSVOL -Target $domain `
                    -Title "The Group Policy objects of $domain match in the directory and in SYSVOL" `
                    -Evidence (@($scope) + @($rows | ForEach-Object {
                        "$($_.Name): $(if ($null -ne $_.Directory) { "$($_.Directory.Count) in the directory" } else { 'directory not read' }), $(if ($null -ne $_.Sysvol) { "$($_.Sysvol.Count) folder(s) in SYSVOL" } else { 'SYSVOL not read' })" }))
            }
        }
        return $findings
    }
}
