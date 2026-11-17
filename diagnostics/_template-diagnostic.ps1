#Requires -Version 5.1
<#
    TEMPLATE - Diagnostic module

    Copy to diagnostics/<Area>/<id>.ps1, name the file after the Id, and replace the example check.
    Files whose name starts with '_' are skipped by discovery - that is the only thing keeping this one
    out of every run, so drop the underscore in your copy.

    The example is a working check: it reads each DC's last boot time over PowerShell remoting and
    flags DCs that have not restarted in a long time. It is here to show the patterns the other
    diagnostics follow, not because the check itself matters.

    How the engine treats a diagnostic (lib/Discovery.ps1, lib/Invoke.ps1)
      * Discovery runs this file and keeps its LAST expression, which must be the hashtable below.
        Anything else at the top level runs at discovery time, on every start - keep logic inside Run
      * Run gets $Context and returns 0..n findings made with New-ADTFinding. Anything that is not a
        finding is dropped without a warning, so a forgotten 'return $findings' looks like "no output"
      * Run executes inside try/catch with $ErrorActionPreference = 'Continue', so native tools writing
        to stderr do not throw. An exception that escapes becomes one Error finding with the stack trace
        and never stops the other modules. Use -ErrorAction Stop inside your own try/catch wherever a
        failure should become a proper finding instead

    $Context (lib/Context.ps1)
      Forest, Domain, ForestRootDomain, Domains  DNS names; Domains lists every domain in the forest
      DomainDN                                   distinguished name of Domain ($null under .NET discovery)
      DomainControllers                          one object per DC (below). -Server narrows it to that DC, -Forest spans every domain
      Fsmo                                       PDCEmulator, RIDMaster, InfrastructureMaster, SchemaMaster, DomainNamingMaster
      Sites                                      site names of the discovered DCs
      TargetServer, TargetDomain                 the -Server / -Domain values, or $null
      Credential, TestCredential                 the -Credential / -TestCredential values, or $null. Invoke-ADTRemote does not use Credential
      ScanForest, WhatIf                         -Forest / -WhatIf were passed
      IsOnDC, HasADModule                        this host is a DC / has the ActiveDirectory module
      Tools                                      capability flags - the keys listed under Requires below
      Config                                     settings object read from the config file
      DiscoveryMethod, DiscoveryError            'ActiveDirectory' | 'DotNet' | 'None', and the discovery error if there was one
      StartTime                                  when the run started

    A DC in $Context.DomainControllers
      Name, HostName, Site, IPv4, OperatingSystem, Domain, IsGlobalCatalog, IsRODC, ObjectGuid
      Talk to a DC by HostName; use Name as a finding's Target. IsGlobalCatalog, IsRODC and ObjectGuid
      are $null under .NET discovery, so test "if ($dc.IsRODC)", never for $false. There is also an
      IsReachable property, but nothing fills it in - do not rely on it.
      Anything that has to see EVERY DC of a domain (e.g. "is this address a DC?") should use
      Get-ADTDomainControllerSet, which ignores -Server narrowing and says whether the list is complete

    Helpers (lib/*.ps1)
      New-ADTFinding                build a finding - every parameter is explained at the example below
      Invoke-ADTRemote              run a scriptblock ON each DC; one row per DC: ComputerName, Success, Result, Error
      Get-ADTRemoteFailure          explain a failed Invoke-ADTRemote row: .Evidence .RootCause .Remediation, ready to pass on
      Get-ADTProbeFailure           explain an error the probe returned from the DC after connecting (missing module, stopped service)
      Get-ADTKnowledge              interpret an error code (-Code) or tool message (-Message, plus -Remoting for WinRM errors): .RootCause .Fix .Action
      Get-ADTDomainControllerSet    every DC of one domain: .DomainControllers .IsComplete .Source
      Get-ADTReplicationNeighbor    inbound replication links of one DC over LDAP/RPC (no RSAT, no WinRM): .Success .Kind .Neighbors
      Get-ADTReplicationReadFailure explain a failed Get-ADTReplicationNeighbor result: .Evidence .RootCause .Remediation
      Get-ADTTombstoneLifetime      tombstone lifetime of the forest: .Days .IsDefault .Error
      Get-ADTReplicationCursor      how current one DC is with every other DC (up-to-dateness vector): .Success .Kind .Cursors
      Get-ADTDirectoryObject        LDAP search in a partition on the first DC that answers (no RSAT): .Success .Server .Objects .Error
      Get-ADTSiteTopology           sites, NTDS Settings, connections, site links and subnets from CN=Sites: .Dsas .Connections ...
      Get-ADTDcState                registry values and WMI rows of one DC over DCOM (no WinRM): .Success .Kind .Registry .Query
      Get-ADTDcEvent                events of one log of one DC by ID: .Success .Kind .Events (Id, Count, Newest, Oldest, Message)
      Get-ADTSysvolGpo              policy folders and GPT.INI versions in SYSVOL of one DC: .Success .Kind .Folders
      Get-ADTDcReadFailure          explain a failed Get-ADTDcState, Get-ADTDcEvent or Get-ADTSysvolGpo result: .Evidence .RootCause .Remediation
      Get-ADTEventKnowledge         what a replication event means (-LogName, -Id): .Severity .Title .RootCause .Fix .Url .Action
      Get-ADTThreshold              a number from Thresholds in config\config.json, or the default
      Invoke-ADTParallel            run a scriptblock over many items in a runspace pool
      Write-ADTLog                  -Level Debug|Info|Warn|Error|Success - to the log file, and to the console unless -Quiet

    Conventions
      * A DC that could not be checked gets its own finding (usually Low) - never skipped silently,
        never reported as healthy
      * Evidence is one fact per line (string[]) or one row per item (objects), never one long string
      * When everything is fine, emit an OK finding whose evidence shows what was checked
      * Keep titles stable. Drift (-CompareTo) matches findings on Source|Target|Title, so a value that
        changes every run (an uptime, a timestamp) in the title reports the finding as new every time
#>
@{
    # --- Required -----------------------------------------------------------------------------------

    # 'Diagnostic' | 'Action'. A diagnostic only reads; a change belongs in an action (actions/_template-action.ps1)
    Kind              = 'Diagnostic'
    # Unique across all modules, lower-case-with-dashes, and the same as the file name. It is what -Run <id>
    # and ExcludeModules in the config match, and every finding's Source. A duplicate Id is skipped with a warning
    Id                = 'template-diagnostic'
    # Display name in the menu and the log
    Name              = 'Template Diagnostic'
    # ...and Run, at the bottom

    # --- Optional -----------------------------------------------------------------------------------

    # Menu group and the -Area filter. Defaults to the folder name (diagnostics/<Area>/) - keep the two the same
    Area              = 'Template'
    # One line shown under the Name in the area menu
    Synopsis          = 'Flag DCs that have not restarted in a long time (template: shows every key and the usual patterns)'
    # $true if the check creates or changes anything (e.g. a transient test object). The menu then asks before
    # running it, and -FullTest -ReadOnly leaves it out. Default $false
    Writes            = $false
    # Part of -FullTest and the menu's full health check. Default $true
    IncludeInFullTest = $true
    # Tool keys that must be available ON THIS HOST, or the module is skipped with an Info finding naming what is
    # missing (lib/Prereqs.ps1). An unknown key counts as missing, so a typo skips the module on every run
    #   native tools   repadmin  dcdiag  nltest  netdom  w32tm  dfsrdiag  dnscmd  setspn  ntdsutil
    #   RSAT modules   ActiveDirectory  DnsServer  GroupPolicy   (imported for you before Run)
    #   host state     Elevated  IsOnDC  DomainJoined
    # Default: nothing required
    Requires          = @()
    # 'ReadOnly' | 'LowImpact' | 'Disruptive' | 'HighRisk'. Only actions are gated on it; a diagnostic just shows
    # it in -List and should keep the default, 'ReadOnly'
    RiskLevel         = 'ReadOnly'

    Run = {
        param($Context)

        # No DCs: say so instead of returning nothing, so the report shows why the check did not run
        if (-not $Context.DomainControllers) {
            return (New-ADTFinding -Severity Info -Area Template -Target 'Domain' -Title 'No DCs discovered to check uptime')
        }

        $maxDays = 60

        # Runs ON each DC. The scriptblock is sent over the wire: it sees neither variables from this file (pass
        # them with Invoke-ADTRemote -ArgumentList and a param() block) nor any ADT* function.
        # Catch errors here and return them, so "could not connect" and "the command failed on the DC" stay apart
        $probeOnDC = {
            $report = [pscustomobject]@{ LastBoot = $null; UptimeDays = $null; Error = $null }
            try {
                $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                $report.LastBoot   = $os.LastBootUpTime
                # Computed on the DC, so clock skew between this host and the DC cannot distort it
                $report.UptimeDays = [int]((Get-Date) - $os.LastBootUpTime).TotalDays
            } catch {
                $report.Error = $_.Exception.Message
            }
            $report
        }

        $remoteRows = Invoke-ADTRemote -ComputerName @($Context.DomainControllers | ForEach-Object { $_.HostName }) -ScriptBlock $probeOnDC
        $rowByHost  = @{}
        foreach ($remoteRow in $remoteRows) { $rowByHost[[string]$remoteRow.ComputerName] = $remoteRow }

        $findings = @()
        $uptimes  = @()   # one evidence row per DC that was actually checked
        foreach ($dc in $Context.DomainControllers) {
            $row = $rowByHost[$dc.HostName]

            # Remoting failed: this DC is unverified, not healthy. Get-ADTRemoteFailure tells refused credentials, a
            # stopped WinRM and an unresolvable name apart
            if (-not $row -or -not $row.Success) {
                $fail = Get-ADTRemoteFailure -Row $row -ComputerName $dc.HostName
                $findings += New-ADTFinding -Severity Low -Area Template -Target $dc.Name `
                    -Title "Uptime of $($dc.Name) could not be checked" `
                    -Evidence $fail.Evidence `
                    -RootCause $fail.RootCause `
                    -Impact "Whether $($dc.Name) is overdue for a restart is unknown - treat it as unverified, not healthy." `
                    -Remediation $fail.Remediation
                continue
            }

            # Connected, but the command failed on the DC itself
            if ($row.Result.Error) {
                $probeFail = Get-ADTProbeFailure -Message ([string]$row.Result.Error) -ComputerName $dc.HostName -Command 'Get-CimInstance -ClassName Win32_OperatingSystem'
                $findings += New-ADTFinding -Severity Low -Area Template -Target $dc.Name `
                    -Title "Uptime of $($dc.Name) could not be read" `
                    -Evidence $probeFail.Evidence `
                    -RootCause $probeFail.RootCause `
                    -Impact "Whether $($dc.Name) is overdue for a restart is unknown - treat it as unverified, not healthy." `
                    -Remediation $probeFail.Remediation
                continue
            }

            $uptimes += [pscustomobject]@{ DC = $dc.Name; LastBoot = $row.Result.LastBoot; UptimeDays = $row.Result.UptimeDays }
            if ($row.Result.UptimeDays -le $maxDays) { continue }

            # A real finding, splatted so every parameter can carry a comment
            $finding = @{
                # Critical | High | Medium | Low | Info | OK | Error
                #   Low and up   listed under Findings in the console; exit code 1 (Low/Medium) or 2 (High/Critical)
                #   Info         HTML/JSON only: worth knowing, nothing to fix
                #   OK           checked and healthy - shows coverage in the per-target scorecard
                #   Error        the toolkit failed rather than AD (the engine emits it when Run throws); exit code 3
                Severity    = 'Low'
                # Short and stable - the uptime itself changes every run, so it goes in Evidence, not here
                Title       = "$($dc.Name) has not restarted in over $maxDays days"
                # Usually the module's Area
                Area        = 'Template'
                # What the finding is about: a DC's Name, a zone, a site, or 'Domain' (the default). The scorecard groups by it
                Target      = $dc.Name
                # Proof: a string, a string[] (one fact per line), or objects (rendered as a table, one row each)
                Evidence    = @(
                    "Last boot: $($row.Result.LastBoot)"
                    "Uptime:    $($row.Result.UptimeDays) days (limit $maxDays)"
                )
                # Why, in plain English - name the DC or zone rather than writing "the DC"
                RootCause   = "$($dc.Name) has been running for $($row.Result.UptimeDays) days. Cumulative updates only take effect after a restart, so a DC up this long is usually running without security fixes that are already installed."
                # What goes wrong because of it
                Impact      = "Updates installed on $($dc.Name) since its last boot are not active yet."
                # A plain string, or a hashtable with any of:
                #   Text       what to do, in prose (the console prints it as "Fix:")
                #   ActionId   Id of an action that fixes it - the menu offers to run it after the report. It must exist, e.g. 'register-dc-dns'
                #   Reference  a documentation URL
                Remediation = @{
                    Text      = "Restart $($dc.Name) in a maintenance window, one DC at a time, once replication from it is clean."
                    ActionId  = $null
                    Reference = 'https://learn.microsoft.com/windows/deployment/update/'
                }
                # Also accepted: Id (defaults to a slug of Title) and Source (the engine sets it to this module's Id)
            }
            $findings += New-ADTFinding @finding
        }

        # Coverage: one OK finding that shows what was checked. DCs that could not be checked already have their own finding
        if ($uptimes.Count -gt 0 -and @($uptimes | Where-Object { $_.UptimeDays -gt $maxDays }).Count -eq 0) {
            $findings += New-ADTFinding -Severity OK -Area Template -Target 'Domain' `
                -Title "All $($uptimes.Count) checked DC(s) restarted within $maxDays days" `
                -Evidence $uptimes
        }
        return $findings
    }
}
