#Requires -Version 5.1
<#
    Runner.ps1 - Concurrency and remote-execution helpers (PowerShell 5.1 compatible).
#>

function Test-ADTLocalHost {
    <# Is this name the machine AD-Toolbox runs on? #>
    param([string]$ComputerName)

    $ip    = [System.Net.NetworkInformation.IPGlobalProperties]::GetIPGlobalProperties()
    $names = @([Environment]::MachineName, $ip.HostName)
    if ($ip.DomainName) { $names += "$($ip.HostName).$($ip.DomainName)" }
    return ($ComputerName.TrimEnd('.') -in $names)
}

function Invoke-ADTRemote {
    <#
        .SYNOPSIS
        Run a scriptblock ON each target over PowerShell remoting, one result row per target

        .DESCRIPTION
        Returns one row per requested computer, in the order requested:
            ComputerName - the target as it was passed in
            Success      - did the scriptblock run and return something
            Result       - whatever the scriptblock returned (deserialized)
            Error        - why it did not, when Success is false (localized text)
            ErrorCode    - the WinRM/Win32 code behind Error, or $null. The same in every language

        A target that refuses remoting is a ROW, not a silent omission: callers report it as an
        unchecked target rather than mistaking it for a clean result

        The machine AD-Toolbox runs on is queried directly: remoting to itself fails when WinRM is off,
        and "run AD-Toolbox on that host" has to work as the way around that
    #>
    [CmdletBinding()]
    param(
        # AllowEmpty*: callers often pass a projected HostName list that may be blank; we filter below
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowEmptyString()][string[]]$ComputerName,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [int]$OpenTimeoutMs = 15000,
        [int]$OperationTimeoutMs = 90000
    )

    $targets = @($ComputerName | Where-Object { $_ })
    if ($targets.Count -eq 0) { return @() }

    $opt = New-PSSessionOption -OpenTimeout $OpenTimeoutMs -OperationTimeout $OperationTimeoutMs
    $raw = @()
    $errs = @()
    $remote  = @($targets | Where-Object { -not (Test-ADTLocalHost $_) })
    $byLocal = @{}
    $ErrorActionPreference = 'Continue'   # what a remote session starts with
    foreach ($t in @($targets | Where-Object { $_ -notin $remote })) {
        try {
            $result = @(& $ScriptBlock @ArgumentList) | Select-Object -Last 1
            $byLocal[$t] = [pscustomobject]@{ ComputerName = $t; Success = ($null -ne $result); Result = $result; Error = $(if ($null -eq $result) { 'No result was returned and no error was reported.' }); ErrorCode = $null }
        } catch {
            $byLocal[$t] = [pscustomobject]@{ ComputerName = $t; Success = $false; Result = $null; Error = $_.Exception.Message; ErrorCode = $null }
        }
    }
    if ($remote.Count -gt 0) { try {
        $raw = @(Invoke-Command -ComputerName $remote -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList `
                    -SessionOption $opt -ErrorAction SilentlyContinue -ErrorVariable errs)
    } catch {
        # Whole-call failure (bad parameters, no WinRM client at all) - every target is unreachable
        $errs = @($_)
    } }

    # Remoting connection errors carry the host in TargetObject; anything unattributed is shared
    $errByHost = @{}
    $general   = @()
    foreach ($e in @($errs)) {
        $h = $null
        if ($e.TargetObject -is [string]) { $h = $e.TargetObject }
        elseif ($e.OriginInfo -and $e.OriginInfo.PSComputerName) { $h = [string]$e.OriginInfo.PSComputerName }
        $code = if ($e.Exception.PSObject.Properties['ErrorCode'] -and $e.Exception.ErrorCode) { [int]$e.Exception.ErrorCode } else { $null }
        $info = [pscustomobject]@{ Message = $e.Exception.Message; Code = $code }
        if ($h) { $errByHost[$h] = $info } else { $general += $info }
    }

    $byHost = @{}
    foreach ($r in $raw) { if ($r.PSComputerName) { $byHost[[string]$r.PSComputerName] = $r } }

    $out = @()
    foreach ($t in $targets) {
        if ($byLocal.ContainsKey($t)) {
            $out += $byLocal[$t]
        } elseif ($byHost.ContainsKey($t)) {
            $out += [pscustomobject]@{ ComputerName = $t; Success = $true; Result = $byHost[$t]; Error = $null; ErrorCode = $null }
        } else {
            $code = $null
            $msg  = if ($errByHost.ContainsKey($t)) { $errByHost[$t].Message; $code = $errByHost[$t].Code }
                    elseif ($general.Count -gt 0)   { @($general.Message) -join '; '; if ($general.Count -eq 1) { $code = $general[0].Code } }
                    else                            { 'No result was returned and no error was reported.' }
            $out += [pscustomobject]@{ ComputerName = $t; Success = $false; Result = $null; Error = $msg; ErrorCode = $code }
        }
    }
    return $out
}

function Get-ADTRemoteFailure {
    <#
        .SYNOPSIS
        Interpret ONE failed Invoke-ADTRemote row into a cause and a fix

        .DESCRIPTION
        A probe that did not run is not evidence that the host is down. Refused credentials, a
        missing SPN, a stopped WinRM service and a name that never resolved all arrive here, and
        each sends you somewhere different. Callers supply their own Impact (only the module knows
        what went unchecked) and take RootCause/Fix from here, so no module has to guess

        Returns Category / Message / RootCause / Fix / Action / Evidence / Reference, plus
        Remediation (a hashtable ready for New-ADTFinding -Remediation)
    #>
    [CmdletBinding()]
    param(
        $Row,
        [string]$ComputerName
    )

    if (-not $ComputerName -and $Row) { $ComputerName = [string]$Row.ComputerName }
    if (-not $ComputerName) { $ComputerName = 'the target' }
    $msg = if ($Row -and $Row.Error) { ([string]$Row.Error -replace '\s+', ' ').Trim() } else { '' }

    $build = {
        param($Category, $Failure, $RootCause, $Fix, $Action, $Url)
        $evidence = @("Target:  $ComputerName (PowerShell remoting)", "Failure: $Failure")
        if ($msg) { $evidence += "Error:   $msg" }
        [pscustomobject]@{
            Category    = $Category
            Message     = $(if ($msg) { $msg } else { $null })
            RootCause   = $RootCause
            Fix         = $Fix
            Action      = $Action
            Evidence    = $evidence
            Reference   = $Url
            Remediation = @{ Text = $Fix; ActionId = $Action; Reference = $Url }
        }
    }

    # Invoke-ADTRemote always emits a row per target, so a missing row is an engine bug, not a host fault
    if (-not $msg) {
        return (& $build 'NoResult' 'no result and no error was returned' `
            "The probe produced no result for $ComputerName and reported no error, so the check did not run there. This is a toolkit fault rather than a fault on the DC." `
            "Re-run this check against $ComputerName. If it keeps returning nothing, run AD-Toolbox on that host directly." `
            $null $null)
    }

    # The code first: the message is localized, so matching its text only works on English systems
    $kb = if ($Row.PSObject.Properties['ErrorCode'] -and $Row.ErrorCode) { Get-ADTKnowledge -Code $Row.ErrorCode -Remoting -Target $ComputerName }
    if (-not $kb -or -not $kb.Known) { $kb = Get-ADTKnowledge -Message $msg -Remoting -Target $ComputerName }
    if ($kb.Known) {
        return (& $build $kb.Code $kb.Title `
            "The check runs its probe on $ComputerName over PowerShell remoting and did not run there. $($kb.RootCause)" `
            $kb.Fix $kb.Action $kb.Url)
    }

    # Unknown signature: quote the remoting error verbatim rather than inventing a cause for it
    & $build 'Unknown' 'unrecognised remoting error' `
        "The check runs its probe on $ComputerName over PowerShell remoting and did not run there. The remoting layer reported: $msg" `
        "Reproduce it step by step to see which stage fails - WinRM itself, then a session - or run AD-Toolbox on that host directly." `
        $null $null
}

function Get-ADTProbeFailure {
    <#
        .SYNOPSIS
        Interpret an error the probe reported from ON the target, after remoting succeeded

        .DESCRIPTION
        The WinRM signatures in the knowledge base do not apply here: the session was open and a
        command on the target failed. The usual causes are a management module that was never
        installed (a role can be added without its tools) or the service it talks to not running

        Returns Category / RootCause / Fix / Evidence / Remediation
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Message,
        [Parameter(Mandatory)][string]$ComputerName,
        # The command the probe ran on the target
        [Parameter(Mandatory)][string]$Command,
        # Windows feature that provides the command's module, e.g. RSAT-DNS-Server
        [string]$Feature,
        # The service the command queries, and the status the probe saw ($null = not installed)
        [string]$ServiceName,
        [string]$ServiceStatus,
        # The probe found the module is not installed. Prefer this over the message match below,
        # which only recognises English error text
        [switch]$ModuleMissing
    )

    $msg      = ($Message -replace '\s+', ' ').Trim()
    $evidence = @("Target:  $ComputerName", "Command: $Command")
    if ($ServiceName)   { $evidence += "Service: $ServiceName is $(if ($ServiceStatus) { $ServiceStatus } else { 'not installed' })" }
    if ($ModuleMissing) { $evidence += "Module:  not installed$(if ($Feature) { " ($Feature)" })" }
    $evidence += "Error:   $msg"

    if ($ModuleMissing -or $msg -match 'no valid module file|module .{0,80}was not loaded|is not recognized as (the )?name of a cmdlet') {
        $category  = 'MissingModule'
        $rootCause = "$Command is not available on $ComputerName because the PowerShell module that provides it is not installed$(if ($Feature) { " (Windows feature $Feature)" }). A server role can be installed without its management tools, so this does not by itself mean the role is missing."
        $fix       = "Install the management tools on $ComputerName$(if ($Feature) { " ($Feature)" }), then re-run."
    }
    elseif ($ServiceName -and $ServiceStatus -and $ServiceStatus -ne 'Running') {
        $category  = 'ServiceNotRunning'
        $rootCause = "The $ServiceName service on $ComputerName is $ServiceStatus, so $Command had nothing to query."
        $fix       = "Check the System event log on $ComputerName for why $ServiceName stopped, start it, then re-run."
    }
    else {
        $category  = 'Failed'
        $rootCause = "$Command ran on $ComputerName and failed there: $msg"
        $fix       = "Run the command on $ComputerName to see the full error, and check the event log of the service it queries."
    }

    [pscustomobject]@{
        Category    = $category
        RootCause   = $rootCause
        Fix         = $fix
        Evidence    = $evidence
        Remediation = @{ Text = $fix }
    }
}

function Invoke-ADTParallel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][object[]]$Items,
        [Parameter(Mandatory)][scriptblock]$Script,
        [int]$Throttle = 8,
        # Extra arguments appended after the item on every invocation.
        [object[]]$Arguments = @(),
        [int]$TimeoutSeconds = 120
    )

    if (-not $Items -or $Items.Count -eq 0) { return @() }
    if ($Throttle -lt 1) { $Throttle = 1 }

    # Single item or throttle 1 -> run inline (easier to debug, no pool overhead).
    if ($Items.Count -eq 1 -or $Throttle -eq 1) {
        $out = @()
        foreach ($it in $Items) {
            try { $out += & $Script $it @Arguments }
            catch { $out += [pscustomobject]@{ ADTItem = $it; ADTError = $_.Exception.Message } }
        }
        return $out
    }

    $pool = [runspacefactory]::CreateRunspacePool(1, $Throttle)
    $pool.ApartmentState = 'MTA'
    $pool.Open()
    $jobs = @()

    try {
        foreach ($it in $Items) {
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool
            [void]$ps.AddScript($Script.ToString())
            [void]$ps.AddArgument($it)
            foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
            $jobs += [pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Item = $it }
        }

        $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
        $results = @()
        foreach ($j in $jobs) {
            $remaining = [int]([Math]::Max(0, ($deadline - (Get-Date)).TotalMilliseconds))
            if (-not $j.Handle.AsyncWaitHandle.WaitOne($remaining)) {
                $results += [pscustomobject]@{ ADTItem = $j.Item; ADTError = "Timed out after $TimeoutSeconds s" }
                try { $j.PS.Stop() } catch { }
                $j.PS.Dispose()
                continue
            }
            try { $results += $j.PS.EndInvoke($j.Handle) }
            catch { $results += [pscustomobject]@{ ADTItem = $j.Item; ADTError = $_.Exception.Message } }
            finally { $j.PS.Dispose() }
        }
        return $results
    }
    finally {
        $pool.Close()
        $pool.Dispose()
    }
}
