#Requires -Version 5.1
<#
.SYNOPSIS
    AD-Toolbox - one universal, modular Active Directory troubleshooting toolkit

.DESCRIPTION
    A self-contained diagnostic / action / utility script that collects its own data,
    interpret it (root cause + fix), and emit actionable findings. With no parameters it opens
    an interactive, by-area menu. With parameters it runs unattended (CLI) for reporting.

.EXAMPLE
    .\ADToolbox.ps1
    Runs the interactive menu

.EXAMPLE
    .\ADToolbox.ps1 -FullTest -Format Html
    Run the full health check and write an HTML report.

.NOTES
    Exit codes:  0 OK/Info  |  1 Low/Medium  |  2 High/Critical  |  3 engine error
#>
[CmdletBinding()]
param(
    [switch]$FullTest,
    [string[]]$Run,
    [string[]]$Area,
    [switch]$List,
    [switch]$ReadOnly,

    [string]$Server,
    [string]$Domain,
    [switch]$Forest,
    [System.Management.Automation.PSCredential]$Credential,
    [System.Management.Automation.PSCredential]$TestCredential,

    [switch]$SaveRun,
    [string]$CompareTo,

    [ValidateSet('Console','Html','Json','Csv')]
    [string]$Format = 'Console',
    [string]$OutputPath,
    [switch]$Quiet,

    [switch]$WhatIf,
    [switch]$Force,
    [switch]$IUnderstand,
    [switch]$NoConfirm
)

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot

# Without this an unhandled error ends in exit code 1, which means Low/Medium findings
trap {
    Write-Host "AD-Toolbox failed: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host $_.ScriptStackTrace -ForegroundColor DarkGray
    exit 3
}

#region Initialization

# Load engine
Get-ChildItem -Path (Join-Path $root 'lib') -Filter '*.ps1' -File | ForEach-Object { . $_.FullName }

# Load config
$config = $null
$cfgPath = Join-Path $root 'config\config.json'
$configError = $null
try { if (Test-Path $cfgPath) { $config = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json } } catch { $configError = $_.Exception.Message }
if (-not $config) { $config = [pscustomobject]@{} }

if (-not $OutputPath) {
    $OutputPath = if ($config.PSObject.Properties['OutputPath'] -and $config.OutputPath) {
        $p = $config.OutputPath
        if ($p -like '.*') { [System.IO.Path]::GetFullPath((Join-Path $root $p)) } else { $p }
    } else { Join-Path $root 'output' }
}

# Initialize logging
Initialize-ADTLog -OutputPath $OutputPath -Quiet:$Quiet | Out-Null
Write-ADTLog -Level Info -Message "AD-Toolbox starting (PS $($PSVersionTable.PSVersion))"
if ($configError) { Write-ADTLog -Level Warn -Message "config\config.json could not be read, so its settings (ExcludeModules, OutputPath, ...) are ignored: $configError" }

# Probe tooling
$tools = Get-ADTTools
Write-ADTLog -Level Debug -Message "Tooling available: $(($tools.Keys -join ', '))"

# Get context of the domain
$ctx = Initialize-ADTContext -Config $config -Tools $tools -Server $Server -Domain $Domain `
        -Credential $Credential -TestCredential $TestCredential -ScanForest:$Forest -WhatIf:$WhatIf
if ($ctx.ScanForest) { Write-ADTLog -Level Info -Message "Forest scan: $(@($ctx.Domains).Count) domain(s), $(@($ctx.DomainControllers).Count) DC(s)." }

# Discover modules
$registry = Get-ADTModuleRegistry -Root $root
if ($config.PSObject.Properties['ExcludeModules'] -and $config.ExcludeModules) {
    $registry = $registry | Where-Object { $_.Id -notin $config.ExcludeModules }
}
if ($ReadOnly) { $registry = $registry | Where-Object { $_.Kind -ne 'Action' -and -not $_.Writes } }
Write-ADTLog -Level Info -Message "Discovered $(@($registry).Count) module(s)."
Write-ADTLog -Level Debug -Message "Modules: $(@($registry | ForEach-Object { $_.Id }) -join ', ')"

#endregion Initialization
#region Main Execution

# List modules
if ($List) {
    $registry | Sort-Object Kind, Area, Id |
        Format-Table @{N='Kind';E={$_.Kind}}, @{N='Id';E={$_.Id}}, @{N='Area';E={$_.Area}}, @{N='Risk';E={$_.RiskLevel}}, @{N='Writes';E={$_.Writes}}, @{N='FullTest';E={$_.IncludeInFullTest}}, @{N='Name';E={$_.Name}} -AutoSize | Out-Host
    exit 0
}

# Require a usable AD domain context
# Everything below this point cannot work without a domain context, so continuing would be pointless
if (-not $ctx.Domain) {
    Write-ADTLog -Level Error -Message 'No Active Directory domain context could be established.'
    if (-not $tools['DomainJoined']) {
        Write-ADTLog -Level Error -Message 'This device is not joined to an AD domain. Run AD-Toolbox on a domain controller, or on a domain-joined admin workstation with RSAT installed.'
    } else {
        Write-ADTLog -Level Error -Message "This device is domain-joined but a DC/AD context could not be reached$(if ($ctx.DiscoveryError) { ": $($ctx.DiscoveryError)" } else { '.' })"
        Write-ADTLog -Level Error -Message 'Check connectivity/DNS to a domain controller, or pass -Server/-Domain. If access is denied, run AD-Toolbox as a different user that has rights in the domain.'
    }
    exit 3
}

# Interactive Mode
$cliMode = $FullTest -or $Run -or $Area

if (-not $cliMode) {
    Show-ADTMenu -Context $ctx -Registry $registry -OutputPath $OutputPath
    exit 0
}

# CLI Mode
# Normalize list args: allow both real arrays and a single comma-joined string
if ($Run)  { $Run  = @($Run  | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
if ($Area) { $Area = @($Area | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }

foreach ($id in $Run)    { if ($id -notin $registry.Id)     { Write-ADTLog -Level Warn -Message "-Run '$id' does not match any available module." } }
foreach ($name in $Area) { if ($name -notin $registry.Area) { Write-ADTLog -Level Warn -Message "-Area '$name' does not match any available area." } }

$selected = @()
if ($FullTest) { $selected += Select-ADTFullTestModules -Registry $registry -ReadOnly:$ReadOnly }
if ($Area)     { $selected += $registry | Where-Object { $_.Kind -eq 'Diagnostic' -and $_.Area -in $Area } }
if ($Run)      { $selected += $registry | Where-Object { $_.Id -in $Run } }
$selected = @($selected | Sort-Object Id -Unique)

if ($selected.Count -eq 0) {
    Write-ADTLog -Level Warn -Message "No modules matched the selection."
    exit 3
}
Write-ADTLog -Level Info -Message "Running $($selected.Count) module(s) in CLI mode."

# Run modules
$findings = @()
foreach ($m in $selected) {
    $tgt = if ($m.Kind -ne 'Diagnostic' -and $Server) { $Server } else { $null }
    $findings += Invoke-ADTModule -Module $m -Context $ctx -Target $tgt `
                    -Force:$Force -IUnderstand:$IUnderstand -ConfirmDisabled:$NoConfirm
}

# Compare to baseline
$drift = $null
if ($CompareTo) {
    try { $drift = Compare-ADTRun -Current $findings -BaselinePath $CompareTo }
    catch { Write-ADTLog -Level Warn -Message "Drift compare failed: $($_.Exception.Message)" }
}

# Export report
Export-ADTReport -Findings $findings -Context $ctx -Drift $drift -Format $Format -OutputPath $OutputPath | Out-Null
if ($SaveRun) { 
    Save-ADTRun -Findings $findings -Context $ctx -OutputPath $OutputPath | Out-Null
}

#endregion Main Execution

exit (Get-ADTExitCode -Findings $findings)
