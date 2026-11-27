#Requires -Version 5.1
<#
    DcWrite.ps1 - The few changes the actions make on a DC, over the channels the checks read through: a registry value and a
    WMI method over DCOM, one attribute over LDAP. Also the data fields of single events and waiting for an event, which is
    how an action learns that a DC has done what it was told.
    The network is touched only by Set-ADTDcomRegistryValue, Invoke-ADTDcomMethod, Set-ADTDotNetDirectoryAttribute,
    and by Get-WinEvent in Get-ADTDcEventData
#>

function Set-ADTDcomRegistryValue {
    <# Sets one DWORD value under HKLM on a DC over DCOM. Throws when it cannot #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][uint32]$Value,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$TimeoutSec = 15
    )

    $open = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
    if ($Credential) { $open['Credential'] = $Credential }
    $session = New-CimSession @open
    try {
        $answer = Invoke-CimMethod -CimSession $session -Namespace 'root\cimv2' -ClassName StdRegProv -MethodName SetDWORDValue -ErrorAction Stop `
                    -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $Key; sValueName = $Name; uValue = $Value }
        if ($answer.ReturnValue -ne 0) { throw (New-Object System.ComponentModel.Win32Exception ([int]$answer.ReturnValue)) }
    } finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

function Invoke-ADTDcomMethod {
    <# Calls a static WMI method on a DC over DCOM and returns its ReturnValue. Throws when the call cannot be made #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$Class,
        [Parameter(Mandatory)][string]$Method,
        [hashtable]$Arguments = @{},
        [System.Management.Automation.PSCredential]$Credential,
        [int]$TimeoutSec = 60
    )

    $open = @{ ComputerName = $ComputerName; SessionOption = (New-CimSessionOption -Protocol Dcom); OperationTimeoutSec = $TimeoutSec; ErrorAction = 'Stop' }
    if ($Credential) { $open['Credential'] = $Credential }
    $session = New-CimSession @open
    try {
        $call = @{ CimSession = $session; Namespace = $Namespace; ClassName = $Class; MethodName = $Method; ErrorAction = 'Stop' }
        if ($Arguments.Count) { $call['Arguments'] = $Arguments }
        [long](Invoke-CimMethod @call).ReturnValue
    } finally {
        Remove-CimSession -CimSession $session -ErrorAction SilentlyContinue
    }
}

function Set-ADTDotNetDirectoryAttribute {
    <# Sets one attribute of one object on one DC over LDAP. Throws when it cannot #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][string]$Attribute,
        [Parameter(Mandatory)]$Value,
        [System.Management.Automation.PSCredential]$Credential
    )

    $path  = "LDAP://$Server/$($DistinguishedName.Replace('/', '\/'))"
    $entry = if ($Credential) { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path, $Credential.UserName, $Credential.GetNetworkCredential().Password }
             else             { New-Object System.DirectoryServices.DirectoryEntry -ArgumentList $path }
    try {
        # ADSI takes the plain value, not PowerShell's wrapper around it
        $plain = if ($Value -is [psobject]) { $Value.psobject.BaseObject } else { $Value }
        $entry.psbase.Properties[$Attribute].Value = $plain
        $entry.psbase.CommitChanges()
    } finally {
        $entry.psbase.Dispose()
    }
}

function Invoke-ADTDcChange {
    <#
        Runs one change against ONE DC after checking that the port answers. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Value (Kind as Get-ADTDcState)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][int]$Port,
        [Parameter(Mandatory)][scriptblock]$Change
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Value = $null }
    $answer = Test-ADTTcpPort -ComputerName $ComputerName -Port $Port
    if (-not $answer.Open) {
        $result.Kind  = if ($answer.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP $($Port): $($answer.Reason)$(if ($answer.Message) { " - $($answer.Message)" })"
        return $result
    }
    try {
        $result.Value = & $Change
    } catch {
        $failure = Get-ADTReadError -ErrorRecord $_
        $result.Error = $failure.Error; $result.ErrorCode = $failure.ErrorCode; $result.Kind = $failure.Kind
        return $result
    }
    $result.Success = $true
    $result.Kind    = 'Ok'
    return $result
}

function Set-ADTDcRegistryValue {
    <# Sets one DWORD value under HKLM on ONE DC. Never throws; returns what Invoke-ADTDcChange returns #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][uint32]$Value,
        [System.Management.Automation.PSCredential]$Credential
    )

    $set = @{ ComputerName = $ComputerName; Key = $Key; Name = $Name; Value = $Value; ErrorAction = 'Stop' }
    if ($Credential) { $set['Credential'] = $Credential }
    Invoke-ADTDcChange -ComputerName $ComputerName -Port 135 -Change { Set-ADTDcomRegistryValue @set }
}

function Invoke-ADTDcMethod {
    <# Calls a static WMI method on ONE DC. Never throws; Value is the method's ReturnValue #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$Class,
        [Parameter(Mandatory)][string]$Method,
        [hashtable]$Arguments = @{},
        [System.Management.Automation.PSCredential]$Credential
    )

    $call = @{ ComputerName = $ComputerName; Namespace = $Namespace; Class = $Class; Method = $Method; Arguments = $Arguments; ErrorAction = 'Stop' }
    if ($Credential) { $call['Credential'] = $Credential }
    Invoke-ADTDcChange -ComputerName $ComputerName -Port 135 -Change { Invoke-ADTDcomMethod @call }
}

function Set-ADTDirectoryAttribute {
    <# Sets one attribute of one object on ONE DC. Never throws; returns what Invoke-ADTDcChange returns #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Server,
        [Parameter(Mandatory)][string]$DistinguishedName,
        [Parameter(Mandatory)][string]$Attribute,
        [Parameter(Mandatory)]$Value,
        [System.Management.Automation.PSCredential]$Credential
    )

    $set = @{ Server = $Server; DistinguishedName = $DistinguishedName; Attribute = $Attribute; Value = $Value; ErrorAction = 'Stop' }
    if ($Credential) { $set['Credential'] = $Credential }
    Invoke-ADTDcChange -ComputerName $Server -Port 389 -Change { Set-ADTDotNetDirectoryAttribute @set }
}

function Select-ADTTargetDc {
    <#
        The discovered DCs an action was pointed at: the one whose Name or HostName is -Target.
        With -AllowAll an empty target, 'Forest' or 'Domain' means every discovered DC. Nothing when the target is not a known DC
    #>
    param($Context, [string]$Target, [switch]$AllowAll)

    $all = @($Context.DomainControllers | Where-Object { $_ -and $_.HostName })
    if (-not $Target -or $Target -in 'Forest', 'Domain') { if ($AllowAll) { return $all } else { return @() } }
    @($all | Where-Object { $_.Name -eq $Target -or $_.HostName -eq $Target })
}

function Get-ADTDcEventData {
    <#
        Single events of one log of ONE DC by ID since -After, newest first, with their data fields. Never throws.
        Returns ComputerName / Success / Kind / Error / ErrorCode / Events.
        Events: RecordId (0 when the log gives none) / Id / Time (UTC) / Data (the data fields as strings)
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][int[]]$Id,
        [Parameter(Mandatory)][datetime]$After,
        [System.Management.Automation.PSCredential]$Credential,
        [int]$MaxEvents = 500
    )

    $result = [pscustomobject]@{ ComputerName = $ComputerName; Success = $false; Kind = 'Failed'; Error = $null; ErrorCode = $null; Events = @() }
    $port = Test-ADTTcpPort -ComputerName $ComputerName -Port 135
    if (-not $port.Open) {
        $result.Kind  = if ($port.Reason -eq 'NameNotResolved') { 'NameNotResolved' } else { 'Unreachable' }
        $result.Error = "TCP 135: $($port.Reason)$(if ($port.Message) { " - $($port.Message)" })"
        return $result
    }

    $raw = @()
    try {
        $params = @{ ComputerName = $ComputerName; FilterHashtable = @{ LogName = $LogName; Id = $Id; StartTime = $After }; MaxEvents = $MaxEvents; ErrorAction = 'Stop' }
        if ($Credential) { $params['Credential'] = $Credential }
        $raw = @(Get-WinEvent @params)
    } catch {
        # A log without a match is an error for Get-WinEvent
        if ([string]$_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $failure = Get-ADTReadError -ErrorRecord $_
            $result.Error = $failure.Error; $result.ErrorCode = $failure.ErrorCode; $result.Kind = $failure.Kind
            return $result
        }
    }

    $result.Events = @($raw | ForEach-Object {
        [pscustomobject]@{
            RecordId = if ($_.PSObject.Properties['RecordId'] -and $null -ne $_.RecordId) { [long]$_.RecordId } else { 0L }
            Id       = [int]$_.Id
            Time     = ([datetime]$_.TimeCreated).ToUniversalTime()
            Data     = [string[]]@($_.Properties | ForEach-Object { [string]$_.Value })
        }
    } | Sort-Object @{ Expression = 'RecordId'; Descending = $true }, @{ Expression = 'Time'; Descending = $true })
    $result.Success = $true
    $result.Kind    = 'Ok'
    return $result
}

function Get-ADTDcEventMark {
    <#
        Where a log of ONE DC stands for some event IDs, taken before a change so that Wait-ADTDcEvent can tell the events the
        change causes from older ones. The record number is used, not the time: the clock of the DC may differ from this host's.
        Never throws. Returns ComputerName / LogName / Id / Success / Kind / Error / ErrorCode / RecordId (0 = none yet) / Time / After
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$LogName,
        [Parameter(Mandatory)][int[]]$Id,
        [System.Management.Automation.PSCredential]$Credential
    )

    $after  = (Get-Date).AddDays(-1)
    $read   = Get-ADTDcEventData -ComputerName $ComputerName -LogName $LogName -Id $Id -After $after -Credential $Credential
    $newest = @($read.Events)[0]
    [pscustomobject]@{
        ComputerName = $ComputerName; LogName = $LogName; Id = $Id
        Success = $read.Success; Kind = $read.Kind; Error = $read.Error; ErrorCode = $read.ErrorCode
        RecordId = if ($newest) { $newest.RecordId } else { 0L }
        Time     = if ($newest) { $newest.Time } else { $after.ToUniversalTime() }
        After    = $after
    }
}

function Wait-ADTDcEvent {
    <#
        Waits until the DC of -Mark has logged an event that is newer than the mark and that -Where accepts (it gets the event).
        Asks every -PollSec seconds until it has waited -TimeoutSec; the time the reads themselves take is not counted. Never throws.
        Returns Found / Event (the oldest new one) / Error (of the last read that failed) / WaitedSec
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Mark,
        [int[]]$Id,
        [scriptblock]$Where,
        [int]$TimeoutSec = 300,
        [int]$PollSec = 5,
        [System.Management.Automation.PSCredential]$Credential
    )

    if (-not $Id) { $Id = $Mark.Id }
    $waited = 0
    $result = [pscustomobject]@{ Found = $false; Event = $null; Error = $null; WaitedSec = 0 }
    while ($true) {
        $read = Get-ADTDcEventData -ComputerName $Mark.ComputerName -LogName $Mark.LogName -Id $Id -After $Mark.After -Credential $Credential
        if ($read.Success) {
            $result.Error = $null
            $new = @($read.Events | Where-Object { if ($_.RecordId -gt 0) { $_.RecordId -gt $Mark.RecordId } else { $_.Time -gt $Mark.Time } })
            $hit = @($new | Where-Object { -not $Where -or (& $Where $_) } | Sort-Object RecordId, Time)[0]
            if ($hit) { $result.Found = $true; $result.Event = $hit; break }
        } else {
            $result.Error = $read.Error
        }
        if ($waited -ge $TimeoutSec) { break }
        Start-Sleep -Seconds $PollSec
        $waited += $PollSec
    }
    $result.WaitedSec = $waited
    return $result
}
