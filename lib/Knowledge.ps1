#Requires -Version 5.1
<#
    Knowledge.ps1 - The interpretation knowledge base (the core value-add)

    Maps Win32 / AD / DNS / Kerberos error codes and known failure signatures to a
    plain-English RootCause, a concrete Fix, the impact, a recommended remediation Action id,
    and a reference URL. Diagnostics call Get-ADTKnowledge instead of dumping raw error text,
    so every finding is actionable and the linked Action is correct per error code (e.g.
    8457 -> remove lingering objects, 8614 -> NO auto-action, it would be destructive)

    Two lookup modes:
      -Code <n>      explicit numeric code (from repadmin etc.): matched exactly (should be the preferred method to use this module)
      -Message <txt> free tool text (nltest/netdom/LDAP/service errors): matched by signature first, then by any DISTINCTIVE (>=3-digit) code embedded in the text.
                     Small ambiguous codes (5, 58) are intentionally NOT matched from free text, so a phrase like "Kerberos 5-minute" is never mis-tagged as "Access denied"

    To extend: add an entry to $script:ADTKnowledgeBase (keyed by the numeric code as a string)
    or a regex to $script:ADTSignatures. 'Action' must be an existing action id (or $null when
    there is no linked action); this is enforced by the engine tests
#>

$script:ADTKnowledgeBase = @{

    '1256' = @{
        Title     = 'The remote system is not available'
        RootCause = 'This is a follow-up status, not the cause. The destination failed to bind to the source over RPC for one partition, which carries the real error. It then cancelled the requests it had queued for the other partitions of that source, and those show 1256.'
        Impact    = 'Inbound replication from that partner is delayed; data diverges until it recovers.'
        Fix       = 'Look at the other links from the same source for the status that is not 1256 (repadmin /showrepl) and troubleshoot that one. If every link shows 1256, run repadmin /replicate for one partition: the status it returns is the real error.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-error-1256'
    }
    '1355' = @{
        Title     = 'The specified domain either does not exist or could not be contacted'
        RootCause = 'The domain could not be located - DNS resolution, network connectivity, or the DC being down.'
        Impact    = 'Domain-dependent operations (joins, lookups, replication setup) fail.'
        Fix       = 'Check DNS (the client must use AD DNS), connectivity to a DC, and SRV records.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
    }
    '1722' = @{
        Title     = 'The RPC server is unavailable'
        RootCause = 'The server could not be reached over RPC - it is offline, its name resolves to the wrong address, or a firewall blocks TCP 135 or the dynamic RPC ports.'
        Impact    = 'Replication and remote administration of that server fail until RPC works again.'
        Fix       = 'Confirm the server is online and its name resolves to the right address, then check TCP 135 and the dynamic RPC range (49152-65535) between the two hosts.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-1722-rpc-server-unavailable'
    }
    '8240' = @{
        Title     = 'There is no such object on the server'
        RootCause = 'Two situations. Either the DC cannot find a global catalog (event 1126 in the Directory Service log carries this code), or the destination cannot find its own copy of an object the source sent a change for: the object is a lingering object on the source, or the DC that held it was demoted before every partner had pulled it.'
        Impact    = 'The operation that refers to the object fails. In replication, the partition does not replicate over that link.'
        Fix       = 'For event 1126: check that a global catalog exists and can be found (nltest /dsgetdc:<domain> /gc /force). For a missing object: remove it as a lingering object with Microsoft''s Lingering Object Liquidator or with repadmin /removelingeringobjects (first with /advisory_mode). The linked article also describes keeping the objects through registry values, which it warns can spread errors in a large forest, and forcibly demoting the DC.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-error-8240'
    }
    '8451' = @{
        Title     = 'The replication operation encountered a database error'
        RootCause = 'The directory database or one of its indexes reported an error. Microsoft names failing hardware (disk, controller, controller cache), outdated controller or disk firmware and drivers, a sudden power loss and lingering objects, and two rarer causes: the long-value ID counter at its limit and an invalid Exchange security descriptor.'
        Impact    = 'Replication stalls; the DC may need database repair or rebuild.'
        Fix       = 'For a single occurrence Microsoft starts with an offline defragmentation of the database, and demotes and promotes the DC again if that does not help. If it comes back: check hardware, firmware and drivers, raise the NTDS diagnostic logging for replication, and run the ntdsutil integrity check and semantic database analysis. The linked article goes by the error value in the event.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-error-8451'
    }
    '8453' = @{
        Title     = 'Replication access was denied'
        RootCause = 'The source refused to hand out changes because the requester lacks the replication rights on that partition. Microsoft lists: the computer account of the destination DC is missing the SERVER_TRUST_ACCOUNT or TRUSTED_FOR_DELEGATION flag in userAccountControl; the default replication permissions on the partition head were changed; for an RODC, adprep /rodcprep was not run or Enterprise Read-only Domain Controllers lacks the right. When a person started the replication by hand, it can also be that person who lacks the right, which does not affect scheduled replication.'
        Impact    = 'The partition does not replicate inbound; data diverges.'
        Fix       = 'Run dcdiag /test:CheckSecurityError on both DCs. Check userAccountControl of the destination DC account (a writable DC normally has 0x82000) and the replication permissions on the partition head (dsacls). For an RODC, run adprep /rodcprep.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8453'
    }
    '8456' = @{
        Title     = 'The source server is currently rejecting replication requests'
        RootCause = 'Replication has been administratively or automatically disabled on the source DC (e.g. DISABLE_OUTBOUND_REPL, or it is in a recovery/quarantine state).'
        Impact    = 'No changes flow from this source until replication is re-enabled.'
        Fix       = 'Check repadmin /options for DISABLE_OUTBOUND_REPL and the DC health; re-enable replication only after confirming the DC is healthy (NOT for an 8614-quarantined DC).'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
    }
    '8457' = @{
        Title     = 'The destination server is currently rejecting replication requests'
        RootCause = 'Inbound replication has been disabled on the destination DC (DISABLE_INBOUND_REPL) or it is recovering.'
        Impact    = 'The destination DC does not receive changes until re-enabled.'
        Fix       = 'Check repadmin /options for DISABLE_INBOUND_REPL; re-enable once the DC is confirmed healthy.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
    }
    '8614' = @{
        Title     = 'The directory service cannot replicate because the time since the last replication exceeds the tombstone lifetime'
        RootCause = 'This DC has not replicated within the tombstone lifetime, so it is no longer allowed to replicate (to avoid resurrecting deleted objects).'
        Impact    = 'The DC is replication-quarantined; it must be remediated or demoted/repromoted.'
        Fix       = 'Do NOT force-enable replication blindly - that can resurrect deleted objects. Investigate lingering objects, then demote/repromote the DC or perform a careful recovery.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8614'
    }

    # PowerShell remoting / WinRM. Reached only through the signature table below (the keys
    # are not numeric, so the embedded-code scan can never hit them by accident).
    # A probe that did not run is NOT evidence that the host is down: refused credentials,
    # a missing SPN and a dead WinRM service all fail here for very different reasons, and
    # reporting them all as "could not be reached" sends people to check the wrong thing
    'winrm-access-denied' = @{
        Title     = 'The remote host denied access to the caller'
        RootCause = 'WinRM answered and then refused the caller, so the host is reachable and the fault is permissions rather than connectivity. Opening a remoting session requires membership in the target''s local Administrators group (Domain Admins on a DC) unless the session configuration has been opened up explicitly.'
        Impact    = 'Any check whose probe runs on that host is skipped, leaving it unverified rather than healthy.'
        Fix       = 'Run AD-Toolbox as a different user that has administrative rights on <target>: open PowerShell with "Run as different user" (Shift+right-click the PowerShell shortcut), or start it with runas /user:<DOMAIN>\<admin> powershell.exe, then re-run the script from that window. To let a non-admin account in instead, grant it Execute (Invoke) on the session configuration of <target>: Set-PSSessionConfiguration -Name Microsoft.PowerShell -ShowSecurityDescriptorUI.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/powershell/scripting/security/remoting/winrmsecurity'
    }
    # The same refusal from a native tool (repadmin, nltest), where WinRM was never involved
    'tool-access-denied' = @{
        Title     = 'The server denied access to the caller'
        RootCause = 'The tool reached the server and was refused, so the fault is permissions rather than connectivity. The operation needs administrative rights on that DC, and an elevated session when it is run on the DC itself.'
        Impact    = 'The operation did not run.'
        Fix       = 'Run AD-Toolbox elevated, as a user that has administrative rights on <target>, and try again.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
    }
    'ldap-server-down' = @{
        Title     = 'The server does not answer LDAP'
        RootCause = 'No LDAP connection to the server could be opened: the name does not resolve, the host is offline, or a firewall blocks TCP 389.'
        Impact    = 'The operation did not run.'
        Fix       = 'Check that <target> resolves and that TCP 389 is reachable from here (Test-NetConnection <target> -Port 389), then try again.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
    }
    'winrm-auth-failed' = @{
        Title     = 'The remote host could not authenticate the caller'
        RootCause = 'WinRM rejected the authentication attempt itself. Typical causes are a missing or duplicate WSMAN/HOST SPN on the target computer account, a broken secure channel, an expired password, or Kerberos failing so the client fell back to an authentication scheme the target does not accept.'
        Impact    = 'Any check whose probe runs on that host is skipped, leaving it unverified rather than healthy.'
        Fix       = 'Check for duplicate SPNs (setspn -X) and that WSMAN/<target> is registered on the target computer account. Confirm the secure channel with nltest /sc_query, and that the clocks are within the Kerberos skew. Connecting by FQDN rather than short name often resolves it.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/powershell/scripting/security/remoting/winrmsecurity'
    }
    'winrm-not-listening' = @{
        Title     = 'WinRM is not reachable on the remote host'
        RootCause = 'Nothing accepted the WinRM connection: the WinRM service is stopped or was never configured, a firewall is blocking TCP 5985/5986, or the host is genuinely offline.'
        Impact    = 'Any check whose probe runs on that host is skipped, leaving it unverified rather than healthy.'
        Fix       = 'On the target run Enable-PSRemoting -Force and confirm the WinRM firewall rule is enabled for the current network profile. Verify from this host with Test-WSMan <target>. If the host is down or intentionally has no remoting, run AD-Toolbox on it directly instead.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/powershell/scripting/security/remoting/winrmsecurity'
    }
    'winrm-wrong-listener' = @{
        Title     = 'The WinRM port answers, but not as WinRM'
        RootCause = 'An HTTP server answered on the WinRM port and does not know the WS-Management URL. Usually the WinRM service is stopped or has no listener while another HTTP service answers on that port.'
        Impact    = 'Any check whose probe runs on that host is skipped, leaving it unverified rather than healthy.'
        Fix       = 'On <target> check that the WinRM service is running and has a listener (winrm enumerate winrm/config/listener), and which URLs are registered (netsh http show servicestate). Enable-PSRemoting -Force recreates the listener. Alternatively run AD-Toolbox on <target> directly.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/powershell/scripting/security/remoting/winrmsecurity'
    }
    'winrm-timeout' = @{
        Title     = 'The remote operation timed out'
        RootCause = 'WinRM accepted the connection but the operation did not finish inside the timeout. The host is usually reachable but heavily loaded, or the probe blocked on something slow (typically a DNS query to a resolver that never answers).'
        Impact    = 'Any check whose probe runs on that host is skipped, leaving it unverified rather than healthy - and this particular failure often points at the very DNS fault the check was looking for.'
        Fix       = 'Re-run the check for that target when the host is less busy. If it times out consistently, run the probe locally on the host to see what it blocks on - a forwarder or client DNS entry that never answers is the usual cause.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/powershell/scripting/security/remoting/winrmsecurity'
    }
    'winrm-unresolved' = @{
        Title     = 'The remote host name could not be resolved'
        RootCause = 'The name never resolved to an address, so no connection was attempted. For a domain controller this is itself a finding: the host record AD reports for it does not resolve from here.'
        Impact    = 'Any check whose probe runs on that host is skipped. More importantly, a DC whose name does not resolve cannot be located by clients either.'
        Fix       = 'Resolve the name by hand (Resolve-DnsName <target>) against this host''s resolver and against another DC. If it is missing, re-register the DC host record; if the answers differ, the zone has not converged.'
        Action    = 'register-dc-dns'
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/dns-troubleshooting'
    }
}

# WinRM / Win32 codes of a failed remoting connection (PSRemotingTransportException.ErrorCode). Unlike the message they do not depend on the display language
$script:ADTRemotingCodes = @{
    '5'           = 'winrm-access-denied'
    '1311'        = 'winrm-auth-failed'     # no logon server available
    '1312'        = 'winrm-auth-failed'     # no such logon session
    '1326'        = 'winrm-auth-failed'     # wrong user name or password
    '-2146893053' = 'winrm-auth-failed'     # target (SPN) unknown
    '-2144108274' = 'winrm-auth-failed'     # authentication mechanism rejected
    '-2144108276' = 'winrm-auth-failed'     # no Kerberos in a workgroup
    '-2144108315' = 'winrm-auth-failed'     # explicit credentials required
    '-2144108316' = 'winrm-auth-failed'     # not Kerberos and not in TrustedHosts
    '-2144108318' = 'winrm-auth-failed'     # Kerberos disabled in the client configuration
    '-2144108103' = 'winrm-unresolved'      # computer not found
    '53'          = 'winrm-unresolved'      # Kerberos cannot find the computer
    '-2144108269' = 'winrm-wrong-listener'  # HTTP URL not available
    '-2144108250' = 'winrm-not-listening'   # cannot complete: host, network or firewall
    '-2144108270' = 'winrm-not-listening'   # connection refused
    '-2144108526' = 'winrm-not-listening'   # cannot connect to the destination
    '1460'        = 'winrm-timeout'
    '-2144108503' = 'winrm-timeout'
}

# Signature-based interpretation for tool output that does not carry a clean numeric code
# Order matters: more specific patterns first
$script:ADTSignatures = @(
    @{ Pattern = 'no such object'; Code = '8240' }

    # WinRM. Order matters: 'access is denied' has to lose to the authentication signatures,
    # because a Kerberos/SPN failure often reports both. Note that replication error 8453 says
    # "access was denied", so it cannot collide with the 'access is denied' pattern here.
    # Remoting entries are only tried with -Remoting: repadmin and nltest report the same phrases for faults that have nothing to do with WinRM
    @{ Pattern = '0x8009030e|no credentials are available|cannot process the request.*authentication|status code of 401|unauthoriz'; Code = 'winrm-auth-failed'; Remoting = $true }
    @{ Pattern = 'access is denied';                                                      Code = 'winrm-access-denied'; Remoting = $true }
    @{ Pattern = 'no such host is known|could not be resolved|name.{0,15}resolution';     Code = 'winrm-unresolved'; Remoting = $true }
    @{ Pattern = 'does not support the WS-Management protocol';                             Code = 'winrm-wrong-listener'; Remoting = $true }
    @{ Pattern = 'cannot connect to the destination|verify that the specified computer name is valid|connection.*(refused|actively refused)|winrm service.*not running'; Code = 'winrm-not-listening'; Remoting = $true }
    @{ Pattern = 'operation has timed out|operation timeout|timed out after';             Code = 'winrm-timeout'; Remoting = $true }

    @{ Pattern = 'LDAP error 81\b'; Code = 'ldap-server-down' }

    # nltest and repadmin print the hex code / symbolic name in every language
    @{ Pattern = '\b0x5\b|ERROR_ACCESS_DENIED|access is denied'; Code = 'tool-access-denied' }
)

function Get-ADTErrorText {
    <#
        .SYNOPSIS
        The message of a caught error on one line, with the cause the DnsServer cmdlets leave out

        .DESCRIPTION
        They only say "Failed to enumerate zones from the server X". Whether X is down, refused the caller or
        does not know the zone is in the error id alone ('WIN32 1722,Get-DnsServerZone')
    #>
    param([Parameter(Mandatory)]$ErrorRecord)

    $text = ([string]$ErrorRecord.Exception.Message -replace '\s+', ' ').Trim()
    if ([string]$ErrorRecord.FullyQualifiedErrorId -match '^WIN32 (\d{1,9})\b') {
        $code  = [int]$Matches[1]
        $cause = (New-Object System.ComponentModel.Win32Exception $code).Message.Trim().TrimEnd('.')
        $text  = "$text ($cause, error $code)"
    }
    return $text
}

function Get-ADTKnowledge {
    <#
        .SYNOPSIS
        Interpret an error code or a raw message/signature into RootCause + Fix + recommended Action

        .EXAMPLE
        $kb = Get-ADTKnowledge -Code 1722
        $kb = Get-ADTKnowledge -Message $repadminLine
    #>
    [CmdletBinding()]
    param(
        [Parameter(ParameterSetName='Code', Position=0)]
        $Code,

        [Parameter(ParameterSetName='Message', Position=0)]
        [string]$Message,

        # The code or message comes from PowerShell remoting, so the WinRM entries apply
        [switch]$Remoting,

        # Substituted for '<target>' in Fix, so the prose names the real host
        [string]$Target
    )

    $fill = { param($s) if ($Target -and $s) { ([string]$s).Replace('<target>', $Target) } else { $s } }

    $key = $null
    if ($PSCmdlet.ParameterSetName -eq 'Code' -and $null -ne $Code) {
        # Explicit code: match exactly (any code, including the small/ambiguous ones)
        $m = [regex]::Match([string]$Code, '-?\d+')
        if ($m.Success) { $key = if ($Remoting) { $script:ADTRemotingCodes[$m.Value] } else { $m.Value } }
    }
    elseif ($Message) {
        # Free text: signatures first (most reliable), then a DISTINCTIVE (>=3-digit) embedded code that stands on its own, not a part of a GUID or an IP address. Small ambiguous codes (5/58) are never matched from free text
        foreach ($sig in $script:ADTSignatures) {
            if ($sig.Remoting -and -not $Remoting) { continue }
            if ($Message -match $sig.Pattern) { $key = $sig.Code; break }
        }
        if (-not $key) {
            foreach ($mm in [regex]::Matches($Message, '(?<![\w-])(?<!\d\.)\d{3,10}(?![\w-]|\.\d)')) {
                if ($script:ADTKnowledgeBase.ContainsKey($mm.Value)) { $key = $mm.Value; break }
            }
        }
    }

    if ($key -and $script:ADTKnowledgeBase.ContainsKey($key)) {
        $e = $script:ADTKnowledgeBase[$key]
        return [pscustomobject]@{
            Code      = $key
            Title     = $e.Title
            RootCause = $e.RootCause
            Impact    = $e.Impact
            Fix       = (& $fill $e.Fix)
            Action    = $e.Action
            Url       = $e.Url
            Known     = $true
        }
    }

    # Unknown - return a generic, still-structured result so callers never special-case.
    # The Fix is read by an admin, not a toolkit developer: point at where to look, not at this file
    $shown = if ($Message) { $Message } elseif ($null -ne $Code) { "code $Code" } else { 'unknown error' }
    [pscustomobject]@{
        Code      = $key
        Title     = "Uninterpreted error ($shown)"
        RootCause = "No knowledge-base entry for this error yet. Raw detail: $shown"
        Impact    = 'Unknown - review the evidence and the Directory Service event log.'
        Fix       = 'Search the exact error text or code in the Microsoft troubleshooting documentation, and check the Directory Service and System event logs on the affected server around the time of the run.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
        Known     = $false
    }
}
