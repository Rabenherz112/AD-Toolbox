#Requires -Version 5.1
<#
    Knowledge.ps1 - The interpretation knowledge base (the core value-add)

    Maps Win32 / AD / DNS / Kerberos error codes and known failure signatures to a
    plain-English RootCause, a concrete Fix, the impact, a recommended remediation Action id,
    and a reference URL. Diagnostics call Get-ADTKnowledge instead of dumping raw error text,
    so every finding is actionable and the linked Action is correct per error code (e.g.
    8524 -> re-register the DC's DNS records, 8614 -> NO auto-action, it would be destructive)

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
        RootCause = 'Replication is switched off on the source DC. The operating system does this by itself after a USN rollback (event 2103), when the disk is full (event 1393), or for a corrupt up-to-dateness vector (event 2881). It then also sets "Dsa Not Writable" in the registry and pauses Netlogon. Otherwise somebody disabled replication in the server options, which repadmin /options shows.'
        Impact    = 'No changes flow from this source until replication is re-enabled.'
        Fix       = 'On the source, read "Dsa Not Writable" under HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters and look for events 2103, 1393 and 2881 in the Directory Service log. Value 2 or event 1393: free disk space. Value 4 or event 2103: follow Microsoft''s USN rollback recovery, do not simply switch replication back on. Value 8: demote the DC and promote it again. A nonzero value alone does not prove a USN rollback.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8456-8457'
    }
    '8457' = @{
        Title     = 'The destination server is currently rejecting replication requests'
        RootCause = 'Replication is switched off on the destination DC. The operating system does this by itself after a USN rollback (event 2103), when the disk is full (event 1393), or for a corrupt up-to-dateness vector (event 2881). It then also sets "Dsa Not Writable" in the registry and pauses Netlogon. Otherwise somebody disabled replication in the server options, which repadmin /options shows.'
        Impact    = 'The destination DC does not receive changes until replication is re-enabled.'
        Fix       = 'On the destination, read "Dsa Not Writable" under HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters and look for events 2103, 1393 and 2881 in the Directory Service log. Value 2 or event 1393: free disk space. Value 4 or event 2103: follow Microsoft''s USN rollback recovery, do not simply switch replication back on. Value 8: demote the DC and promote it again. A nonzero value alone does not prove a USN rollback.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8456-8457'
    }
    '8614' = @{
        Title     = 'The directory service cannot replicate because the time since the last replication exceeds the tombstone lifetime'
        RootCause = 'This DC has not replicated within the tombstone lifetime, so it is no longer allowed to replicate (to avoid resurrecting deleted objects).'
        Impact    = 'The DC is replication-quarantined; it must be remediated or demoted/repromoted.'
        Fix       = 'Do NOT force-enable replication blindly - that can resurrect deleted objects. Investigate lingering objects, then demote/repromote the DC or perform a careful recovery.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8614'
    }

    # More replication errors. Destination = the DC that pulls, source = the DC it pulls from
    '5' = @{
        Title     = 'Access is denied'
        RootCause = 'The source DC refused the destination DC. Microsoft lists more than a dozen causes. The common ones are a machine account password or secure channel that is out of step, clocks more than five minutes apart, and an "Access this computer from the network" right that no longer includes Enterprise Domain Controllers. Others are security settings that differ between the two DCs (SMB signing, LM compatibility level, RestrictRemoteClients), a missing SPN, and a network or antivirus driver that damages packets.'
        Impact    = 'The affected partitions do not replicate inbound; data diverges.'
        Fix       = 'Compare the clocks of both DCs (w32tm /monitor), check the secure channel of the destination (nltest /sc_query) and the "Access this computer from the network" right on the source. The linked article goes through the other causes one by one.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replications-fail-with-error-5'
    }
    '1127' = @{
        Title     = 'While accessing the hard disk, a disk operation failed even after retries'
        RootCause = 'Active Directory could not write to its database or log files on one of the two DCs. Either software on that DC gets in the way - antivirus is the usual one - or the disk subsystem is at fault: controller, firmware, driver or the drives themselves.'
        Impact    = 'Replication stalls, and the directory database on the affected DC is at risk.'
        Fix       = 'Check that antivirus excludes the NTDS database and log folders. Check the System event log of both DCs for disk, controller and NTFS errors, and the Directory Service log for the Jet error that goes with it; the linked article maps each Jet error to an action.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-1127'
    }
    '1396' = @{
        Title     = 'Logon failure: the target account name is incorrect'
        RootCause = 'The KDC could not issue a usable ticket for the source DC under the name the destination asked for. Known causes: the service principal name of the source is not on the global catalog the KDC searches, the computer account of the source is missing there, or the SPN is registered on a different computer account. For an RODC a deleted krbtgt account of that RODC does the same.'
        Impact    = 'The destination cannot authenticate to the source, so nothing replicates inbound from it.'
        Fix       = 'Search the forest for the SPN of the source DC (setspn -Q, and setspn -X for duplicates) and check that the computer account of the source DC exists on the global catalogs. If it is missing there, fix replication of the domain partition that holds the account.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-error-1396'
    }
    '-2146893022' = @{
        Title     = 'The target principal name is incorrect'
        RootCause = 'The destination presented a Kerberos ticket the source DC could not accept. Most often the KDC that issued the ticket holds an old password of the source DC. Other causes are a name of the source that resolves to the wrong address, and a KDC that cannot find the domain of the SPN.'
        Impact    = 'The destination cannot authenticate to the source, so nothing replicates inbound from it.'
        Fix       = 'Check that the host name and the _msdcs CNAME of the source resolve to its real address. Then follow the linked article: disable the KDC service on the destination and restart it so that it gets its tickets from another DC, replicate from the source (repadmin /replicate), and enable the KDC again. If that does not help, reset the machine account password of the source with netdom resetpwd.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-2146893022'
    }
    '1753' = @{
        Title     = 'There are no more endpoints available from the endpoint mapper'
        RootCause = 'The destination reached an endpoint mapper on TCP 135, and that machine has no replication endpoint registered. Either the name of the source DC resolves to a host that is not that DC (a stale DNS, WINS or hosts entry), or the directory service on the source never started, failed to register, or stopped. A blocked port 135 does not cause this error.'
        Impact    = 'Nothing replicates inbound from that source.'
        Fix       = 'Resolve the source DC by host name and by its _msdcs CNAME and confirm both give its real address. On the source, check that Active Directory Domain Services is running and has finished starting.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-1753'
    }
    '1818' = @{
        Title     = 'The remote procedure call was cancelled'
        RootCause = 'The destination did not receive the changes within the RPC replication timeout (five minutes by default) and cancelled the call. Microsoft names packet loss on the link or in a network device, and network adapter driver problems. It shows most on slow links and while a DC is being promoted.'
        Impact    = 'Changes from that source arrive late or not at all, most visibly large ones.'
        Fix       = 'Check the link and the devices between the two DCs for packet loss and available bandwidth, and update the network adapter drivers of both DCs.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-1818'
    }
    '1908' = @{
        Title     = 'Could not find the domain controller for this domain'
        RootCause = 'The destination DC could not contact a KDC, or Kerberos on one of the DCs involved reports errors. The KDC in question can be the destination itself, the source, or a third DC.'
        Impact    = 'The destination cannot authenticate, so nothing replicates inbound on the affected links.'
        Fix       = 'Check that the KDC and Netlogon services run on the DC the destination finds (nltest /dsgetdc), that this DC advertises (dcdiag /test:Advertising), and that the clocks are within five minutes of each other.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/ad-replication-error-1908-not-find-domain-controller'
    }
    '8333' = @{
        Title     = 'Directory object not found'
        RootCause = 'Microsoft lists four causes: corruption of the directory database, lingering objects, conflict (CNF) objects, and third-party software that touches the directory, such as antivirus or a directory synchronisation product.'
        Impact    = 'The partition does not replicate over that link while the object is in the way.'
        Fix       = 'Check the Directory Service event log of both DCs for database errors (events 2108, 1084, 1168). Depending on what it shows: run a semantic database analysis in Directory Services Restore Mode, remove lingering objects, or clean up conflict objects.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8333'
    }
    '8418' = @{
        Title     = 'The replication operation failed because of a schema mismatch between the servers involved'
        RootCause = 'The two DCs do not hold the same schema. After a schema update that is normal and clears with the next replication cycle. If it lasts, another failure keeps the schema from replicating - the other links of these DCs show it - or the source DC has not reloaded its schema.'
        Impact    = 'No partition replicates between the two DCs until their schema matches.'
        Fix       = 'Wait one replication cycle after a schema update. If it stays, fix the other replication errors between the two DCs first and compare the schema version on both. Microsoft suggests restarting the source DC when its schema did not reload.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8418'
    }
    '8446' = @{
        Title     = 'The replication operation failed to allocate memory'
        RootCause = 'A DC could not allocate memory for replication: too little physical memory, a paging file that is too small, an exhausted kernel pool, or virtual memory used up by LSASS.'
        Impact    = 'The affected partition does not replicate over that link.'
        Fix       = 'Check free memory, the paging file size and the kernel pool usage on both DCs, and the memory use of lsass.exe.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8446'
    }
    '8452' = @{
        Title     = 'The naming context is in the process of being removed or is not replicated from the specified server'
        RootCause = 'The source and the destination disagree about the replication topology. That is usually temporary while the topology changes: a DC or a partition is added or removed, a bridgehead or a site link changes. It stays when other replication failures keep the change from reaching both DCs.'
        Impact    = 'Usually none: the link is being built or taken down.'
        Fix       = 'Wait for replication to carry the topology change to both DCs, and do not run repadmin /syncall until then. If it stays, fix the other replication errors on the path between the two DCs.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8452'
    }
    '8464' = @{
        Title     = 'Synchronization attempt failed'
        RootCause = 'An attribute was added to the set the global catalog keeps, so this global catalog fetches it for every object of that domain. Until that is finished the link reports this status. It is normal, and takes longer over slow links or while other replication fails.'
        Impact    = 'None while it completes; the global catalog copy of that domain is being filled.'
        Fix       = 'Nothing to do unless it lasts longer than about a week. Then look for other replication errors on the way to a DC of the domain concerned.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8464'
    }
    '8477' = @{
        Title     = 'The replication request has been posted; waiting for reply'
        RootCause = 'Replication from this partner is in progress: the request was sent and the answer has not arrived yet. This is a status, not a failure.'
        Impact    = 'None while it completes.'
        Fix       = 'Check again later. If the same link shows this for an extended period, look at the destination DC: memory, network, a high rate of changes, very large groups or a recent schema change.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8477'
    }
    '8524' = @{
        Title     = 'The DSA operation is unable to proceed because of a DNS lookup failure'
        RootCause = 'The destination DC could not resolve the name of the source DC. Replication looks the source up by its GUID-based CNAME under _msdcs in the forest root zone and then by its host record. One of them is missing or stale, the destination asks a DNS server that does not hold the zone or reaches it through a broken forwarder or delegation, or the source DC no longer exists and was never removed from the directory.'
        Impact    = 'Nothing replicates inbound from that source until its name resolves.'
        Fix       = 'On the destination, resolve the _msdcs CNAME and the host name of the source DC. If a record is missing, re-register the DNS records of the source DC; if the destination cannot see the zone, correct its DNS client settings. If the source DC is gone for good, clean up its metadata instead.'
        Action    = 'register-dc-dns'
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8524'
    }
    '8545' = @{
        Title     = 'Replication update could not be applied'
        RootCause = 'The object was moved to another domain of the forest, and the destination has not learned of its new partition yet, so the update refers to an object that is still in the old partition there. Microsoft documents this for Windows Server 2012 and earlier.'
        Impact    = 'The partition does not replicate over that link until the object can be applied.'
        Fix       = 'Follow the linked article: remove the read-only copy of the old partition from the destination (repadmin /unhost), let it replicate, and add the partition back.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-error-8545'
    }
    '8589' = @{
        Title     = 'The DS cannot derive a service principal name (SPN) with which to mutually authenticate the target server'
        RootCause = 'The destination could not build the service principal name of the source, because the serverReference attribute on the server object of the source is missing or wrong. That usually follows a DC that was forcibly removed and promoted again before the removal had replicated everywhere, or a DC that was renamed.'
        Impact    = 'The destination cannot authenticate to the source, so nothing replicates inbound from it.'
        Fix       = 'Set serverReference on the server object of the source DC (under its site in the Configuration partition) to the distinguished name of its computer account.'
        Action    = $null
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8589'
    }
    '8606' = @{
        Title     = 'Insufficient attributes were given to create an object'
        RootCause = 'The source DC sent a change for an object the destination has already deleted and garbage-collected: a lingering object on the source. The destination refuses it because strict replication consistency is on. Some lingering objects clear by themselves at the next garbage collection, the others have to be removed.'
        Impact    = 'The partition does not replicate from that source until the lingering objects are gone.'
        Fix       = 'Remove the lingering objects from the source with Microsoft''s Lingering Object Liquidator, or with repadmin /removelingeringobjects (first with /advisory_mode, which only reports; the action find-lingering-objects runs that scan for one DC). With loose replication consistency the destination takes the object back in instead, which also brings deleted accounts back.'
        Action    = 'find-lingering-objects'
        Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8606'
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

# Events that the replication checks look for. Severity is what one occurrence means for the DC that logged it
$script:ADTEventKnowledge = @(
    @{ Log = 'Directory Service'; Id = 2095; Severity = 'Critical'
       Title     = 'a USN rollback was detected'
       RootCause = 'Replication met update numbers that had already been acknowledged: the database of a DC was rolled back by a method Windows does not support, typically a virtual machine snapshot or an image restore. The event names the DC.'
       Impact    = 'The rolled-back DC counts as up to date although it lacks changes, so the DCs diverge and no replication error shows it.'
       Fix       = 'Microsoft: if the restore was not intended, forcibly demote the rolled-back DC, clean up its metadata and promote it again, or restore a system state backup taken before the rollback. Do not edit ''Dsa Not Writable'' by hand.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/detect-and-recover-from-usn-rollback' }
    @{ Log = 'Directory Service'; Id = 2103; Severity = 'Critical'
       Title     = 'the database was restored by an unsupported method and replication was switched off'
       RootCause = 'Windows found that the directory database of this DC was rolled back by a method it does not support (USN rollback) and disabled inbound and outbound replication on it.'
       Impact    = 'This DC neither sends nor receives changes.'
       Fix       = 'Microsoft: if the restore was not intended, forcibly demote the rolled-back DC, clean up its metadata and promote it again, or restore a system state backup taken before the rollback. Do not edit ''Dsa Not Writable'' by hand.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8456-8457' }
    @{ Log = 'Directory Service'; Id = 2042; Severity = 'Critical'
       Title     = 'a source has not replicated for longer than the tombstone lifetime'
       RootCause = 'It has been longer than the tombstone lifetime since this DC replicated with the source the event names, so this DC stopped replicating with it.'
       Impact    = 'One of the two DCs can hold objects the other has deleted and forgotten (lingering objects).'
       Fix       = 'Decide which of the two DCs is out of date and demote or reinstall it, or remove the lingering objects (repadmin /removelingeringobjects, first with /advisory_mode). Only after that allow replication once with repadmin /regkey <DC> +allowDivergent, and reset it with -allowDivergent.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-2042' }
    @{ Log = 'Directory Service'; Id = 1988; Severity = 'High'
       Title     = 'a lingering object was found and replication of the partition is blocked'
       RootCause = 'A source sent a change for an object this DC has already deleted and forgotten. Strict replication consistency is enabled, so this DC stopped replicating that partition from that source.'
       Impact    = 'The partition does not replicate from that source until the lingering objects are removed.'
       Fix       = 'Remove the lingering objects on the source the event names: Microsoft''s Lingering Object Liquidator, or repadmin /removelingeringobjects, first with /advisory_mode.'
       Action    = 'find-lingering-objects'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-1388-1988' }
    @{ Log = 'Directory Service'; Id = 1388; Severity = 'High'
       Title     = 'a lingering object was replicated in and created again'
       RootCause = 'A source sent a change for an object this DC had already deleted and forgotten. Strict replication consistency is not enabled on this DC, so it fetched the whole object and created it again.'
       Impact    = 'An object that was deleted is back in the directory and replicates onward.'
       Fix       = 'Decide whether the object the event names should exist. Microsoft states that the Lingering Object Liquidator and repadmin cannot remove it in this case; the linked article has the procedure. Then enable strict replication consistency (repadmin /regkey <DC> +strict).'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-1388-1988' }
    @{ Log = 'Directory Service'; Id = 2881; Severity = 'High'
       Title     = 'a corrupt up-to-dateness vector was found and replication was switched off'
       RootCause = 'Windows found a corrupt up-to-dateness vector on this DC and disabled replication on it.'
       Impact    = 'This DC neither sends nor receives changes.'
       Fix       = 'Microsoft: demote the DC and promote it again.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8456-8457' }
    @{ Log = 'Directory Service'; Id = 1393; Severity = 'High'
       Title     = 'directory updates fail because the disk is full'
       RootCause = 'The volume that holds the directory database or its logs ran out of space, and Windows disabled replication on this DC.'
       Impact    = 'This DC neither sends nor receives changes.'
       Fix       = 'Free space on the volumes of ntds.dit and its log files, then check Dsa Not Writable and whether replication is back on.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-8456-8457' }
    @{ Log = 'Directory Service'; Id = 1311; Severity = 'Medium'
       Title     = 'the KCC cannot build a replication topology that reaches every site'
       RootCause = 'The KCC found that the site links do not connect all sites, or that DCs it needs cannot be replicated with. Microsoft lists: a site that is in no site link, site links that do not connect to each other, preferred bridgehead servers that are offline, and replication failures.'
       Impact    = 'Some sites do not receive changes from the others.'
       Fix       = 'Check that every site is in a site link and that the links connect all sites, remove preferred bridgehead servers, and resolve the replication failures the other checks report.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/troubleshoot-event-id-1311-messages' }
    @{ Log = 'Directory Service'; Id = 1865; Severity = 'Medium'
       Title     = 'the KCC cannot reach one or more sites'
       RootCause = 'Logged on the DC that generates the inter-site topology while it finds no path to the sites the event lists, most often because the DCs of the sites cannot connect to each other, for example through blocked ports.'
       Impact    = 'The listed sites do not receive changes from this site.'
       Fix       = 'Test the connection to the bridgehead servers of the listed sites (portqry) and open the ports replication needs.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-not-work-event-1865' }
    @{ Log = 'Directory Service'; Id = 1925; Severity = 'Medium'
       Title     = 'a replication link could not be established'
       RootCause = 'The KCC tried to set up a replication link for a writable partition and failed. The event text carries the error, commonly 1722 (the RPC server is unavailable).'
       Impact    = 'The partition does not replicate over that link.'
       Fix       = 'Read the error code in the event and follow it. For 1722: check that the name of the source resolves and that the RPC ports between the two DCs are open.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/replication-error-1722-rpc-server-unavailable' }
    @{ Log = 'Directory Service'; Id = 2087; Severity = 'Medium'
       Title     = 'the name of a source DC could not be resolved'
       RootCause = 'This DC could not resolve the DNS name of a source DC to an address, so replication from that source failed.'
       Impact    = 'Changes from that source do not arrive directly.'
       Fix       = 'If the source DC no longer exists, clean up its metadata. If it does, test DNS (dcdiag /test:dns) and re-register its records.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/active-directory-replication-event-id-2087' }
    @{ Log = 'DFS Replication'; Id = 4012; Severity = 'High'
       Title     = 'SYSVOL replication stopped because the DC was disconnected for too long'
       RootCause = 'DFS Replication stopped replicating the folder because this DC had no contact with its partners for longer than MaxOfflineTimeInDays (60 by default).'
       Impact    = 'SYSVOL on this DC no longer changes: Group Policy and scripts served from it stay at the old state.'
       Fix       = 'Synchronise SYSVOL on this DC non-authoritatively (action sysvol-nonauthoritative-sync): set msDFSR-Enabled to FALSE on its SYSVOL subscription object, replicate the directory, run dfsrdiag pollad, then set it back to TRUE. Authoritative only when every DC of the domain is in this state.'
       Action    = 'sysvol-nonauthoritative-sync'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/group-policy/force-authoritative-non-authoritative-synchronization' }
    @{ Log = 'DFS Replication'; Id = 2213; Severity = 'Medium'
       Title     = 'DFS Replication stopped after an unclean shutdown and waits for a manual resume'
       RootCause = 'The DFS Replication database of a volume was not shut down cleanly. Replication on that volume stays stopped until somebody resumes it, and no later event 2214 reports that the recovery finished.'
       Impact    = 'SYSVOL on this DC does not replicate until replication is resumed.'
       Fix       = 'Back up the replicated folders, then run the resume command from the event text (ResumeReplication of DfsrVolumeConfig). To let DFS Replication recover by itself in future, set StopReplicationOnAutoRecovery to 0.'
       Url       = 'https://learn.microsoft.com/troubleshoot/windows-server/networking/dfsr-event-id-2213' }
)

function Get-ADTEventKnowledge {
    <# The known events of one log (all logs without -LogName), or the one event with -Id: Log / Id / Severity / Title / RootCause / Impact / Fix / Url, and Action where an action fixes it #>
    [CmdletBinding()]
    param(
        [string]$LogName,
        [int]$Id
    )

    $entries = @($script:ADTEventKnowledge | Where-Object { (-not $LogName -or $_.Log -eq $LogName) -and (-not $Id -or $_.Id -eq $Id) })
    foreach ($entry in $entries) { $row = @{ Action = $null }; foreach ($key in $entry.Keys) { $row[$key] = $entry[$key] }; [pscustomobject]$row }
}
