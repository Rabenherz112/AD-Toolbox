# Changelog

All notable changes to this project will be documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),

## [v0.3.0-alpha] - 2027-01-01

I have a replication joke, but not every DC will get it at the same time.

### New diagnostics

#### Replication Partner Status

Reads the inbound replication links of every DC and reports the failing ones, with the error explained and the fault placed on the destination, the source or the pair.

#### Replication State of Each DC

Reports a DC on which replication is switched off, by Windows itself (`Dsa Not Writable`) or in its options, and DCs without strict replication consistency.

#### Replication Convergence

Shows from the up-to-dateness vectors how current every DC is with the changes of every other DC, through any number of hops and without writing to the directory.

#### Replication Topology

Checks what the KCC builds replication from: topology generation switched off in a site, sites without a site link, manual or disabled connections, preferred bridgehead servers and subnets without a site.

#### Leftovers of Removed Domain Controllers

Finds what a DC leaves behind when it is removed without cleanup: FSMO roles that still point at it, NTDS Settings that no longer resolve, connections that pull from it and empty server objects.

#### Replication Warning Events

Looks in the Directory Service and DFS Replication logs of every DC for 13 events that announce serious trouble, such as USN rollback, lingering objects or stopped SYSVOL replication.

#### SYSVOL Replication State

Checks on each DC that SYSVOL and NETLOGON are shared, that the DFS Replication service runs, and that DFSR replicates the SYSVOL folder and is not waiting for a manual resume.

#### Group Policy Consistency

Compares every Group Policy object in the directory with its folder in SYSVOL on each DC, and the DCs of a domain with each other.

### New actions

#### Enable Strict Replication Consistency *(Disruptive)*

Sets `Strict Replication Consistency` to 1 on the DCs in scope, and leaves out a DC that logged event 1388, because lingering objects have to be removed first.

#### Re-synchronise SYSVOL of One DC *(HighRisk)*

Performs Microsoft's non-authoritative SYSVOL synchronisation on one named DC, after checking that another writable DC of the domain has a healthy SYSVOL.

#### Find Lingering Objects on One DC *(LowImpact)*

Compares every partition of one DC with a reference DC via `repadmin /removelingeringobjects /advisory_mode` and reports the count per partition, without removing anything.

### Engine

- Addition of `Get-ADTReplicationNeighbor`, `Get-ADTReplicationReadFailure` and `Get-ADTTombstoneLifetime` (`lib/Replication.ps1`) to read replication state without the ActiveDirectory module
- 17 more replication error codes in the knowledge base (5, 1127, 1396, 1753, 1818, 1908, 8333, 8418, 8446, 8452, 8464, 8477, 8524, 8545, 8589, 8606, -2146893022)
- The knowledge base entries for 1256, 8240, 8451, 8453, 8456 and 8457 now follow Microsoft's articles and link the article of each code
- Addition of `lib/DcRead.ps1`: `Get-ADTDirectoryObject` and `Get-ADTSiteTopology` (LDAP), `Get-ADTDcState` (registry and WMI over DCOM), `Get-ADTDcEvent` (remote event log), `Get-ADTSysvolGpo` (SYSVOL over SMB) and `Get-ADTDcReadFailure`, plus `Get-ADTReplicationCursor` and `Get-ADTEventKnowledge`
- New setting `Thresholds.ReplicationEventDays` (default 7)
- Addition of `lib/DcWrite.ps1`: `Set-ADTDcRegistryValue` and `Invoke-ADTDcMethod` (DCOM), `Set-ADTDirectoryAttribute` (LDAP), `Get-ADTDcEventData`, `Get-ADTDcEventMark` and `Wait-ADTDcEvent` (wait for the event that confirms a change), and `Select-ADTTargetDc`
- `Get-ADTSiteTopology` also returns the GUID and the computer account of each DC; `Get-ADTDirectoryObject` takes `-SearchBase`
- The findings for missing strict replication, SYSVOL in the error state, event 4012, event 1988 and error 8606 now name the action that deals with them
- New setting `Thresholds.SysvolSyncWaitMinutes` (default 10)

### Fixes

- When a check cannot reach a domain controller, you now get the reason (wrong permissions, authentication failure, ...) with advice
- Console, HTML, and CSV reports all show Evidence again, so findings like "1 DC missing" actually name which one
- Evidence is readable in the console: one fact per line (or one row per DC / forwarder), with wrapping
- DNS checks name the controllers involved, call out RODCs when relevant
- Several DNS findings showed the wrong evidence or none at all (aging settings, zone sync mismatches, SRV/A lookups, conditional forwarder targets). Those now show what was actually checked, and DCs that did not answer are listed instead of quietly dropped
- A DC without the DNS Server role is reported as "not checked" (Info), not as an error
- Suggested fixes no longer leave `<target>` or `<fqdn>` placeholders in the text
- `set-dns-secure-updates` works unattended again
- Settings are now loaded from `config\config.json` (previously ignored)
- Permission / domain-access advice now says to run as a user with the right rights (instead of suggesting `-Credential`)
- `force-replication` no longer treats `repadmin`'s success text ("SyncAll terminated with no errors") as a failure
- Knowledge base entry 8453 no longer links a non-existent `repair-secure-channel` action
- The `_msdcs` CNAME check never ran because the DSA GUID was read from a property that does not exist. It does now, and says so when the GUID is not available
- `dns-dc-srv-record` no longer takes an SOA answer (name exists, record does not) for a present SRV, A or CNAME record
- `-Server DC1` no longer selects `DC10` as well, and a `-Server` that matches no DC gives a warning
- `-Domain` and `-Credential` are no longer ignored when the ActiveDirectory module is missing
- With `-Forest`, domain-scoped zones and conditional forwarders are only expected in their own domain, DCs of other domains are recognised as DNS servers, and DNS hygiene covers the zones of every domain
- `-ReadOnly` now applies to `-Run`, `-Area` and the menu, not only to `-FullTest`
- Unknown `-Run` / `-Area` names give a warning instead of being skipped silently
- `enable-dns-scavenging` finds zones the PDC emulator does not host, and reports when aging could not be enabled
- `force-replication` no longer reads the German success text as a failure
- "Access is denied" from `repadmin` / `nltest` is no longer explained as a WinRM problem
- The confirmation prompt of an action names the action and its target again
- The menu no longer closes on an empty baseline path, an oversized number, or a module without findings
- JSON reports are always an array, also with one or no finding
- Remoting and DNS failures are recognised by their error code, so the explanations also work on non-English systems
- RODCs are no longer reported as missing from the domain-wide LDAP SRV record, which they never register. Their site record is checked instead
- `dns-conditional-forwarders` no longer counts a target as working when it only answers with the SOA of a parent zone
- Drift compare no longer lists findings of modules that did not run as resolved
- An unhandled engine error exits with 3 as documented, not 1, and an unreadable `config.json` gives a warning
- Error codes are no longer picked out of GUIDs and IP addresses, and 1722 (RPC server unavailable) is explained
- Failed DNS server queries show the cause (for example "RPC server is unavailable, error 1722"), which the cmdlets leave out of their message
- Checks that run on a DC work without WinRM when AD-Toolbox is started on that DC
- More WinRM errors are explained: something else answering on the WinRM port, and a computer that cannot be found
- `dns-configuration-hygiene` also reports reverse zones that accept nonsecure updates (Low)
- `dns-zone-sync` no longer compares `TrustAnchors` like a normal zone
- `dc-dns-client-settings` no longer reports the IPv6 entry (`::1`) of an interface as an interface without an alternate DNS server
- `enable-dns-scavenging` no longer turns on aging for all zones created later
- JSON reports contain the time as ISO 8601, also from PowerShell 5.1
- Log lines are no longer lost when another program holds the log file for a moment
- An `OutputPath` starting with `..` in the config is resolved correctly
- `dns-dc-srv-record` no longer reports records as missing when the DNS server did not answer. All unanswered lookups are one Medium finding now
- `dns-dc-srv-record` checks the locator records of every domain with `-Forest`, and reports a `_msdcs` CNAME that points to another host
- `dns-configuration-hygiene` reads the zones of every DNS server, so insecure file-based zones and zones of the same name in two domains are no longer missed
- `dns-configuration-hygiene` rates scavenging per domain with `-Forest`, reports DCs without the DNS Server role as Info, and no longer calls scavenging stalled before its first sweep
- `dns-zone-sync` and `dns-conditional-forwarders` no longer report zones in a custom partition as missing on DCs outside of it
- `dns-zone-sync` recognises secondary copies of a file-based zone
- `dns-conditional-forwarders` no longer blames the network when the target servers answer but do not serve the zone
- `dc-dns-client-settings` no longer calls a DNS server "not a DC" when the DC list of another domain in the forest is unavailable, and ignores the `::1` entry in the loopback order check when the interface has IPv4 DNS servers

### Other

- Starter templates for new diagnostics and actions (`diagnostics/_template-diagnostic.ps1`, `actions/_template-action.ps1`)

## [v0.2.0-alpha] - 2026-09-04

I swear it's always DNS. So here are some checks.

### New diagnostics

#### DC Locator / SRV Record Integrity

Verifies that the DC Locators actually exist and are resolvable. It also actually not only checks the presence but instead also checks the LDAP SRV target list against the live DC list in both directions. Duplicate A records get flagged too.
This should detect any possible issues that a DC might now get correctly found in the DNS.

#### DC DNS Client Settings

Checks on each DC the DNS client configuration and flags public resolver, empty lists, servers that can't be shown to serve the AD zones, and the classic DNS island.

#### DNS Forwarders Reachable

Has each DC resolve a known-good public name through every forwarder it is configured to use (by default this is `microsoft.com`) to check for dead resolvers or firewall issues.

#### DNS Conditional Forwarders

Same idea per forwarded zone, does each target actually serve the zone it is supposed to (SOA check include), and is an AD-integrated forwarder present on every DC?

#### DNS Zone Synchronization

Checks the zone inventory of every DC and finds replication mismatches.

### New actions

#### Re-register DC DNS Records *(LowImpact)*

Registers a DCs DNS entries back into the DNS and checks them via `nltest`.

#### Force Replication *(LowImpact)*

Performs a `repadmin /syncall /AdeP` to converge all partitions.

### Engine

- Prereqs and the module loader now share a single PowerShell module list instead of having the requirements hard-coded
- DC objects now carry `ObjectGuid` in the Context available for checks to use
- Addition of `Get-ADTDomainControllerSet` and `Invoke-ADTRemote` utilities to support the new checks and actions

### Fixes

- `enable-dns-scavenging` now sets the scavenging interval *alongside* the state
- `dns-configuration-hygiene` limits aging checks to zones that accept dynamic updates

### Other

- Add placeholder `utilities/` for later use (and for me as a reminder)

## [v0.1.0-alpha] - 2026-08-16

This alpha marks the **core of AD-Toolbox as complete**. The framework that discovers modules and runs diagnostics/actions should now be finished.
Going forward, development is mainly **implementing check and action modules**.

### This release includes

- Modular engine: discovery, context, logging, invocation
- Interactive menu and unattended CLI (`-FullTest`, `-Run`, `-Area`, `-List`)
- Findings model with severity ranking and exit-code mapping
- Reporting: Console, HTML, JSON, CSV
- Optional run persistence and drift compare (`-SaveRun`, `-CompareTo`)
- Risk-tier confirmation gate for write actions

[unreleased]: https://github.com/Rabenherz112/AD-Toolbox/compare/v0.3.0-alpha...HEAD
[v0.3.0-alpha]: https://github.com/Rabenherz112/AD-Toolbox/compare/v0.2.0-alpha...v0.3.0-alpha
[v0.2.0-alpha]: https://github.com/Rabenherz112/AD-Toolbox/compare/v0.1.0-alpha...v0.2.0-alpha
[v0.1.0-alpha]: https://github.com/Rabenherz112/AD-Toolbox/releases/tag/v0.1.0-alpha
