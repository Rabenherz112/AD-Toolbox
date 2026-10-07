#Requires -Version 5.1
<#
    Action (Disruptive): Enable DNS scavenging + zone aging

    Enables server-level scavenging on ONE designated DNS server, or enables aging on a single
    zone. Disruptive because scavenging will, over time, DELETE stale records - intervals must be sane.
    Linked from dns-configuration-hygiene

    Target resolution (findings from that diagnostic target either a server or a zone):
      * a known DC name/hostname -> designate that server as the scavenging server
      * anything else that resolves to a zone -> enable aging on that zone only
      * empty -> the PDC emulator, plus aging on the domain zone
#>
@{
    Kind              = 'Action'
    Id                = 'enable-dns-scavenging'
    Name              = 'Enable DNS Scavenging + Aging'
    Area              = 'DNS'
    Synopsis          = 'Designate a scavenging DNS server, or enable aging on a zone'
    RiskLevel         = 'Disruptive'
    RequiresElevation = $true
    Requires          = @('DnsServer')

    Run = {
        param($Context, $Target)
        # DnsServer is loaded centrally by the engine (declared via Requires)

        $pdc = if ($Context.Fsmo.PDCEmulator) {
            $Context.Fsmo.PDCEmulator
        } else {
            ($Context.DomainControllers | Select-Object -First 1).HostName # first DC
        }
        if (-not $pdc) { return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DNS server available') }

        $Target = [string]($Target | Select-Object -First 1)

        # Is the target one of our DCs, or a zone name?
        $dcMatch = $Context.DomainControllers | Where-Object { $_.Name -eq $Target -or $_.HostName -eq $Target } | Select-Object -First 1
        $zoneName = $null
        if ($Target -and -not $dcMatch) {
            # The PDC emulator does not have to host the zone, so try every writable DC (PDC emulator first)
            $candidates = @(@($pdc) + @($Context.DomainControllers | Where-Object { -not $_.IsRODC -and $_.HostName -ne $pdc } | ForEach-Object { $_.HostName }))
            $errors     = @()
            foreach ($candidate in $candidates) {
                try {
                    $zoneName   = (Get-DnsServerZone -ComputerName $candidate -Name $Target -ErrorAction Stop).ZoneName
                    $zoneServer = $candidate
                    break
                } catch {
                    $errors += "${candidate}: $(Get-ADTErrorText $_)"
                }
            }
            if (-not $zoneName) {
                return (New-ADTFinding -Severity Info -Area DNS -Target $Target `
                        -Title "'$Target' is neither a known DC nor a DNS zone" -Evidence $errors)
            }
        }

        # Zone-only mode: aging is a replicated zone property, so it is set once on any writable server
        if ($zoneName) {
            if ($Context.WhatIf) {
                return (New-ADTFinding -Severity Info -Area DNS -Target $zoneName -Title "WhatIf: would enable aging on zone '$zoneName'")
            }
            try {
                Set-DnsServerZoneAging -ComputerName $zoneServer -Name $zoneName -Aging $true -ErrorAction Stop
                return (New-ADTFinding -Severity OK -Area DNS -Target $zoneName -Title "Aging enabled on zone '$zoneName'" `
                        -RootCause 'Records only start carrying timestamps from now on; nothing is scavenged until a designated scavenging server runs the sweep.')
            } catch {
                return (New-ADTFinding -Severity High -Area DNS -Target $zoneName -Title "Failed to enable aging on zone '$zoneName'" -Evidence (Get-ADTErrorText $_))
            }
        }

        # Server mode: designate a scavenging server. RODCs cannot scavenge an AD-integrated zone
        $dc = if ($dcMatch) { $dcMatch.HostName } else { $pdc }
        $domainZone = if ($dcMatch.Domain) { $dcMatch.Domain } else { $Context.Domain }
        if ($dcMatch -and $dcMatch.IsRODC) {
            return (New-ADTFinding -Severity Info -Area DNS -Target $dcMatch.Name `
                    -Title "$($dcMatch.Name) is an RODC and cannot scavenge AD-integrated zones" `
                    -Remediation 'Designate a writable DC (the PDC emulator is the usual choice) as the scavenging server instead.')
        }

        # ScavengingInterval alone turns the sweep on. ScavengingState is left as it is: despite its name it
        # sets whether NEW zones start with aging enabled, which nobody asked for here. 7 days is the DNS default
        $interval = [timespan]::FromDays(7)
        if ($Context.WhatIf) {
            return (New-ADTFinding -Severity Info -Area DNS -Target $dc -Title "WhatIf: would designate $dc as scavenging server (interval $interval) and enable aging on zone '$domainZone'")
        }
        try {
            Set-DnsServerScavenging -ComputerName $dc -ScavengingInterval $interval -ErrorAction Stop
            $aged = ''
            $agingFailed = $null
            try {
                Set-DnsServerZoneAging -ComputerName $dc -Name $domainZone -Aging $true -ErrorAction Stop
                $aged = "; aging enabled on $domainZone"
            } catch {
                $agingFailed = New-ADTFinding -Severity Medium -Area DNS -Target $domainZone `
                    -Title "Aging could not be enabled on zone '$domainZone'" `
                    -Evidence @("Server: $dc", "Error:  $(Get-ADTErrorText $_)") `
                    -RootCause "Scavenging was enabled on $dc, but the zone itself refused the aging setting." `
                    -Impact 'The sweep runs but skips this zone, so its stale records are never removed.' `
                    -Remediation "Fix the error shown, then run this action again with '$domainZone' as the target."
            }
            return @((New-ADTFinding -Severity OK -Area DNS -Target $dc -Title "DNS scavenging enabled on $dc (interval $interval)$aged" `
                    -RootCause 'Confirm RefreshInterval/NoRefreshInterval are appropriate before stale records age out. One designated scavenging server is enough - its deletions replicate to the other DCs.'), $agingFailed)
        } catch {
            return (New-ADTFinding -Severity High -Area DNS -Target $dc -Title "Failed to enable scavenging on $dc" -Evidence (Get-ADTErrorText $_))
        }
    }
}
