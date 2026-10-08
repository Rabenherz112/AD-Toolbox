#Requires -Version 5.1
<#
    Action (Disruptive): Set a DNS zone to Secure-only dynamic updates

    Changes an AD-integrated primary zone's dynamic update mode to "Secure only". Disruptive
    because any non-domain-joined host relying on nonsecure dynamic updates would stop updating
    its record. Linked from dns-configuration-hygiene

    Target resolution:
      * a known DC name/hostname -> the zone of its domain, set on that DC
      * anything else            -> a zone name, set on the first writable DNS server that hosts it (PDC emulator first)
      * empty                    -> the domain zone, set on the PDC emulator
#>
@{
    Kind              = 'Action'
    Id                = 'set-dns-secure-updates'
    Name              = 'Set DNS zone to Secure dynamic updates'
    Area              = 'DNS'
    Synopsis          = 'Set a zone DynamicUpdate to Secure on a DNS server'
    RiskLevel         = 'Disruptive'
    RequiresElevation = $true
    Requires          = @('DnsServer')

    Run = {
        param($Context, $Target)
        # DnsServer is loaded centrally by the engine (declared via Requires)

        # Writable DNS servers, PDC emulator first, RODCs are excluded (only hold a read-only copy of the zone)
        $pdc = $Context.Fsmo.PDCEmulator
        $writableDnsServers = @(@($Context.DomainControllers | Where-Object { $_.HostName -eq $pdc }) + @($Context.DomainControllers | Where-Object { $_.HostName -ne $pdc }) |
                    Where-Object { -not $_.IsRODC } | ForEach-Object { $_.HostName })
        if ($writableDnsServers.Count -eq 0 -and $pdc) { $writableDnsServers = @($pdc) }
        if ($writableDnsServers.Count -eq 0) { return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No writable DNS server available') }

        $Target  = [string]($Target | Select-Object -First 1)
        $dcMatch = $Context.DomainControllers | Where-Object { $_.Name -eq $Target -or $_.HostName -eq $Target } | Select-Object -First 1

        if ($dcMatch) {
            if ($dcMatch.IsRODC) {
                return (New-ADTFinding -Severity Info -Area DNS -Target $dcMatch.Name `
                        -Title "$($dcMatch.Name) is an RODC and cannot change zone settings" `
                        -Remediation 'Target a writable DC, or pass the zone name instead.')
            }
            $dnsServer = $dcMatch.HostName
            $zone = if ($dcMatch.Domain) { $dcMatch.Domain } else { $Context.Domain }
        }
        elseif ($Target) {
            # A zone name: use the first writable server that hosts it
            $dnsServer = $null
            $zone = $null
            $errors = @()
            foreach ($candidateServer in $writableDnsServers) {
                try {
                    $zone = (Get-DnsServerZone -ComputerName $candidateServer -Name $Target -ErrorAction Stop).ZoneName
                    $dnsServer = $candidateServer
                    break
                } catch {
                    $errors += "${candidateServer}: $(Get-ADTErrorText $_)"
                }
            }
            if (-not $dnsServer) {
                return (New-ADTFinding -Severity Info -Area DNS -Target $Target `
                        -Title "'$Target' is neither a known DC nor a zone on any writable DNS server" `
                        -Evidence $errors `
                        -Remediation 'Pass the zone name exactly as the DNS server lists it, or a DC name to secure the domain zone on that DC.')
            }
        }
        else {
            $dnsServer = $writableDnsServers[0]
            $zone = $Context.Domain
        }
        if (-not $zone) {
            return (New-ADTFinding -Severity Info -Area DNS -Target 'Domain' -Title 'No DNS zone to secure' `
                    -RootCause 'The domain name is unknown and no zone was given as the target.')
        }

        if ($Context.WhatIf) {
            return (New-ADTFinding -Severity Info -Area DNS -Target $zone -Title "WhatIf: would set zone '$zone' to Secure dynamic updates on $dnsServer")
        }
        try {
            Set-DnsServerPrimaryZone -Name $zone -ComputerName $dnsServer -DynamicUpdate 'Secure' -ErrorAction Stop
            return (New-ADTFinding -Severity OK -Area DNS -Target $zone -Title "Zone '$zone' set to Secure dynamic updates" -Evidence "Set on: $dnsServer")
        } catch {
            return (New-ADTFinding -Severity High -Area DNS -Target $zone -Title "Failed to set Secure updates on '$zone'" `
                    -Evidence @("Server: $dnsServer", "Error:  $(Get-ADTErrorText $_)"))
        }
    }
}
