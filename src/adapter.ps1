# Embedded by the Windows executable. The caller supplies $index and $restore.
$ErrorActionPreference = 'Stop'
try {
    $adapter = Get-NetAdapter -InterfaceIndex $index
    $id = ([guid]$adapter.InterfaceGuid).ToString('B')
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$id"
    $marker = 'SteamSNIProxyAutomaticDNS'
    $state = Get-ItemProperty -LiteralPath $key
    $servers = @('8.8.8.8','8.8.4.4')
    $dns = Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4
    if ($restore) {
        if ($state.$marker -ne 1 -or ($dns.ServerAddresses -join ',') -ne ($servers -join ',')) {
            throw 'No matching application-owned IPv4 settings. Review Windows DNS settings.'
        }
        Set-DnsClientServerAddress -InputObject $dns -ResetServerAddresses
        if ((Get-ItemProperty -LiteralPath $key).NameServer) { throw 'Reset verification failed' }
        Remove-ItemProperty -LiteralPath $key -Name $marker
    } else {
        if ($state.NameServer -or $state.$marker -or $state.EnableDHCP -ne 1) {
            throw 'Only automatic IPv4 DNS on a DHCP adapter is supported.'
        }
        New-ItemProperty -LiteralPath $key -Name $marker -Value 1 -PropertyType DWord | Out-Null
        try {
            Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $servers
            $current = Get-DnsClientServerAddress -InterfaceIndex $index -AddressFamily IPv4
            if (($current.ServerAddresses -join ',') -ne ($servers -join ',')) { throw 'Verification failed' }
        } catch {
            if (!(Get-ItemProperty -LiteralPath $key).NameServer) {
                Remove-ItemProperty -LiteralPath $key -Name $marker
            }
            throw
        }
    }
    Write-Output "Adapter $index ($($adapter.Name)) updated."
} catch {
    [Console]::Error.WriteLine("Adapter $index failed. $($_.Exception.Message)")
    exit 1
}
