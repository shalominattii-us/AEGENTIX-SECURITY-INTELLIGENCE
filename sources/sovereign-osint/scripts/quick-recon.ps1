#Requires -Version 5.1
<#
.SYNOPSIS
    Quick recon wrapper for Windows hosts without Docker.
#>
param(
    [Parameter(Mandatory=$true)][string]$Target,
    [string]$OutDir = ".\output"
)
New-Item -ItemType Directory -Path $OutDir -Force | Out-Null

Write-Host "[+] SOVEREIGN OSINT Quick Recon — $Target" -ForegroundColor Cyan

Write-Host "[*] DNS Resolution..."
Resolve-DnsName -Name $Target -ErrorAction SilentlyContinue | 
    Select-Object Name,Type,IPAddress | 
    Export-Csv -Path "$OutDir\dns.csv" -NoTypeInformation

Write-Host "[*] Port Scan (top 100)..."
$ports = 21,22,23,25,53,80,110,143,443,445,3306,3389,5432,8080,8443
$results = foreach ($p in $ports) {
    $tcp = Test-NetConnection -ComputerName $Target -Port $p -WarningAction SilentlyContinue
    [PSCustomObject]@{ Port=$p; Open=$tcp.TcpTestSucceeded; ResponseTime=$tcp.PingReplyDetails.RoundtripTime }
}
$results | Export-Csv -Path "$OutDir\ports.csv" -NoTypeInformation

Write-Host "[+] Recon complete. Output in $OutDir" -ForegroundColor Green
