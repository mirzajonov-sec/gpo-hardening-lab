# Pull the Security events relevant to the enumeration test from this project.
# Run as Administrator on the target host.

param(
    [string]$AttackerIp = "192.168.56.1",
    [int]$MaxEvents = 500
)

Write-Host "Failed / anonymous logons (4625, 4624):" -ForegroundColor Cyan
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625,4624} -MaxEvents $MaxEvents |
    Where-Object { $_.Message -match [regex]::Escape($AttackerIp) } |
    Select-Object TimeCreated, Id, @{n='Summary';e={($_.Message -split "`n")[0]}} |
    Format-Table -AutoSize

Write-Host "`nFirewall connection / drop events (5156, 5152), if enabled:" -ForegroundColor Cyan
try {
    Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5152,5156} -MaxEvents $MaxEvents -ErrorAction Stop |
        ForEach-Object {
            $m = $_.Message
            [pscustomobject]@{
                Id  = $_.Id
                Src = [regex]::Match($m, 'Source Address:\s+(\S+)').Groups[1].Value
            }
        } | Where-Object { $_.Src -eq $AttackerIp } |
        Group-Object Id | Select-Object Name, Count
}
catch {
    Write-Host "No Filtering Platform events found (subcategory likely disabled)." -ForegroundColor Yellow
}
