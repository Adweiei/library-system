#Requires -RunAsAdministrator
<#
  ตั้งค่า Windows Firewall สำหรับเซิร์ฟเวอร์ระบบยืม-คืนหนังสือ
  - บล็อกการเข้าถึง TCP 5433 (PostgreSQL) จากภายนอก
  - บล็อกการเข้าถึง TCP 3100 (เว็บแอป) จากภายนอก (แอปผูก 127.0.0.1 อยู่แล้ว)
  - เปิดเฉพาะ TCP 443 (HTTPS) หากต้องการให้ reverse proxy รับจากภายนอก (ไม่บังคับ)
  รันด้วยสิทธิ์ Administrator: powershell -ExecutionPolicy Bypass -File scripts/setup-firewall.ps1
#>
param(
  [switch]$AllowHttps
)

$ErrorActionPreference = 'Stop'

function Remove-RuleIfExists([string]$name) {
  $existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
  if ($existing) { Remove-NetFirewallRule -DisplayName $name }
}

$rules = @(
  @{ Name = 'Library-Block-PostgreSQL-5433'; Port = 5433; Action = 'Block' },
  @{ Name = 'Library-Block-App-3100'; Port = 3100; Action = 'Block' }
)

foreach ($r in $rules) {
  Remove-RuleIfExists $r.Name
  New-NetFirewallRule -DisplayName $r.Name -Direction Inbound -Protocol TCP -LocalPort $r.Port -Action $r.Action -Profile Any | Out-Null
  Write-Host "Added rule: $($r.Name) (Inbound TCP $($r.Port) -> $($r.Action))"
}

if ($AllowHttps) {
  Remove-RuleIfExists 'Library-Allow-HTTPS-443'
  New-NetFirewallRule -DisplayName 'Library-Allow-HTTPS-443' -Direction Inbound -Protocol TCP -LocalPort 443 -Action Allow -Profile Any | Out-Null
  Write-Host 'Added rule: Library-Allow-HTTPS-443 (Inbound TCP 443 -> Allow)'
}

Write-Host 'Firewall rules applied.'
