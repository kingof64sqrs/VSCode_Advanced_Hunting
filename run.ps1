<#
=============================================================================
 run.ps1 - Run a .kql file against Microsoft 365 Defender Advanced Hunting
           from PowerShell (Windows / cross-platform PowerShell 7+).

 USAGE:
   .\run.ps1 -QueryFile .\queries\01_vscode_usage.kql
   .\run.ps1 -QueryFile .\queries\06_device_user_specific_search.kql -Search "DESKTOP-AB12"
   .\run.ps1 -QueryFile .\queries\07_comprehensive_report.kql -Out report.csv

 PREREQUISITES (one-time):
   Azure AD app with API permission "AdvancedHunting.Read.All" (Application),
   admin-consented. Then set env vars TENANT_ID, CLIENT_ID, CLIENT_SECRET.

 Docs: https://learn.microsoft.com/defender-xdr/api-advanced-hunting
=============================================================================
#>
param(
  [Parameter(Mandatory = $true)][string]$QueryFile,
  [string]$Search = "",
  [string]$Out    = ""
)

$ErrorActionPreference = "Stop"

$TenantId     = $env:TENANT_ID
$ClientId     = $env:CLIENT_ID
$ClientSecret = $env:CLIENT_SECRET
if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
  throw "Set TENANT_ID, CLIENT_ID and CLIENT_SECRET environment variables first."
}
if (-not (Test-Path $QueryFile)) { throw "Query file not found: $QueryFile" }

# Read query; optionally inject the -Search value into query 06's placeholder.
$Query = Get-Content -Raw -Path $QueryFile
if ($Search) {
  $Query = [regex]::Replace($Query, 'let SearchValue = "[^"]*";', "let SearchValue = `"$Search`";")
}

Write-Host ">> Authenticating to tenant $TenantId ..." -ForegroundColor Cyan
$token = (Invoke-RestMethod -Method Post `
  -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
  -ContentType "application/x-www-form-urlencoded" `
  -Body @{
    client_id     = $ClientId
    scope         = "https://api.security.microsoft.com/.default"
    client_secret = $ClientSecret
    grant_type    = "client_credentials"
  }).access_token

Write-Host ">> Running: $QueryFile" -ForegroundColor Cyan
$resp = Invoke-RestMethod -Method Post `
  -Uri "https://api.security.microsoft.com/api/advancedhunting/run" `
  -Headers @{ Authorization = "Bearer $token" } `
  -ContentType "application/json" `
  -Body (@{ Query = $Query } | ConvertTo-Json)

$rows = $resp.Results
Write-Host (">> {0} rows returned" -f ($rows | Measure-Object).Count) -ForegroundColor Green

if ($Out) {
  if ($Out -like "*.csv") { $rows | Export-Csv -NoTypeInformation -Path $Out }
  else                    { $rows | ConvertTo-Json -Depth 6 | Out-File $Out }
  Write-Host ">> Wrote $Out" -ForegroundColor Green
} else {
  $rows | Format-Table -AutoSize
}
