# VS Code Advanced Hunting (KQL) — Complete Guide

Everything in one file: all KQL queries, the `.env` setup, the terminal runner
scripts, and how each piece works. Copy any code block straight into the
Microsoft Defender portal (**security.microsoft.com → Hunting → Advanced
hunting**) or run it from a terminal with the scripts at the end.

---

## Table of contents

1. [What this does](#1-what-this-does)
2. [Requirement → query map](#2-requirement--query-map)
3. [How detection works](#3-how-detection-works)
4. [The queries](#4-the-queries)
   - [01 — VS Code usage logs](#01--vs-code-usage-logs)
   - [02 — Installation path + version](#02--installation-path--version)
   - [03 — Extension details](#03--extension-details)
   - [04 — Common installation paths](#04--common-installation-paths)
   - [05 — Extensions on the common path](#05--extensions-on-the-common-path)
   - [06 — Device / user-specific search](#06--device--user-specific-search)
   - [07 — Comprehensive per-device report](#07--comprehensive-per-device-report)
   - [08 — (Reference) browser .crx extensions](#08--reference-browser-crx-extensions)
5. [What each question maps to](#5-what-each-question-maps-to)
6. [Running from the terminal](#6-running-from-the-terminal)
   - [What goes in `.env`](#what-goes-in-env)
   - [One-time Azure AD setup](#one-time-azure-ad-setup)
   - [`run.sh` (bash)](#runsh-bash)
   - [`run.ps1` (PowerShell)](#runps1-powershell)
   - [Usage examples](#usage-examples)

---

## 1. What this does

A modular set of **KQL / Advanced Hunting** queries (Microsoft Defender for
Endpoint / Microsoft 365 Defender / Sentinel) that inventories **Visual Studio
Code usage, installations, versions, and extensions** across the whole
organization — plus a terminal runner to execute any query and get results.

Each numbered requirement maps to exactly one query.

---

## 2. Requirement → query map

| # | Requirement                                   | Query |
|---|-----------------------------------------------|-------|
| 1 | Collect VS Code usage logs                    | 01 |
| 2 | Retrieve installation path + version          | 02 |
| 3 | Retrieve extension details                    | 03 |
| 4 | Identify common installation paths            | 04 |
| 5 | Map extensions to the common install path     | 05 |
| 6 & 7 | Device/User-specific search + output      | 06 |
| 8 | Comprehensive reporting                       | 07 (+ 04 & 05) |

---

## 3. How detection works

- **VS Code process** = `Code.exe`. The **main** process runs **without** a
  `--type=` command-line switch; renderer/gpu/utility helpers always carry
  `--type=...`. Every usage query filters `ProcessCommandLine !has "--type="`
  so one launch isn't counted many times.
- **Install path + version** come from `DeviceProcessEvents`
  (`FolderPath`, `ProcessVersionInfoProductVersion`), cross-checked against
  `DeviceTvmSoftwareInventory` for the installed version.
- **Extensions** live under the user profile:
  `C:\Users\<user>\.vscode\extensions\<publisher>.<name>-<version>\`
  (also `.vscode-insiders` and `.vscode-server`). Queries parse that folder
  name into **Extension ID** (`publisher.name`) and **Version**, keeping the
  full **Extension Install Path**. Detected via `DeviceFileEvents`.
- **Common path** analysis normalizes per-user paths — the username in
  `C:\Users\<name>\...` is replaced with `<user>` so all user-scoped installs
  collapse into one bucket and can be counted (that's how you get
  "58 of 60 devices on the same path").

> **Retention note:** `DeviceProcessEvents` / `DeviceFileEvents` telemetry is
> retained ~30 days in Advanced Hunting. Every query uses `ago(30d)`; widen only
> if your tenant has extended retention. `DeviceTvmSoftwareInventory` is a
> current-state snapshot (no time window needed).

---

## 4. The queries

### 01 — VS Code usage logs

> **Requirement #1:** every user running VS Code, with user name, device name,
> device ID, and activity timestamps.

```kql
// 01 - VS Code Usage Logs (Who is using VS Code, on which device, and when)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "Code.exe"
| where ProcessCommandLine !has "--type="          // keep only the main VS Code process
| extend UserName = coalesce(AccountUpn, AccountName)
| summarize
        FirstSeen     = min(Timestamp),
        LastSeen      = max(Timestamp),
        LaunchCount   = count()
    by UserName, DeviceName, DeviceId
| project UserName, DeviceName, DeviceId, FirstSeen, LastSeen, LaunchCount
| order by LastSeen desc
```

---

### 02 — Installation path + version

> **Requirement #2:** the VS Code install path and installed version for each
> user/device. Combines the running-process signal with the TVM software
> inventory as a version cross-check.

```kql
// 02 - VS Code Installation Details (Where is VS Code installed + which version)
let ProcessInstall =
    DeviceProcessEvents
    | where Timestamp > ago(30d)
    | where FileName =~ "Code.exe"
    | where ProcessCommandLine !has "--type="
    | extend UserName = coalesce(AccountUpn, AccountName)
    | summarize arg_max(Timestamp, FolderPath, ProcessVersionInfoProductVersion)
        by UserName, DeviceName, DeviceId
    | project UserName, DeviceName, DeviceId,
              VSCodeInstallPath = FolderPath,
              VSCodeVersion_Process = ProcessVersionInfoProductVersion,
              Timestamp;
let TvmInstall =
    DeviceTvmSoftwareInventory
    | where SoftwareName has "visual studio code" or SoftwareName has "vscode"
    | summarize arg_max(SoftwareVersion, SoftwareName) by DeviceId, DeviceName
    | project DeviceId, VSCodeVersion_TVM = SoftwareVersion, SoftwareName;
ProcessInstall
| join kind=leftouter TvmInstall on DeviceId
| extend VSCodeVersion = coalesce(VSCodeVersion_Process, VSCodeVersion_TVM)
| project UserName, DeviceName, DeviceId,
          VSCodeInstallPath, VSCodeVersion,
          VSCodeVersion_Process, VSCodeVersion_TVM,
          CollectedAt = Timestamp
| order by DeviceName asc
```

---

### 03 — Extension details

> **Requirement #3:** all installed extensions — name, ID, version, install
> path — with the owning user/device.

```kql
// 03 - VS Code Extension Details (Which extensions are installed + where)
DeviceFileEvents
| where Timestamp > ago(30d)
| where FolderPath has_any (@"\.vscode\extensions\",
                            @"\.vscode-insiders\extensions\",
                            @"\.vscode-server\extensions\")
| extend UserName = coalesce(InitiatingProcessAccountUpn, InitiatingProcessAccountName)
// Capture the full path up to (and including) the extension's own folder:
| extend ExtensionInstallPath = extract(@"(.*\\extensions\\[^\\]+)", 1, FolderPath)
// Capture just the extension folder name, e.g. "ms-python.python-2024.4.1":
| extend ExtFolder = extract(@"\\extensions\\([^\\]+)", 1, FolderPath)
| where isnotempty(ExtFolder)
// Split "<publisher>.<name>-<version>" into ID and Version:
| extend ExtensionVersion = extract(@"-(\d+\.\d+\.\d+[^\\]*)$", 1, ExtFolder)
| extend ExtensionId      = iff(isnotempty(ExtensionVersion),
                                extract(@"^(.*)-\d+\.\d+\.\d+", 1, ExtFolder),
                                ExtFolder)
| extend ExtensionName    = ExtensionId          // publisher.name is the canonical name
| where isnotempty(ExtensionId)
| summarize InstallStatus = make_set(ActionType, 10),
            LastSeen       = max(Timestamp)
    by UserName, DeviceName, DeviceId,
       ExtensionName, ExtensionId, ExtensionVersion, ExtensionInstallPath
| project UserName, DeviceName, DeviceId,
          ExtensionName, ExtensionId, ExtensionVersion,
          ExtensionInstallPath, InstallStatus, LastSeen
| order by DeviceName asc, ExtensionId asc
```

---

### 04 — Common installation paths

> **Requirement #4:** the most common install path and how many devices/users
> use each path (e.g. "58 of 60 devices"). Usernames are normalized to `<user>`
> so per-user installs count together.

```kql
// 04 - Identify Common Installation Paths (path ranking across the org)
DeviceProcessEvents
| where Timestamp > ago(30d)
| where FileName =~ "Code.exe"
| where ProcessCommandLine !has "--type="
| extend UserName = coalesce(AccountUpn, AccountName)
// Collapse per-user paths into a single comparable bucket:
| extend NormalizedInstallPath = replace_regex(FolderPath, @"(?i)C:\\Users\\[^\\]+", @"C:\Users\<user>")
| summarize
        DeviceCount = dcount(DeviceId),
        UserCount   = dcount(UserName),
        Devices     = make_set(DeviceName, 200),
        Users       = make_set(UserName, 200),
        Versions    = make_set(ProcessVersionInfoProductVersion, 20)
    by NormalizedInstallPath
| extend TotalDevices = toscalar(
        DeviceProcessEvents
        | where Timestamp > ago(30d)
        | where FileName =~ "Code.exe" and ProcessCommandLine !has "--type="
        | summarize dcount(DeviceId))
| extend PercentOfDevices = round(100.0 * DeviceCount / TotalDevices, 1)
| project NormalizedInstallPath, DeviceCount, PercentOfDevices, UserCount, Versions, Devices, Users
| order by DeviceCount desc
```

---

### 05 — Extensions on the common path

> **Requirement #5:** for the single most common install path, list every
> extension installed by the devices on that path.

```kql
// 05 - Map Extensions to the Common Installation Path
let Lookback = 30d;
// 1) The single most common (normalized) install path:
let CommonPath =
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "Code.exe" and ProcessCommandLine !has "--type="
    | extend NormalizedInstallPath = replace_regex(FolderPath, @"(?i)C:\\Users\\[^\\]+", @"C:\Users\<user>")
    | summarize DeviceCount = dcount(DeviceId) by NormalizedInstallPath
    | top 1 by DeviceCount
    | project NormalizedInstallPath;
// 2) Devices whose install path matches that common path:
let TargetDevices =
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "Code.exe" and ProcessCommandLine !has "--type="
    | extend NormalizedInstallPath = replace_regex(FolderPath, @"(?i)C:\\Users\\[^\\]+", @"C:\Users\<user>")
    | where NormalizedInstallPath in (CommonPath)
    | summarize arg_max(Timestamp, FolderPath) by DeviceId, DeviceName
    | project DeviceId, DeviceName, VSCodeInstallPath = FolderPath;
// 3) Extensions on those devices:
DeviceFileEvents
| where Timestamp > ago(Lookback)
| where FolderPath has_any (@"\.vscode\extensions\",
                            @"\.vscode-insiders\extensions\",
                            @"\.vscode-server\extensions\")
| extend ExtensionInstallPath = extract(@"(.*\\extensions\\[^\\]+)", 1, FolderPath)
| extend ExtFolder = extract(@"\\extensions\\([^\\]+)", 1, FolderPath)
| where isnotempty(ExtFolder)
| extend ExtensionVersion = extract(@"-(\d+\.\d+\.\d+[^\\]*)$", 1, ExtFolder)
| extend ExtensionId      = iff(isnotempty(ExtensionVersion),
                                extract(@"^(.*)-\d+\.\d+\.\d+", 1, ExtFolder),
                                ExtFolder)
| where isnotempty(ExtensionId)
| join kind=inner TargetDevices on DeviceId
| summarize
        DeviceCount   = dcount(DeviceId),
        Devices       = make_set(DeviceName, 200),
        Versions      = make_set(ExtensionVersion, 20),
        InstallPaths  = make_set(ExtensionInstallPath, 20)
    by ExtensionId, CommonInstallPath = tostring(VSCodeInstallPath)
| project ExtensionId, DeviceCount, Versions, CommonInstallPath, InstallPaths, Devices
| order by DeviceCount desc, ExtensionId asc
```

---

### 06 — Device / user-specific search

> **Requirement #6 & #7:** accept a **Device ID, Device Name, OR User Name** and
> return the full VS Code + extension picture for only that device/user.
> **Set your value in the `SearchValue` line** (or use `--search` with the
> runner, which fills it in for you).

```kql
// 06 - Device / User-Specific Search  (parameterized lookup)
// >>> SET THE SEARCH VALUE HERE <<<  (works for any of the three identifiers)
let SearchValue = "DESKTOP-EXAMPLE";   // e.g. "DESKTOP-AB12CD", a DeviceId GUID, or "jsmith@contoso.com"
let Lookback    = 30d;
// Resolve the target device(s) from whichever identifier was supplied:
let Target =
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "Code.exe" and ProcessCommandLine !has "--type="
    | extend UserName = coalesce(AccountUpn, AccountName)
    | where DeviceName =~ SearchValue
         or DeviceId   ==  SearchValue
         or UserName   =~ SearchValue
    | summarize arg_max(Timestamp, FolderPath, ProcessVersionInfoProductVersion, UserName)
        by DeviceId, DeviceName
    | project DeviceId, DeviceName, UserName,
              VSCodeInstallPath   = FolderPath,
              VSCodeVersion       = ProcessVersionInfoProductVersion,
              VSCodeCollectedAt   = Timestamp;
// Extensions for the resolved device(s):
DeviceFileEvents
| where Timestamp > ago(Lookback)
| where FolderPath has_any (@"\.vscode\extensions\",
                            @"\.vscode-insiders\extensions\",
                            @"\.vscode-server\extensions\")
| extend ExtensionInstallPath = extract(@"(.*\\extensions\\[^\\]+)", 1, FolderPath)
| extend ExtFolder = extract(@"\\extensions\\([^\\]+)", 1, FolderPath)
| where isnotempty(ExtFolder)
| extend ExtensionVersion = extract(@"-(\d+\.\d+\.\d+[^\\]*)$", 1, ExtFolder)
| extend ExtensionId      = iff(isnotempty(ExtensionVersion),
                                extract(@"^(.*)-\d+\.\d+\.\d+", 1, ExtFolder),
                                ExtFolder)
| extend ExtensionName    = ExtensionId
| summarize InstallStatus = make_set(ActionType, 10), ExtLastSeen = max(Timestamp)
    by DeviceId,
       ExtensionName, ExtensionId, ExtensionVersion, ExtensionInstallPath
| join kind=inner Target on DeviceId
// ---- Requirement #7: the exact output fields, one row per extension ----------
| project
        UserName,
        DeviceName,
        DeviceId,
        Timestamp = VSCodeCollectedAt,
        VSCodeInstallPath,
        VSCodeVersion,
        ExtensionInstallPath,
        ExtensionName,
        ExtensionId,
        ExtensionVersion,
        InstallStatus,
        ExtLastSeen
| order by ExtensionId asc
```

---

### 07 — Comprehensive per-device report

> **Requirement #8:** one row per device answering who / which device / where
> installed / which version / which extensions / where extensions live / when
> collected. (Pair with 04 and 05 for the org-wide "common path" summaries.)

```kql
// 07 - Comprehensive Org-Wide Report (one row per device, everything rolled up)
let Lookback = 30d;
// VS Code install + version + user, per device:
let VSCode =
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName =~ "Code.exe" and ProcessCommandLine !has "--type="
    | extend UserName = coalesce(AccountUpn, AccountName)
    | summarize arg_max(Timestamp, FolderPath, ProcessVersionInfoProductVersion, UserName)
        by DeviceId, DeviceName
    | project DeviceId, DeviceName, UserName,
              VSCodeInstallPath = FolderPath,
              VSCodeVersion     = ProcessVersionInfoProductVersion,
              CollectedAt       = Timestamp;
// Extensions rolled up per device:
let Extensions =
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where FolderPath has_any (@"\.vscode\extensions\",
                                @"\.vscode-insiders\extensions\",
                                @"\.vscode-server\extensions\")
    | extend ExtFolder = extract(@"\\extensions\\([^\\]+)", 1, FolderPath)
    | where isnotempty(ExtFolder)
    | extend ExtensionVersion = extract(@"-(\d+\.\d+\.\d+[^\\]*)$", 1, ExtFolder)
    | extend ExtensionId      = iff(isnotempty(ExtensionVersion),
                                    extract(@"^(.*)-\d+\.\d+\.\d+", 1, ExtFolder),
                                    ExtFolder)
    | extend ExtensionInstallPath = extract(@"(.*\\extensions\\[^\\]+)", 1, FolderPath)
    | where isnotempty(ExtensionId)
    | summarize
            ExtensionCount    = dcount(ExtensionId),
            Extensions        = make_set(strcat(ExtensionId, "@", ExtensionVersion), 500),
            ExtensionRootPath = take_any(extract(@"(.*\\extensions)\\", 1, FolderPath))
        by DeviceId;
VSCode
| join kind=leftouter Extensions on DeviceId
| project
        UserName,
        DeviceName,
        DeviceId,
        VSCodeInstallPath,
        VSCodeVersion,
        ExtensionRootPath,
        ExtensionCount,
        Extensions,
        CollectedAt
| order by DeviceName asc
```

---

### 08 — (Reference) browser .crx extensions

> The style reference you provided. Not VS Code, but kept so the "extension
> inventory" theme is complete — it tracks Chrome/Edge `.crx` packages.

```kql
// 08 - (Reference) Browser Extension Downloads - Chrome / Edge .crx
DeviceFileEvents
| where ActionType == "FileCreated"
| where FolderPath has_any (
        @"\Google\Chrome\User Data\Webstore Downloads\",
        @"\Microsoft\Edge\User Data\Webstore Downloads\")
| where FileName endswith ".crx"
| extend Browser = case(
        FolderPath has @"Google\Chrome",  "Chrome",
        FolderPath has @"Microsoft\Edge", "Edge",
        "Unknown")
| extend ExtensionId = extract(@"([a-z]{32})", 1, FileName)
| summarize arg_max(TimeGenerated, *) by DeviceName, FolderPath, FileName
| project
        TimeGenerated,
        DeviceName,
        Browser,
        ExtensionId,
        FileName,
        FolderPath,
        InitiatingProcessAccountName,
        InitiatingProcessFileName
| order by TimeGenerated desc
```

---

## 5. What each question maps to

- **Who** is using VS Code? → 01, 07
- **Which device**? → 01, 07
- **Where** is VS Code installed? → 02, 04
- **Which version**? → 02, 07
- **Which extensions** are installed? → 03, 05, 07
- **Where** are extensions installed? → 03, 06, 07
- **When** was it collected (timestamp)? → every query
- **Most common install path** across the org? → 04
- **Extensions on that common path**? → 05
- **Everything for a specific user/device** (by Device ID / Name / User Name)? → 06

---

## 6. Running from the terminal

You have two ways to run these:

- **Portal (no setup):** paste any query above into
  **security.microsoft.com → Hunting → Advanced hunting** and click *Run query*.
  You're already authenticated as yourself — nothing else needed.
- **Terminal (automatable):** use the `run.sh` / `run.ps1` scripts below. These
  need a `.env` with an Azure AD app's credentials (explained next).

### What goes in `.env`

The `.env` file holds **three values** — the credentials for an Azure AD (Entra
ID) app registration that lets the script call the Defender API:

```bash
# .env  (keep private — do NOT commit to git)
TENANT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"     # Microsoft 365 tenant (directory) ID
CLIENT_ID="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"     # app registration's Application (client) ID
CLIENT_SECRET="your-app-client-secret"              # a client secret generated for that app
```

| Variable | Where to find it (portal.azure.com → Entra ID → App registrations) |
|----------|--------------------------------------------------------------------|
| `TENANT_ID` | App → **Overview** → "Directory (tenant) ID" |
| `CLIENT_ID` | App → **Overview** → "Application (client) ID" |
| `CLIENT_SECRET` | App → **Certificates & secrets** → **New client secret** → copy the **Value** (shown once) |

> These are **only** needed for the terminal runner. Running queries in the
> Defender portal requires no `.env` at all.

### One-time Azure AD setup

1. **Entra ID → App registrations → New registration** — name it (e.g.
   `vscode-hunting`), register.
2. **API permissions → Add a permission → APIs my organization uses →**
   search **"Microsoft Threat Protection"** → **Application permissions** →
   check **`AdvancedHunting.Read.All`** → Add.
3. Click **Grant admin consent** (Global Admin / Security Admin required — the
   status must turn green).
4. **Certificates & secrets → New client secret** → copy the **Value** into
   `CLIENT_SECRET`.
5. `cp .env.example .env` and paste in the three values.

### `run.sh` (bash)

Requires `curl` and `jq`. Save as `run.sh`, then `chmod +x run.sh`.

```bash
#!/usr/bin/env bash
# run.sh - Run a .kql file against Microsoft 365 Defender Advanced Hunting.
#   ./run.sh queries/01_vscode_usage.kql
#   ./run.sh queries/06_device_user_specific_search.kql --search "DESKTOP-AB12"
#   ./run.sh queries/07_comprehensive_report.kql --out report.json
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -f "$SCRIPT_DIR/.env" ] && set -a && . "$SCRIPT_DIR/.env" && set +a

QUERY_FILE="${1:-}"; SEARCH_VALUE=""; OUT_FILE=""
shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --search) SEARCH_VALUE="$2"; shift 2;;
    --out)    OUT_FILE="$2";     shift 2;;
    *) echo "Unknown arg: $1" >&2; exit 1;;
  esac
done

if [ -z "$QUERY_FILE" ] || [ ! -f "$QUERY_FILE" ]; then
  echo "Usage: $0 <query.kql> [--search <DeviceId|DeviceName|UserName>] [--out file.json]" >&2
  exit 1
fi
: "${TENANT_ID:?set TENANT_ID}"; : "${CLIENT_ID:?set CLIENT_ID}"; : "${CLIENT_SECRET:?set CLIENT_SECRET}"

QUERY="$(cat "$QUERY_FILE")"
if [ -n "$SEARCH_VALUE" ]; then
  QUERY="$(printf '%s' "$QUERY" | sed -E "s/let SearchValue = \"[^\"]*\";/let SearchValue = \"${SEARCH_VALUE}\";/")"
fi

echo ">> Authenticating to tenant $TENANT_ID ..." >&2
TOKEN="$(curl -s -X POST "https://login.microsoftonline.com/${TENANT_ID}/oauth2/v2.0/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "client_id=${CLIENT_ID}" \
  -d "scope=https://api.security.microsoft.com/.default" \
  -d "client_secret=${CLIENT_SECRET}" \
  -d "grant_type=client_credentials" | jq -r '.access_token')"

if [ -z "$TOKEN" ] || [ "$TOKEN" = "null" ]; then
  echo "!! Failed to obtain access token. Check app registration / secret." >&2
  exit 2
fi

echo ">> Running: $QUERY_FILE" >&2
BODY="$(jq -n --arg q "$QUERY" '{Query: $q}')"
RESP="$(curl -s -X POST "https://api.security.microsoft.com/api/advancedhunting/run" \
  -H "Authorization: Bearer ${TOKEN}" \
  -H "Content-Type: application/json" \
  -d "$BODY")"

if [ -n "$OUT_FILE" ]; then
  printf '%s' "$RESP" | jq '.Results' > "$OUT_FILE"
  echo ">> Wrote $(printf '%s' "$RESP" | jq '.Results | length') rows to $OUT_FILE" >&2
else
  if printf '%s' "$RESP" | jq -e '.Results' >/dev/null 2>&1; then
    printf '%s' "$RESP" | jq -r '.Results'
  else
    echo "!! API error:" >&2
    printf '%s\n' "$RESP" | jq . >&2
    exit 3
  fi
fi
```

### `run.ps1` (PowerShell)

For PowerShell 7+ (Windows or cross-platform).

```powershell
# run.ps1 - Run a .kql file against Microsoft 365 Defender Advanced Hunting.
#   .\run.ps1 -QueryFile .\queries\01_vscode_usage.kql
#   .\run.ps1 -QueryFile .\queries\06_device_user_specific_search.kql -Search "DESKTOP-AB12"
#   .\run.ps1 -QueryFile .\queries\07_comprehensive_report.kql -Out report.csv
param(
  [Parameter(Mandatory = $true)][string]$QueryFile,
  [string]$Search = "",
  [string]$Out    = ""
)
$ErrorActionPreference = "Stop"

$TenantId = $env:TENANT_ID; $ClientId = $env:CLIENT_ID; $ClientSecret = $env:CLIENT_SECRET
if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
  throw "Set TENANT_ID, CLIENT_ID and CLIENT_SECRET environment variables first."
}
if (-not (Test-Path $QueryFile)) { throw "Query file not found: $QueryFile" }

$Query = Get-Content -Raw -Path $QueryFile
if ($Search) {
  $Query = [regex]::Replace($Query, 'let SearchValue = "[^"]*";', "let SearchValue = `"$Search`";")
}

Write-Host ">> Authenticating to tenant $TenantId ..." -ForegroundColor Cyan
$token = (Invoke-RestMethod -Method Post `
  -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
  -ContentType "application/x-www-form-urlencoded" `
  -Body @{
    client_id = $ClientId; scope = "https://api.security.microsoft.com/.default"
    client_secret = $ClientSecret; grant_type = "client_credentials"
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
```

### Usage examples

```bash
# Who is using VS Code across the org:
./run.sh queries/01_vscode_usage.kql

# Most common install paths (the "58 of 60" answer):
./run.sh queries/04_common_install_paths.kql

# Full detail for one device / user (Device ID, Device Name, or User Name):
./run.sh queries/06_device_user_specific_search.kql --search "DESKTOP-AB12CD"
./run.sh queries/06_device_user_specific_search.kql --search "jsmith@contoso.com"

# Save a comprehensive report to JSON:
./run.sh queries/07_comprehensive_report.kql --out vscode_report.json
```

The `--search` / `-Search` flag auto-injects your value into query 06's
`let SearchValue = "...";` line, so you never have to edit the file.

---

### Caveats

- Extension parsing assumes the standard `publisher.name-version` folder layout.
  Portable/zipped VS Code or a custom `--extensions-dir` won't be caught — treat
  03/05/07 as high-coverage but not 100% guaranteed.
- Keep `.env` out of source control (add it to `.gitignore`); the client secret
  is a live credential.
