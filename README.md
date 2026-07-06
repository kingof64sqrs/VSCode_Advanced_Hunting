# VS Code Advanced Hunting (KQL) — Org-Wide Inventory

A complete, modular set of **KQL / Advanced Hunting** queries (Microsoft Defender
for Endpoint / Microsoft 365 Defender / Sentinel) that inventories **Visual
Studio Code usage, installations, versions, and extensions** across the whole
organization — plus a terminal runner to execute any query and get results.

Each numbered requirement maps to exactly one query file.

## Folder layout

```
VSCode_Advanced_Hunting/
├── README.md                    ← you are here
├── run.sh                       ← terminal runner (bash + curl + jq)
├── run.ps1                      ← terminal runner (PowerShell 7+)
├── .env.example                 ← copy to .env, add your Azure AD app creds
└── queries/
    ├── 01_vscode_usage.kql              # Who uses VS Code, on which device, when
    ├── 02_vscode_installation.kql       # Install path + installed version per device
    ├── 03_vscode_extensions.kql         # All extensions: name, id, version, path
    ├── 04_common_install_paths.kql      # Rank install paths (e.g. 58/60 devices)
    ├── 05_extensions_by_common_path.kql # Extensions on the most common install path
    ├── 06_device_user_specific_search.kql # Full detail for ONE device/user (parameter)
    ├── 07_comprehensive_report.kql      # Per-device master report (all fields)
    └── 08_browser_extensions_reference.kql # (bonus) Chrome/Edge .crx style reference
```

## Requirement → query map

| # | Requirement                                   | File |
|---|-----------------------------------------------|------|
| 1 | Collect VS Code usage logs                    | `01_vscode_usage.kql` |
| 2 | Retrieve installation path + version          | `02_vscode_installation.kql` |
| 3 | Retrieve extension details                    | `03_vscode_extensions.kql` |
| 4 | Identify common installation paths            | `04_common_install_paths.kql` |
| 5 | Map extensions to the common install path     | `05_extensions_by_common_path.kql` |
| 6 & 7 | Device/User-specific search + output      | `06_device_user_specific_search.kql` |
| 8 | Comprehensive reporting                       | `07_comprehensive_report.kql` (+ 04 & 05) |

## How detection works (important background)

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
  name into **Extension ID** (`publisher.name`) and **Version**, and keep the
  full **Extension Install Path**. Detected via `DeviceFileEvents`.
- **Common path** analysis normalizes per-user paths — the username in
  `C:\Users\<name>\...` is replaced with `<user>` so all user-scoped installs
  collapse into one bucket and can be counted (that's how you get
  "58 of 60 devices on the same path").

> **Retention note:** `DeviceProcessEvents` / `DeviceFileEvents` telemetry is
> retained ~30 days in Advanced Hunting. Every query uses `ago(30d)`; widen only
> if your tenant has extended retention. `DeviceTvmSoftwareInventory` is a
> current-state snapshot (no time window needed).

## Running from the terminal

### 1. One-time setup
1. Register an Azure AD app → API permissions → **Microsoft Threat Protection**
   → Application permission **`AdvancedHunting.Read.All`** → *Grant admin consent*.
2. Create a client secret.
3. `cp .env.example .env` and fill in `TENANT_ID`, `CLIENT_ID`, `CLIENT_SECRET`.
4. `chmod +x run.sh` (needs `curl` and `jq`).

### 2. Run any query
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

PowerShell equivalent:
```powershell
.\run.ps1 -QueryFile .\queries\04_common_install_paths.kql
.\run.ps1 -QueryFile .\queries\06_device_user_specific_search.kql -Search "DESKTOP-AB12CD"
.\run.ps1 -QueryFile .\queries\07_comprehensive_report.kql -Out report.csv
```

The `--search` / `-Search` flag auto-injects your value into query 06's
`let SearchValue = "...";` placeholder, so you never have to edit the file.

### Prefer the portal?
You can also paste any `.kql` file directly into
**security.microsoft.com → Hunting → Advanced hunting** and run it there — no
setup required. The scripts just let you automate / schedule it from a terminal.

## Questions each query answers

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
