# Claude-code-projects

Projects created with Claude code.

## Windows STIG GUI Tool

A PowerShell + WPF desktop tool to load DISA STIG `.ckl` checklist files,
review each rule, and apply automated fixes for known Windows STIGs. Saves
back to `.ckl` so the result imports cleanly into DISA STIG Viewer.

### Files

- `src/Apply-StigGui.ps1` - main script (WPF UI, CKL load/save, fix dispatch)
- `src/StigFixes.ps1` - dispatch table of automated fixes keyed by `Rule_Ver`
- `src/Run-StigGui.cmd` - launcher that bypasses script execution policy

### Requirements

- Windows 10/11 (or Server)
- PowerShell 5.1+ (built in)
- Administrator privileges to apply fixes (registry, auditpol, net accounts)

### Quick start

1. Download a Windows STIG `.ckl` from
   [public.cyber.mil](https://public.cyber.mil/stigs/) (or open one you already
   have) and copy the `src` folder to that machine.
2. Right-click `Run-StigGui.cmd` and choose **Run as administrator**.
3. Click **Open .ckl...** and pick the file.
4. Browse the rule list on the left. Use the filter box, status dropdown,
   severity dropdown, and **Has automated fix** checkbox to narrow the view.
5. Pick a rule to see Discussion / Check Text / Fix Text on the right. Edit
   **Finding Details** and **Comments** as needed, change the status, and
   click **Update Status/Notes**.
6. For rules with an automated fix available, click **Apply Automated Fix**.
   The tool runs the change, then runs a verification scriptblock and only
   marks the rule `NotAFinding` if the system actually reflects the
   compliant state. If apply succeeded but verify failed, the rule is marked
   `Open` and the failure is logged into Finding Details.
7. **Apply All Automated Fixes** runs every supported fix that is currently
   `Not_Reviewed` or `Open`, after a confirmation prompt.
8. **Save** writes the updated XML back to the `.ckl`.

### Bundled automated fixes

Starter set covers registry, auditpol, and `net accounts`. Every entry has
both an apply scriptblock and a verify scriptblock:

| Rule_Ver        | What the fix does                                       |
|-----------------|---------------------------------------------------------|
| WN10-CC-000005  | Disable lock screen camera                              |
| WN10-CC-000010  | Disable lock screen slideshow                           |
| WN10-CC-000020  | Disable convenience PIN sign-in                         |
| WN10-CC-000030  | Disable IP source routing                               |
| WN10-CC-000038  | Disable WDigest credential caching                      |
| WN10-CC-000180  | Disable Autoplay for non-volume devices                 |
| WN10-CC-000185  | Set Autoplay default to "do nothing"                    |
| WN10-CC-000190  | Disable Autoplay on all drive types                     |
| WN10-AU-000005  | Audit Credential Validation - Failure                   |
| WN10-AU-000010  | Audit Credential Validation - Success                   |
| WN10-AU-000030  | Audit Other Logon/Logoff Events - Success               |
| WN10-AU-000035  | Audit Other Logon/Logoff Events - Failure               |
| WN10-AU-000500  | Application event log min size                          |
| WN10-AU-000505  | Security event log min size                             |
| WN10-AU-000510  | System event log min size                               |
| WN10-SO-000005  | Account lockout duration >= 15 min                      |
| WN10-SO-000010  | Account lockout threshold <= 3                          |
| WN10-SO-000015  | Reset lockout counter >= 15 min                         |

### Adding a new automated fix

Open `src/StigFixes.ps1` and append to `$script:StigFixes`. Use the
`Set-RegistryValue` / `Test-RegistryValue` / `Set-AuditPolicy` /
`Test-AuditPolicy` helpers, or write your own scriptblocks. Example:

```powershell
'WN10-CC-000123' = @{
    Description = 'Short summary'
    Apply  = { Set-RegistryValue -Path 'HKLM:\Path' -Name 'ValueName' -Value 1 }
    Verify = { Test-RegistryValue -Path 'HKLM:\Path' -Name 'ValueName' -Expected 1 }
}
```

Key by `Rule_Ver` (e.g. `WN10-CC-000123`), not `Vuln_Num` - rule versions
are stable across DISA quarterly refreshes; vulnerability numbers are not.

### Limitations

- `.ckl` only - the newer JSON `.cklb` format is not yet supported.
- Fix application is single-threaded on the UI thread; long fixes will
  briefly freeze the window.
- The bundled fix set is intentionally small and conservative. Many STIGs
  require human judgment (group memberships, file/registry ACLs against a
  baseline, physical security checks) and stay manual on purpose.
- No rollback/undo. Snapshot the system or use Group Policy if you need
  reversibility.
