# Quick Start Guide

Get started with adPEAS v2 in under 5 minutes.

---

## Basic Usage

### Step 1: Load adPEAS

```powershell
Import-Module .\adPEAS.ps1
```

### Step 2: Run a Full Scan

```powershell
# From a domain-joined machine (uses current user)
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth

# With credentials
Invoke-adPEAS -Domain "contoso.com" -Credential (Get-Credential)

# With username and password
Invoke-adPEAS -Domain "contoso.com" -Username "john.doe" -Password "P@ssw0rd!"
```

That's it! adPEAS will enumerate the domain and display findings.

---

## Two Usage Styles

adPEAS v2 supports two usage patterns:

### Style 1: One-Liner (adPEAS v1 Compatible)

Connect and scan in a single command:

```powershell
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth
```

### Style 2: Session-Based (v2 Style)

Establish a session first, then run multiple operations:

```powershell
# Step 1: Connect
Connect-adPEAS -Domain "contoso.com" -UseWindowsAuth

# Step 2: Run full scan
Invoke-adPEAS

# Step 3: Run individual checks as needed
Get-KerberoastableAccounts
Get-DomainTrusts
Get-PrivilegedGroupMembers

# Step 4: Disconnect when done
Disconnect-adPEAS
```

The session-based approach is recommended for interactive assessments.

### Style 2b: Session-Based with Tab-Completion

Tab-completion for AD object names works after any `Connect-adPEAS`: the cache builds itself on the first TAB. `-BuildCompletionCache` only pre-builds it up front, so the first TAB is instant:

```powershell
# Optional: pre-build the completion cache at connect time
Connect-adPEAS -Domain "contoso.com" -UseWindowsAuth -BuildCompletionCache

# Use TAB to autocomplete object names:
Get-DomainUser -Identity adm[TAB]        # -> "administrator"
Get-DomainGroup -Identity Domain[TAB]    # -> "Domain Admins", "Domain Users", ...
Get-DomainGPO -Identity Def[TAB]         # -> "Default Domain Policy"
```

See [Helper-Functions](08-Helper-Functions.md#build-completioncache) for more details.

---

## Common Scenarios

### Scenario 1: Domain-Joined Machine

```powershell
# Uses current Windows credentials
Import-Module .\adPEAS.ps1
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth
```

### Scenario 2: Non-Domain-Joined Machine

```powershell
# Specify credentials explicitly
Import-Module .\adPEAS.ps1
$cred = Get-Credential  # Enter domain\username and password
Invoke-adPEAS -Domain "contoso.com" -Credential $cred
```

### Scenario 3: Specific Domain Controller

```powershell
# Target a specific DC
Invoke-adPEAS -Domain "contoso.com" -Server "dc01.contoso.com" -Username "john.doe" -Password "P@ssw0rd!"
```

### Scenario 4: LDAPS (Encrypted)

```powershell
# Force LDAPS connection
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -UseLDAPS
```

### Scenario 5: OPSEC Mode (Stealth)

```powershell
# Domain controllers only: no roasting tickets, no probes of CAs and Exchange
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -OPSEC
```

OPSEC mode keeps adPEAS on the domain controllers: it connects to no other host, and asks the
domain controllers for nothing but LDAP and SMB to SYSVOL and NETLOGON - no Kerberos ticket
beyond its own logon, no DNS query beyond finding them. In detail:
- Kerberoasting and AS-REP Roasting still list the affected accounts, but do **not** request the tickets / extract the hashes
- The web enrollment of the CAs (ESC8) and the web endpoints of Exchange are not probed - no NTLM logons to them; each host is named as not probed
- Scripts on servers other than the domain controllers (GPO scripts, logon scripts), and the folder of a policy whose content path points to such a server - who may write it and what it holds - are listed as not checked; scripts in SYSVOL and NETLOGON are read
- `Get-NetworkMap` resolves names only from the AD-integrated DNS zones (no direct DNS lookups)
- The opt-in `Invoke-ShareHunt` does not run

The checks that read every object - owners, descriptions, outdated computers, LAPS, the
BloodHound collection - still run: they only read the directory.

### Scenario 5a: A Report Without Secrets

```powershell
# No roasting tickets, found credentials withheld
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -NoSecrets
```

`-NoSecrets` is for a report that is passed on, or a scan where nobody is to see a password:
- Kerberoasting and AS-REP Roasting list the affected accounts but request no ticket, so no hash is extracted
- Every credential a check finds - GPP, VNC, Winlogon and unattend passwords, LAPS passwords, gMSA hashes, BitLocker recovery passwords, Unix passwords, script lines with a password - is reported and rated as without the switch; its value reads `(withheld by -NoSecrets)` on the console and in the text, HTML and JSON reports
- A description or other free-text attribute that holds a password is withheld as a whole, and so is a command line (scheduled task, GPO script) that carries one
- With `-OutputAppend`, the findings kept from the previous run are withheld as well

It combines with `-OPSEC`.

### Scenario 5b: Include Privileged Accounts

```powershell
# Include privileged accounts (Domain Admins, etc.) in permission checks
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -IncludePrivileged
```

By default, adPEAS filters out expected privileged accounts (Domain Admins, Enterprise Admins, etc.) from permission findings to focus on actual misconfigurations. Use `-IncludePrivileged` to see ALL accounts with dangerous permissions:
- Privileged accounts are shown in yellow (expected)
- Non-privileged accounts are shown in red (findings)

### Scenario 6: Write Output to File

```powershell
# Default: All formats - creates adPEAS_out.txt, adPEAS_out.html and adPEAS_out.json
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\adPEAS_out

# Text output only - creates adPEAS_out.txt
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\adPEAS_out -Format Text

# HTML output only - creates adPEAS_out.html
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\adPEAS_out -Format HTML

# Text output without colors (plain text for editors)
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\adPEAS_out -Format Text -NoColor

# Console output without colors
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -NoColor
```

**Output Formats:**

| Format | Description |
|--------|-------------|
| `All` (default) | Creates .txt, .html and .json files |
| `Text` | Plain text file with ANSI colors (viewable with `cat` or `Get-Content`) |
| `HTML` | Interactive HTML report with filtering, search, and tooltips |
| `JSON` | Machine-readable JSON export for offline conversion and report comparison |
**Note:** The file extension is added automatically based on the format. Just provide the base filename without extension.

### Scenario 6b: Times in UTC

Every time adPEAS shows names its zone beside the value, so a screenshot of a single card still says which zone it is in:

```
pwdLastSet:            2026-07-15 14:00:00 UTC+02:00     (local time of the scan host - the default)
pwdLastSet:            2026-07-15 12:00:00 UTC           (with -UTC)
```

```powershell
# The whole scan in UTC - console, text report and HTML report
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\audit -UTC

# An earlier scan rebuilt in UTC (or, without -UTC, in the local time of the host that ran it)
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\audit_utc" -UTC
```

- The offset is the one of each value: a July value says `+02:00` in a report written in January.
- The HTML report opens in the zone of the scan and switches between the scan host's local time and UTC (button beside **Times** in the header). Its header names the scan date, not the time the file was written.
- The JSON export is always UTC, whatever the scan showed. It records the scan's start (`ScanStart`) and the scan host's zone, so `Convert-adPEASReport` can show that host's local time on any other machine.
- `-UTC` applies to that one scan. `Get-DomainUser` and the other queries afterwards show local time again.
- A date that is no point in time - the end of support of an operating system - and a scheduled task time without a zone (the clock of each client, marked `client local time`) are never converted.

### Scenario 7: Verbose Logging to File (Troubleshooting)

```powershell
# Enable verbose logging to file for detailed troubleshooting
# -VerboseLogging automatically enables -Verbose for console output
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Outputfile .\report -VerboseLogging

# This writes timestamped verbose messages to the output text file:
# 2026-01-14 18:42:15 [Verbose] [Get-DomainUser] Querying users...
# 2026-01-14 18:42:16 [Verbose] [Get-DomainComputer] Found 50 computers
```

**Requirements:**
- `-Outputfile` must be specified, together with `-Format Text` or `-Format All` (the verbose messages are written into the text report); with `-Format HTML` or `JSON` only, `-VerboseLogging` logs to the console but has no file to write to
- `-VerboseLogging` writes verbose messages to the output file AND automatically enables `-Verbose` for console output

**Use Case:** When you need to analyze what adPEAS is doing internally, or when reporting issues.

### Scenario 8: Incremental Scanning with OutputAppend

```powershell
# Run modules separately and merge into a single report
Connect-adPEAS -Domain "contoso.com" -UseWindowsAuth

# First module - creates report files + JSON cache
Invoke-adPEAS -Module Domain -Outputfile .\audit

# Additional modules - findings are merged into existing report
Invoke-adPEAS -Module Creds,Rights -Outputfile .\audit -OutputAppend

# Even more modules later
Invoke-adPEAS -Module ADCS,Delegation -Outputfile .\audit -OutputAppend
```

**How it works:**
- A default run with `-Outputfile` creates up to 4 files: `audit.txt`, `audit.html`, `audit.json` and the BloodHound ZIP (unless `-ExcludeModule Bloodhound`)
- `-OutputAppend` needs `-Format All` or `-Format JSON`; with `Text` or `HTML` only it is ignored with a warning (the merge is driven by the JSON cache)
- With `-OutputAppend`, the findings of the modules you re-run replace their earlier findings in the JSON, and the modules you do not run keep theirs
- The HTML report is regenerated from all combined findings; the text report is appended
- Without `-OutputAppend`, existing reports are overwritten (default behavior)

**JSON Export:**

adPEAS automatically saves all findings to a JSON file (`<basename>.json`) alongside the report files. The cache is rewritten after every module, so an interrupted scan still leaves a usable JSON (it carries `Complete` and `CompletedModules`; `Convert-adPEASReport` and `Compare-adPEASReport` warn when they read a partial export). This enables:
- Incremental scanning with `-OutputAppend` (merge findings across runs)
- Post-processing and analysis of scan results in external tools
- Machine-readable export of all findings with full AD object data

### Scenario 9: Offline Report Conversion

Regenerate reports from a previous JSON export — without an active LDAP connection:

```powershell
Import-Module .\adPEAS.ps1

# Convert JSON to all formats (HTML + Text + re-exported JSON)
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\new_report"

# Only HTML report
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\new_report" -Format HTML

# Only Text report (plain text without ANSI colors)
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\new_report" -Format Text -NoColor

# Re-export JSON with current adPEAS version metadata
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\new_report" -Format JSON

# With license for branded reports
Convert-adPEASReport -InputJson ".\audit.json" -OutputPath ".\new_report" -License ".\license.json"
```

**Use cases:**
- Regenerate reports with a newer adPEAS version (updated finding definitions, scoring, templates)
- Create reports offline from previously collected scan data
- Convert between output formats (e.g., JSON-only scan to HTML report)

### Scenario 10: Comparing Two Scans (Diff Report)

Compare findings across two scans to track remediation progress:

```powershell
Import-Module .\adPEAS.ps1

# Compare baseline scan with current scan
Compare-adPEASReport -Baseline ".\scan_q1.json" -Current ".\scan_q2.json"

# Save diff report to file
Compare-adPEASReport -Baseline ".\scan_jan.json" -Current ".\scan_apr.json" -OutputPath ".\diff_report"
```

**The diff report shows:**
- **New findings** (in current but not in baseline) — potential new vulnerabilities
- **Remediated findings** (in baseline but not in current) — fixed issues
- **Changed findings** (severity or value changed between scans)
- **Scan Scope Differences** — categories present in only one of the two scans (their findings are not counted as new or remediated)
- **Summary** — totals and the list of categories compared

With `-OutputPath`, the diff is written as a `.txt` and an `.html` report.

### Scenario 11: BloodHound Data Collection

```powershell
# Collect data for BloodHound CE attack path analysis
Connect-adPEAS -Domain "contoso.com" -UseWindowsAuth
Invoke-adPEASCollector

# Output: <timestamp>_CONTOSO.COM_BloodHound.zip
# Import the ZIP into BloodHound CE
```

See [BloodHound-Collector](05-BloodHound-Collector.md) for detailed documentation.

---

## Running Specific Modules

Run only specific security check categories:

```powershell
# Single module
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Module Domain

# Multiple modules
Invoke-adPEAS -Domain "contoso.com" -UseWindowsAuth -Module Domain,Accounts,ADCS
```

Available modules (ordered by severity/impact):

| Module        | Description                                           |
| ------------- | ----------------------------------------------------- |
| `Domain`      | Domain configuration, trusts, password policy         |
| `Creds`       | Kerberoast, ASREPRoast, credential exposure           |
| `Rights`      | ACLs, DCSync, password reset rights                   |
| `Delegation`  | Unconstrained, constrained, RBCD delegation           |
| `ADCS`        | Certificate templates, ESC vulnerabilities            |
| `Accounts`    | Privileged accounts, protected users, inactive admins |
| `GPO`         | GPO permissions, local group membership               |
| `Computer`    | LAPS, outdated systems, infrastructure servers        |
| `Application` | Exchange, SCCM, SCOM infrastructure                   |
| `Shares`      | Share hunting over SMB (opt-in: only with `-Module Shares`) |
| `Bloodhound`  | BloodHound CE collector                               |

---

## Individual Check Functions

Run specific checks without the full scan:

```powershell
# First establish a session
Connect-adPEAS -Domain "contoso.com" -UseWindowsAuth

# Then run individual checks
Get-KerberoastableAccounts     # Find Kerberoastable accounts
Get-ASREPRoastableAccounts     # Find AS-REP roastable accounts
Get-UnconstrainedDelegation    # Find unconstrained delegation
Get-ConstrainedDelegation      # Find constrained delegation
Get-DomainTrusts               # Enumerate domain trusts
Get-NetworkMap                 # Map the subnets of the active computers, by OU
Invoke-ShareHunt               # Readable shares and the credentials on them (opt-in module)
Get-PrivilegedGroupMembers     # List privileged group members
Get-DangerousACLs              # Find dangerous ACLs on domain root
Get-ADCSVulnerabilities        # Find ADCS misconfigurations
Get-...
```

### Finding a check or command

The import adds several hundred functions to the session, most of them internal, so tab completion is no guide to which ones are meant to be called. `Get-adPEASHelp` lists the ones that are:

```powershell
Get-adPEASHelp -Section Checks     # every check the scan runs, by the name that runs it alone, per module
Get-adPEASHelp -Section Commands   # the other commands, by category
Get-adPEASHelp -Search laps        # checks and commands whose name, title, module or description match
```

The check list is read out of `Invoke-adPEAS` itself, so it always matches what a full scan runs.

A fast TCP port scan needs no session when the targets are given:

```powershell
Invoke-PortScan -Target 10.1.2.0/24                  # 16 key ports, one deadline per block
Invoke-PortScan 10.1.2.10-50 -Port 22,445,3389,8000-8100
```

---

## Reading the Output

adPEAS uses color-coded output:

| Symbol | Color         | Meaning                            |
| ------ | ------------- | ---------------------------------- |
| `[?]`  | Blue          | Section header / Information       |
| `[!]`  | Red           | Finding / Vulnerability            |
| `[+]`  | Yellow        | Interesting hint for investigation |
| `[*]`  | Green         | General note / Information         |
| `[#]`  | Red on Yellow | Secure configuration               |

Example output:

```
[?] Searching for Kerberoastable accounts (users with SPNs)... (Get-KerberoastableAccounts)
[!] Found 3 kerberoastable user account(s):
    sAMAccountName: svc_backup
    servicePrincipalName: MSSQLSvc/db01.contoso.com:1433
    ...
[+] Account has weak encryption (RC4)
```

### Re-running a single check

During an `Invoke-adPEAS` run every section header names the function that produced it, in
parentheses. A full scan runs around sixty checks, so that is the quickest way to find the one
you want to look at again:

```powershell
Get-KerberoastableAccounts
```

Every check takes `-Domain`, `-Server` and `-Credential`, and uses the existing session when
called without them. Some take their own switches — the hints in the output name them, for
instance `(-IncludeInactive to list)` on a GPO check or `(-IncludeDefaults to list)` where
configurations that expose nothing were counted rather than printed.

The function name is a console convenience and is deliberately absent from the HTML and text
reports, and from the output when you call a check directly — there you already know what you
typed.

---

## Session Information

View current session details:

```powershell
# Show session info
Get-adPEASSession

# Test connection health
Get-adPEASSession -TestConnection
```

---

## Cleaning Up

End your session when finished:

```powershell
Disconnect-adPEAS
```

---

## Next Steps

- [Authentication-Methods](03-Authentication-Methods.md) - Learn about all authentication options
- [Security-Checks](04-Security-Checks.md) - Detailed reference for all checks
- [Core-Functions](06-Core-Functions.md) - Use individual query functions

---

## Navigation

- [Previous: Installation](01-Installation.md)
- [Next: Authentication-Methods](03-Authentication-Methods.md)
- [Back to Home](00-Home.md)