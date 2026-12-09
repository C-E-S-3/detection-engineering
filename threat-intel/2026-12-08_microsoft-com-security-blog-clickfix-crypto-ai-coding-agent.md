---
scraped_at: 2026-12-09T08:00:00Z
source_url: https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/
report_type: threat-intel
severity: high
title: "ClickFix Campaign Targets Crypto Users with Malicious Browser Extension and AI Coding Agent Abuse"
---

# ClickFix Campaign Targets Crypto Users with Malicious Browser Extension and AI Coding Agent Abuse

**Source:** Microsoft Security Blog — December 8, 2026  
**Severity:** High  
**Threat Type:** Financial theft / cryptocurrency targeting

---

## 1. Indicators of Compromise

### Domains / URLs
| Indicator | Type | Context |
|-----------|------|---------|
| `wln[.]ink` | Domain | Primary C2 / payload delivery host |
| `wln[.]ink/i` | URL | PowerShell installer download |
| `wln[.]ink/p` | URL | AI agent tasking instructions endpoint |
| `wln[.]ink/u?id=<device-id>` | URL | Exfiltration upload endpoint |
| `ws://wln[.]ink:8791/ws/core` | URL | WebSocket C2 channel |
| `pt[.]macbookboost[.]pro` | Domain | Secondary C2 / staging |
| `pt[.]macosboost[.]pro` | Domain | Secondary C2 / staging |
| `c[.]doghodl[.]com` | Domain | Secondary C2 / staging |

### File Hashes (SHA-256)
| Hash | Filename | Context |
|------|----------|---------|
| `138386E8B4363A5FED9E2CB4A0614589241172633439C6F970ABCCC6B23ECCD4` | `i.ps1` | ClickFix PowerShell installer |
| `64CF02D9EE87BF0748FC8F7D9A6D7FB741E5F68C2644186C3BC29719DECDC998` | `prompt-default.json` | AI tasking config downloaded from wln[.]ink/p |
| `4066A01D6BD9119BC2F99812E2C9D4824D1679103686F5DC25F5BEE66DEDA2EE` | `background.js` | Malicious extension background script (harvests session cookies) |
| `BA8CA9E5DD7A27BAEEF6EB94A08DD0BA8D8F8A01D945C987F656B53F522ACD57` | `content/inject-runner.js` | Malicious extension content script (injects into pages) |
| `0D0EC67EE49D35E22089EC55ABFFB62ED4A86EF2D2941A87AF5A315E2A581DE7` | `manifest.json` | Malicious extension manifest (extension name: "frost") |

### Browser Extension Artifacts
| Artifact | Value | Context |
|----------|-------|---------|
| Extension ID | `kklpcoclpjjfiboodbmcpogicnanoopp` | Malicious Chrome extension ("frost", v1.0.5) |
| GitHub delivery repo | `Castro02980/pdf-viewer-extension` | Extension distributed as fake PDF viewer |
| Scheduled task name | `PDFViewerMaintenance` | Hourly task reinstating extension if removed |

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique Name | Usage |
|--------|-------------|----------------|-------|
| Initial Access | T1566.002 | Spearphishing Link | Fake crypto trading platform or DeFi lure page triggers ClickFix |
| Execution | T1204.004 | User Execution: Malicious Copy-Paste | ClickFix fake CAPTCHA tricks user into pasting PowerShell from clipboard |
| Execution | T1059.001 | Command and Scripting Interpreter: PowerShell | `i.ps1` installer script executes; subsequent OpenCode commands issued via AI tasking |
| Persistence | T1176.001 | Browser Extension: Chromium Extension | Malicious "frost" extension (ID: `kklpcoclpjjfiboodbmcpogicnanoopp`) installed via developer mode sideloading |
| Persistence | T1053.005 | Scheduled Task/Job: Scheduled Task | `PDFViewerMaintenance` scheduled task runs hourly to reinstall extension if removed |
| Defense Evasion | T1553.005 | Subvert Trust Controls: Mark-of-the-Web Bypass | Extension sideloaded from GitHub repository to bypass Web Store vetting |
| Defense Evasion | T1036.005 | Masquerading: Match Legitimate Name or Location | Extension named "PDF Viewer" using `pdf-viewer-extension` GitHub repo |
| Command & Control | T1071.001 | Application Layer Protocol: Web Protocols | WebSocket C2 over `ws://wln[.]ink:8791/ws/core`; HTTPS polling to `wln[.]ink/p` |
| Command & Control | T1090 | Proxy | Attackers rotate tasking through secondary C2 domains (macbookboost/macosboost/doghodl) |
| Collection | T1539 | Steal Web Session Cookie | Extension background.js harvests session cookies from active browser tabs |
| Collection | T1056.003 | Input Capture: Web Portal Capture | Extension content/inject-runner.js injected into crypto exchange pages to capture credentials |
| Collection | T1113 | Screen Capture | AI coding agent (OpenCode) captures desktop screenshots when tasked |
| Collection | T1119 | Automated Collection | OpenCode AI agent runs in unattended mode (`--auto-approve`) executing attacker-supplied tasks to collect and package data autonomously |
| Collection | T1074.001 | Data Staged: Local Data Staging | Collected data staged locally before upload |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | Data uploaded via `wln[.]ink/u?id=<device-id>` |
| Exfiltration | T1560.001 | Archive Collected Data: Archive via Utility | Data packaged before exfiltration |
| Credential Access | T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | OpenCode tasked to read browser credential stores |

**Novel Technique Highlight — AI Coding Agent Abuse (T1119/Living-off-Legitimate-Tool):**  
The campaign abuses OpenCode, a legitimate AI-assisted coding tool, in unattended mode with `--auto-approve` flag. The attacker controls `prompt-default.json` served from `wln[.]ink/p` which specifies tasks such as: reading `~/.ssh/known_hosts`, iterating over crypto wallet files, capturing clipboard contents, and reading browser local storage. This turns a trusted developer tool into an automated data collection engine that evades detection because the executing binary is a signed, legitimate software binary.

---

## 3. Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| `i.ps1` | PowerShell installer | ClickFix-delivered installer; downloads extension from GitHub, installs in developer mode, registers scheduled task, downloads and launches OpenCode with attacker config |
| "frost" extension (v1.0.5) | Chrome browser extension | Malicious extension; `background.js` performs session cookie harvesting; `inject-runner.js` performs page injection on targeted crypto/DeFi sites |
| `PDFViewerMaintenance` | Windows scheduled task | Hourly scheduled task reinstalling extension if removed; persistence mechanism survivable across browser restarts |
| OpenCode | Legitimate AI coding agent (abused) | Open-source AI coding assistant; run in unattended mode with `--auto-approve` to execute attacker-defined tasks autonomously; legitimate binary used as LOLBIN |
| `prompt-default.json` | Attacker config | AI tasking file specifying data collection commands; fetched fresh from `wln[.]ink/p` on each OpenCode startup; allows attackers to pivot tasking without redeploying malware |

---

## 4. Threat Actor / Campaign Attribution

| Attribute | Detail |
|-----------|--------|
| Attribution | Unknown financially motivated threat actor; no public attribution to known group |
| Targeting | Cryptocurrency users, DeFi platform users, Web3 developers |
| Delivery vector | Fake crypto platform login pages, DeFi project documentation sites, SEO-poisoned crypto search terms |
| Campaign timeline | Active as of December 2026; infrastructure registered November 2026 |
| Likely objective | Session cookie theft → account takeover → cryptocurrency drain; secondary objective developer credential theft via OpenCode |

---

## 5. Splunk Detection Searches

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="schtasks.exe"
    AND (Processes.process="*PDFViewerMaintenance*" OR Processes.process="*PDFViewer*")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```
*Detects creation of the PDFViewerMaintenance scheduled task used for hourly browser extension reinstallation.*

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("opencode","opencode.exe")
    AND (Processes.process="*--auto-approve*" OR Processes.process="*auto_approve*" OR Processes.process="*--yes*")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(parent_process_name,"powershell.exe|pwsh.exe|wscript.exe|mshta.exe"), 95,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```
*Detects OpenCode AI coding agent launched with unattended/auto-approve flags, especially when spawned by PowerShell (ClickFix delivery chain indicator).*

```spl
index=* source="WinEventLog:Microsoft-Windows-Shell-Core/Operational" EventCode=9707
| rex field=_raw "ExtensionId[=:]\s*(?<extension_id>[a-z]{32})"
| where extension_id="kklpcoclpjjfiboodbmcpogicnanoopp"
| stats count min(_time) as firstTime max(_time) as lastTime by host extension_id
| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)`
| eval risk_score=100
| table firstTime lastTime host extension_id risk_score
```
*Exact match on the "frost" malicious extension ID; triggers on Chrome extension installation events.*

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=8791
    OR (All_Traffic.url="*/ws/core*" AND All_Traffic.dest_port=8791)
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.url
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)`
| eval risk_score=85
| table firstTime lastTime src dest dest_port url risk_score
```
*Detects outbound WebSocket C2 connections to port 8791 used by the frost extension for live session control.*

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path="*\\AppData\\Local\\Google\\Chrome\\User Data\\*\\Extensions\\kklpcoclpjjfiboodbmcpogicnanoopp\\*"
     OR Filesystem.file_path="*\\AppData\\Local\\Microsoft\\Edge\\User Data\\*\\Extensions\\kklpcoclpjjfiboodbmcpogicnanoopm\\*"
  by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)`
| eval risk_score=100
| table firstTime lastTime dest user file_path file_name risk_score
```
*Detects file creation within the specific malicious extension's Chrome extension directory (indicator of extension installation).*

---

## 6. Executive Summary

A financially motivated threat actor is targeting cryptocurrency users with a novel attack chain that combines the established ClickFix social engineering technique with two new persistence and collection mechanisms: a malicious Chrome browser extension with scheduled-task-based reinstallation, and abuse of the legitimate OpenCode AI coding agent in unattended mode.

Victims are lured to fake crypto platform pages or DeFi documentation sites. A ClickFix-style fake CAPTCHA prompts the user to paste a PowerShell command. The command (`i.ps1` from `wln[.]ink/i`) installs a Chrome extension named "frost" (ID: `kklpcoclpjjfiboodbmcpogicnanoopp`) in developer mode from a fake `pdf-viewer-extension` GitHub repository, then registers a Windows scheduled task (`PDFViewerMaintenance`) that reinstates the extension hourly if removed. The extension harvests browser session cookies and injects scripts into crypto exchange pages.

Separately, the installer deploys OpenCode with a remote attacker-controlled `prompt-default.json` configuration file. This turns the legitimate, signed AI coding tool into an autonomous data collection agent that — without any additional malware — reads wallet files, SSH keys, browser credential databases, and captures screenshots, then exfiltrates via `wln[.]ink/u`. Because the executing binary is legitimate software, traditional AV/EDR may not alert.

**Recommended actions:**
- Block DNS/firewall for `wln[.]ink`, `macbookboost[.]pro`, `macosboost[.]pro`, `doghodl[.]com`
- Alert on Chrome extension ID `kklpcoclpjjfiboodbmcpogicnanoopp`
- Alert on `PDFViewerMaintenance` scheduled task creation
- Alert on `opencode.exe` or `opencode` running with `--auto-approve` flags, especially when spawned by PowerShell
- Revoke active browser sessions for any users who may have been exposed
