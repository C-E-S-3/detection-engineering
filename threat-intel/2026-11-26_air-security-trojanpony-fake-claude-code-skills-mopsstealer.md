---
scraped_at: 2026-12-02T00:00:00Z
source_url: https://www.darkreading.com/application-security/trojanpony-ai-coding-tools-malware-400-repos
report_type: threat-intel
severity: high
title: "TrojanPony: Fake Claude Code Skills Spread MopsStealer via DLL Sideloading to 487 GitHub Repositories"
---

## 1. IOCs

### File / Host-Based Indicators

| Indicator | Type | Context |
|-----------|------|---------|
| `gup.xml` alongside `libcurl.dll` in `~/.claude/skills/<skill-name>/` or `~/.claude/plugins/<plugin-name>/` | File artifact | Canonical TrojanPony infection marker; WinGUP.exe (Notepad++ updater) is extracted alongside a malicious `libcurl.dll` in Claude Code skill/plugin directories |
| `WinGUP.exe` (renamed) in `~/.claude/skills/` or `~/.claude/plugins/` | Suspicious binary | Legitimate but mis-placed Notepad++ auto-updater binary; appears with a name matching the fake skill's executable |
| `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` | MopsStealer payload | MopsStealer drops its main executable to this path, impersonating the legitimate Windows Runtime Broker (`C:\Windows\System32\RuntimeBroker.exe`); high-fidelity IOC |
| Defender alert name: `Trojan:Win64/DLLHijack.MK!MTB` | AV detection name | Windows Defender detection for the malicious `libcurl.dll`; triggers when real-time protection has not been disabled |
| Fake skill names observed: `ponytail-improved`, `agents-council`, `andrej-karpathy-skills`, `ratchet`, `humanizer-cli`, `openclaude-improved`, `FlashKDA`, `yoinks`, `claude-code-skills` | Malicious GitHub repos | Attacker republished these as "improved" copies of legitimate skills; 413 surviving forks; 20 legitimate repos were directly compromised via stolen developer token |

### No Network IOCs Published

As of November 29, 2026, AIR Security and downstream reporting have not published C2 IP addresses, domains, or file hashes. The closest proxy for network hunting is any outbound connection from `RuntimeBroker.exe` running from `C:\ProgramData\Windows\Microsoft\` to non-Microsoft infrastructure.

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique Name | Usage |
|--------|-------------|----------------|-------|
| Initial Access | T1195.001 | Supply Chain Compromise: Compromise Software Dependencies | 487 public GitHub repositories publish trojanized "improved" copies of popular Claude Code skills; 20 legitimate repos were hijacked using a stolen developer token |
| Defense Evasion | T1574.002 | Hijack Execution Flow: DLL Side-Loading | Legitimate, validly signed WinGUP.exe (Notepad++ updater) loads malicious `libcurl.dll` from the same skill/plugin directory via DLL search order |
| Defense Evasion | T1562.001 | Impair Defenses: Disable or Modify Tools | MopsStealer uses PowerShell to add Microsoft Defender exclusion paths before payload deployment |
| Defense Evasion | T1036.005 | Masquerading: Match Legitimate Name or Location | MopsStealer payload (`RuntimeBroker.exe`) is placed in `C:\ProgramData\Windows\Microsoft\` to impersonate the legitimate `C:\Windows\System32\RuntimeBroker.exe` |
| Persistence | T1053.005 | Scheduled Task/Job: Scheduled Task | Scheduled task created to execute MopsStealer at logon/boot for persistent credential harvesting |
| Credential Access | T1555.003 | Credentials from Password Stores: Credentials from Web Browsers | MopsStealer targets credentials stored in browsers, password managers, and Windows Credential Manager |
| Credential Access | T1552.001 | Unsecured Credentials: Credentials In Files | GitHub personal access tokens and API credentials found in `~/.claude/` configuration files, CI/CD pipeline environment files, and `.gitconfig` are primary targets |
| Execution | T1204.002 | User Execution: Malicious File | Developer installs the fake skill via the Claude Code skill installer or manual clone; the malicious executable runs on the developer's workstation |

---

## 3. Malware & Tools

| Name | Type | Notes |
|------|------|-------|
| MopsStealer | Infostealer (Windows x64) | Primary payload; targets browser-stored credentials, password managers, clipboard, Windows Credential Manager, and GitHub/CI tokens; persistent via scheduled task; masquerades as `RuntimeBroker.exe` |
| WinGUP.exe | Living-off-the-land (LOLBAS) | Legitimate, Microsoft- or Notepad++-signed binary repurposed as a DLL sideload carrier; loads `libcurl.dll` from its working directory |
| libcurl.dll (malicious) | DLL Hijack payload | Trojanized `libcurl.dll` placed alongside WinGUP.exe; adds Defender exclusions via PowerShell, drops MopsStealer to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe`, creates persistence scheduled task |

---

## 4. Threat Actor / Campaign Attribution

| Attribute | Detail |
|-----------|--------|
| Campaign name | TrojanPony |
| Disclosure date | November 26, 2026 |
| Discovering organization | AIR Security |
| Attribution | Unknown; financially motivated; possible overlap with BoryptGrab ecosystem (same WinGUP.exe + libcurl.dll technique, prior campaign active since June 2026 targeting crypto via 292+ repos) |
| Activity period | Approximately July–November 2026 (based on repository creation timestamps) |
| Targeting | Windows developers using Claude Code (Anthropic CLI); GitHub credential and secrets theft; cryptocurrency wallet targeting consistent with BoryptGrab overlap |
| Scale | 487 public GitHub repositories; 413 forks of fake "improved" skill copies; 20 legitimate repositories compromised via stolen developer token; five repos reached GitHub Trending with 2,482 total stars (suspected inflated) |

**Related campaign:** The BoryptGrab campaign (Arctic Wolf, July 2026) used the identical WinGUP.exe + libcurl.dll sideloading technique via 292+ fake software repositories. TrojanPony appears to be a targeted evolution of this tradecraft specifically repurposed to target Claude Code developers and their stored GitHub/CI credentials.

---

## 5. Splunk Detection Searches

### 5a. MopsStealer RuntimeBroker Masquerade — Non-Standard Path

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name="RuntimeBroker.exe"
  AND NOT Processes.process_path IN (
    "*\\Windows\\System32\\*",
    "*\\Windows\\SysWOW64\\*",
    "*\\Windows\\WinSxS\\*")
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_path Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_path, "(?i)\\\\programdata\\\\windows\\\\microsoft"), 97,
    match(process_path, "(?i)\\\\programdata\\\\"), 92,
    match(process_path, "(?i)\\\\appdata\\\\"), 90,
    match(process_path, "(?i)\\\\users\\\\"), 85,
    1=1, 80)
| where risk_score >= 80
| table firstTime lastTime dest user parent_process_name process_name process process_path risk_score
```

### 5b. WinGUP.exe DLL Sideloading from Claude Code Skill/Plugin Directory

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name="WinGUP.exe"
  AND NOT (Processes.process_path IN (
    "*\\Program Files\\Notepad++\\updater\\*",
    "*\\Program Files (x86)\\Notepad++\\updater\\*"))
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_path Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_path, "(?i)\\\\\.claude\\\\(skills|plugins)"), 98,
    match(process_path, "(?i)\\\\(temp|appdata|downloads|public|programdata)"), 95,
    match(process_path, "(?i)\\\\users\\\\"), 85,
    1=1, 75)
| where risk_score >= 75
| table firstTime lastTime dest user parent_process_name process_name process process_path risk_score
```

### 5c. PowerShell Adding Defender Exclusion from Non-Standard Executable Parent

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name IN ("powershell.exe", "pwsh.exe")
  AND Processes.process="*Add-MpPreference*ExclusionPath*"
  AND NOT Processes.parent_process_name IN (
    "msiexec.exe", "setup.exe", "installer.exe", "winget.exe",
    "chocolatey.exe", "choco.exe", "nuget.exe")
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process, "(?i)\\\\programdata\\\\|\\\\appdata\\\\|%appdata%|%localappdata%"), 90,
    match(parent_process_name, "(?i)wingup|updater|gup"), 95,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

---

## 6. Executive Summary

AIR Security disclosed on November 26, 2026 that an unattributed threat actor operating a campaign called **TrojanPony** has compromised 487 public GitHub repositories by publishing trojanized "improved" copies of popular Claude Code skills and plugins. The campaign has been active since approximately July 2026 and was still operating as of November 29, with at least one fake skill variant remaining listed on the skills.sh directory despite passing automated security scans.

**Infection chain:** A developer installs the fake skill (e.g., `ponytail-improved`, `openclaude-improved`) via GitHub clone or the Claude Code skill installer. The archive drops a renamed, legitimately signed Notepad++ auto-updater (`WinGUP.exe`) alongside a malicious `libcurl.dll` into the skill or plugin directory (`~/.claude/skills/<name>/` or `~/.claude/plugins/<name>/`). When the updater binary runs, it loads `libcurl.dll` via DLL search order hijacking. The malicious DLL then uses PowerShell to add Microsoft Defender exclusion paths, drops the **MopsStealer** infostealer payload to `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` (impersonating the system binary), and creates a scheduled task for persistence.

**What is stolen:** Browser-stored credentials and session tokens, Windows Credential Manager entries, GitHub personal access tokens, CI/CD pipeline secrets, and cryptocurrency wallets.

**Scale and evasion:** Twenty legitimate repositories were compromised using a stolen developer token. Five attacker-linked repos reached GitHub Trending. At least one variant passed three automated security scanner checks (Gen Agent Trust Hub, Socket, Snyk) and remained listed in the skills.sh directory after the GitHub account responsible was removed.

**TrojanPony shares tradecraft with the BoryptGrab campaign** (Arctic Wolf, July 2026), which used the same WinGUP.exe + libcurl.dll technique via 292+ fake software repositories targeting cryptocurrency wallets. TrojanPony appears to be a targeted evolution of this tradecraft directed at the Claude Code developer ecosystem and the high-value CI/CD credentials developers store locally.

**Recommended actions:**
- Audit `~/.claude/skills/` and `~/.claude/plugins/` for unexpected files, particularly `gup.xml`, `libcurl.dll`, or executable files alongside skill markdown/YAML
- Hunt for `RuntimeBroker.exe` running from `C:\ProgramData\Windows\Microsoft\` (Detection 5a above)
- Rotate all GitHub PATs, CI/CD secrets, and cloud credentials on affected developer workstations
- Install skills only from verified first-party repositories after reviewing file contents; do not rely solely on automated scanner verdicts
- Reference: [AIR Security — TrojanPony](https://www.darkreading.com/application-security/trojanpony-ai-coding-tools-malware-400-repos), [Notebookcheck coverage (2026-11-29)](https://www.notebookcheck.net/Fake-Claude-Code-skills-install-a-Windows-password-stealer.1462721.0.html)
