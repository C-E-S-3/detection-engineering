# ClickFix AI Coding Agent Abuse with Browser Extension Persistence

## Description

Detects a novel ClickFix campaign variant that combines a malicious Chrome browser extension with AI coding agent abuse for automated data collection. The attack chain: (1) ClickFix paste-and-execute PowerShell (`i.ps1`) installs a malicious Chrome extension named "frost" (ID: `kklpcoclpjjfiboodbmcpogicnanoopp`) in developer mode from a fake GitHub repository, (2) a Windows scheduled task named `PDFViewerMaintenance` reinstates the extension hourly if removed, (3) the OpenCode AI coding agent is installed in unattended mode with `--auto-approve` and fed attacker-controlled tasking from `wln[.]ink/p`, turning a legitimate signed binary into an autonomous data collection engine.

The technique is notable because: (a) the extension reinstallation scheduled task provides persistence that survives manual extension removal, and (b) the abuse of a legitimate AI coding tool bypasses AV/EDR that would not flag a signed developer binary. False positive sources: developers legitimately running OpenCode with auto-approve in controlled environments; legitimate scheduled tasks with "PDFViewer" in the name from PDF reader software.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Persistence |
| Tactic ID | TA0003 |
| Technique | Browser Extensions |
| Technique ID | T1176.001 |

Secondary techniques: T1053.005 (Scheduled Task — `PDFViewerMaintenance` hourly reinstallation), T1059.001 (PowerShell — ClickFix delivery), T1119 (Automated Collection — OpenCode unattended mode), T1539 (Steal Web Session Cookie — extension harvests cookies)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Installation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="schtasks.exe"
    AND (Processes.process="*PDFViewerMaintenance*" OR Processes.process="*PDFViewer*Maintenance*")
    AND Processes.parent_process_name IN ("powershell.exe","pwsh.exe","cmd.exe","wscript.exe","mshta.exe","cscript.exe")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("opencode","opencode.exe")
    AND (Processes.process="*--auto-approve*" OR Processes.process="*--yes*" OR Processes.process="*-y *")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(parent_process_name,"powershell\.exe|pwsh\.exe|wscript\.exe|mshta\.exe|cscript\.exe"), 95,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path="*\\AppData\\Local\\Google\\Chrome\\User Data\\*\\Extensions\\kklpcoclpjjfiboodbmcpogicnanoopp\\*"
  by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=100
| table firstTime lastTime dest user file_path file_name risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| Scheduled task "PDFViewerMaintenance" created by PowerShell/wscript parent | 90 | Near-certain malicious — no legitimate software uses this exact name from a scripting parent |
| OpenCode with --auto-approve spawned by PowerShell/wscript | 95 | ClickFix delivery chain indicator; legitimate use would not spawn from scripting interpreter |
| OpenCode with --auto-approve (any parent) | 65 | Suspicious but possible in developer environments; warrants investigation |
| File written to Chrome extension directory for ID kklpcoclpjjfiboodbmcpogicnanoopp | 100 | Exact known-malicious extension ID; no legitimate software matches |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unattributed financially motivated threat actor (ClickFix crypto campaign, Dec 2026) | [Microsoft Security Blog — Dec 8, 2026](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/) |
| BlueNoroff / APT38 (prior ClickFix + OpenSSH campaign, Nov 2026) | [MITRE ATT&CK G0098](https://attack.mitre.org/groups/G0098/), [IC3 CSA 261112](https://www.ic3.gov/CSA/2026/261112.pdf) |

## References

- [Microsoft Security Blog — ClickFix Campaign Targets Crypto Users with AI Coding Agent (Dec 8, 2026)](https://www.microsoft.com/en-us/security/blog/2026/12/08/clickfix-campaign-targets-crypto-users-with-ai-coding-agent/)
- [MITRE ATT&CK — T1176.001: Browser Extensions](https://attack.mitre.org/techniques/T1176/001/)
- [MITRE ATT&CK — T1053.005: Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [MITRE ATT&CK — T1119: Automated Collection](https://attack.mitre.org/techniques/T1119/)
- [MITRE ATT&CK — T1539: Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
