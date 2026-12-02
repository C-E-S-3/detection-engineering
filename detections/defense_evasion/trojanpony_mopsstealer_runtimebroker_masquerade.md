# TrojanPony MopsStealer RuntimeBroker.exe Masquerade

## Description

Detects MopsStealer, the infostealer payload deployed by the TrojanPony campaign, impersonating the legitimate Windows Runtime Broker process by running from `C:\ProgramData\Windows\Microsoft\RuntimeBroker.exe` or any other non-standard path. The legitimate `RuntimeBroker.exe` runs exclusively from `C:\Windows\System32\` (or `SysWOW64\` or `WinSxS\`). Any instance outside those paths is malicious.

TrojanPony compromised 487 GitHub repositories by publishing fake "improved" Claude Code skills and plugins that use WinGUP.exe (Notepad++ updater) to DLL-sideload a malicious `libcurl.dll`, which adds Defender exclusions and drops MopsStealer to this canonical masquerade path. Active since July 2026; disclosed by AIR Security November 26, 2026.

False positive sources: none expected. The legitimate `RuntimeBroker.exe` has no use case outside System32/SysWOW64/WinSxS on Windows 10/11.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Defense Evasion |
| Tactic ID | TA0005 |
| Technique | Masquerading: Match Legitimate Name or Location |
| Technique ID | T1036.005 |

Secondary tactics: Credential Access (TA0006 — T1555.003 Credentials from Web Browsers), Persistence (TA0003 — T1053.005 Scheduled Task)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Installation |
| Actions on Objectives |

## Splunk Detection Query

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

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `RuntimeBroker.exe` from `C:\ProgramData\Windows\Microsoft\` | 97 | Exact known-bad TrojanPony/MopsStealer path; near-certain true positive |
| `RuntimeBroker.exe` from any `ProgramData` path | 92 | High-confidence masquerade; `RuntimeBroker.exe` has no legitimate use case in ProgramData |
| `RuntimeBroker.exe` from `AppData` | 90 | High-confidence; legitimate binary never runs from user AppData |
| `RuntimeBroker.exe` from any `Users` path | 85 | Strong indicator; legitimate binary only exists in System32 |
| `RuntimeBroker.exe` from any other non-system path | 80 | Catch-all; analyst triage required |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown (TrojanPony campaign, July–November 2026) | [Dark Reading — TrojanPony (2026-11-26)](https://www.darkreading.com/application-security/trojanpony-ai-coding-tools-malware-400-repos), [Notebookcheck (2026-11-29)](https://www.notebookcheck.net/Fake-Claude-Code-skills-install-a-Windows-password-stealer.1462721.0.html) |
| Unknown (BoryptGrab campaign, June–July 2026, overlapping tradecraft) | [Arctic Wolf — BoryptGrab (2026-07-14)](https://arcticwolf.com/resources/blog/fake-github-repositories-deliver-boryptgrab-lineage-infostealer/) |

## References

- [Dark Reading — TrojanPony Targets AI Coding Tools (2026-11-26)](https://www.darkreading.com/application-security/trojanpony-ai-coding-tools-malware-400-repos)
- [AIR Security — TrojanPony Campaign Disclosure (November 2026)](https://digestai.news/story/air-security-finds-malware-in-487-fake-claude-code-skill-repos)
- [Notebookcheck — Fake Claude Code skills install a Windows password stealer (2026-11-29)](https://www.notebookcheck.net/Fake-Claude-Code-skills-install-a-Windows-password-stealer.1462721.0.html)
- [MITRE ATT&CK T1036.005 — Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
- [MITRE ATT&CK T1574.002 — DLL Side-Loading](https://attack.mitre.org/techniques/T1574/002/)
- [MITRE ATT&CK T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
