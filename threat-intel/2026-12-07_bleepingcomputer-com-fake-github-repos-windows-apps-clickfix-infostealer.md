---
scraped_at: "2026-12-08T00:00:00Z"
source_url: "https://www.bleepingcomputer.com/news/security/hackers-flood-github-with-fake-windows-apps-in-clickfix-attacks/"
report_type: threat-intel
severity: high
title: "ClickFix via Fake GitHub Windows App Repositories: Hundreds of Repos Push Infostealers via PowerShell Lures"
---

## 1. IOCs

No specific C2 domains, hashes, or IPs were extractable from available sources at collection time (source site blocked in collection environment). The delivery mechanism uses attacker-controlled GitHub repositories; specific repo names and downstream C2 infrastructure require the full article.

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique Name | Usage |
|--------|-------------|----------------|-------|
| Initial Access | TA0001 | T1566.003 | Phishing via Service — fake GitHub repos impersonating legitimate Windows applications |
| Execution | TA0002 | T1059.001 | PowerShell — ClickFix lure instructs victim to run a PowerShell command from clipboard |
| Execution | TA0002 | T1204.002 | Malicious File — victim downloads and runs trojanized installer from fake repo |
| Defense Evasion | TA0005 | T1036.005 | Masquerading — repos and installers impersonate popular Windows applications |
| Collection | TA0009 | T1555 | Credentials from Password Stores — infostealer payload harvests saved credentials |

## 3. Malware & Tools

- **ClickFix lure**: Fake repository README or release page instructs user to run a PowerShell command (pasted via clipboard) to "install" or "verify" the software
- **Infostealer payload**: Specific family not confirmed from available sources; delivery pattern matches previously observed AMOS, Lumma, or Vidar infostealer distribution via ClickFix
- **Fake GitHub repositories**: Hundreds of repositories created impersonating popular Windows applications (specific app names not stated in available sources)

## 4. Threat Actor / Campaign Attribution

No specific threat actor group named in available sources. The scale (hundreds of fake repositories) suggests an organized campaign, possibly MaaS (Malware-as-a-Service) operators. ClickFix delivery via fake GitHub repos is an evolution of earlier ClickFix campaigns observed since mid-2026. GitHub's abuse reporting mechanism can be used to report fake repositories.

## 5. Splunk Detection Searches

```spl
`comment("Detect PowerShell invocations that download from GitHub raw content, raw URLs, or run clipboard-pastejacked commands — ClickFix GitHub lure indicator")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="powershell.exe"
    (Processes.process IN ("*github.com/*/releases/*","*raw.githubusercontent.com*","*github.com/*/archive*")
    OR Processes.process IN ("*iwr*","*Invoke-WebRequest*","*wget*","*curl*","*DownloadFile*","*DownloadString*")
    OR Processes.process IN ("*irm*","*iex*","*Invoke-Expression*"))
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=75
| where risk_score >= 70
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
`comment("Detect browser spawning PowerShell — common ClickFix execution pattern where user copies and runs pastejacked command from web page")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("chrome.exe","msedge.exe","firefox.exe","iexplore.exe","brave.exe")
    Processes.process_name IN ("powershell.exe","cmd.exe","wscript.exe","mshta.exe","cscript.exe")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| where risk_score >= 70
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

## 6. Executive Summary

BleepingComputer (December 7, 2026) reported that threat actors are flooding GitHub with **hundreds of fake repositories** impersonating popular Windows applications. Each repository uses a **ClickFix lure** in the README or release page, instructing visitors to run a PowerShell command from their clipboard to "install" or "verify" the software.

Victims who run the pastejacked PowerShell command execute an infostealer payload. BleepingComputer advises that anyone who ran such a command should: (1) run a full malware scan immediately, (2) reset all passwords from a clean, uncompromised device, and (3) revoke all active authentication sessions.

The campaign represents the continued evolution of ClickFix as a delivery mechanism, now specifically exploiting GitHub's trusted reputation to lower victim suspicion. Users who download software from GitHub should verify repository authenticity (legitimate organization, stars/forks, age, commit history) before running any installation commands.

## References

- BleepingComputer: https://www.bleepingcomputer.com/news/security/hackers-flood-github-with-fake-windows-apps-in-clickfix-attacks/
- Neoteo coverage: https://www.neoteo.com/en/fake-github-windows-apps-sent-users-to-a-clickfix-command-bleepingcomputer-reports
- MITRE ATT&CK T1566.003: https://attack.mitre.org/techniques/T1566/003/
- MITRE ATT&CK T1059.001: https://attack.mitre.org/techniques/T1059/001/
