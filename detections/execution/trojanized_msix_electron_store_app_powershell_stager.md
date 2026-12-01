# Trojanized MSIX/Electron Store App — PowerShell Stager Execution

## Description

Detects PowerShell spawning from a process running within the Windows MSIX sandbox (`WindowsApps`) or from a user-space Electron application path, combined with indicators of malicious stager behavior: encoded commands, Invoke-Expression, download cradles, Defender exclusion modification, or scheduled task creation. This pattern matches the execution chain used by trojanized Microsoft Store authenticator apps (Velora Auth, Vespera Auth, Ascalora, 2FA Code Engine) that embed PowerShell stagers inside trojanized Electron ASAR resources and use Telegram private channels as dead-drop C2 resolvers (T1102.001).

False positive sources: developer tooling (Electron-based IDEs like VS Code or Cursor spawning PowerShell build steps from their `WindowsApps`-installed path), Windows Package Manager automation scripts. Tune by excluding known-good parent process names and limiting to unexpected user contexts.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Execution |
| Tactic ID | TA0002 |
| Technique | Command and Scripting Interpreter: PowerShell |
| Technique ID | T1059.001 |
| Secondary Techniques | T1204.002 (User Execution: Malicious File), T1562.001 (Impair Defenses: Disable Tools), T1053.005 (Scheduled Task), T1102.001 (Dead Drop Resolver) |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Exploitation |
| Installation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name IN ("powershell.exe","pwsh.exe")
  AND (Processes.parent_process="*\\WindowsApps\\*"
       OR Processes.parent_process="*\\AppData\\Local\\Programs\\*")
  AND (Processes.process="*EncodedCommand*"
       OR Processes.process="*Invoke-Expression*"
       OR Processes.process="*IEX*"
       OR Processes.process="*DownloadString*"
       OR Processes.process="*Add-MpPreference*"
       OR Processes.process="*WebClient*")
by Processes.dest Processes.user Processes.parent_process_name Processes.parent_process
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process,"(?i)Add-MpPreference.*Exclusion"), 95,
    match(process,"(?i)(EncodedCommand|-enc|-e\s)") AND match(process,"(?i)(DownloadString|WebClient|Invoke-WebRequest|IWR)"), 90,
    match(process,"(?i)(EncodedCommand|-enc)"), 80,
    match(process,"(?i)(IEX|Invoke-Expression|DownloadString|WebClient|Invoke-WebRequest)"), 75,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime dest user parent_process_name parent_process process_name process risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `Add-MpPreference -ExclusionPath` from WindowsApps parent | 95 | Defender exclusion added by Store app — near-certain malicious |
| Encoded command + download cradle from WindowsApps parent | 90 | Multi-indicator PowerShell download; very high confidence |
| Encoded command only from WindowsApps parent | 80 | Strong indicator; encoded commands from Store app context rare in benign usage |
| Download cradle or IEX from WindowsApps parent | 75 | Suspicious; legitimate Electron devtools may trigger, but rate is low for production apps |
| Other suspicious PowerShell from WindowsApps parent | 65 | Context anomaly worthy of investigation |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown (securaynx / vespera / ascalora campaign, Nov 2026) | [Unit 42 Timely Threat Intel (2026-11-29)](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt) |

## References

- [Unit 42 — Trojanized Applications in App Store (2026-11-29)](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt)
- [MITRE ATT&CK — T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK — T1102.001 Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/)
- [MITRE ATT&CK — T1562.001 Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [MITRE ATT&CK — T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
