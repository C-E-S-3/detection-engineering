# VAPOR PANDA BLOODALCHEMY DLL Sideloading via Renamed GameHook Binary

## Description

Detects the VAPOR PANDA China-nexus espionage actor's BLOODALCHEMY backdoor deployment pattern: a legitimate Overwolf SDK game overlay binary (`graphics-hook64.exe`) is renamed `svchost.exe` and placed in `C:\ProgramData\artx5v\` alongside a malicious loader DLL (`graphics-hook-filter64.dll`). When the renamed binary executes, it loads the malicious DLL via the standard Windows DLL search order, launching the BLOODALCHEMY implant. An encrypted payload blob (`graphics-hook_config.bin`) is decrypted at runtime using a host-derived RC4 key.

The highest-fidelity indicator is any process running from `C:\ProgramData\artx5v\`, as this directory name has no known legitimate use. `svchost.exe` running from any `C:\ProgramData\` path is also near-certain evidence of compromise — legitimate Windows `svchost.exe` runs exclusively from `C:\Windows\System32\`.

False positives for the broader rule (svchost.exe from any ProgramData path) are rare but possible if game anti-cheat or overlay software incorrectly stages binaries to ProgramData. The `artx5v` directory name is specific to VAPOR PANDA with no known legitimate use.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Defense Evasion |
| Tactic ID | TA0005 |
| Technique | DLL Side-Loading |
| Technique ID | T1574.002 |
| Secondary Technique | Masquerading: Rename System Utilities |
| Secondary Technique ID | T1036.003 |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Installation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="svchost.exe"
    AND Processes.process_path="*\\ProgramData\\*"
  by Processes.dest Processes.user Processes.process_name Processes.process_path
     Processes.process Processes.process_id Processes.parent_process_name
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_path, "(?i)\\\\ProgramData\\\\artx5v\\\\"), 98,
    match(process_path, "(?i)\\\\ProgramData\\\\"), 85,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime dest user process_name process_path parent_process_name process_id risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `svchost.exe` from `C:\ProgramData\artx5v\` | 98 | Exact VAPOR PANDA working directory; near-zero false positive rate |
| `svchost.exe` from any `C:\ProgramData\` subdirectory | 85 | Highly anomalous; legitimate svchost runs only from System32 |
| Any svchost.exe from ProgramData with unknown parent | 70 | Catch-all for VAPOR PANDA variants using different staging directory names |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| VAPOR PANDA (China-nexus PRC) | [CrowdStrike VAPOR PANDA Dec 2026](https://www.crowdstrike.com/blog/vapor-panda-bloodalchemy-artex-adversary-update-december-2026/), [MITRE ATT&CK T1574.002](https://attack.mitre.org/techniques/T1574/002/) |

## References

- CrowdStrike VAPOR PANDA Dec 2026 Update: https://www.crowdstrike.com/blog/vapor-panda-bloodalchemy-artex-adversary-update-december-2026/
- Prior CrowdStrike ARTEX Report (Oct 8): https://www.crowdstrike.com/blog/adversary-use-of-ai-coding-agents-artex-south-korea-finance/
- Google/Mandiant ARTEX Survey (Oct 30): https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
- MITRE ATT&CK T1574.002 (DLL Side-Loading): https://attack.mitre.org/techniques/T1574/002/
- MITRE ATT&CK T1036.003 (Rename System Utilities): https://attack.mitre.org/techniques/T1036/003/
