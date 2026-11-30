# Supply Chain Python RAT with Scheduled Task Persistence and AV/EDR Evasion

## Description

Detects a Python-based remote access trojan delivered via trojanized software installers
from an official vendor distribution channel (supply chain compromise). The specific campaign
involves SoftwareOK's Q-Dir and DesktopOK utilities (AhnLab ASEC, November 2026), but the
detection pattern covers the durable technique: a software installer silently drops a Python
RAT with an embedded runtime, creates a scheduled task impersonating a legitimate Windows
component (Microsoft Edge), and kills antivirus and EDR processes from an embedded kill list.

**Key indicators this detection covers:**
- Python spawned by software installer parent processes (`msiexec.exe`, `setup.exe`,
  `q-dir.exe`, `desktopok.exe`, or similar)
- Scheduled task creation with the specific fake Edge task name `MicrosoftEdge_dcntel`
  under the `\UPnp\` namespace
- Python executing the specific payload script name `py_client_dsv2`
- `taskkill.exe` spawned by a Python process (AV/EDR kill list execution)

**False positive sources:** Legitimate Python applications installed via MSI may spawn
Python from `msiexec.exe`. Tune by confirming parent process path and verifying scheduled
task path prefix against known-good baselines.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access / Execution / Persistence / Defense Evasion |
| Tactic ID | TA0001 / TA0002 / TA0003 / TA0005 |
| Technique | Compromise Software Supply Chain |
| Technique ID | T1195.002 |
| Sub-technique | — |

Secondary techniques: T1059.006 (Python), T1053.005 (Scheduled Task), T1562.001 (Disable
or Modify Tools), T1036.005 (Match Legitimate Name or Location)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |
| Exploitation |
| Installation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where (
    (Processes.process_name="python*.exe" AND Processes.parent_process_name IN
        ("msiexec.exe","setup.exe","install.exe","q-dir.exe","desktopok.exe"))
    OR (Processes.process_name="schtasks.exe" AND Processes.process="*MicrosoftEdge_dcntel*")
    OR (Processes.process_name="python*.exe" AND Processes.process="*py_client_dsv2*")
    OR (Processes.process_name="taskkill.exe" AND Processes.parent_process_name="python*.exe")
)
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process, "(?i)py_client_dsv2"), 95,
    match(process, "(?i)MicrosoftEdge_dcntel"), 90,
    match(process_name, "(?i)taskkill\.exe") AND match(parent_process_name, "(?i)python"), 85,
    match(process_name, "(?i)python.*\.exe") AND
        match(parent_process_name, "(?i)(q-dir|desktopok|setup|install)"), 80,
    1=1, 50)
| where risk_score >= 80
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

**Supplemental scheduled task hunt (Endpoint.Registry or raw Windows Event 4698):**

```spl
index=* source="WinEventLog:Microsoft-Windows-TaskScheduler/Operational" EventCode=4698
| rex field=_raw "TaskName>(?<task_name>[^<]+)"
| where match(task_name, "(?i)(UPnp.*Edge|MicrosoftEdge_dcntel)")
| eval risk_score=90
| table _time, host, user, task_name, risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `py_client_dsv2` in command line | 95 | Exact payload filename from AhnLab ASEC report; near-certain true positive |
| Scheduled task named `MicrosoftEdge_dcntel` | 90 | Exact fake Edge task name; no legitimate use |
| `taskkill.exe` spawned by `python*.exe` | 85 | Python iterating AV/EDR kill list; rare legitimate scenario |
| Python spawned by software installer parent | 80 | Trojanized installer execution; possible FP from legitimate Python MSI packages |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown (SoftwareOK supply chain, November 2026) | [BleepingComputer — Q-Dir/DesktopOK Python RAT (2026-11-28)](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-installers-deliver-python-rat-with-1206-av-kill-list/) |
| AhnLab ASEC (original discovery) | [AhnLab ASEC](https://asec.ahnlab.com/en/) |

## References

- [BleepingComputer — Q-Dir and DesktopOK installers deliver Python RAT (2026-11-28)](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-installers-deliver-python-rat-with-1206-av-kill-list/)
- [MITRE ATT&CK T1195.002 — Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
- [MITRE ATT&CK T1053.005 — Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [MITRE ATT&CK T1036.005 — Masquerading: Match Legitimate Name or Location](https://attack.mitre.org/techniques/T1036/005/)
