---
title: "Q-Dir and DesktopOK Supply Chain Attack: Embedded Python RAT with 1,206-Entry AV/EDR Kill List"
source: BleepingComputer / AhnLab ASEC
date: 2026-11-29
tags:
  - supply-chain
  - python-rat
  - av-evasion
  - scheduled-task
  - softwareok
mitre_tactics:
  - TA0001
  - TA0002
  - TA0003
  - TA0005
iocs:
  domains:
    - mail.c1a2[.]top
  ips:
    - 8.210.69[.]51
  hashes: []
---

# Q-Dir and DesktopOK Supply Chain Attack: Embedded Python RAT with 1,206-Entry AV/EDR Kill List

## Summary

AhnLab ASEC and BleepingComputer reported (November 28–29, 2026) that official installers
downloaded from the SoftwareOK website for Q-Dir (a popular quad-pane Windows file manager)
and DesktopOK (a window position utility) were trojanized to deliver a Python-based remote
access trojan. The attack used the publisher's own distribution channel rather than third-party
mirrors, making it a first-party supply chain compromise.

The RAT ships with an embedded Python runtime, establishes persistence via a fake Microsoft
Edge scheduled task, and contains a 1,206-entry process kill list targeting antivirus and EDR
products. Critically, uninstalling Q-Dir or DesktopOK via the provided uninstaller does **not**
remove the RAT or its persistence mechanism.

## Affected Software Versions

| Software | Trojanized Versions |
|----------|-------------------|
| Q-Dir    | 12.83.0.0, 12.84.0.0, 12.85.0.0 |
| DesktopOK | 12.82.0.0, 12.85.0.0 |

## Attack Chain

1. Victim downloads Q-Dir or DesktopOK installer from the official SoftwareOK website.
2. During installation, the malicious installer silently drops `py_client_dsv2.py` and a
   bundled Python runtime into a directory masquerading as a Microsoft DeviceSync component.
3. The installer creates a scheduled task named `\UPnp\MicrosoftEdge_dcntel`, impersonating
   a legitimate Microsoft Edge background task.
4. The scheduled task executes `py_client_dsv2.py` on each trigger.
5. At runtime, the Python RAT:
   - Iterates its 1,206-entry AV/EDR process kill list and terminates matching processes.
   - Establishes a reverse connection to `mail.c1a2[.]top` (resolved to `8.210.69[.]51:9876`).
   - Provides the operator with full remote access including file transfer, command execution,
     and screenshot capabilities.
6. When the victim uninstalls Q-Dir or DesktopOK, the RAT and scheduled task persist.

## Technical Details

| Attribute | Value |
|-----------|-------|
| Payload filename | `py_client_dsv2.py` |
| Persistence mechanism | Scheduled task `\UPnp\MicrosoftEdge_dcntel` |
| Persistence directory | DeviceSync-masquerading path under `%LOCALAPPDATA%` |
| C2 domain | `mail.c1a2[.]top` |
| C2 IP:port | `8.210.69[.]51:9876` |
| AV/EDR kill list entries | 1,206 process names |
| Runtime delivery | Embedded Python interpreter shipped with payload |
| Removal caveat | Official uninstaller leaves RAT and persistence intact |

## MITRE ATT&CK Mapping

| Tactic | Technique | Description |
|--------|-----------|-------------|
| Initial Access (TA0001) | T1195.002 — Compromise Software Supply Chain | Trojanized official SoftwareOK installers |
| Execution (TA0002) | T1059.006 — Python | Python RAT with embedded runtime |
| Persistence (TA0003) | T1053.005 — Scheduled Task | Fake `MicrosoftEdge_dcntel` scheduled task under `\UPnp\` |
| Defense Evasion (TA0005) | T1562.001 — Disable or Modify Tools | 1,206-entry AV/EDR process kill list |
| Defense Evasion (TA0005) | T1036.005 — Match Legitimate Name or Location | Payload directory masquerades as DeviceSync; task masquerades as Microsoft Edge |
| Command and Control (TA0011) | T1095 — Non-Application Layer Protocol | TCP port 9876 reverse connection |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |
| Exploitation |
| Installation |
| Command & Control |

## IOCs

### Domains

| Indicator | Context |
|-----------|---------|
| `mail.c1a2[.]top` | Python RAT C2 — Q-Dir/DesktopOK supply chain attack |

### IP Addresses

| Indicator | Port | Context |
|-----------|------|---------|
| `8.210.69[.]51` | 9876/TCP | Python RAT C2 host — Q-Dir/DesktopOK supply chain attack |

### Scheduled Task Artifacts

| Artifact | Value |
|----------|-------|
| Task path | `\UPnp\MicrosoftEdge_dcntel` |
| Payload script | `py_client_dsv2.py` |

## Threat Actor Assessment

Attribution is not confirmed. The use of an official software publisher's distribution
channel (rather than SEO poisoning or third-party mirrors) suggests either direct
compromise of SoftwareOK's build/distribution infrastructure or insertion into the
software supply chain at the packaging stage. The embedded Python runtime and large
AV/EDR kill list are consistent with financially motivated cybercrime operators, but
the supply chain vector could also indicate a targeted espionage operation.

## Detection Guidance

- Hunt for scheduled tasks under the `\UPnp\` namespace with names containing "Edge".
- Monitor for Python processes spawned by installer parent processes (`msiexec.exe`,
  `setup.exe`, `q-dir.exe`, `desktopok.exe`).
- Block or alert on DNS queries and connections to `mail.c1a2[.]top` and `8.210.69[.]51:9876`.
- Scan for `py_client_dsv2.py` in `%LOCALAPPDATA%`, `%APPDATA%`, and `%TEMP%` directories.
- Remind users that uninstalling Q-Dir or DesktopOK will NOT remove an existing infection;
  manual removal of the scheduled task and payload files is required.

## Remediation

1. Remove the scheduled task `\UPnp\MicrosoftEdge_dcntel`.
2. Delete `py_client_dsv2.py` and the accompanying Python runtime directory.
3. Block outbound connections to `mail.c1a2[.]top` and `8.210.69[.]51:9876`.
4. Download replacement installers only after the vendor has confirmed clean versions.
5. Verify installer hash against vendor-published checksums before execution.

## References

- [BleepingComputer — Q-Dir and DesktopOK installers deliver Python RAT (2026-11-28)](https://www.bleepingcomputer.com/news/security/q-dir-and-desktopok-installers-deliver-python-rat-with-1206-av-kill-list/)
- [AhnLab ASEC — SoftwareOK Supply Chain Attack Analysis](https://asec.ahnlab.com/en/)
- [MITRE ATT&CK T1195.002 — Compromise Software Supply Chain](https://attack.mitre.org/techniques/T1195/002/)
- [MITRE ATT&CK T1053.005 — Scheduled Task/Job: Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [MITRE ATT&CK T1562.001 — Impair Defenses: Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
