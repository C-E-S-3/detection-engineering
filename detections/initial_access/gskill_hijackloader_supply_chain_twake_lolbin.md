# G.SKILL Website Supply Chain: HijackLoader via Twake.exe LOLBin

## Description

Detects the December 2026 G.SKILL website compromise, in which threat actors swapped official download links to point to `gskill[.]cfd` (registered December 1, 2026). Victims who downloaded G.SKILL Trident Z Lighting Control or other software during the compromise period received a payload that side-loads through `Twake.exe` — a legitimate signed executable used as a living-off-the-land binary (LOLBin) to load HijackLoader. The malware installs to Windows startup, generates a unique device tracking ID, stores campaign identifier `gskill03` in a text file, and beacons every ~3 minutes to a command server for JavaScript payloads and additional malware downloads.

Detection 1 covers DNS resolution of the confirmed malicious domain. Detection 2 covers the behavioral signal of Twake.exe spawning unexpected child processes. False positives for detection 1 are none (confirmed malicious domain). False positives for detection 2 are low unless Twake is extensively customized to spawn child processes in the environment.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Tactic ID | TA0001 |
| Technique | Supply Chain Compromise: Compromise Software Supply Chain |
| Technique ID | T1195.002 |

Secondary techniques: T1574.002 (DLL Side-Loading via Twake.exe), T1547.001 (Registry Run Key persistence), T1059.007 (JavaScript remote execution)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |
| Installation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query="gskill.cfd"
  by DNS.src DNS.query DNS.answer
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| where risk_score >= 50
| table firstTime lastTime src query answer risk_score
```

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name="Twake.exe"
    NOT Processes.process_name IN ("Twake.exe","twake.exe","TwakeUpdater.exe","TwakeService.exe")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| where risk_score >= 50
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| DNS query to `gskill.cfd` | 90 | Critical — confirmed malicious distribution domain |
| Twake.exe spawning CLI tools (cmd.exe, powershell.exe, etc.) | 80 | High — LOLBin side-loading behavior |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown (G.SKILL website compromise, Dec 2026) | [BleepingComputer — G.SKILL website hacked](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/) |

## References

- [BleepingComputer — G.SKILL website hacked to distribute malware in software downloads](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/)
- [Neowin — G.Skill software download site hacked, distributes backdoor malware](https://www.neowin.net/news/gskill-software-download-site-hacked-distributes-backdoor-malware/)
- [MITRE ATT&CK — T1195.002 (Supply Chain Compromise: Software Supply Chain)](https://attack.mitre.org/techniques/T1195/002/)
- [MITRE ATT&CK — T1574.002 (DLL Side-Loading)](https://attack.mitre.org/techniques/T1574/002/)
