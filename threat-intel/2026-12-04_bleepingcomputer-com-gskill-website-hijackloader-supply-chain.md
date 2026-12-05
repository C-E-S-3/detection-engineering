---
title: "G.SKILL Official Website Hacked to Distribute HijackLoader Backdoor via Software Downloads"
source: https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/
source_slug: bleepingcomputer-com
date: 2026-12-04
iocs_added: true
detection_created: true
tlp: WHITE
---

## Summary

Threat actors compromised G.SKILL's official website and replaced legitimate download links with links pointing to a malicious domain (`gskill[.]cfd`, registered December 1, 2026). The affected downloads were primarily associated with G.SKILL's Trident Z Lighting Control software. The malware loads through `Twake.exe` — a legitimate signed executable used as a LOLBin to side-load the malicious payload (reported as HijackLoader by sandbox analysis). Once installed, the malware adds itself to Windows startup, generates a unique device tracking ID, stores a campaign identifier (`gskill03`) in a local text file, and beacons to a command server approximately every three minutes to receive JavaScript commands and download additional payloads. The number of affected downloads and any additional payloads deployed was unknown at time of disclosure. G.SKILL had not responded to press inquiries.

## IOCs

### Domains
| Indicator | Context |
|-----------|---------|
| `gskill[.]cfd` | Malicious download distribution domain; registered 2026-12-01 via NiceNIC; replaced legitimate G.SKILL download links |

## TTPs

| Technique | ID | Description |
|-----------|----|-------------|
| Drive-by Compromise / Supply Chain: Software | T1195.002 | Official vendor website download links swapped for malicious domain |
| Signed Binary Proxy Execution: DLL Side-Loading | T1574.002 | `Twake.exe` (legitimate signed binary) used as LOLBin to load malicious payload |
| Boot or Logon Autostart Execution: Registry Run Keys | T1547.001 | Malware adds itself to Windows startup via Run key |
| Command and Scripting Interpreter: JavaScript | T1059.007 | Attacker delivers and executes JavaScript payloads remotely |
| Ingress Tool Transfer | T1105 | Downloads additional malware from C2 every ~3 minutes |
| Scheduled Transfer | T1029 | Regular 3-minute beacon interval to command server |
| System Information Discovery | T1082 | Unique device identifier generated for victim tracking |

## Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| HijackLoader | Loader | Modular loader (confirmed by sandbox analysis) delivered via trojanized G.SKILL software |
| Twake.exe | Legitimate binary (abused) | Signed legitimate executable used as LOLBin for payload side-loading |

## Attribution

Unknown threat actor. The malicious domain `gskill[.]cfd` was registered December 1, 2026 through NiceNIC. No group attribution established.

## Splunk Detection Searches

### Twake.exe Spawning Unexpected Child Processes
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name="Twake.exe"
    NOT Processes.process_name IN ("Twake.exe","twake.exe","TwakeUpdater.exe")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

### Connection to G.SKILL Malicious Distribution Domain
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query="gskill.cfd"
  by DNS.src DNS.query DNS.answer
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src query answer risk_score
```

### HijackLoader: Signed Binary Spawning Unexpected Network Connection (Behavioral)
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("Twake.exe","twake.exe")
  by Processes.dest Processes.user Processes.process_name Processes.process_id
| `drop_dm_object_name(Processes)`
| join type=inner process_id
    [| tstats `security_content_summariesonly` count
       from datamodel=Network_Traffic.All_Traffic
       by All_Traffic.process_id All_Traffic.dest All_Traffic.dest_port]
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| where NOT match(dest, "^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)")
| eval risk_score=70
| table firstTime lastTime dest user process_name dest_port risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| DNS query to `gskill.cfd` | 90 | Critical — confirmed malicious distribution domain |
| Twake.exe spawning non-Twake child processes | 80 | High — LOLBin side-loading behavior |
| Twake.exe making external network connections | 70 | Medium-High — anomalous for a UI tool |

## Executive Summary

On December 4, 2026, BleepingComputer reported that the G.SKILL website had been compromised to distribute a backdoor through its official software download links. Attackers registered `gskill[.]cfd` on December 1, 2026 and swapped legitimate download links to point to their domain. The payload uses `Twake.exe` (a legitimate signed binary) as a loader (HijackLoader per sandbox analysis), installs itself in Windows startup, generates a tracking ID, beacons every three minutes for new JavaScript payloads, and can download and execute additional malware. Users who downloaded G.SKILL Trident Z Lighting Control or other software from gskill.com between December 1-4, 2026 should treat their systems as compromised. The malicious domain is now tracked in the IOC database.

## References

- [BleepingComputer — G.SKILL website hacked to distribute malware in software downloads](https://www.bleepingcomputer.com/news/security/gskill-website-hacked-to-distribute-malware-in-software-downloads/)
- [Neowin — G.Skill software download site hacked, distributes backdoor malware](https://www.neowin.net/news/gskill-software-download-site-hacked-distributes-backdoor-malware/)
- [WindowsForum — G.SKILL Download Links Hijacked to Install Windows Backdoor](https://windowsforum.com/news/g-skill-download-links-hijacked-to-install-windows-backdoor-check-your-rgb-software.455406/)
