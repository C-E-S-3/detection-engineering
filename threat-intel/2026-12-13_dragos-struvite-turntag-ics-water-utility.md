---
scraped_at: 2026-12-14T08:00:00Z
source_url: https://www.dragos.com/resources/whitepaper/turntag-malware-analysis/
report_type: threat-intel
severity: high
title: "TURNTAG ICS Malware — STRUVITE Threat Group Targets 100+ US Water Utilities via Pylogix EtherNet/IP Attacks on Rockwell PLCs"
---

# TURNTAG ICS Malware — STRUVITE Threat Group Targets 100+ US Water Utilities via Pylogix EtherNet/IP Attacks on Rockwell PLCs

Dragos published analysis on December 9, 2026, identifying TURNTAG as the 10th known ICS-targeting malware family. Written in Python and using the open-source Pylogix library, TURNTAG communicates with Rockwell Automation PLCs over EtherNet/IP/CIP without authentication credentials. The STRUVITE threat group leveraged TURNTAG in a campaign running July 26–31, 2026, targeting over 100 US water and wastewater utilities. Targeted PLCs include Rockwell MicroLogix 1100/1400 and CompactLogix 5370/5380 series.

BleepingComputer published additional coverage on December 13, 2026, noting STRUVITE's campaign succeeded in altering alarm thresholds and control setpoints on an unspecified number of utility PLCs during the campaign window.

---

## 1. IOCs

No specific file hashes, IP addresses, or domain names have been confirmed in publicly available reporting as of December 14, 2026. The full Dragos IoC package is available to Dragos customer subscribers.

### Technical Profile

| Component | Description |
|-----------|-------------|
| Language | Python 3.x |
| Library | Pylogix (open source; github.com/dmroeder/pylogix) |
| Protocol | EtherNet/IP / CIP (TCP/44818, UDP/44818) |
| Target PLCs | Rockwell MicroLogix 1100, MicroLogix 1400, CompactLogix 5370, CompactLogix 5380 |
| Capability | Read/write PLC tags; modify alarm thresholds; alter control setpoints; suppress alarms |
| Attack path | Direct internet → internet-exposed PLC (no IT lateral movement required) |

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique | Observed Usage |
|--------|-------------|-----------|----------------|
| Initial Access | T1133 | External Remote Services | Direct internet connection to internet-exposed Rockwell PLCs on TCP/44818; no network pivot required |
| Initial Access | T1595.001 | Active Scanning: Scanning IP Blocks | Internet-wide scanning for EtherNet/IP port 44818 to identify target PLCs prior to exploitation |
| Execution | T1059.006 | Command and Scripting Interpreter: Python | Python-based TURNTAG using Pylogix to issue CIP commands; automated, scriptable |
| Impact | T0855 | Unauthorized Command Message | CIP commands altering PLC tag values, control setpoints, and alarm thresholds without authorization |
| Impact | T0856 | Spoof Reporting Message | Reading back altered values to confirm unauthorized changes were applied |
| Impact | T1562.001 | Impair Defenses: Disable or Modify Tools | Alarm suppression on PLCs prevents operator awareness of unauthorized setpoint changes |

---

## 3. Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| TURNTAG | ICS Malware | Python-based; uses open-source Pylogix library for EtherNet/IP/CIP communication with Rockwell PLCs; can read/write tags without authentication credentials; 10th known ICS malware family per Dragos |
| Pylogix | Library (attacker-abused) | Legitimate open-source Python library for Rockwell EtherNet/IP communications; weaponized by STRUVITE for unauthorized PLC access |

**ICS Malware Lineage (for context):** Stuxnet, Havex, Crashoverride/Industroyer, Trisis/Triton, Industroyer2, Pipedream/Incontroller, Fuxnet, CosmicEnergy, TURNTAG.

---

## 4. Threat Actor / Campaign Attribution

**Threat Group:** STRUVITE (Dragos designation, first disclosed December 2026)

| Attribute | Detail |
|-----------|--------|
| Target sector | Water and wastewater utilities (US) |
| Campaign dates | July 26–31, 2026 (confirmed activity window) |
| Scale | 100+ US water utilities targeted |
| Nexus / motivation | Unknown; targeting of US critical infrastructure suggests state-sponsored or ideologically motivated actor |
| Prior campaigns | None; STRUVITE not previously attributed to other campaigns in public reporting |
| Relationship to known groups | No confirmed overlap with SANDWORM, Volt Typhoon, GhostEmperor, or other known ICS/OT threat actors |

---

## 5. Splunk Detection Searches

```spl
`comment("STRUVITE TURNTAG: Inbound EtherNet/IP connections from internet-routable source IPs to PLC systems")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=44818
    AND NOT (cidrmatch("10.0.0.0/8",All_Traffic.src)
          OR cidrmatch("172.16.0.0/12",All_Traffic.src)
          OR cidrmatch("192.168.0.0/16",All_Traffic.src)
          OR cidrmatch("127.0.0.0/8",All_Traffic.src))
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.transport
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=100
| table firstTime lastTime src dest dest_port transport risk_score
```

```spl
`comment("STRUVITE TURNTAG: EtherNet/IP scanning — rapid sequential connections to port 44818 from single source (reconnaissance)")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=44818
  by All_Traffic.src All_Traffic.dest_port
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| where count > 10
| eval risk_score=case(
    count > 50, 90,
    count > 20, 80,
    count > 10, 70)
| where risk_score >= 70
| table firstTime lastTime src dest_port count risk_score
```

```spl
`comment("STRUVITE TURNTAG: Python process with Pylogix command-line arguments — attacker workstation or lateral movement detection")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("python.exe","python3.exe","python","python3")
    AND (Processes.process="*pylogix*" OR Processes.process="*EtherNetIP*"
      OR Processes.process="*ethernip*" OR Processes.process="*44818*")
  by Processes.dest Processes.user Processes.process_name Processes.process
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime dest user process_name process risk_score
```

---

## 6. Executive Summary

TURNTAG is a Python-based ICS malware that abuses the legitimate Pylogix library to issue unauthorized EtherNet/IP/CIP commands to internet-exposed Rockwell PLCs, requiring no authentication credentials. The STRUVITE threat group used TURNTAG between July 26–31, 2026, targeting 100+ US water utilities in a campaign designed to alter alarm thresholds and control setpoints — directly threatening safe water treatment operations. No IT lateral movement was required; attacks originated directly from the internet to PLC devices.

**Immediate Actions:**
1. **Remove internet exposure of EtherNet/IP/CIP (port 44818) immediately.** Rockwell PLCs should never be internet-accessible.
2. Implement network segmentation: OT networks must not be directly reachable from the internet (firewall, one-way data diode, or DMZ architecture).
3. Enable EtherNet/IP logging on managed switches in OT environments to establish baseline.
4. Audit recent PLC tag value changes for unauthorized modifications to alarm thresholds and control setpoints.
5. Deploy passive OT monitoring (Dragos Platform, Claroty, Nozomi Networks) to detect anomalous EtherNet/IP sessions.

**References:**
- Dragos Whitepaper: https://www.dragos.com/resources/whitepaper/turntag-malware-analysis/
- SecurityWeek: https://www.securityweek.com/dragos-turntag-ics-malware-water-utilities/
- BleepingComputer: https://www.bleepingcomputer.com/news/security/new-turntag-ics-malware-targeting-us-water-utilities/
- CISA Water Sector: https://www.cisa.gov/topics/critical-infrastructure-security-and-resilience/critical-infrastructure-sectors/water-and-wastewater-systems
- Pylogix (attacker-abused library): https://github.com/dmroeder/pylogix
