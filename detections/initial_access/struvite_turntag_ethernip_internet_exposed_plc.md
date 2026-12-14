# STRUVITE TURNTAG — Internet-Exposed PLC EtherNet/IP Access

## Description

Detects inbound EtherNet/IP connections (TCP/UDP port 44818) to PLC or OT systems originating from internet-routable (non-RFC1918) source addresses. This is the primary network-layer indicator for TURNTAG malware activity by the STRUVITE threat group, which directly targeted internet-exposed Rockwell Automation PLCs (MicroLogix 1100/1400, CompactLogix 5370/5380) at US water utilities in July 2026 using the open-source Pylogix library.

Legitimate EtherNet/IP traffic between engineering workstations and PLCs originates from internal RFC1918 addresses. Any inbound EtherNet/IP connection from a public IP is anomalous and warrants immediate investigation. TURNTAG requires no authentication credentials — Rockwell MicroLogix and CompactLogix PLCs running default firmware expose EtherNet/IP without authentication.

**Common false positive sources:** Industrial systems with vendor remote support arrangements may legitimately allow external EtherNet/IP access; audit and document all such exceptions. Passive OT asset discovery platforms may also generate inbound connections during asset inventory scans.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Tactic ID | TA0001 |
| Technique | External Remote Services |
| Technique ID | T1133 |

**Secondary Techniques:**
- T0855 — Unauthorized Command Message (ICS MITRE; CIP command injection post-connection)
- T1562.001 — Impair Defenses: Disable or Modify Tools (alarm suppression on PLC)
- T1595.001 — Active Scanning: Scanning IP Blocks (EtherNet/IP scanning preceding connection)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=44818
    AND NOT (cidrmatch("10.0.0.0/8",All_Traffic.src)
          OR cidrmatch("172.16.0.0/12",All_Traffic.src)
          OR cidrmatch("192.168.0.0/16",All_Traffic.src)
          OR cidrmatch("127.0.0.0/8",All_Traffic.src)
          OR cidrmatch("169.254.0.0/16",All_Traffic.src))
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.transport All_Traffic.bytes
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=100
| table firstTime lastTime src dest dest_port transport bytes risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| Any inbound EtherNet/IP (TCP/44818) from non-RFC1918 source | 100 | Rockwell PLCs should never accept connections from public IPs; any such connection is an immediate critical incident requiring OT incident response |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| STRUVITE (TURNTAG ICS malware operator, July 2026) | [Dragos TURNTAG Analysis (Dec 2026)](https://www.dragos.com/resources/whitepaper/turntag-malware-analysis/), [SecurityWeek](https://www.securityweek.com/dragos-turntag-ics-malware-water-utilities/), [BleepingComputer](https://www.bleepingcomputer.com/news/security/new-turntag-ics-malware-targeting-us-water-utilities/) |

## References

- [Dragos TURNTAG Analysis (Dec 2026)](https://www.dragos.com/resources/whitepaper/turntag-malware-analysis/)
- [MITRE ATT&CK T1133 — External Remote Services](https://attack.mitre.org/techniques/T1133/)
- [MITRE ATT&CK ICS T0855 — Unauthorized Command Message](https://attack.mitre.org/techniques/T0855/)
- [CISA Water and Wastewater Systems Sector Security](https://www.cisa.gov/topics/critical-infrastructure-security-and-resilience/critical-infrastructure-sectors/water-and-wastewater-systems)
- [Rockwell Automation Cybersecurity Guidelines](https://www.rockwellautomation.com/en-us/capabilities/cybersecurity.html)
