---
scraped_at: 2026-12-11T08:00:00Z
source_url: https://www.crowdstrike.com/blog/vapor-panda-bloodalchemy-artex-adversary-update-december-2026/
report_type: threat-intel
severity: high
title: "VAPOR PANDA / BLOODALCHEMY: CrowdStrike Publishes New IOCs for China-Nexus ARTEX Espionage Campaign (December 2026)"
---

# VAPOR PANDA / BLOODALCHEMY: New IOCs for China-Nexus ARTEX Espionage Campaign

**Source:** CrowdStrike Adversary Intelligence — December 10, 2026  
**Severity:** High  
**Threat Type:** State-sponsored espionage / DLL sideloading / AI-assisted intrusion  
**Related Prior Reports:**
- `2026-10-08_crowdstrike-artex-ai-agent-south-korea-finance-intrusions.md`
- `2026-10-30_cloud-google-com-blog-topics-threat-intelligence-artex-and-friends-agentic-offensive-frameworks.md`

---

## 1. Indicators of Compromise

### Domains (C2 Infrastructure)

| Indicator | Type | Context |
|-----------|------|---------|
| `nginxmysql[.]com` | Domain | VAPOR PANDA C2; domain mimics database/web server infrastructure naming; used by BLOODALCHEMY for primary C2 communications |
| `sqlserver-sqlite[.]com` | Domain | VAPOR PANDA C2; secondary BLOODALCHEMY C2 domain; mimics SQL database service infrastructure |
| `www.ddduuuppp[.]com` | Domain | VAPOR PANDA C2; likely failover / tertiary C2 endpoint for BLOODALCHEMY |

### IP Addresses

| Indicator | Type | Context |
|-----------|------|---------|
| `45.153.126[.]223` | IPv4 | VAPOR PANDA hosting infrastructure; primary BLOODALCHEMY callback IP; bulletproof hosting provider |
| `89.46.234[.]50` | IPv4 | VAPOR PANDA secondary C2 IP; associated with ARTEX infrastructure rotation |
| `192.121.47[.]20` | IPv4 | VAPOR PANDA staging/relay IP; used in multi-hop C2 path before final BLOODALCHEMY endpoint |

### File Hashes

| Hash | Type | Filename | Context |
|------|------|----------|---------|
| `3fb5a9fb3e2cb1d6208966bd4e55d10282d19c7250d827efa560463d60a12ee4` | SHA256 | `graphics-hook-filter64.dll` | BLOODALCHEMY loader DLL; sideloaded by renamed GameHook binary (Overwolf SDK component); staged in `C:\ProgramData\artx5v\` |
| `364251838edfcf5ef1107fa692da3c5bd9a540482449f645992830134bf807ab` | SHA256 | `graphics-hook_config.bin` | Encrypted BLOODALCHEMY payload blob; RC4-based encryption with key derived from host-specific artifacts; staged in `C:\ProgramData\artx5v\` |
| `49fe70419fd19b81ca8d730a6ef7c1ec71b681d60b390761070d42686c7d2068` | SHA256 | `svchost.exe` (renamed GameHook) | Legitimate GameHook binary (Overwolf SDK, `graphics-hook64.exe`) renamed to `svchost.exe`; loads `graphics-hook-filter64.dll` via DLL sideloading on execution |

### Filesystem Artifacts

| Artifact | Context |
|----------|---------|
| `C:\ProgramData\artx5v\` | VAPOR PANDA working directory; name evokes ARTEX framework versioning; contains all three BLOODALCHEMY deployment files |
| `C:\ProgramData\artx5v\graphics-hook-filter64.dll` | BLOODALCHEMY loader DLL |
| `C:\ProgramData\artx5v\graphics-hook_config.bin` | Encrypted BLOODALCHEMY payload |
| `C:\ProgramData\artx5v\svchost.exe` | Renamed legitimate GameHook binary (DLL sideloading vehicle) |

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique | ID | Usage |
|--------|-----------|-----|-------|
| Defense Evasion | DLL Side-Loading | T1574.002 | Legitimate GameHook binary renamed `svchost.exe` placed in `C:\ProgramData\artx5v\`; loads malicious `graphics-hook-filter64.dll` via Windows DLL search order |
| Defense Evasion | Masquerading: Rename System Utilities | T1036.003 | GameHook binary renamed to `svchost.exe` to blend with Windows service infrastructure |
| Defense Evasion | Obfuscated Files or Information | T1027 | Encrypted payload blob `graphics-hook_config.bin`; RC4-based encryption with host-derived key |
| Initial Access | Exploit Public-Facing Application | T1190 | ARTEX agentic framework autonomously identifies and exploits internet-facing services as initial access vector |
| Execution | Command and Scripting Interpreter | T1059 | ARTEX framework drives multi-step script execution during reconnaissance and post-exploitation |
| Discovery | System Information Discovery | T1082 | ARTEX-driven host enumeration post-compromise |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 | BLOODALCHEMY uses HTTPS to `nginxmysql[.]com`, `sqlserver-sqlite[.]com` for C2 communication |
| Resource Development | Acquire Infrastructure: Domains | T1583.001 | C2 domains crafted to mimic legitimate database and web server infrastructure (nginx, MySQL, SQLite naming) to avoid DNS-based alerting |

---

## 3. Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| **BLOODALCHEMY** | Backdoor / Implant | China-nexus custom backdoor deployed by VAPOR PANDA; loaded via DLL sideloading of `graphics-hook-filter64.dll` by renamed GameHook binary; encrypted payload stored as `graphics-hook_config.bin`; capabilities include command execution, file transfer, and persistent C2 to `nginxmysql[.]com` |
| **ARTEX** | Agentic Offensive Framework | AI-driven autonomous reconnaissance and exploitation framework used by VAPOR PANDA for pre-compromise host enumeration, service discovery, and exploitation chaining; named working directory (`artx5v`) suggests ARTEX versioning or attribution misdirection |
| **GameHook / graphics-hook64.exe** | Legitimate binary (abused) | Overwolf SDK component used for game overlay capture; signed by Overwolf; repurposed as DLL sideloading vehicle by renaming to `svchost.exe` |

---

## 4. Threat Actor / Campaign Attribution

| Field | Value |
|-------|-------|
| Designation | **VAPOR PANDA** (CrowdStrike designation) |
| Attribution | China-nexus; PRC state-sponsored espionage (high confidence per CrowdStrike) |
| Motivation | Strategic espionage; targets government, defense, financial, and critical infrastructure sectors |
| Campaign Scope | 290 organizations across ~60 countries targeted; 9 confirmed breaches as of December 2026 |
| Activity Window | Ongoing; initial October 2026 disclosure, expanded IOC set published December 10, 2026 |
| Primary Tools | BLOODALCHEMY backdoor + ARTEX agentic offensive framework |
| Infrastructure Pattern | C2 domains impersonate database/web server infrastructure names; hosted on rotating bulletproof providers |
| Related Clusters | UNC7228 / STORM-0940 (overlapping ARTEX use, different operator); VAPOR PANDA South Korea financial sector campaign (October 2026) |

---

## 5. Splunk Detection Searches

**Query 1 — VAPOR PANDA BLOODALCHEMY C2 Domain Communication**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query IN ("nginxmysql.com","sqlserver-sqlite.com","www.ddduuuppp.com",
                      "*.nginxmysql.com","*.sqlserver-sqlite.com","*.ddduuuppp.com")
  by DNS.src DNS.query DNS.record_type
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime src query record_type count risk_score
```
*Detects DNS queries for known VAPOR PANDA C2 domains; near-certain indicator of BLOODALCHEMY activity.*

**Query 2 — VAPOR PANDA C2 IP Communication**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest IN ("45.153.126.223","89.46.234.50","192.121.47.20")
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.app
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime src dest dest_port app count risk_score
```
*Detects network connections to known VAPOR PANDA infrastructure IPs.*

**Query 3 — BLOODALCHEMY DLL Sideloading: svchost.exe from ProgramData Path**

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
*Legitimate svchost.exe runs only from System32; execution from ProgramData is a near-certain compromise indicator. Highest fidelity at `artx5v` path.*

**Query 4 — BLOODALCHEMY Filesystem Artifacts**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where (Filesystem.file_name IN ("graphics-hook-filter64.dll","graphics-hook_config.bin")
         OR match(Filesystem.file_path, "(?i)\\\\ProgramData\\\\artx5v"))
  by Filesystem.dest Filesystem.user Filesystem.file_name Filesystem.file_path
     Filesystem.process_name
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(file_path, "(?i)artx5v"), 98,
    file_name IN ("graphics-hook-filter64.dll","graphics-hook_config.bin"), 90,
    1=1, 75)
| where risk_score >= 75
| table firstTime lastTime dest user file_name file_path process_name risk_score
```
*Detects creation of BLOODALCHEMY file artifacts; `artx5v` directory is a near-certain VAPOR PANDA indicator.*

---

## 6. Executive Summary

CrowdStrike's December 10, 2026 adversary intelligence update expands attribution and IOC coverage for **VAPOR PANDA**, a China-nexus state-sponsored espionage actor that has targeted 290 organizations across approximately 60 countries. The actor uses the ARTEX agentic AI offensive framework for autonomous reconnaissance and exploitation, then deploys the custom **BLOODALCHEMY** backdoor for persistent access.

The BLOODALCHEMY deployment chain exploits DLL sideloading: a legitimate Overwolf SDK component (`graphics-hook64.exe`), renamed `svchost.exe`, is placed in `C:\ProgramData\artx5v\` alongside a malicious loader DLL (`graphics-hook-filter64.dll`) and an encrypted payload (`graphics-hook_config.bin`). When the renamed binary executes, it loads the malicious DLL via the standard Windows DLL search order, which decrypts and launches the BLOODALCHEMY implant.

The `artx5v` working directory name appears to deliberately reference or mimic ARTEX framework versioning artifacts, possibly to blend forensic evidence with known ARTEX operator infrastructure or create attribution ambiguity.

**Key defensive actions:**
1. Block and alert on DNS resolution for the three VAPOR PANDA C2 domains.
2. Block network connections to the three VAPOR PANDA C2 IPs at the perimeter.
3. Alert on `svchost.exe` running from any `C:\ProgramData\` path — legitimate svchost runs only from System32.
4. Scan endpoints for the `C:\ProgramData\artx5v\` directory and the files `graphics-hook-filter64.dll` and `graphics-hook_config.bin`.
5. Submit the three file hashes to EDR/AV for retroactive hunting across the environment.

---

## References

- CrowdStrike VAPOR PANDA Dec 2026 Update: https://www.crowdstrike.com/blog/vapor-panda-bloodalchemy-artex-adversary-update-december-2026/
- Prior CrowdStrike ARTEX Report (Oct 8): https://www.crowdstrike.com/blog/adversary-use-of-ai-coding-agents-artex-south-korea-finance/
- Google/Mandiant ARTEX Survey (Oct 30): https://cloud.google.com/blog/topics/threat-intelligence/artex-and-friends-enter-agentic-offensive-frameworks
- MITRE ATT&CK T1574.002 (DLL Side-Loading): https://attack.mitre.org/techniques/T1574/002/
- MITRE ATT&CK T1036.003 (Rename System Utilities): https://attack.mitre.org/techniques/T1036/003/
- MITRE ATT&CK T1583.001 (Acquire Infrastructure: Domains): https://attack.mitre.org/techniques/T1583/001/
