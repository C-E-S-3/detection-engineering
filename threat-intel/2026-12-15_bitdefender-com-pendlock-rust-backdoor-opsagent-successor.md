---
scraped_at: "2026-12-16T08:00:00Z"
source_url: "https://www.bitdefender.com/en-gb/blog/businessinsights/pendlock-rust-implant-malware-research"
report_type: threat-intel
severity: high
title: "Pendlock: Rust-Based Backdoor with Operator Approval Gate Targeting Windows — Successor to OpsAgent"
---

# Pendlock: Rust-Based Backdoor with Operator Approval Gate Targeting Windows

**Source:** Bitdefender Labs  
**Published:** December 15, 2026  
**Severity:** High

---

## 1. IOCs

### Domains (C2)

| Indicator | Type | Context |
|-----------|------|---------|
| `d26sgldutjtny4.cloudfront.net` | Domain | Pendlock C2 — UK cluster; CloudFront-fronted operator-controlled origin |
| `d35htktbyt7nxc.cloudfront.net` | Domain | Pendlock C2 — Italy cluster; CloudFront-fronted operator-controlled origin |

> **Note:** Additional OpsAgent-linked CloudFront C2 domains were referenced in the Bitdefender report but specific values were not publicly disclosed at time of scraping. Blocking by specific domain is recommended over blocking CloudFront IP ranges due to shared infrastructure.

### Hashes

No hash values were publicly disclosed in the available report summary. Bitdefender noted multiple SHA-256 values for loader builds, staged DLL implants, and host-name/AD validation routines; request full IOC package via Bitdefender threat intelligence portal.

### Network Indicators

| Indicator | Type | Context |
|-----------|------|---------|
| `WorkspaceCloud-SDK/4.2.1` | HTTP User-Agent | Pendlock C2 beacon — impersonates a cloud SDK; sent by both stager and implant to CloudFront origin |

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique Name | Usage |
|--------|-------------|----------------|-------|
| Initial Access | T1566 | Phishing | Delivery vector; specific lure type not disclosed |
| Defense Evasion | T1497.001 | Virtualization/Sandbox Evasion: System Checks | Operator approval gate: server withholds payload until operator manually approves host — implant never executes in sandboxes or automated analysis pipelines |
| Defense Evasion | T1027.012 | Obfuscated Files or Information: LNK Icon Smuggling | Rust compilation; binary is memory-only DLL injected post-approval |
| Defense Evasion | T1036 | Masquerading | HTTP User-Agent `WorkspaceCloud-SDK/4.2.1` impersonates legitimate cloud SDK to blend C2 traffic with enterprise cloud tool activity |
| Execution | T1574.002 | Hijack Execution Flow: DLL Side-Loading | First-stage stager delivered via side-loading from an unusual service launch |
| Execution | T1055.012 | Process Injection: Process Hollowing | `msiexec.exe` hollowed by implant for execution and network comms evasion |
| Execution | T1021.006 | Remote Services: Windows Remote Management | `wsmprovhost.exe` abused; observed running without the `-Embedding` switch, indicating non-WinRM-initiated execution |
| Command and Control | T1071.001 | Application Layer Protocol: Web Protocols | HTTPS to CloudFront-fronted C2; disguised as cloud SDK traffic |
| Command and Control | T1102 | Web Service | CloudFront CDN used as a reverse proxy to operator-controlled backend; makes C2 indistinguishable from legitimate CloudFront traffic at the domain level |
| Command and Control | T1573.001 | Encrypted Channel: Symmetric Cryptography | C2 channel encrypted; full cipher suite not disclosed |

---

## 3. Malware & Tools

### Pendlock

- **Type:** Two-stage Windows backdoor (implant)
- **Language:** Rust
- **Version:** 2.5.3 (DLL metadata)
- **Compilation date:** September 20, 2026
- **Architecture:**
  - **Stage 1 (Stager):** ~200 KB; registers host with C2 server; awaits operator approval before proceeding
  - **Stage 2 (Implant):** ~515 KB Rust DLL; delivered only after operator manually approves the target host
- **Key capability:** Operator approval gate — prevents automated detonation in sandboxes and security analysis pipelines; implant is never served to unapproved hosts
- **Environmental keying:** Additional sandbox/VM evasion; payload behavior or decryption may require specific host-environment characteristics
- **C2 protocol:** HTTPS to CloudFront-fronted origins with spoofed SDK User-Agent (`WorkspaceCloud-SDK/4.2.1`)
- **Predecessor:** OpsAgent (C++ RAT, tracked since November 2026)

### OpsAgent (Predecessor)

- **Type:** C++ Remote Access Trojan
- **Status:** Still active; Pendlock is Bitdefender's designated Rust successor/evolution
- **C2:** Separate CloudFront infrastructure (domains not publicly disclosed in this report)
- **Prior coverage:** Kaspersky AuditTeam report, November 18, 2026

---

## 4. Threat Actor / Campaign Attribution

| Attribute | Detail |
|-----------|--------|
| Attribution | Unknown; unattributed as of Bitdefender December 15, 2026 report |
| Confidence | Low — no confirmed overlap with known tracked groups |
| Geographic scope | UK and Italian C2 clusters identified; victim targeting scope unclear |
| Motivation | Unclear; implant capabilities (remote access, C2 persistence) consistent with espionage or cybercrime |
| Relationship | Pendlock is the Rust successor to OpsAgent (C++ RAT); shared operator infrastructure assessed with moderate confidence |

---

## 5. Splunk Detection Searches

### Search 1 — Pendlock C2 Domain Resolution (DNS IOC)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Network_Resolution.DNS
where DNS.query IN ("d26sgldutjtny4.cloudfront.net","d35htktbyt7nxc.cloudfront.net")
by DNS.src DNS.query DNS.record_type
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src query record_type risk_score
```

### Search 2 — Pendlock CloudFront C2 — Spoofed SDK User-Agent (Web Proxy)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Web.Web
where Web.http_user_agent="WorkspaceCloud-SDK/4.2.1"
by Web.src Web.dest Web.url Web.http_user_agent Web.http_method Web.user
| `drop_dm_object_name(Web)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=85
| table firstTime lastTime src dest url http_user_agent http_method user risk_score
```

### Search 3 — wsmprovhost.exe Without -Embedding Switch (Process Abuse)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name="wsmprovhost.exe"
  NOT Processes.process="*-Embedding*"
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=75
| table firstTime lastTime dest user parent_process_name process_name process process_id risk_score
```

### Search 4 — msiexec.exe Process Hollowing Indicator (No Installer Arguments)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name="msiexec.exe"
  NOT (Processes.process="*/i *" OR Processes.process="*/package*" OR
       Processes.process="*/update*" OR Processes.process="*/uninstall*" OR
       Processes.process="*/quiet*")
  AND Processes.parent_process_name IN ("services.exe","svchost.exe","lsass.exe")
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=70
| table firstTime lastTime dest user parent_process_name process_name process process_id risk_score
```

---

## 6. Executive Summary

Bitdefender Labs disclosed **Pendlock** on December 15, 2026 — a Rust-based Windows backdoor and direct successor to the OpsAgent C++ RAT. Pendlock's most significant innovation is its **operator approval gate**: the two-stage implant's first-stage stager checks in with the C2 server, but the full 515 KB Rust DLL backdoor is served only after a human operator manually approves the target host. This prevents automated sandbox detonation and significantly complicates dynamic analysis. All C2 traffic is routed through **CloudFront-fronted origins**, disguised as cloud SDK requests using the User-Agent string `WorkspaceCloud-SDK/4.2.1`.

**Key defensive actions:**
1. Block the two confirmed C2 domains at DNS/proxy: `d26sgldutjtny4.cloudfront.net` and `d35htktbyt7nxc.cloudfront.net`
2. Alert on `WorkspaceCloud-SDK/4.2.1` User-Agent from non-cloud-SDK processes
3. Investigate `wsmprovhost.exe` running without the `-Embedding` argument
4. Flag `msiexec.exe` hollowing patterns (service-spawned, no installer arguments)
5. Do NOT block CloudFront IP ranges — shared with legitimate traffic; block by specific CloudFront hostname only

---

## References

- [Bitdefender — Pendlock: A Rust Implant That Only Unlocks for Its Victim](https://www.bitdefender.com/en-gb/blog/businessinsights/pendlock-rust-implant-malware-research)
- [GBHackers — New Pendlock Rust Backdoor (2026-12-15)](https://gbhackers.com/pendlock-rust-backdoor/)
- [Cyber Security News — New Rust Backdoor (2026-12-15)](https://cybersecuritynews.com/new-rust-backdoor/)
- [ThreadLinQS — Pendlock TL-2026-8428](https://intel.threadlinqs.com/threat/TL-2026-8428)
- [Kaspersky — OpsAgent BYOVD (prior coverage, 2026-11-18)](https://securelist.com/opsagent-byovd/122408/)
- [MITRE ATT&CK — T1497.001: Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/001/)
- [MITRE ATT&CK — T1055.012: Process Hollowing](https://attack.mitre.org/techniques/T1055/012/)
- [MITRE ATT&CK — T1102: Web Service](https://attack.mitre.org/techniques/T1102/)
