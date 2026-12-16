# Pendlock CloudFront C2 — Spoofed WorkspaceCloud-SDK User-Agent

## Description

Detects C2 communication by the **Pendlock** Rust backdoor, which routes all traffic through CloudFront-fronted operator-controlled origins using a spoofed HTTP User-Agent string `WorkspaceCloud-SDK/4.2.1`. Pendlock is the Rust-based successor to the OpsAgent C++ RAT; its operator approval gate prevents payload delivery to sandboxes, making behavioral detection particularly valuable.

The User-Agent `WorkspaceCloud-SDK/4.2.1` is fabricated — no legitimate software package uses this identifier. Any process sending it is almost certainly malicious. Secondary detections cover DNS resolution of the two confirmed C2 CloudFront hostnames and process abuse patterns (`wsmprovhost.exe` without `-Embedding`, `msiexec.exe` hollowing from service parents).

**False positives:** Near-zero for the User-Agent search. The process-based queries may produce low-volume noise from legitimate WinRM/Remoting activity and MSI update mechanisms — tune by reviewing `parent_process_name` and command-line context.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Command and Control |
| Tactic ID | TA0011 |
| Technique | Application Layer Protocol: Web Protocols |
| Technique ID | T1071.001 |
| Secondary Technique | Web Service (CDN Fronting) |
| Secondary Technique ID | T1102 |
| Secondary Technique | Masquerading |
| Secondary Technique ID | T1036 |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Command & Control (C2) |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Web.Web
where Web.http_user_agent="WorkspaceCloud-SDK/4.2.1"
by Web.src Web.dest Web.url Web.http_user_agent Web.http_method Web.user
| `drop_dm_object_name(Web)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    Web.dest IN ("d26sgldutjtny4.cloudfront.net","d35htktbyt7nxc.cloudfront.net"), 95,
    1=1, 85)
| where risk_score >= 85
| table firstTime lastTime src dest url http_user_agent http_method user risk_score
```

**Supplemental — DNS IOC query (confirmed C2 hostnames):**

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

**Supplemental — wsmprovhost.exe abuse (process indicator):**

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

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| User-Agent `WorkspaceCloud-SDK/4.2.1` to confirmed C2 hostname | 95 | Critical — exact IOC match; near-certain true positive |
| User-Agent `WorkspaceCloud-SDK/4.2.1` to any CloudFront hostname | 85 | High — fabricated UA string with no legitimate software match |
| DNS resolution of confirmed C2 CloudFront hostname | 90 | Critical — hostname confirmed C2; no legitimate use |
| `wsmprovhost.exe` running without `-Embedding` switch | 75 | High — abnormal WS-Management host process invocation pattern |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Pendlock (unattributed) | [Bitdefender — Pendlock Research (2026-12-15)](https://www.bitdefender.com/en-gb/blog/businessinsights/pendlock-rust-implant-malware-research) |
| OpsAgent (predecessor, unattributed) | [Kaspersky — OpsAgent BYOVD (2026-11-18)](https://securelist.com/opsagent-byovd/122408/) |

## References

- [Bitdefender — Pendlock: A Rust Implant That Only Unlocks for Its Victim (2026-12-15)](https://www.bitdefender.com/en-gb/blog/businessinsights/pendlock-rust-implant-malware-research)
- [GBHackers — New Pendlock Rust Backdoor (2026-12-15)](https://gbhackers.com/pendlock-rust-backdoor/)
- [ThreadLinQS — Pendlock TL-2026-8428](https://intel.threadlinqs.com/threat/TL-2026-8428)
- [MITRE ATT&CK — T1071.001: Application Layer Protocol: Web Protocols](https://attack.mitre.org/techniques/T1071/001/)
- [MITRE ATT&CK — T1102: Web Service](https://attack.mitre.org/techniques/T1102/)
- [MITRE ATT&CK — T1036: Masquerading](https://attack.mitre.org/techniques/T1036/)
- [MITRE ATT&CK — T1497.001: Virtualization/Sandbox Evasion](https://attack.mitre.org/techniques/T1497/001/)
