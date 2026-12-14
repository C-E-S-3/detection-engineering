# IIS Worker Process Shell Spawn (Post-Webshell Execution)

## Description

Detects `w3wp.exe` (IIS application pool worker process) spawning shell interpreters, scripting engines, or reconnaissance utilities. This pattern indicates a threat actor has achieved code execution via a web shell or server-side code injection vulnerability and is now issuing OS-level commands through the IIS worker process context.

This detection is not CVE-specific — it fires on any IIS environment where w3wp.exe spawns unexpected children. Primary motivating case is the NemesIIS (CVE-2026-142748) mass exploitation campaign (December 2026, 150 webshells across 78 organizations). Other relevant precedents include CVE-2026-5426 (ASP.NET ViewState deserialization), CVE-2026-2699/2701 (Progress ShareFile), and any ASPX webshell deployment where SYSTEM-level execution is achieved.

**Common false positive sources:** Some legitimate IIS-hosted applications spawn child processes for document conversion (LibreOffice soffice.exe), PDF generation (wkhtmltopdf.exe), or multimedia processing. Tune by excluding known application-specific child processes after baselining your IIS fleet.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Execution |
| Tactic ID | TA0002 |
| Technique | Command and Scripting Interpreter |
| Technique ID | T1059.001, T1059.003 |

**Secondary Techniques:**
- T1505.003 — Server Software Component: Web Shell (prerequisite)
- T1190 — Exploit Public-Facing Application (access vector)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Exploitation |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("w3wp.exe")
    AND Processes.process_name IN ("cmd.exe","powershell.exe","pwsh.exe","powershell_ise.exe",
        "wscript.exe","cscript.exe","mshta.exe","certutil.exe","bitsadmin.exe",
        "net.exe","net1.exe","whoami.exe","ipconfig.exe","systeminfo.exe","tasklist.exe")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_name,"(?i)(wscript|cscript|mshta|bitsadmin)"), 90,
    match(process_name,"(?i)(powershell|pwsh)"), 85,
    match(process_name,"(?i)(certutil)"), 85,
    match(process_name,"(?i)(cmd\.exe)"), 80,
    1=1, 75)
| where risk_score >= 75
| table firstTime lastTime dest user parent_process_name process_name process process_id risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| wscript.exe / cscript.exe / mshta.exe / bitsadmin.exe spawned by w3wp.exe | 90 | High-confidence malicious; no legitimate IIS app spawns these script engines |
| powershell.exe / pwsh.exe spawned by w3wp.exe | 85 | Very suspicious; rare in legitimate IIS apps; strongly indicates webshell command execution |
| certutil.exe spawned by w3wp.exe | 85 | certutil from IIS context strongly indicates base64 decode of a dropped payload |
| cmd.exe spawned by w3wp.exe | 80 | Suspicious; some apps use cmd.exe but typically with stable, known arguments |
| net.exe / whoami.exe / systeminfo.exe from w3wp.exe | 75 | Post-exploitation reconnaissance indicators |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| NemesIIS mass exploitation actors (Dec 2026, CVE-2026-142748) | [Huntress](https://www.huntress.com/blog/nemesiis-iis-aspnet-mass-exploitation), [Elastic Security Labs](https://www.elastic.co/security-labs/nemesiis-post-exploitation-hunting-iis) |
| ASP.NET ViewState deserialization actors (CVE-2026-5426) | [MITRE ATT&CK T1505.003](https://attack.mitre.org/techniques/T1505/003/) |
| Progress ShareFile exploitation actors (CVE-2026-2699/2701) | [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |

## References

- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1505.003 — Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [Huntress NemesIIS Mass Exploitation (Dec 2026)](https://www.huntress.com/blog/nemesiis-iis-aspnet-mass-exploitation)
- [Elastic Security Labs NemesIIS Post-Exploitation (Dec 2026)](https://www.elastic.co/security-labs/nemesiis-post-exploitation-hunting-iis)
- [CISA CVE-2026-142748 KEV Entry](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
