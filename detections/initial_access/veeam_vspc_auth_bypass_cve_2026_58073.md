# Veeam Service Provider Console Authentication Bypass (CVE-2026-58073 / CVE-2026-58072)

## Description

Detects exploitation of CVE-2026-58073 (CVSS 9.5) and CVE-2026-58072 (CVSS 9.0) in Veeam Service Provider Console (VSPC), flagged for active exploitation by the Canadian Centre for Cyber Security on December 2, 2026. CVE-2026-58073 allows an unauthenticated remote attacker to impersonate a connected VSPC agent and obtain that agent's backup credentials. CVE-2026-58072 is a companion vulnerability in the same component. Both were patched in VSPC 9.3.0.35057 (August 2026).

Backup infrastructure is a primary ransomware target because destroying backups eliminates victim recovery options. Ransomware groups Akira, Fog, Frag, Cuba, and FIN7 have historically targeted Veeam backup products.

Detection 1 catches post-exploitation process spawning from VSPC service processes. Detection 2 catches authentication burst activity that may indicate CVE-2026-58073 exploitation or credential stuffing. False positives for detection 1 are very low; false positives for detection 2 may occur during maintenance or mass agent re-registration events.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Tactic ID | TA0001 |
| Technique | Exploit Public-Facing Application |
| Technique ID | T1190 |

Secondary techniques: T1078 (Valid Accounts — post-credential-theft), T1486 (Data Encrypted for Impact), T1490 (Inhibit System Recovery)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Exploitation |
| Actions on Objectives |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("Veeam.Backup.ServiceProvider.Console.exe",
                                           "VeeamServiceProvider.exe","vspc.exe",
                                           "Veeam.Service.Provider.Console.exe")
    Processes.process_name IN ("cmd.exe","powershell.exe","wscript.exe","cscript.exe",
                                "mshta.exe","regsvr32.exe","certutil.exe","bitsadmin.exe",
                                "net.exe","net1.exe","whoami.exe","nltest.exe")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| where risk_score >= 50
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
index=wineventlog source="WinEventLog:Security" EventCode IN (4624,4625,4648)
  Computer="*vspc*" OR Computer="*veeam*" OR Subject_Account_Name="*vspc*"
| stats count min(_time) as firstTime max(_time) as lastTime by Computer src_ip Account_Name EventCode
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    count >= 20 AND NOT match(src_ip,"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"), 85,
    count >= 10 AND NOT match(src_ip,"^(10\.|172\.(1[6-9]|2[0-9]|3[01])\.|192\.168\.)"), 70,
    count >= 50, 70,
    1=1, 50)
| where risk_score >= 70
| table firstTime lastTime Computer src_ip Account_Name EventCode count risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| VSPC service spawning CLI tools | 90 | Critical — post-exploitation execution from backup service |
| External IP auth burst (≥20 attempts) against VSPC | 85 | High — probable exploitation attempt |
| External IP auth burst (≥10 attempts) | 70 | Medium-High — scanning / exploitation attempt |
| Any auth burst ≥50 attempts | 70 | Medium-High — anomalous regardless of source |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Akira Ransomware | [CISA — StopRansomware: Akira](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-187a) |
| Fog Ransomware | [MITRE ATT&CK — Fog](https://attack.mitre.org/) |
| Cuba Ransomware | [CISA — StopRansomware: Cuba](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-335a) |
| FIN7 | [MITRE ATT&CK — FIN7 (G0046)](https://attack.mitre.org/groups/G0046/) |
| Frag Ransomware | [SecurityWeek — Exploited Veeam Bugs](https://securityweek.com/in-other-news-exploited-veeam-bugs-ai-assisted-linux-hacking-plc2shell-vulnerabilities) |

## References

- [Canadian Centre for Cyber Security — AV26-777](https://www.canada.ca/en/communications-security/services/cybersecurity/cyber-threats/cyber-alerts/2026/av26-777.html)
- [SecurityWeek — In Other News: Exploited Veeam Bugs, AI-Assisted Linux Hacking, PLC2Shell Vulnerabilities](https://securityweek.com/in-other-news-exploited-veeam-bugs-ai-assisted-linux-hacking-plc2shell-vulnerabilities)
- [Field Effect — Threat actors exploit Veeam Service Provider Console vulnerabilities](https://fieldeffect.com/blog/veeam-service-provider-console-vulnerabilities)
- [ZeroHour — Canada says two August Veeam flaws are being exploited](https://zerohour.day/story/0aa6a6e9021cb4a42e0de17443ba27acfe335e54)
- [NVD — CVE-2026-58073](https://nvd.nist.gov/vuln/detail/CVE-2026-58073)
- [NVD — CVE-2026-58072](https://nvd.nist.gov/vuln/detail/CVE-2026-58072)
