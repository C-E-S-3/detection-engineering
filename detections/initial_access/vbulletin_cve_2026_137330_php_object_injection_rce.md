# vBulletin CVE-2026-137330 PHP Object Injection Pre-Auth RCE (vBulletin2Shell)

## Description

Detects exploitation of CVE-2026-137330, a critical PHP object injection vulnerability in vBulletin's BBCode attachment settings that enables unauthenticated pre-authentication remote code execution. Affects self-hosted vBulletin installations prior to 6.2.2 PL1, 6.2.3 PL1, and 6.2.4 PL1; vBulletin Cloud is vendor-patched. A public proof-of-concept was released December 1, 2026 (watchtowr FAQ; GitHub user Christbowel).

The attack submits a serialized PHP object via the BBCode attachment settings interface. Upon deserialization, a gadget chain triggers code execution as the web server user. Post-exploitation typically includes webshell deployment, database credential exposure, and private message exfiltration. Two companion CVEs — CVE-2026-137328 (unauthenticated private message disclosure) and CVE-2026-137329 (unauthenticated saved search disclosure) — further expose forum user data.

**False positive sources:** PHP applications running under the same web worker process (apache2/php-fpm) may legitimately invoke shell utilities during cron tasks or CLI jobs; tune `parent_process_name` scope to known vBulletin hosts. PHP file creation in web roots during CMS upgrades or plugin installations will trigger the filesystem rule; correlate with change-management windows.

## MITRE ATT&CK Mapping

- **Tactic:** Initial Access (TA0001)
- **Technique:** T1190 — Exploit Public-Facing Application
- **Secondary Tactic:** Persistence (TA0003)
- **Secondary Technique:** T1505.003 — Server Software Component: Web Shell

## Lockheed Martin Kill Chain Phase

Exploitation (initial RCE via deserialization); Installation (webshell deployment for persistence)

## Splunk SPL Query

### Web Server Process Spawning Shell (PHP Object Injection Post-Exploitation)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name IN ("apache2","httpd","nginx","php-fpm","php","php8.0","php8.1","php8.2","php8.3","php7*")
    Processes.process_name IN ("bash","sh","dash","ksh","zsh","python","python3","perl","curl","wget","nc","ncat","netcat","ruby")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process, "(?i)(-i |-e |base64|/dev/tcp|/dev/udp|wget |curl |chmod |\+x|mkfifo)"), 90,
    true(), 75)
| where risk_score >= 75
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

### Suspicious POST to vBulletin Admin Endpoint with Serialized Payload

```spl
index=web OR sourcetype IN ("iis","apache_access","nginx_access","haproxy")
http_method=POST
uri_path IN ("*/admincp/bbcode.php*","*/admincp/attachment.php*","*/attachment.php*")
| where match(form_data, "(?i)(O%3A|O%3a|s%3A.*%3A.*%7B|__destruct|__wakeup|unserializ)")
     OR match(uri_query, "(?i)(O%3A|O%3a|__destruct|__wakeup)")
| stats count min(_time) as firstTime max(_time) as lastTime
  by src_ip uri_path status http_user_agent
| eval risk_score=75
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| table firstTime lastTime src_ip uri_path status http_user_agent risk_score
```

### New PHP File Created in vBulletin Web Root (Webshell Indicator)

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_name="*.php"
    Filesystem.action IN ("create","modify")
    (Filesystem.file_path="*vbulletin*" OR Filesystem.file_path="*vb/*" OR Filesystem.file_path="*vb5/*")
  by Filesystem.dest Filesystem.user Filesystem.file_name Filesystem.file_path
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime dest user file_name file_path risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| Web server process spawning shell with reverse-shell or download flags | 90 | Critical — active post-exploitation RCE |
| New PHP file created under vBulletin web root | 80 | High — likely webshell deployment |
| Suspicious POST to BBCode/attachment admin endpoint with serialized payload indicators | 75 | High — CVE-2026-137330 exploitation attempt |
| Web server process spawning any interactive shell | 75 | High — anomalous child process from PHP worker |

## Associated Threat Actors

No specific threat actor or malware family has been attributed to CVE-2026-137330 exploitation at time of writing. The availability of a public PoC (December 1, 2026) increases the risk of opportunistic exploitation by:

- Initial access brokers scanning for unpatched public-facing vBulletin installations
- Ransomware affiliates using forum platform RCEs for enterprise network entry
- Credential-harvesting actors targeting password hash and email address exposure

## References

- [watchtowr — vBulletin2Shell: vBulletin CVE-2026-137330 FAQ](https://watchtowr.com/intelligence/vbulletin2shell-vbulletin-cve-2026-137330-faq/)
- [The Hacker News — Critical vBulletin RCE (CVE-2026-137330) with Public PoC](https://thehackernews.com/2026/12/vbulletin-critical-rce-cve-2026-137330.html)
- [MITRE ATT&CK — T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [MITRE ATT&CK — T1505.003 Server Software Component: Web Shell](https://attack.mitre.org/techniques/T1505/003/)
- [NVD — CVE-2026-137330](https://nvd.nist.gov/vuln/detail/CVE-2026-137330)
