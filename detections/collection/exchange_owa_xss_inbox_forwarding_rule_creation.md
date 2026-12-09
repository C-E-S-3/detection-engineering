# Exchange OWA Session Hijack Inbox Forwarding Rule Creation

## Description

Detects post-exploitation inbox forwarding rule creation following Exchange Server OWA session cookie theft — the primary persistence and collection technique observed after exploitation of CVE-2026-145693 (Stored XSS in Outlook Web Access, CISA KEV December 7, 2026). After stealing an OWA session cookie via XSS, attackers create inbox forwarding or redirect rules to silently copy email to attacker-controlled addresses, maintaining persistent email access even after the initial stolen session expires.

Detecting the forwarding rule creation catches the post-exploitation step regardless of the specific vulnerability used to achieve initial access, making this detection durable beyond the specific CVE. False positive sources: legitimate users configuring personal email forwarding (travel, role transitions); IT administrators bulk-configuring routing rules; Journaling/compliance configurations.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Collection |
| Tactic ID | TA0009 |
| Technique | Email Collection: Email Forwarding Rule |
| Technique ID | T1114.003 |

Secondary techniques: T1539 (Steal Web Session Cookie — initial access to OWA), T1190 (Exploit Public-Facing Application — CVE-2026-145693 XSS delivery)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Actions on Objectives |

## Splunk Detection Query

```spl
`o365` EventCode=Set-InboxRule
  (Parameters="*ForwardTo*" OR Parameters="*RedirectTo*" OR Parameters="*ForwardAsAttachmentTo*")
| rex field=Parameters "ForwardTo[=:]\s*(?P<forward_dest>[^\s;,\]]+)"
| rex field=Parameters "RedirectTo[=:]\s*(?P<redirect_dest>[^\s;,\]]+)"
| eval dest_address=coalesce(forward_dest, redirect_dest)
| eval risk_score=case(
    match(dest_address,"@gmail\.com|@proton\.me|@yahoo\.com|@hotmail\.com|@outlook\.com|@icloud\.com"), 85,
    isnull(dest_address) OR dest_address="", 60,
    NOT match(dest_address, "(?i)\.corp\.|\.internal|\.local|yourdomain\."), 75,
    1=1, 50)
| where risk_score >= 50
| stats count min(_time) as firstTime max(_time) as lastTime values(dest_address) as forward_destinations by UserId ClientIP risk_score
| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)`
| table firstTime lastTime UserId ClientIP forward_destinations risk_score
```

```spl
index=msexchange (source="*Application*" OR sourcetype="MSExchange:management")
  (EventID=1 OR Message="*New-InboxRule*" OR Message="*Set-InboxRule*")
  (Message="*ForwardTo*" OR Message="*RedirectTo*" OR Message="*ForwardAsAttachmentTo*")
| rex field=Message "(?i)(New|Set)-InboxRule.*?Mailbox[: ]+(?P<mailbox>[^\s,;]+)"
| rex field=Message "(?i)ForwardTo[: ]+(?P<forward_dest>[^\s,;]+)"
| rex field=Message "(?i)RedirectTo[: ]+(?P<redirect_dest>[^\s,;]+)"
| eval dest_address=coalesce(forward_dest, redirect_dest)
| stats count min(_time) as firstTime max(_time) as lastTime by host mailbox dest_address
| `security_content_ctime(firstTime)` | `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime host mailbox dest_address risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| Forwarding to public free-email provider (@gmail, @protonmail, @yahoo, etc.) | 85 | Strongly anomalous for corporate accounts; common attacker destination |
| Forwarding to non-corporate domain (not matching internal naming) | 75 | Suspicious; legitimate use cases exist but warrant investigation |
| Forwarding rule created with no parseable destination | 60 | Unusual rule structure; may indicate obfuscation |
| Any inbox forwarding rule (baseline monitoring) | 50 | Context enrichment; correlate with other signals |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unattributed (CVE-2026-145693 active exploitation, Dec 2026) | [CISA KEV — CVE-2026-145693](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) |
| TA488 / Laundry Bear / Void Blizzard (prior OWA XSS campaign via CVE-2026-42897) | [Proofpoint — OWAReaper (Jul 2026)](https://www.proofpoint.com/us/blog/threat-insight/owareaper-ta488-exchange-owa-persistent-javascript-implant) |
| APT29 / Cozy Bear (historic Exchange OWA session theft campaigns) | [MITRE ATT&CK G0016](https://attack.mitre.org/groups/G0016/) |

## References

- [CISA Known Exploited Vulnerabilities — CVE-2026-145693](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [MITRE ATT&CK — T1114.003: Email Collection: Email Forwarding Rule](https://attack.mitre.org/techniques/T1114/003/)
- [MITRE ATT&CK — T1539: Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
- [MITRE ATT&CK — T1190: Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/)
- [Microsoft Exchange Security Blog — Interim OWA Mitigation (Dec 2026)](https://techcommunity.microsoft.com/t5/exchange-team-blog/security-update-for-exchange-server-cve-2026-145693/ba-p/)
