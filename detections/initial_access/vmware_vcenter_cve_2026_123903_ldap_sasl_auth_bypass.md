# VMware vCenter CVE-2026-123903 LDAP SASL Authentication Bypass

## Description

Detects exploitation of CVE-2026-123903, a critical (CVSS 9.8) authentication bypass in VMware vCenter's directory service (vmdir). A failed LDAP SASL SRP bind against an administrator account plants that identity's access token on the TCP connection; subsequent LDAP operations on the same connection execute with administrator privileges, requiring no valid credentials. CISA added this to its KEV catalog on December 15, 2026 with a 3-day federal patch deadline and mandatory forensic triage. Post-exploitation consequences include rogue `vsphere.local` SSO administrator creation, full directory enumeration, and theft of the SAML signing key (enabling forged authentication tokens for any user).

**False positives:**
- Misconfigured LDAP clients that send SASL SRP binds as part of normal operations (rare; vCenter's vmdir is not a general-purpose LDAP directory)
- Routine directory operations from vCenter internal services on loopback should not appear in external-facing LDAP logs
- Alert should be tuned to trigger only when the failing bind source is external to the vCenter management network

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Tactic ID | TA0001 |
| Technique | Exploit Public-Facing Application |
| Technique ID | T1190 |

**Secondary techniques:** T1212 (Exploitation for Credential Access), T1552.004 (Private Keys / SAML Signing Key), T1606.002 (Forge Web Credentials: SAML), T1098 (Account Manipulation)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |
| Actions on Objectives |

## Splunk Detection Query

```spl
`comment("CVE-2026-123903: Detect failed LDAP SASL SRP bind followed by LDAP writes from same source — authentication bypass exploitation of vCenter vmdir")`
index=* (sourcetype="vmware:vsphere:vcenter:syslog" OR sourcetype="linux_secure" OR sourcetype="syslog")
dest_port IN (389, 636)
(message="*SASL*" OR message="*SRP*" OR message="*bind*failed*" OR message="*authentication failure*" OR message="*Invalid credentials*" OR message="*bind: *")
| rex field=message "(?:bind|auth).*?(?P<bind_dn>cn=[^,]+|[a-zA-Z0-9._-]+@[a-zA-Z0-9._-]+)"
| eval is_admin=if(match(lower(bind_dn), "administrator|vsphere\.local|admin"), 1, 0)
| eval is_failure=if(match(message, "(?i)fail|invalid|error|denied|refused"), 1, 0)
| stats
    sum(is_failure) as bind_failures,
    sum(eval(is_failure=0)) as bind_success,
    count as total_events,
    min(_time) as firstTime, max(_time) as lastTime
    by src_ip dest bind_dn
| where bind_failures >= 1 AND total_events > bind_failures
| eval risk_score=case(
    bind_failures >= 1 AND bind_success=0 AND total_events > 1, 85,
    bind_failures >= 1, 70,
    1=1, 50)
| where risk_score >= 70
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| table firstTime lastTime src_ip dest bind_dn bind_failures bind_success total_events risk_score
```

```spl
`comment("CVE-2026-123903: Detect new vsphere.local account creation — post-exploitation rogue SSO administrator indicator")`
index=* (sourcetype="vmware:vsphere:vcenter:syslog" OR sourcetype="vmware:vsphere:vcenter:esxlog")
(message="*Created user*vsphere.local*" OR message="*Added*vsphere.local*Administrators*" OR message="*account*created*vsphere.local*" OR message="*New user*@vsphere.local*")
| stats count min(_time) as firstTime max(_time) as lastTime by host src_ip message
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime host src_ip message risk_score
```

```spl
`comment("CVE-2026-123903: Detect LDAP access to vmwSTSPrivateKey attribute — SAML signing key theft for Golden SAML")`
index=* (sourcetype="vmware:vsphere:vcenter:syslog" OR sourcetype="linux_audit")
(message="*vmwSTSPrivateKey*" OR command="*vmwSTSPrivateKey*" OR query="*vmwSTSPrivateKey*")
| stats count min(_time) as firstTime max(_time) as lastTime by host src_ip message
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime host src_ip message risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `vmwSTSPrivateKey` LDAP attribute access | 95 | Direct SAML signing key theft; near-certain compromise in progress |
| New `vsphere.local` account creation | 90 | Post-exploitation rogue admin; almost always malicious |
| Failed SASL bind + subsequent LDAP writes (no successful bind) | 85 | Core CVE-2026-123903 exploitation pattern |
| Failed SASL bind against admin UPN from external source | 70 | Exploitation attempt; may be scanning or failed exploit |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| ARMORY CASTLE (UNC5221, PRC-nexus) | [GTIG Nov 2026 — CVE-2026-123890 campaign](https://cloud.google.com/blog/topics/threat-intelligence/armory-castle-exploits-vsphere) |
| Unattributed (AI-assisted, possibly financially motivated) | [HivePro TA2026374](https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903) |

## References

- [Broadcom VMSA-2026-0011](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/39495)
- [CISA KEV: CVE-2026-123903](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [Rapid7 ETR: CVE-2026-123903](https://www.rapid7.com/blog/post/etr-cve-2026-123903-critical-vmware-directory-service-authentication-bypass-affects-vcenter/)
- [Lupovis: Exploitation Before KEV](https://www.lupovis.io/blog/vcenter-cve-2026-123903-exploitation-before-kev)
- [HivePro Threat Advisory TA2026374](https://www.hivepro.com/threat-advisory/ai-driven-actor-hijacks-vcenter-sso-via-cve-2026-123903)
- [MITRE ATT&CK T1190](https://attack.mitre.org/techniques/T1190/)
- [MITRE ATT&CK T1606.002 — Golden SAML](https://attack.mitre.org/techniques/T1606/002/)
- [Threat Intel Report](../../threat-intel/2026-12-17_cisa-kev-cve-2026-123903-vmware-vcenter-ldap-sasl-auth-bypass.md)
