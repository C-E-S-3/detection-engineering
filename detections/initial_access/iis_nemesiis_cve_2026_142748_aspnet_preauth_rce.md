# NemesIIS Pre-Authentication RCE in IIS / ASP.NET Framework (CVE-2026-142748)

## Description

Detects exploitation of CVE-2026-142748 ("NemesIIS"), a pre-authentication remote code execution vulnerability in Microsoft IIS with ASP.NET Framework (.NET Framework 3.5 and 4.6.2–4.8.1). CISA added this to the Known Exploited Vulnerabilities catalog on December 9, 2026, with a December 12, 2026 federal deadline.

The exploit abuses the ASP.NET inline compilation pipeline: an attacker crafts a URL containing URL-encoded VB.NET or C# code fragments (injected via Unicode quotation/separator characters and ASP.NET session-state path prefixes such as `/(X(A))/`) that cause IIS to compile and execute attacker-controlled code without authentication.

Three complementary detections are provided:
1. **URL pattern detection** — identifies the distinctive URL structures in IIS access logs via the Web data model (highest specificity, requires Web.Web data model population).
2. **Process spawn detection** — detects w3wp.exe spawning unexpected child processes post-exploitation (highest fidelity, platform-independent).
3. **Application event detection** — detects the ASP.NET Event ID 1309 exception thrown during exploitation attempts.

**False positives:** The URL pattern query is highly specific and should produce very few false positives on IIS deployments. The w3wp.exe child process query may produce false positives from legitimate IIS-based applications that spawn child processes (e.g., some Dynamics/SharePoint batch operations); tune by adding known-good process exclusions. Event ID 1309 code 3005 is rare in normal IIS operation.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Initial Access |
| Tactic ID | TA0001 |
| Technique | Exploit Public-Facing Application |
| Technique ID | T1190 |
| Secondary Tactic | Execution |
| Secondary Tactic ID | TA0002 |
| Secondary Technique | Command and Scripting Interpreter: Windows Command Shell |
| Secondary Technique ID | T1059.003 |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Delivery |
| Exploitation |

## Splunk Detection Query

**Query 1 — NemesIIS Exploitation URL Patterns (Web.Web data model — primary)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Web.Web
  where (Web.url="*/(X(*))/*" OR Web.url="*/(S(*))/*"
         OR Web.url="*/(A(*))/*" OR Web.url="*/(F(*))/*"
         OR Web.url="*/WinSxS/*" OR Web.url="*/.../.*"
         OR Web.url="*%E2%80%9C*" OR Web.url="*%E2%80%9D*"
         OR Web.url="*%E2%80%A8*" OR Web.url="*%E2%80%A9*"
         OR Web.url="*Shared*Sub*New*" OR Web.url="*Shared+Sub+New*"
         OR Web.url="*%23If*" OR Web.url="*Process.Start*"
         OR Web.url="*ExternalSource*" OR Web.url="*default.aspx/*")
    AND Web.status IN ("200","206","500","501","503")
  by Web.src Web.dest Web.url Web.http_user_agent Web.status
| `drop_dm_object_name(Web)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    like(url, "%WinSxS%") OR like(url, "%Process.Start%"), 95,
    like(url, "%(X(A))%") OR like(url, "%23If%") OR like(url, "%ExternalSource%"), 90,
    like(url, "%Shared%Sub%New%"), 85,
    like(url, "%.../%") OR like(url, "%E2%80%9C%") OR like(url, "%E2%80%A8%"), 75,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime src dest url http_user_agent status count risk_score
```

**Query 2 — IIS Worker Process Spawning Unexpected Children (Endpoint.Processes — high fidelity)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name="w3wp.exe"
    AND Processes.process_name IN (
      "cmd.exe","powershell.exe","pwsh.exe","wscript.exe","cscript.exe",
      "mshta.exe","certutil.exe","bitsadmin.exe","curl.exe","wget.exe",
      "net.exe","net1.exe","whoami.exe","ipconfig.exe","hostname.exe",
      "wmic.exe","msiexec.exe","csc.exe","vbc.exe","jsc.exe"
    )
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    process_name IN ("cmd.exe","powershell.exe","pwsh.exe"), 95,
    process_name IN ("wscript.exe","cscript.exe","mshta.exe"), 90,
    process_name IN ("certutil.exe","bitsadmin.exe","curl.exe","wget.exe"), 85,
    1=1, 75)
| where risk_score >= 75
| table firstTime lastTime dest user parent_process_name process_name process process_id risk_score
```

**Query 3 — ASP.NET Application Event 1309 Directory Traversal Exception**

```spl
source="WinEventLog:Application" EventCode=1309
  ("Cannot use a leading" OR "exit above the top directory" OR "EventCode>3005<")
| rex field=Message "EventCode>(?<asp_event_code>\d+)<"
| rex field=Message "ExceptionType>(?<exception_type>[^<]+)<"
| where asp_event_code="3005" OR isnull(asp_event_code)
| eval risk_score=case(asp_event_code="3005", 85, 1=1, 65)
| stats count min(_time) as firstTime max(_time) as lastTime
    values(asp_event_code) as asp_event_code
    values(exception_type) as exception_type
  by host risk_score
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| where risk_score >= 65
| table firstTime lastTime host asp_event_code exception_type count risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| URL contains `/Windows/WinSxS/` or `Process.Start` | 95 | Direct RCE-stage exploit payload indicators; near-zero false positive rate |
| URL contains `/(X(A))/`, `%23If`, or `ExternalSource` | 90 | Core NemesIIS exploit path prefix and VB.NET code injection markers |
| URL contains `Shared Sub New` construct | 85 | VB.NET shared constructor — no legitimate HTTP request would contain this |
| URL contains `/.../` or Unicode line separator | 75 | Multi-dot traversal and Unicode line-break injections |
| Any URL pattern match | 65 | Anomalous URL structure warranting investigation |
| w3wp.exe spawning cmd.exe or PowerShell | 95 | Near-certain post-exploitation webshell execution |
| w3wp.exe spawning scripting engines | 90 | High-confidence script-based post-exploitation |
| w3wp.exe spawning download utilities | 85 | Likely payload staging after RCE |
| w3wp.exe spawning any unexpected process | 75 | Suspicious web worker child — investigate |
| ASP.NET Event 1309 code 3005 | 85 | Near-unique to NemesIIS exploitation attempt |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown opportunistic actors (mass exploitation, Dec 2026) | CISA KEV — CVE-2026-142748 |
| Ransomware affiliates (staging observed) | Bitdefender CVE-2026-142748 Advisory |

## References

- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- Lab IOC Report: https://github.com/soufianetahiri/iis2bleed-nemesiis-iocs
- Technical Write-up: https://www.slcyber.io/research/nemesiis-writeup
- Arctic Wolf Advisory: https://arcticwolf.com/resources/blog/nemesiis-cve-2026-142748-unauthenticated-remote-code-execution-in-asp-net-on-net-framework-exploited/
- Huntress Blog: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Bitdefender Advisory: https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-nemesiis-rce-in-iis-and-aspnet-framework-cve-2026-142748
- Threat Intel Report: ../../threat-intel/2026-12-09_cisa-kev-cve-2026-142748-nemesiis-iis-aspnet-rce.md
- MITRE ATT&CK T1190: https://attack.mitre.org/techniques/T1190/
