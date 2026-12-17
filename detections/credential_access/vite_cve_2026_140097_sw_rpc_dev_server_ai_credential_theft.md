# Vite Dev Server CVE-2026-140097 — /_sw_rpc Backdoor AI Coding Tool Credential Theft

## Description

Detects exploitation of CVE-2026-140097, a critical (CVSS 9.1) flaw in Vite's virtual-module request handling that allows unauthenticated remote code execution against network-exposed dev servers. Active campaigns since December 2026 deploy an in-memory `/_sw_rpc` backdoor that patches Node.js's HTTP server event emitter to intercept all requests and accept JavaScript execution via POST to any path ending in `/_sw_rpc`. The primary objective is theft of AI coding tool credentials: Claude Code (`~/.claude/.credentials.json`), Codex, Gemini CLI, and Antigravity tokens. Stolen tokens feed the LLMJacking ecosystem. Second-stage Havoc Demon implants use C2 traffic disguised as Kubernetes API calls on port 6443.

**False positives:**
- Legitimate testing frameworks or service workers that use `_sw_rpc` as a path segment (verify process context and content-type)
- Kubernetes API traffic from actual K8s cluster nodes on developer machines running local clusters (allowlist known K8s node IPs)
- Electron-based IDE processes (VS Code, Cursor) legitimately access `~/.claude/.credentials.json`

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Unsecured Credentials: Credentials In Files |
| Technique ID | T1552.001 |

**Secondary techniques:** T1190 (Exploit Public-Facing Application), T1059.007 (JavaScript Execution), T1528 (Steal Application Access Token), T1098.004 (SSH Authorized Keys), T1611 (Escape to Host)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Actions on Objectives |
| Exploitation |

## Splunk Detection Query

```spl
`comment("Primary: Detect access to AI coding tool credential files from unexpected processes — CVE-2026-140097 post-exploitation AI token theft")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path IN (
      "*/.claude/.credentials.json",
      "*/.claude/credentials.json",
      "*/.config/codex/auth.json",
      "*/.config/gemini-cli/*",
      "*/.antigravity/credentials*"
  )
  NOT Filesystem.process_name IN ("claude", "node", "electron", "code", "cursor", "nvim", "vim")
  by Filesystem.dest Filesystem.user Filesystem.file_path
     Filesystem.process_name Filesystem.process_id
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    process_name IN ("bash","sh","python","python3","curl","wget"), 85,
    process_name IN ("node"), 60,
    1=1, 70)
| where risk_score >= 60
| table firstTime lastTime dest user file_path process_name process_id risk_score
```

```spl
`comment("Secondary: Detect HTTP POST to /_sw_rpc endpoint — in-memory Vite backdoor RCE channel (CVE-2026-140097)")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Web.Web
  where Web.http_method="POST" Web.uri_path="*/_sw_rpc*"
  by Web.dest Web.src Web.uri_path Web.http_method Web.http_content_type Web.bytes_in Web.bytes_out
| `drop_dm_object_name(Web)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime dest src uri_path http_method http_content_type bytes_in bytes_out risk_score
```

```spl
`comment("Tertiary: Detect Node.js dev server spawning unexpected child processes — CVE-2026-140097 in-memory RCE post-exploitation")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.parent_process_name="node"
        Processes.process_name IN ("bash","sh","curl","wget","python","python3","docker","ssh-keygen","nc","ncat","nmap")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    process_name IN ("docker","ssh-keygen"), 80,
    process_name IN ("curl","wget"), 70,
    process_name IN ("bash","sh"), 65,
    1=1, 55)
| where risk_score >= 55
| table firstTime lastTime dest user parent_process_name process_name process process_id risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| POST to `/_sw_rpc` path | 90 | Near-certain exploitation; this path has no legitimate use in production or standard dev tooling |
| AI credential file access by shell/Python | 85 | Direct credential theft indicator |
| AI credential file access by unexpected process | 70 | High suspicion; legitimate processes that access these files are well-known |
| Node.js spawning docker/ssh-keygen | 80 | Post-exploitation persistence or privilege escalation |
| Node.js spawning curl/wget | 70 | Likely stage-2 payload download |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unattributed (financially motivated, LLMJacking) | [Unit 42 CVE-2026-140097 Report](https://unit42.paloaltonetworks.com/), [LLMJacking GTIG Report](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) |
| UNC6993 | [LLMJacking GTIG Report Nov 2026](https://cloud.google.com/blog/topics/threat-intelligence/llmjacking-monetizing-compromised-cloud-models) |

## References

- [Lupovis: Vite /_sw_rpc Backdoor (December 13, 2026)](https://www.lupovis.io/blog/vite-sw-rpc-backdoor-claude-codex-antigravity)
- [The Hacker News: Attackers Exploit Critical Vite Bug to Plant Backdoor](https://thehackernews.com/2026/12/attackers-exploit-critical-vite-bug-to.html)
- [GitHub Advisory GHSA-p4f5-76q4-ffq7](https://github.com/advisories/GHSA-p4f5-76q4-ffq7)
- [CISA KEV: CVE-2026-140097](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- [MITRE ATT&CK T1552.001](https://attack.mitre.org/techniques/T1552/001/)
- [MITRE ATT&CK T1528](https://attack.mitre.org/techniques/T1528/)
- [Threat Intel Report](../../threat-intel/2026-12-17_cve-2026-140097-vite-sw-rpc-dev-server-backdoor-ai-credential-theft.md)
