# Neural Override Python RAT — Telegram C2 and OpenRouter LLM Combined Egress

## Description

Detects Neural Override, an AI-augmented Python-based Windows RAT disclosed by Unit 42 on December 2, 2026. The malware uses Telegram's Bot API for command and control and accesses OpenRouter (an LLM API aggregator) to autonomously plan and execute attacks without attacker intervention. Because both services are legitimate, the detection relies on the behavioral signal of a Python-bundled executable (`NeuralOverride.exe` or generic PyInstaller bundle) making outbound connections to both `api.telegram.org` and `openrouter.ai` from the same process. Five builds were tracked over one month; Build 5 is `NeuralOverride.exe` (~214 MB, PyInstaller+Python 3.14). The malware includes SCADA attack stubs referencing a `scada_commander.py` module not yet recovered in the wild.

False positives: legitimate Python applications that happen to use both Telegram and OpenRouter APIs simultaneously (expected to be rare). The exact binary name `NeuralOverride.exe` has no legitimate use and should be treated as a confirmed indicator.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Execution |
| Tactic ID | TA0002 |
| Technique | Command and Scripting Interpreter: Python |
| Technique ID | T1059.006 |

Secondary tactics: Command and Control (TA0011), T1071.001 (Application Layer Protocol: Web Protocols — Telegram Bot API), T1119 (Automated Collection — AI autopilot)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Exploitation |
| Command & Control (C2) |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="NeuralOverride.exe"
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| where risk_score >= 50
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query IN ("api.telegram.org","openrouter.ai")
  by DNS.src DNS.query DNS.process_name
| `drop_dm_object_name(DNS)`
| stats values(query) as destinations dc(query) as dest_count
        min(firstTime) as firstTime max(lastTime) as lastTime
  by src process_name
| where dest_count >= 2
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_name,"(?i)NeuralOverride"), 95,
    match(process_name,"(?i)python"), 85,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime src process_name destinations dest_count risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `NeuralOverride.exe` process name | 95 | Critical — exact malware binary name, no legitimate use |
| Python process resolving both `api.telegram.org` and `openrouter.ai` | 85 | High — combined behavioral signature for Neural Override AI autopilot |
| Non-Python executable resolving both destinations | 70 | Medium-High — could indicate a repackaged variant |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| Unknown (possibly Russian-speaking developer) | [Unit 42 — Neural Override](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/) |

## References

- [Unit 42 — Neural Override: Python RAT Using AI to Plan Its Own Attacks](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- [Cloud Security Alliance — Neural Override and CyberAv3ngers: AI Planning and ICS Targeting](https://labs.cloudsecurityalliance.org/research/csa-research-note-neural-override-ai-rat-ics-targeting-20261/)
- [MITRE ATT&CK — T1059.006 (Python)](https://attack.mitre.org/techniques/T1059/006/)
- [MITRE ATT&CK — T1071.001 (Application Layer Protocol: Web Protocols)](https://attack.mitre.org/techniques/T1071/001/)
