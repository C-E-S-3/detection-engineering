---
title: "Neural Override: Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems"
source: https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/
source_slug: unit42-paloaltonetworks-com
date: 2026-12-02
iocs_added: false
detection_created: true
tlp: WHITE
---

## Summary

Unit 42 analyzed Neural Override, a Python-based Windows remote access trojan that uses Telegram for command and control and accesses large language models via the OpenRouter API to autonomously plan and execute attacks. Unit 42 tracked five successive builds over one month, with Build 5 distributed as `NeuralOverride.exe` (~214 MB PyInstaller bundle with Python 3.14). The malware's command set includes `scada_attack` and `apocalypse` stubs referencing an external `scada_commander.py` module not yet discovered in the wild. The Cyrillic name and attack stubs suggest a Russian-speaking developer. Unit 42 advises monitoring for outbound connections from the same Python process to both `api.telegram.org` and `openrouter.ai` simultaneously, as these are legitimate services whose combined use from a Python executable is anomalous.

## IOCs

### Network Behavioral Indicators (not blocklist-able — legitimate services)
| Indicator | Context |
|-----------|---------|
| `api.telegram[.]org` outbound from Python process | Neural Override C2 channel (Telegram Bot API) |
| `openrouter[.]ai` outbound from Python process | Neural Override LLM planning interface (OpenRouter) |

*Note: These are legitimate services. The behavioral indicator is both destinations contacted from the same Python process (especially NeuralOverride.exe or pyinstaller-bundled .exe).*

### File Artifacts
| Artifact | Description |
|----------|-------------|
| `NeuralOverride.exe` | Build 5 binary; PyInstaller-bundled; ~214 MB; Python 3.14 |
| `neural_override_v12.py` | Source file name cited in secondary analysis (not confirmed from Unit 42 report) |
| `scada_commander.py` | Referenced SCADA attack module — not yet found in the wild |

## TTPs

| Technique | ID | Description |
|-----------|----|-------------|
| Command and Scripting Interpreter: Python | T1059.006 | Python-based RAT execution on Windows |
| Application Layer Protocol: Web Protocols | T1071.001 | Telegram Bot API for C2 communications |
| Automated Collection | T1119 | AI-driven autonomous attack planning (OpenRouter LLM) |
| Exploitation of Remote Services | T1210 | SCADA attack stubs targeting ICS systems |
| Obfuscated Files or Information | T1027 | PyInstaller-bundled executable |
| Ingress Tool Transfer | T1105 | AI autopilot downloads additional tools autonomously |
| Remote Access Software | T1219 | Full-featured 61-command RAT capability set |

## Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| Neural Override | Python RAT | AI-augmented Windows RAT using Telegram for C2 and OpenRouter for autonomous attack planning; 61 tools; SCADA targeting stubs; 5 builds tracked over one month |
| OpenRouter | Legitimate service (abused) | LLM API aggregator used by Neural Override for autonomous attack planning |

## Attribution

| Actor | Confidence | Basis |
|-------|-----------|-------|
| Unknown (possibly Russian-speaking) | Low | Cyrillic name ("NeuralOverride"); no group attribution by Unit 42 |

## Splunk Detection Searches

### Python Process Connecting to Both Telegram and OpenRouter (Neural Override Behavioral)
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.process_name IN ("python.exe","python3.exe","NeuralOverride.exe")
    All_Traffic.dest IN ("api.telegram.org","openrouter.ai")
  by All_Traffic.dest All_Traffic.src All_Traffic.process_name All_Traffic.dest_port
| `drop_dm_object_name(All_Traffic)`
| stats values(dest) as destinations dc(dest) as dest_count by src process_name firstTime lastTime
| where dest_count >= 2
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=85
| table firstTime lastTime src process_name destinations dest_count risk_score
```

### PyInstaller-Bundled Python Executable Network Egress to AI Services
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name="*.exe" Processes.process="*python*"
  by Processes.dest Processes.user Processes.process_name Processes.process Processes.process_id Processes.parent_process_name
| `drop_dm_object_name(Processes)`
| join type=inner process_id
    [| tstats `security_content_summariesonly` count
       from datamodel=Network_Traffic.All_Traffic
       where All_Traffic.dest IN ("api.telegram.org","openrouter.ai")
       by All_Traffic.process_id All_Traffic.dest]
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

### NeuralOverride.exe Execution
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
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `NeuralOverride.exe` process name | 95 | Critical — exact malware binary name |
| Python executable connecting to Telegram + OpenRouter simultaneously | 85 | High — combined behavioral signature for Neural Override |
| Any PyInstaller bundle connecting to AI LLM API | 80 | High — anomalous for legitimate software |

## Executive Summary

Unit 42 disclosed Neural Override on December 2, 2026 — a Python-based RAT notable for integrating an LLM (via OpenRouter) to autonomously plan and execute attacks without attacker intervention. Five builds were tracked over approximately one month, culminating in Build 5 (`NeuralOverride.exe`, ~214 MB PyInstaller+Python 3.14). The malware uses Telegram's Bot API for C2 and includes SCADA targeting stubs (`scada_attack`, `apocalypse`) referencing an unrecovered module named `scada_commander.py`. No specific file hashes or separate C2 infrastructure are confirmed — the C2 uses Telegram and OpenRouter, which are legitimate services. Detection must rely on behavioral signals: a Python-bundled executable making simultaneous outbound connections to `api.telegram.org` and `openrouter.ai`. Attribution is uncertain; the Cyrillic naming suggests a Russian-speaking developer.

## References

- [Unit 42 — Neural Override: The Evolution of a Python RAT That Uses AI to Plan Its Own Attacks and Target SCADA Systems](https://unit42.paloaltonetworks.com/neural-override-ai-telegram-rat/)
- [Unit 42 on X (@Unit42_Intel)](https://x.com/Unit42_Intel/status/2099992746731688086)
- [Cloud Security Alliance — Neural Override and CyberAv3ngers: AI Planning and Control-System Impact Are Converging](https://labs.cloudsecurityalliance.org/research/csa-research-note-neural-override-ai-rat-ics-targeting-20261/)
- [MITRE ATT&CK — T1059.006 (Python)](https://attack.mitre.org/techniques/T1059/006/)
