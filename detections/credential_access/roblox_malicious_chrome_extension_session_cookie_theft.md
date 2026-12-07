# Malicious Chrome Extension Sideloading — Session Cookie and Credential Theft

## Description

Detects malicious Chrome/Chromium-based browser extensions installed via Developer Mode (sideloading) that steal session cookies, browser credentials, and perform clipboard cryptocurrency hijacking. The primary delivery vector in December 2026 was a YouTube-based social engineering campaign (Check Point Research) targeting Roblox players across 1,075 videos and 334 channels, distributing 62+ extension variants that steal Roblox, Discord, Telegram, and AI service session cookies; a subset deploy a standalone infostealer capable of full browser credential theft, screenshots, and crypto address replacement.

The sideloading technique (T1176) is durable and applies to any campaign that bypasses the Chrome Web Store by instructing victims to enable Developer Mode and manually load a ZIP-based extension. This detection covers both the behavioral pattern and known malicious infrastructure.

False positives: Enterprise browser automation and testing tools (Selenium, Playwright, ChromeDriver) may load extensions via `--load-extension`; developers testing their own extensions. Filter by known developer workstations and automation service accounts.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Credential Access |
| Tactic ID | TA0006 |
| Technique | Steal Web Session Cookie |
| Technique ID | T1539 |

Secondary techniques: T1176 (Browser Extensions — Persistence TA0003), T1115 (Clipboard Data — Collection TA0009), T1113 (Screen Capture — Collection TA0009), T1041 (Exfiltration Over C2 Channel).

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Actions on Objectives |

## Splunk SPL Query

**Rule 1 — Browser Launched with Non-Standard --load-extension Path (Sideloading)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where (Processes.process_name="chrome.exe" OR Processes.process_name="chromium"
         OR Processes.process_name="msedge.exe" OR Processes.process_name="brave.exe")
    AND Processes.process="*--load-extension*"
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| where NOT match(process, "(?i)\\\\Extensions\\\\[a-z]{32}\\\\")
| eval risk_score=70
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

**Rule 2 — DNS Query to Known Roblox Extension Campaign Infrastructure**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query IN ("rorun.org","rbxroblox.net","multirbx.pro","multiroblox.cc","rbxmulti.app")
  by DNS.src DNS.query DNS.answer
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src query answer risk_score
```

**Rule 3 — Non-Browser Process Accessing Chrome Cookie Database (Extension or External Stealer)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path="*\\Google\\Chrome\\User Data\\*\\Cookies*"
    AND NOT Filesystem.process_name IN ("chrome.exe","Chrome.exe","chromedriver.exe",
                                         "GoogleUpdate.exe","Software Reporter Tool.exe",
                                         "MicrosoftEdge.exe","msedge.exe")
  by Filesystem.dest Filesystem.user Filesystem.process_name Filesystem.file_path
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=80
| table firstTime lastTime dest user process_name file_path risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| DNS query to known campaign C2/distribution domains | 90 | Critical — confirmed malicious infrastructure |
| Non-browser process reading Chrome Cookie database | 80 | High — direct credential theft behavior independent of this campaign |
| Browser launched with `--load-extension` to non-standard path | 70 | Medium-High — sideloading outside Web Store policy; unusual in managed environments |

## Associated Threat Actors

| Actor | Reference |
|-------|-----------|
| Unknown (Roblox YouTube Extension Campaign, Dec 2026) | [Check Point Research — Dec 4 2026](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/) |
| Generic cookie stealers / session hijackers | Multiple campaigns use T1176 + T1539 as a durable credential access path |

## References

- [Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players (2026-12-04)](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/)
- [BleepingComputer — Hackers use 820 YouTube videos to spread Roblox-themed malware](https://www.bleepingcomputer.com/news/security/hackers-use-820-youtube-videos-to-spread-roblox-themed-malware/)
- [MITRE ATT&CK — T1176: Browser Extensions](https://attack.mitre.org/techniques/T1176/)
- [MITRE ATT&CK — T1539: Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
