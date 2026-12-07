---
title: "Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players"
source: https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/
source_slug: checkpoint-research
date: 2026-12-04
iocs_added: true
detection_created: true
tlp: WHITE
---

## Summary

Check Point Research disclosed a large-scale social engineering campaign in which threat actors used over 1,075 YouTube videos across 334 channels (3.57 million total views) to distribute malicious Google Chrome extensions targeting Roblox players. Videos promise free in-game currency, premium items, or cheat tools and direct viewers to external ZIP archives containing the extensions. Victims are instructed to enable Chrome Developer Mode to sideload the extensions outside the Chrome Web Store. Check Point analyzed 62 unique extension samples: all 62 steal browser cookies; 14 target Roblox session cookies exclusively; a subset deploy a secondary standalone infostealer that captures browser credentials, takes screenshots, and performs clipboard-based cryptocurrency address replacement. BleepingComputer coverage cited a slightly smaller scale (820 videos, 253 channels) reflecting data at an earlier point in the investigation. The campaign was active through at least early December 2026.

## IOCs

### Domains
| Indicator | Context |
|-----------|---------|
| `rbxroblox[.]net` | Extension distribution site; serves the secondary standalone infostealer payload |
| `multirbx[.]pro` | Extension distribution / lure site for Roblox tools |
| `multiroblox[.]cc` | Extension distribution / lure site for Roblox tools |
| `rbxmulti[.]app` | Extension distribution / lure site for Roblox tools |
| `rorun[.]org` | C2 server for the infostealer; observed API paths: `/v1/c2`, `/v1/session` |

### Hashes
None publicly released at time of disclosure.

### Extension IDs
No Chrome Web Store extension IDs; all samples distributed as sideloaded unpacked extensions (Developer Mode only).

## TTPs

| Technique | ID | Description |
|-----------|----|-------------|
| Browser Extensions | T1176 | Malicious Chrome extensions sideloaded via Developer Mode, bypassing Chrome Web Store vetting |
| Steal Web Session Cookie | T1539 | Extensions extract Roblox, Discord, Telegram, and AI service session cookies from browser storage |
| Clipboard Data | T1115 | Secondary infostealer replaces cryptocurrency addresses in the clipboard (crypto clipping) |
| Screen Capture | T1113 | Secondary standalone infostealer takes screenshots of the victim's desktop |
| Exfiltration Over C2 Channel | T1041 | Stolen data exfiltrated to `rorun[.]org` over HTTPS |
| Phishing: Spearphishing via Service | T1566.003 | YouTube videos serve as the delivery mechanism for social engineering victims to install the extensions |
| User Execution: Malicious File | T1204.002 | Victims manually install extensions from ZIP archives and enable Developer Mode as instructed |

## Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| Roblox Cookie Stealer (unnamed) | Browser Extension Infostealer | 62 samples; steals browser cookies; 14 variants target only Roblox sessions |
| Secondary Standalone Infostealer | Infostealer | Subset of samples deploy a full standalone infostealer: browser credentials, screenshots, crypto clipboard hijacking |

## Attribution

Unknown threat actors; multiple independent operators likely given the variation across 62 samples and distribution across 334+ YouTube channels. No nation-state or known criminal group attribution established. YouTube content abuse pattern is consistent with low-to-medium sophistication financially motivated cybercrime.

## Splunk Detection Searches

### Chrome Developer Mode Extension Sideloading (Behavioral)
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

### Browser Connection to Known Roblox Extension C2 Domains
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

### Browser Process Reading Chrome Cookie Database (Credential Access by Non-Browser)
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path="*\\Google\\Chrome\\User Data\\*\\Cookies*"
    AND NOT Filesystem.process_name IN ("chrome.exe","Chrome.exe","chromedriver.exe",
                                         "GoogleUpdate.exe","Software Reporter Tool.exe")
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
| DNS query to known C2/distribution domain (`rorun.org`, `rbxroblox.net`, etc.) | 90 | Critical — confirmed malicious infrastructure |
| Non-browser process accessing Chrome Cookie database | 80 | High — direct credential theft behavior |
| Browser launched with `--load-extension` pointing to non-standard path | 70 | Medium-High — sideloading outside Web Store is unusual in managed environments |

## Executive Summary

On December 4, 2026, Check Point Research disclosed a YouTube-based social engineering campaign distributing malicious Chrome extensions to Roblox players. Over 1,075 videos on 334 channels lured victims into sideloading malicious extensions via Chrome Developer Mode, bypassing Web Store protections. All 62 analyzed samples steal browser session cookies; a subset also deploy a standalone infostealer capable of credential theft, screenshots, and crypto clipboard hijacking. The C2 domain `rorun[.]org` and distribution domains are now tracked in the IOC database. The sideloading technique (T1176 / Developer Mode) is durable and applies broadly beyond this campaign.

## References

- [Check Point Research — Hidden Infostealers in Browser Extensions: A YouTube Campaign Targeting Roblox Players (2026-12-04)](https://research.checkpoint.com/2026/hidden-infostealers-in-browser-extensions-a-youtube-campaign-targeting-roblox-players/)
- [BleepingComputer — Hackers use 820 YouTube videos to spread Roblox-themed malware](https://www.bleepingcomputer.com/news/security/hackers-use-820-youtube-videos-to-spread-roblox-themed-malware/)
- [MITRE ATT&CK — T1176: Browser Extensions](https://attack.mitre.org/techniques/T1176/)
- [MITRE ATT&CK — T1539: Steal Web Session Cookie](https://attack.mitre.org/techniques/T1539/)
