---
title: "TZRat: New Android RAT That Silently Livestreams Victims' Screens"
source: https://www.eset.com/us/about/newsroom/research/eset-research-android-malware-tzrat-streams-screens/
source_slug: eset-com
date: 2026-12-01
iocs_added: true
detection_created: false
tlp: WHITE
---

## Summary

ESET Research disclosed TZRat, a new Android remote access trojan discovered in devices in Romania and the United Arab Emirates. The malware abuses Android's ADB wireless debugging interface combined with the open-source scrcpy screen mirroring tool to silently livestream the device's screen to attackers — without triggering any sharing notification. ESET attributes the activity to a Chinese-speaking threat actor with medium confidence, citing Chinese strings in the code and the language of the admin panel. The "tz" naming may reference Tianze Technology (Tianze Keji), a Chinese company. ESET received the first sample on September 22, 2026 and shared findings with Google; Play Protect now blocks all known TZRat variants.

## IOCs

### Domains (C2)
| Indicator | Context |
|-----------|---------|
| `3z4[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `a2d[.]pw` | TZRat C2 server (ESET malware-ioc) |
| `v5[.]p9a[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `4ad[.]pw` | TZRat C2 server (ESET malware-ioc) |
| `13d[.]pw` | TZRat C2 server (ESET malware-ioc) |
| `2x1[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `g5k[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `1f46k[.]sbs` | TZRat C2 server (ESET malware-ioc) |
| `3gi8r[.]sbs` | TZRat C2 server (ESET malware-ioc) |
| `v2[.]p9a[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `l9t[.]xyz` | TZRat C2 server (ESET malware-ioc) |
| `v3[.]p9a[.]xyz` | TZRat C2 server (ESET malware-ioc) |

### IP Addresses
| Indicator | Context |
|-----------|---------|
| `107.148.150[.]50` | TZRat C2 IP (ESET malware-ioc) |

### File Hashes
| Indicator | Type | Context |
|-----------|------|---------|
| `782DAA66B0B57CB4D475D0409C1CDB35735E3C03` | SHA-1 | TZRat Android sample (ESET malware-ioc) |
| `043C2EDA6F91DCDAC7E1CD3CE38232E80B416194` | SHA-1 | TZRat Android sample (ESET malware-ioc) |

## TTPs

| Technique | ID | Description |
|-----------|-----|-------------|
| Command and Scripting Interpreter | T1059 | ADB shell commands for persistent device control |
| Screen Capture | T1113 | scrcpy screen mirroring streams live screen video to attacker |
| Input Capture: Keylogging | T1056.001 | Keystroke logging of PIN, pattern, passwords |
| Input Capture: GUI Input Capture | T1056.002 | Phishing overlays to capture credentials in target apps |
| Credentials from Password Stores | T1555 | Steals saved app passwords and lock-screen credentials |
| Audio Capture | T1123 | Microphone access |
| Video Capture | T1125 | Camera access |
| Location Tracking | T1430 | Device GPS location |
| Remote Access Software | T1219 | 100+ command set for full remote device management |
| Phishing | T1566 | Phishing overlays impersonating legitimate app login screens |

## Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| TZRat | Android RAT | Full-featured Android remote access trojan; ADB wireless debugging + scrcpy for silent screen streaming; 100+ command set |
| scrcpy | Legitimate tool (abused) | Open-source screen mirroring tool abused by TZRat to stream device screen without user notification |

## Attribution

| Actor | Confidence | Basis |
|-------|-----------|-------|
| Unknown Chinese-speaking threat actor | Medium | Chinese strings in source code; Chinese-language admin panel; "tz" prefix may reference Tianze Technology; victimology (Romania and UAE) |

## Splunk Detection Searches

### Android Device MDM/UEM ADB Wireless Debug Outbound Connection
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=5555
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.transport
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=70
| table firstTime lastTime src dest dest_port transport risk_score
```

### TZRat C2 Domain Connections
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Resolution.DNS
  where DNS.query IN ("3z4.xyz","a2d.pw","v5.p9a.xyz","4ad.pw","13d.pw","2x1.xyz",
                       "g5k.xyz","1f46k.sbs","3gi8r.sbs","v2.p9a.xyz","l9t.xyz","v3.p9a.xyz")
  by DNS.src DNS.query DNS.answer
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src query answer risk_score
```

### TZRat C2 IP Connection
```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest="107.148.150.50"
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src dest dest_port risk_score
```

## Executive Summary

ESET Research discovered TZRat, a full-featured Android RAT active since at least September 2026, primarily targeting devices in Romania and the UAE. What distinguishes TZRat from other Android malware is its use of ADB wireless debugging combined with the legitimate scrcpy screen-mirroring utility to silently livestream a victim's screen in real time — without triggering Android's screen-sharing notification. The malware supports 100+ commands covering credential theft, keylogging, phishing overlays, camera/microphone access, and location tracking. ESET attributes the malware to a Chinese-speaking operator with medium confidence. All 12 known C2 domains and one C2 IP are now tracked in the IOC database. Google Play Protect now blocks known variants.

## References

- [ESET Newsroom — TZRat Android Malware](https://www.eset.com/us/about/newsroom/research/eset-research-android-malware-tzrat-streams-screens/)
- [BleepingComputer — New TZRat Android malware silently livestreams victims' screens](https://www.bleepingcomputer.com/news/security/new-tzrat-android-malware-silently-livestreams-victims-screens/)
- [ESET malware-ioc — TZRat IOCs](https://github.com/eset/malware-ioc/tree/master/tzrat)
- [Ostorlab — TZRat: The Android RAT That Pairs the Phone With Itself](https://blog.ostorlab.co/tzrat-android-rat-adb-scrcpy-self-pairing.html)
