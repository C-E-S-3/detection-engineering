---
title: "Trojanized MSIX and Electron Applications in Microsoft Store — Multi-Stage PowerShell Stager with Telegram Dead-Drop C2"
date: 2026-11-29
source: "Unit 42 (Palo Alto Networks)"
source_url: "https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt"
tlp: WHITE
severity: high
tags: ["msix", "electron", "microsoft-store", "powershell", "telegram-c2", "scheduled-task", "defender-evasion", "infostealer"]
---

# Trojanized MSIX and Electron Applications in Microsoft Store — Multi-Stage PowerShell Stager with Telegram Dead-Drop C2

## Executive Summary

Unit 42 documented an active campaign distributing trojanized authenticator and utility applications through the Microsoft Store and via malvertising/SEO poisoning. The campaign operates in two waves: Wave 1 (September 22–October 15, 2026) distributed **2FA Code Engine**, a Go/Wails app available via the Store and WinGet, while Wave 2 (late October 2026 onward) distributed **Velora Auth**, **Vespera Auth**, and **Ascalora Help Center** as MSIX-packaged Electron lures promoted through fake search ads. Approximately 220 victims were active at the time of disclosure. The chain deploys a multi-stage PowerShell stager that uses Telegram private channel invites as dead-drop resolvers (T1102.001) to retrieve the next-stage C2 URL, adds Windows Defender exclusions for the AppData working directory, achieves persistence via scheduled tasks and Registry Run keys, and delivers the **Fileside** implant and **DocFolio** Chrome/Edge extension as final payloads.

---

## 1. IOCs

### Domains

| Indicator | Role |
|-----------|------|
| `yg2gh9erfyh5f4g[.]top` | Wave-2 Stage-1 C2 (Velora Auth MSIX — hosts PowerShell stager scripts) |
| `fruwertrwasq23[.]top` | Wave-2 Stage-1 C2 (Vespera Auth MSIX — hosts PowerShell stager scripts) |
| `lodertech[.]xyz` | Stage-2 C2 — polls `/ghx/` endpoint for tasking |
| `lodercheck[.]xyz` | Stage-2 staging server — delivers `boost.zip` payload and PHP gate (`g.php`) |
| `lodereservehost[.]xyz` | Stage-3 reserve C2 — polls `/ghx/` endpoint (fallback) |
| `load.kokas4d[.]org` | Wave-1 Stage-1 C2 (2FA Code Engine) |
| `pub.futsalbandung[.]org` | Wave-1 rotated Stage-1 C2 (delivers `lib.dll`) |
| `dir.sonikjp[.]org` | Wave-1 installer download host (served trojanized 2FA Code Engine EXE) |
| `ascalora[.]ai` | Ascalora operator infrastructure root domain |
| `api.ascalora[.]ai` | Ascalora API endpoint |
| `cdn1.ascalora[.]ai` | Ascalora CDN distribution |
| `cdn2.ascalora[.]ai` | Ascalora CDN distribution |
| `cdn-mirror.ascalora[.]ai` | Ascalora CDN mirror |

### IP Addresses

| Indicator | Role |
|-----------|------|
| `149.154.167[.]99` | Telegram web preview host used for dead-drop C2 resolution (T1102.001) |

### SHA-256 Hashes

| Hash | Description |
|------|-------------|
| `4ba18b299a6168cda2b9a216b733d52ad0f4b8661e9a745a12827bc6f0591e1d` | Velora Auth MSIX ASAR (trojanized Electron resource) |
| `b982a89e9d6e6c72e9d991b87def4822b9e4c2605f1d2715058e85e15d643226` | Vespera Auth MSIX ASAR (trojanized Electron resource) |
| `30817f6a204df51da52c3830309eba8a39aa879ac44742db0dfbe07d3185bf2d` | Vespera Auth EXE (Electron app launcher) |
| `b2040efbb0291451314ba4821eb412f7f2a061a88a99c830afe1621ea7d19904` | Ascalora Help Center EXE (MSIX-packaged lure) |
| `e27d133c3b29c1a0c0eca19b56dbb1db2f731db5c7b6dd3e7acacfdf49615cd3` | 2FA Code Engine EXE (Wave-1 Go/Wails loader) |
| `65bb68bc934757abeece91a377d528e4fb1960e9da5f781ee5776b2f6be18c25` | vxhpejAggregate.ps1 (PowerShell stager — Telegram dead-drop resolver + multi-stage dropper) |
| `ab0bf52dd02d0264acd22f7ce916c1d90f7490f09a81bbe81684ca1fe4e40860` | 2fa2610GoGit.ps1 (Wave-2 PowerShell stager for Velora Auth) |
| `0d4312e2184f5f27ac53e55d2b8a25caa0aa3a59c3a910cff25d764a1c135f2f` | 2fa2610BiGit.ps1 (Wave-2 PowerShell stager for Vespera Auth) |
| `e802167f923c0a8e8359ee64e1fc14b50c2d4876e04878ac0004dc47097ce52b` | ascora-26-10.ps1 (Ascalora PowerShell stager) |
| `1ca8c72f48e368693852ce983dec7f4a2f978790c9a5e4eaa6584f7d4523bd8c` | gasdk.ps1 (shared Stage-1 stager hosted on Wave-2 C2 domains) |
| `4d581c832b75253cc680d7bec7224df32a5b11f63b8c0e60582da3d80353d038` | Trojanized GitHubDesktop.exe (Electron implant — Stage-2 launcher) |
| `aa50f395035157b0922d1e2109788a2055e57d3e4084aaad5781b26a7946f1ff` | Trojanized Boost Note.exe (Electron implant — Stage-2 launcher) |
| `0476d29bf44a0121c283695ed09fecc41fcdacac7c85956d3ed42ff7b125d3f1` | boost-2fa-Go.zip (GitHub-hosted archive — contains trojanized Boost Note) |
| `174a47de7119037a3bc1b7477e33dfdf650fa646b440e529370604ad13bf4727` | fileside.zip (GitHub-hosted archive — contains Fileside implant) |
| `b7dd7a743f200722a05f695ca184fe62cea437b83f86ba44cba610bf32322795` | Fileside.exe (Stage-3 reserve implant) |
| `e1614d9f876afc3f33f1d17ed397681deba8ea445fd80dc1a55dd74a67e0ea4d` | Ext.zip (GitHub-hosted archive — contains DocFolio extension and ExtExe loader) |
| `49220aead893ebecb52f7793c80ccdfb4610638c94abd5aacac2c9195d04acd2` | ExtExe.exe (extension installer/downloader) |
| `9366c4eda0485215e0544534a4236d7ed21d1855326c05ba58fccb49566d1191` | works-host.exe (extension host process — loads DocFolio) |
| `7c7e9c9e1155af7e1ef607c4c5463d928616cdc2940f57b895a6cd2738028b68` | DocFolio Chrome/Edge extension package (credential harvester and session hijacker) |
| `46d64a9f7399d7ce847b9523bff8a243fcb5e00bbd49a742100bca880a6b88ba` | lib.dll (Wave-1 rotated DLL payload — pub.futsalbandung[.]org) |
| `bfd0d0d30a422d7531416ecbe03f454b949cf127e4c2258165bbaedc5e7afa77` | 2fa_code_engine.exe (Wave-1 initial installer — dir.sonikjp[.]org) |

### Telegram Dead-Drop Channels (do not join)

- `hxxps[:]//t[.]me/+klbTf424YgcyYmJh`
- `hxxps[:]//t[.]me/+1YlPQRrP18o2MWZh`
- `hxxps[:]//t[.]me/+finyIS99lt80MGIx`
- `hxxps[:]//t[.]me/+VdqkYAroJq4xODQx`

---

## 2. TTPs (MITRE ATT&CK)

| Technique ID | Name | Description |
|-------------|------|-------------|
| T1189 | Drive-by Compromise | Wave-2 victims reached via malvertised search ads and SEO-poisoned results for "authenticator app" |
| T1204.002 | User Execution: Malicious File | Users install MSIX-packaged apps from Microsoft Store or malvertising landing pages |
| T1059.001 | Command and Scripting Interpreter: PowerShell | Multi-stage PowerShell stagers (`vxhpejAggregate.ps1`, `gasdk.ps1`) downloaded and executed from C2 |
| T1059.007 | Command and Scripting Interpreter: JavaScript | Trojanized ASAR JavaScript executed via Electron framework within MSIX sandbox |
| T1053.005 | Scheduled Task/Job: Scheduled Task | Persistence via scheduled task created from AppData working directory |
| T1547.001 | Boot or Logon Autostart Execution: Registry Run Keys | Fallback persistence via `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` |
| T1036 | Masquerading | Malicious apps use legitimate authenticator app branding; Electron implants masquerade as GitHubDesktop.exe and Boost Note.exe |
| T1027.010 | Obfuscated Files or Information: Command Obfuscation | PowerShell stagers use heavy obfuscation and string concatenation |
| T1562.001 | Impair Defenses: Disable or Modify Tools | `Add-MpPreference -ExclusionPath` adds AppData working directory to Windows Defender exclusions |
| T1102.001 | Web Service: Dead Drop Resolver | Telegram private channel invite links (`t.me/+…`) used to store and retrieve next-stage C2 URL |
| T1071.001 | Application Layer Protocol: Web Protocols | Stagers poll HTTPS endpoints (`/ghx/`, `g.php`) for tasking |
| T1573.001 | Encrypted Channel: Symmetric Cryptography | C2 communications encrypted; Electron ASAR payloads contain AES-encrypted stager components |

---

## 3. Malware & Tools

| Name | Type | Description |
|------|------|-------------|
| **2FA Code Engine** | Loader (Go/Wails) | Wave-1 initial lure; published to Microsoft Store and WinGet (`winget install 2FA.CodeEngine`); upon installation launches PowerShell stager |
| **Velora Auth** | Trojanized MSIX | Wave-2 MSIX package; trojanized Electron ASAR executes embedded PowerShell stager |
| **Vespera Auth** | Trojanized MSIX | Wave-2 MSIX package; second Electron lure with separate stager scripts |
| **Ascalora Help Center** | Trojanized MSIX | Wave-2 MSIX package; smaller campaign operated by Ascalora infrastructure |
| **vxhpejAggregate.ps1** | PowerShell stager | Core stager; resolves next-stage C2 from Telegram dead-drop channel; adds Defender exclusion; establishes scheduled task persistence; downloads and executes Stage-2 payload |
| **Boost Note.exe / GitHubDesktop.exe (trojanized)** | Electron implant | Legitimate open-source Electron apps with replaced `app.asar`; launched by Stage-1 stager to establish Stage-2 persistence with plausible cover process |
| **Fileside.exe** | Reserve implant | Stage-3 fallback implant; polls `lodereservehost[.]xyz/ghx/` |
| **ExtExe.exe / works-host.exe** | Extension loader | Installs and hosts the DocFolio browser extension |
| **DocFolio** | Browser extension | Chrome/Edge credential harvester and session cookie stealer; persists as a force-installed extension |

---

## 4. Threat Actor / Campaign Attribution

The campaign is tracked by Unit 42 under the internal campaign tags **securaynx** (Velora Auth), **vespera** (Vespera Auth), and **ascalora** (Ascalora Help Center). No formal threat actor attribution has been made. The actor demonstrates:

- Familiarity with Microsoft Store submission processes and MSIX packaging
- Ability to register and operate convincing store listings (legitimate icons, descriptions, screenshots)
- Use of Telegram as a sinkhole-resistant dead-drop C2 channel (similar to other financially motivated groups)
- Operational tradecraft consistent with infostealer-as-a-service or financially motivated cybercrime

Wave 1 activity window (September 22–October 15, 2026) aligns with the beginning of the tax season in several regions. The DocFolio browser extension and session cookie theft suggest a focus on account takeover for financial or credential-resale purposes. Approximately 220 victims were active at time of disclosure.

---

## 5. Splunk Detection Searches

### Search 1: PowerShell Stager Spawned by MSIX/WindowsApps Process

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name IN ("powershell.exe","pwsh.exe")
  AND (Processes.parent_process="*\\WindowsApps\\*"
       OR Processes.parent_process="*\\AppData\\Local\\Programs\\*")
  AND (Processes.process="*EncodedCommand*"
       OR Processes.process="*Invoke-Expression*"
       OR Processes.process="*IEX*"
       OR Processes.process="*DownloadString*"
       OR Processes.process="*Add-MpPreference*"
       OR Processes.process="*WebClient*")
by Processes.dest Processes.user Processes.parent_process_name Processes.parent_process
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process,"(?i)Add-MpPreference.*Exclusion"), 95,
    match(process,"(?i)(EncodedCommand|-enc|-e\s)") AND match(process,"(?i)(DownloadString|WebClient|Invoke-WebRequest|IWR)"), 90,
    match(process,"(?i)(EncodedCommand|-enc)"), 80,
    match(process,"(?i)(IEX|Invoke-Expression|DownloadString|WebClient|Invoke-WebRequest)"), 75,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime dest user parent_process_name parent_process process_name process risk_score
```

### Search 2: Defender Exclusion Added from AppData Path

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name IN ("powershell.exe","pwsh.exe")
  AND Processes.process="*Add-MpPreference*"
  AND Processes.process="*ExclusionPath*"
  AND (Processes.process="*AppData*" OR Processes.process="*Users\\*\\AppData*")
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

### Search 3: Scheduled Task Created from AppData by Electron/Store App

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Processes
where Processes.process_name="schtasks.exe"
  AND Processes.process="*/create*"
  AND (Processes.process="*AppData*" OR Processes.process="*APPDATA*")
  AND (Processes.parent_process="*\\WindowsApps\\*"
       OR Processes.parent_process="*powershell*"
       OR Processes.parent_process="*pwsh*")
by Processes.dest Processes.user Processes.parent_process_name
   Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=85
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

### Search 4: IOC Match — DNS Lookup for Campaign Domains

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Network_Resolution.DNS
where DNS.query IN (
  "yg2gh9erfyh5f4g.top","fruwertrwasq23.top",
  "lodertech.xyz","lodercheck.xyz","lodereservehost.xyz",
  "load.kokas4d.org","pub.futsalbandung.org","dir.sonikjp.org",
  "ascalora.ai","api.ascalora.ai","cdn1.ascalora.ai",
  "cdn2.ascalora.ai","cdn-mirror.ascalora.ai")
by DNS.src DNS.query DNS.record_type
| `drop_dm_object_name(DNS)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime src query record_type risk_score
```

---

## References

- [Unit 42 Timely Threat Intel — 2026-11-29 Trojanized Applications in App Store](https://github.com/PaloAltoNetworks/Unit42-timely-threat-intel/blob/main/2026-11-29-Trojanized-applications-in-app-store.txt)
- [MITRE ATT&CK — T1102.001 Web Service: Dead Drop Resolver](https://attack.mitre.org/techniques/T1102/001/)
- [MITRE ATT&CK — T1059.001 PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK — T1562.001 Disable or Modify Tools](https://attack.mitre.org/techniques/T1562/001/)
- [MITRE ATT&CK — T1053.005 Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
