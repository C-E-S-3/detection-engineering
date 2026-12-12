---
scraped_at: 2026-12-12T08:30:00Z
source_url: https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
report_type: threat-intel
severity: high
title: "PLUME CASTLE (UNC6851/Storm-2562): FLASHHILL Bootkit and COLDSTART Memory-Only .NET Framework — Mandiant/GTIG December 2026"
---

# PLUME CASTLE (UNC6851/Storm-2562): FLASHHILL Bootkit and COLDSTART Memory-Only .NET Framework

**Source:** Google Cloud / Mandiant GTIG — December 10, 2026  
**Severity:** High  
**Threat Type:** State-sponsored cyber espionage / network appliance bootkit / memory-resident Windows implant

---

## 1. Indicators of Compromise

### IP Addresses (Suspected Obfuscation Network)

All 18 IPs comprise PLUME CASTLE's obfuscation network relay layer (Table 3 in source). These are NOT direct C2 IPs; they form a multi-hop proxy chain obscuring true C2 infrastructure.

| Indicator | Type | Context |
|-----------|------|---------|
| 104.175.8.179 | IPv4 | PLUME CASTLE obfuscation network relay |
| 104.190.218.248 | IPv4 | PLUME CASTLE obfuscation network relay |
| 104.195.140.74 | IPv4 | PLUME CASTLE obfuscation network relay |
| 104.33.27.217 | IPv4 | PLUME CASTLE obfuscation network relay |
| 104.34.182.166 | IPv4 | PLUME CASTLE obfuscation network relay |
| 108.204.95.81 | IPv4 | PLUME CASTLE obfuscation network relay |
| 134.215.20.85 | IPv4 | PLUME CASTLE obfuscation network relay |
| 136.25.55.216 | IPv4 | PLUME CASTLE obfuscation network relay |
| 136.30.3.71 | IPv4 | PLUME CASTLE obfuscation network relay |
| 141.134.17.224 | IPv4 | PLUME CASTLE obfuscation network relay |
| 142.196.99.19 | IPv4 | PLUME CASTLE obfuscation network relay |
| 149.75.160.10 | IPv4 | PLUME CASTLE obfuscation network relay |
| 162.221.31.13 | IPv4 | PLUME CASTLE obfuscation network relay |
| 2.249.119.198 | IPv4 | PLUME CASTLE obfuscation network relay |
| 204.57.248.246 | IPv4 | PLUME CASTLE obfuscation network relay |
| 24.113.137.50 | IPv4 | PLUME CASTLE obfuscation network relay |
| 50.246.30.1 | IPv4 | PLUME CASTLE obfuscation network relay |
| 76.132.44.17 | IPv4 | PLUME CASTLE obfuscation network relay |

### File and Host Artifacts

**NetScaler/Citrix Appliance Artifacts (FLASHHILL / SMOKEHILL):**

| Path | Artifact | Context |
|------|----------|---------|
| `/flash/boot/loader` | FLASHHILL bootkit | Replaces legitimate NetScaler bootloader; executes before OS initialization |
| `/flash/boot/loader.bak` | SMOKEHILL backup copy | Legitimate `tar`/libarchive trojanized binary; backup stored by FLASHHILL |
| `/flash/nsconfig/.sigchk.disabled` | Sentinel file | Disables signature verification on boot; created by FLASHHILL installer |
| `/usr/bin/tar` (RAM only) | SMOKEHILL | Trojanized `tar` binary; in-memory only after FLASHHILL executes at boot |
| `/var/python/bin/sh` | SUID shell | v1.1 artifact; root-owned SUID shell for persistent privileged access |
| `/var/python/bin/pyrs` | SUID shell | NS1.2 variant; alternate persistent root shell |
| `/var/netscaler/logon/LogonPoint/Logon.htm` | Webshell | v1.1 — web shell injected into VPN login page |
| `/var/netscaler/gui/vpn/mtmedia.html` | Webshell | NS1.2 variant web shell on VPN media page |
| `mod_auth_main.so` | WINDHILL | Malicious Apache authentication module |

**Windows / IIS Artifacts (COLDSTART / PEATWIRE / FLOATWIRE / PHASEWIRE):**

| Path | Artifact | Context |
|------|----------|---------|
| `Primitives.dll` (temp paths or non-system .NET dirs) | COLDSTART stager (stage 0/1) | Named to blend with legitimate .NET primitives assembly; loaded by w3wp.exe |
| `System.Security.Cryptography.Primitives.dll` (temp paths) | COLDSTART stager | Alternative stager naming; mimics real `System.Security.Cryptography.Primitives.dll` |
| `Temporary ASP.NET Files\**\App_global.asax.*.dll` | COLDSTART in-memory module | Stage 2 module loaded via compiled ASP.NET code path |
| `Temporary ASP.NET Files\**\App_Web_signout.aspx.*.dll` | COLDSTART in-memory module | Stage 2 masquerading as ASP.NET signout handler compilation |
| `C:\inetpub\wwwroot\SignOut.aspx` (content replaced) | PEATWIRE webshell | Credential-logging web shell masquerading as SharePoint signout page |
| `eprovider.font.dll` (Temporary ASP.NET Files) | COLDSTART OPAL module | YARA detection artifact; font-file naming convention for stage 2 DLL |
| `C:\ProgramData\*.log` / `*.logs` | Staged archives | Pre-exfiltration archive staging locations |
| `C:\inetpub\logs\LogFiles\W3SVC1\*.log` | Modified IIS logs | Edited to remove exploitation evidence (T1070) |

### CVEs

| CVE | Product | Severity | Status |
|-----|---------|----------|--------|
| CVE-2026-56164 | Microsoft SharePoint | Critical | Patched July 2026; authentication bypass; exploited for initial Windows environment foothold |

### File Hashes

No file hashes publicly disclosed in this article. Full IOC collection including hashes is available via Google Threat Intelligence (GTI) premium platform VirusTotal Collection.

---

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique | ID | Usage |
|--------|-----------|-----|-------|
| Initial Access | Exploit Public-Facing Application | T1190 | Exploitation of Citrix NetScaler appliances via edge CVEs; CVE-2026-56164 (SharePoint) for Windows environment initial access |
| Persistence | Server Software Component: Web Shell | T1505.003 | PEATWIRE/FLOATWIRE/PHASEWIRE webshells on IIS; WINDHILL Apache module on NetScaler; persistent across IIS and application restarts |
| Persistence | Boot or Logon Autostart Execution: Bootkit | T1547.009 | FLASHHILL bootkit at `/flash/boot/loader` on NetScaler; executes before OS; persists through appliance reboots |
| Defense Evasion | Reflective Code Loading | T1620 | COLDSTART framework is entirely memory-resident; 30+ .NET modules loaded from encrypted memory blobs without disk DLLs; exploits ASP.NET in-process module loading in `w3wp.exe` |
| Defense Evasion | Impair Defenses: Indicator Blocking | T1562.006 | AMSI (Anti-Malware Scan Interface) and ETW (Event Tracing for Windows) patched in-process by COLDSTART CORE stager to suppress runtime detection |
| Defense Evasion | Indicator Removal on Host | T1070 | IIS log files at `C:\inetpub\logs\LogFiles\W3SVC1\` modified/deleted to remove exploitation evidence |
| Credential Access | Steal or Forge Authentication Certificates | T1649 | PKINIT abuse via Active Directory Certificate Services (ADCS); enables certificate-based Kerberos ticket forgery |
| Lateral Movement | Remote Services: Windows Remote Management | T1021.006 | WinRM used to deploy COLDSTART System.Web.ni.dll variant laterally across internal network |
| Command and Control | Proxy: Multi-hop Proxy | T1090.003 | 18-IP obfuscation network routes all C2 traffic through relay chain to prevent attribution to true C2 infrastructure |

---

## 3. Malware & Tools

### NetScaler Implant Family

| Name | Type | Description |
|------|------|-------------|
| FLASHHILL | Bootkit | Replaces NetScaler bootloader at `/flash/boot/loader`; executes before OS initialization; loads SMOKEHILL and other stage-1 components from `/flash/` partition; persists through appliance reboots |
| SMOKEHILL | Trojanized binary | Trojanized `tar`/libarchive binary; loaded into RAM by FLASHHILL; intercepts archive operations performed by IPS/diagnostic tools |
| WINDHILL | Apache HTTP module | Malicious `mod_auth_main.so`; passive backdoor in Apache authentication pipeline; authenticates operator requests using embedded key; routes authenticated requests to command shell |

### ASP.NET Webshells

| Name | Type | Description |
|------|------|-------------|
| PEATWIRE | Credential-logging webshell | Masquerades as `SignOut.aspx`; intercepts and logs SharePoint/Exchange credentials from form POST bodies; exfiltrates in-band via steganographic HTTP responses |
| FLOATWIRE | File-access webshell | WebDAV-style file read/write capability for exfiltration staging and remote file placement; leverages IIS worker process context |
| PHASEWIRE | Command-execution webshell | Full command execution shell; named to blend with IIS infrastructure file naming conventions |

### COLDSTART Framework (Memory-Only .NET C2 Framework)

A multi-stage, entirely memory-resident .NET command-and-control framework. Distinguished by using legitimate ASP.NET in-process module loading mechanisms to reside inside `w3wp.exe` with no persistent disk DLLs beyond small stager components.

| Component | Stage | Description |
|-----------|-------|-------------|
| ICE, PILOTLIGHT, EMBER, THERMOSTAT, BACKFIRE, JUMPSTART, GLOWPLUG, SLATE, LENS | Stage 0/1 (CORE) | Initial loaders; patch AMSI and ETW in-process; resolve .NET CLR; load stage 2 framework from encrypted blob; small stager DLLs named `Primitives.dll` or `System.Security.Cryptography.Primitives.dll` |
| FREEZETHAW, OPAL, GLACIER, LIMESTONE, BLACKICE, PEBBLE, MOONSTONE, SNOWDRIFT, MARBLE, CHILL, JADE, TUNDRA, TOEPICK, ICEDCOFFEE, GARNET, SQUALL, DIAMOND, FLINT, SOLSTICE, ALABASTER, COBBLE, TOPAZ, OBSIDIAN, RUBY, SOAPSTONE, GRANITE, WINTER, SAPPHIRE, FRESHSTART, SLUSH | Stage 2 (Modules) | 30+ operator-loaded modules; capabilities include credential harvesting, lateral movement, process injection, file staging, proxy tunneling, Kerberos PKINIT, screenshots, keylogging; OPAL module artifact filename `eprovider.font.dll` |

---

## 4. Threat Actor / Campaign Attribution

**PLUME CASTLE** (also tracked as: UNC6851, Storm-2562)

| Attribute | Value |
|-----------|-------|
| Nexus | People's Republic of China (PRC) |
| Type | Advanced Persistent Threat / Cyber Espionage |
| Targeted sectors | Telecommunications, aerospace |
| Targeted regions | North America and Europe |
| Objectives | Long-term persistent access; intellectual property theft; enterprise data exfiltration |
| Cluster overlaps | Partial overlap with Microsoft's Storm-2562 (Threat Intelligence Center nomenclature); formerly tracked internally as UNC6851 prior to public disclosure |
| Dwell time | Presence on victim networks measured in months before lateral movement or exfiltration |

**Key TTPs differentiating PLUME CASTLE:**
- Two-stage implant chain: edge appliance bootkit (FLASHHILL on NetScaler) followed by fileless Windows residency (COLDSTART in IIS)
- Operational patience: extended dwell times with minimal observable activity
- Anti-forensic discipline: AMSI/ETW patching, IIS log editing, entirely memory-resident C2
- Living off the land on Windows: COLDSTART exploits ASP.NET in-process module loading to avoid introducing new executables or persistent drivers

---

## 5. Splunk Detection Searches

**Query 1 — COLDSTART Stager DLL Written to Unexpected Path by IIS (Endpoint.Filesystem)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.process_name="w3wp.exe"
    AND (Filesystem.file_name="Primitives.dll"
         OR Filesystem.file_name="System.Security.Cryptography.Primitives.dll"
         OR Filesystem.file_name="eprovider.font.dll"
         OR Filesystem.file_name="App_Web_signout.aspx*.dll")
    AND Filesystem.file_path!="*\\Windows\\Microsoft.NET\\*"
    AND Filesystem.file_path!="*\\Windows\\assembly\\*"
  by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
     Filesystem.process_name Filesystem.process_id
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    file_name="eprovider.font.dll", 95,
    like(file_name,"App_Web_signout.aspx%.dll"), 90,
    file_name="Primitives.dll" OR file_name="System.Security.Cryptography.Primitives.dll", 85,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime dest user file_path file_name process_name process_id risk_score
```

**Query 2 — COLDSTART AMSI/ETW Patch Indicator: IIS Loading Primitives.dll from Non-System Path (Sysmon)**

```spl
`sysmon` EventCode=7
(ImageLoaded="*\\Primitives.dll" OR ImageLoaded="*\\System.Security.Cryptography.Primitives.dll" OR ImageLoaded="*\\eprovider.font.dll")
Image="*\\w3wp.exe"
NOT (ImageLoaded="*\\Windows\\Microsoft.NET\\*" OR ImageLoaded="*\\Windows\\assembly\\*")
| eval risk_score=90
| stats count min(_time) as firstTime max(_time) as lastTime
    values(ImageLoaded) as loaded_dll values(Company) as dll_company values(Description) as dll_desc
  by Computer Image ProcessId risk_score
| rename Computer as dest Image as process ProcessId as process_id
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| table firstTime lastTime dest process process_id loaded_dll dll_company dll_desc risk_score
```

**Query 3 — PEATWIRE Webshell: SignOut.aspx Modified by Non-IIS Process (Endpoint.Filesystem)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where (Filesystem.file_name="SignOut.aspx" OR Filesystem.file_name="signout.aspx")
    AND (Filesystem.file_path="*\\inetpub\\*" OR Filesystem.file_path="*\\SharePoint*" OR Filesystem.file_path="*\\wwwroot\\*")
    AND Filesystem.action IN ("created","modified","write")
  by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
     Filesystem.process_name Filesystem.action
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    process_name IN ("cmd.exe","powershell.exe","pwsh.exe"), 90,
    process_name NOT IN ("msiexec.exe","setup.exe","w3wp.exe","iisreset.exe","TiWorker.exe"), 80,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime dest user file_path file_name process_name action risk_score
```

**Query 4 — IIS Log Tampered by Non-IIS Process (T1070 Indicator Removal)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Filesystem
  where Filesystem.file_path="*\\inetpub\\logs\\LogFiles\\W3SVC*"
    AND Filesystem.file_name="*.log"
    AND Filesystem.action IN ("modified","write","deleted")
    AND Filesystem.process_name NOT IN ("w3wp.exe","inetinfo.exe","svchost.exe","TrustedInstaller.exe")
  by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
     Filesystem.process_name Filesystem.action
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    process_name IN ("cmd.exe","powershell.exe","pwsh.exe"), 90,
    process_name IN ("notepad.exe","wscript.exe","cscript.exe","mshta.exe"), 85,
    1=1, 70)
| where risk_score >= 70
| table firstTime lastTime dest user file_path file_name process_name action risk_score
```

---

## 6. Executive Summary

**PLUME CASTLE** is a suspected PRC-nexus cyber espionage cluster (formerly UNC6851, overlapping with Microsoft's Storm-2562) that has conducted long-dwell intrusion campaigns against telecommunications and aerospace organizations in North America and Europe.

The threat actor employs a distinctive two-stage compromise methodology: first establishing persistence on network edge appliances (Citrix NetScaler) using the **FLASHHILL** bootkit and **SMOKEHILL** trojanized binary, then pivoting into Windows environments where the **COLDSTART** framework — a 30+ module, entirely memory-resident .NET C2 framework — provides long-term, fileless operational capability within IIS worker processes.

**COLDSTART** is architecturally notable for exploiting ASP.NET in-process module loading inside `w3wp.exe`, making it invisible to file-based antivirus and EDR file scanning. It patches AMSI and ETW in-process to suppress runtime behavioral detection, edits IIS access logs to erase exploitation evidence, and loads its 30+ operator modules entirely from encrypted memory blobs. The only persistent artifacts are small stager DLLs named to resemble legitimate .NET assemblies (`Primitives.dll`, `System.Security.Cryptography.Primitives.dll`).

**Recommended immediate actions:**
1. Audit Citrix NetScaler appliances for `/flash/boot/loader` integrity against known-good hash; check for SUID shells under `/var/python/`
2. Inspect IIS `Temporary ASP.NET Files` directories for `App_Web_signout.aspx.*.dll`, `eprovider.font.dll`, or `Primitives.dll` artifacts
3. Review IIS log directories for modification timestamps inconsistent with IIS log rotation schedules
4. Audit SharePoint/Exchange `SignOut.aspx` files for unexpected content
5. Block the 18 obfuscation network IPs at perimeter firewalls

---

## References

- Mandiant/GTIG Report: https://cloud.google.com/blog/topics/threat-intelligence/from-edge-appliances-to-fileless-windows-residency-plume-castle-deploys-flashhill-bootkit-and-coldstart-memory-only-framework
- MITRE ATT&CK T1620 — Reflective Code Loading: https://attack.mitre.org/techniques/T1620/
- MITRE ATT&CK T1547.009 — Bootkit: https://attack.mitre.org/techniques/T1547/009/
- MITRE ATT&CK T1505.003 — Server Software Component: Web Shell: https://attack.mitre.org/techniques/T1505/003/
- MITRE ATT&CK T1562.006 — Impair Defenses: Indicator Blocking: https://attack.mitre.org/techniques/T1562/006/
- MITRE ATT&CK T1090.003 — Proxy: Multi-hop Proxy: https://attack.mitre.org/techniques/T1090/003/
- NVD CVE-2026-56164: https://nvd.nist.gov/vuln/detail/CVE-2026-56164
