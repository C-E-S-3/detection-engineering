---
scraped_at: 2026-12-04T00:00:00Z
source_url: https://www.pointwild.com/threat-intelligence/on-chain-and-out-of-reach-clickfix-campaign-delivers-windows-and-macos-malware-from-the-blockchain/
report_type: threat-intel
severity: high
---

# ClickFix / EtherHiding: RtkAudioService Stealer (Windows) + macOS Backdoor — Blockchain-Hosted Payload Delivery

## 1. IOCs

### Domains

| Indicator | Type | Role |
|-----------|------|------|
| `bigstake[.]club` | Domain | macOS backdoor C2 — URL retrieved from Polygon smart contract `0x3445fb8df432320251f611e691fe6b0c6664c960` |
| `ceomutual[.]com[.]mx` | Domain | macOS ClickFix delivery — compromised site hosting fake reCAPTCHA lure |
| `nowfromhome[.]com` | Domain | macOS ClickFix delivery — compromised site hosting fake reCAPTCHA lure |
| `ultranetqwm[.]cc` | Domain | Windows RtkAudioService stealer C2 — resolved via DNS-over-HTTPS against DoH resolver |

### IP Addresses

| Indicator | Type | Role |
|-----------|------|------|
| `212.87.222[.]10` | IPv4 | RtkAudioService stealer fallback C2 — retrieved from Telegraph dead-drop page; used when primary DoH C2 is unreachable |

### Blockchain Smart Contracts

| Chain | Contract Address | Role |
|-------|-----------------|------|
| BNB Smart Chain Testnet (chain ID 97) | `0xE75744C53eC0914fE9bE92847019D3d7122B6b77` | Windows RtkAudioService stealer: stores current payload download URL and C2 host; operator updates contract to rotate infrastructure |
| Polygon Mainnet | `0x3445fb8df432320251f611e691fe6b0c6664c960` | macOS backdoor: stores current C2 URL (`bigstake[.]club`); retrieved via `eth_call` |

### File Hashes

No file hashes publicly available at time of this report.

---

## 2. TTPs (MITRE ATT&CK)

| ATT&CK ID | Technique | Notes |
|-----------|-----------|-------|
| T1566.002 | Phishing: Spearphishing Link | Drive-by on compromised websites with ClickFix fake reCAPTCHA overlay |
| T1204.001 | User Execution: Malicious Link | User directed to copy and paste command from fake reCAPTCHA page |
| T1059.001 | PowerShell | Windows: ClickFix pastejacks PowerShell command for stealer download/execution |
| T1059.004 | Unix Shell | macOS: ClickFix pastejacks bash/zsh command for backdoor download/execution |
| T1102.002 | Web Service: Bidirectional Communication | EtherHiding: JavaScript loader calls `eth_call` on BNB and Polygon smart contracts to retrieve payload URLs and C2 addresses; resistant to domain/IP sinkholing |
| T1543.003 | Create or Modify System Process: Windows Service | RtkAudioService Stealer installs as a Windows service masquerading as Realtek HD Audio Manager service |
| T1036.004 | Masquerading: Masquerade Task or Service | Service and binary named RtkAudioService, impersonating the legitimate Realtek audio service |
| T1071.004 | Application Layer Protocol: DNS | C2 hostname resolved via DNS-over-HTTPS (DoH) to bypass DNS monitoring/sinkholing |
| T1008 | Fallback Channels | Primary DoH C2 resolution; fallback to Telegraph dead-drop page returning IP `212.87.222[.]10` |
| T1555 | Credentials from Password Stores | Stealer harvests credentials from 66+ browsers and crypto wallets |
| T1539 | Steal Web Session Cookie | Stealer harvests browser session cookies for account takeover |
| T1528 | Steal Application Access Token | Stealer harvests Cursor IDE API tokens and other developer tool credentials |
| T1119 | Automated Collection | Stealer targets browser data, Steam session files, crypto wallet keystores, and IDE credentials |

**Primary Tactic:** Initial Access (ClickFix delivery) → Execution → Persistence → Collection  
**Lockheed Kill Chain:** Delivery → Exploitation → Installation → Actions on Objectives

---

## 3. Malware & Tools

### RtkAudioService Stealer (Windows)
- **Type:** Information stealer / credential harvester
- **Delivery:** ClickFix pastejacked PowerShell command → downloads from URL stored in BNB Smart Chain testnet contract `0xE75744C53eC0914fE9bE92847019D3d7122B6b77`
- **Persistence:** Installs as Windows service named `RtkAudioService`, masquerading as the legitimate Realtek HD Audio Manager service
- **Targets:** 66+ web browsers (Chromium-based and Firefox-based), cryptocurrency wallets (browser extensions and standalone), Steam session tokens, Cursor IDE authentication tokens, general password stores
- **C2 resolution:** Calls a DNS-over-HTTPS resolver to obtain the current C2 IP/hostname for `ultranetqwm[.]cc`; falls back to parsing a Telegraph page for IP `212.87.222[.]10` if DoH resolution is blocked or returns no result
- **C2:** `ultranetqwm[.]cc` (resolved via DoH); fallback `212.87.222[.]10` (from Telegraph dead drop)

### macOS Backdoor (unnamed)
- **Type:** Remote access backdoor
- **Delivery:** ClickFix on compromised sites (`ceomutual[.]com[.]mx`, `nowfromhome[.]com`) → user pastes bash/zsh command
- **C2 resolution:** `eth_call` against Polygon contract `0x3445fb8df432320251f611e691fe6b0c6664c960` returns current C2 URL
- **C2:** `bigstake[.]club`

### EtherHiding JavaScript Loader
- **Type:** Payload delivery stager
- **Mechanism:** Injected script on compromised websites calls `eth_call` against smart contracts on BNB Smart Chain testnet (Windows path) or Polygon (macOS path) using public JSON-RPC endpoints to retrieve the current payload download URL or C2 domain
- **Evasion:** Because payload URLs and C2 addresses reside in blockchain state, they cannot be sinkholed by law enforcement domain seizure; the operator updates the contract's storage slot to rotate burned infrastructure without touching DNS

---

## 4. Threat Actor / Campaign Attribution

**Campaign Name:** Unnamed ClickFix/EtherHiding campaign (internally tracked at Point Wild as separate from Sandworm UAC-0145 and SmartLoader FakeGit campaigns)  
**First Observed:** 2026-12-02 (Threadlinqs TL-2026-7453); confirmed and expanded 2026-12-03 (Point Wild report)  
**Attribution:** Unattributed financially motivated threat actor; likely criminal (stealer-as-monetization model consistent with organized cybercrime rather than espionage)  
**Targeting:** Broad, opportunistic — delivery via compromised websites (watering hole style); no sector or geographic targeting observed

This campaign represents a convergence of two established techniques:
1. **ClickFix** — fake browser/reCAPTCHA overlays trick users into pasting commands; widely used by criminal actors since 2024
2. **EtherHiding** — smart contract-hosted payload/C2 URLs; previously seen from Sandworm (Ethereum, July 2026), SmartLoader (Polygon, 2026), UAT-11795 (Polygon), ViteVenom/PolinRider (TRON), and NullReceiver DPRK campaign (Ethereum transfer metadata)

The combined use of two separate chains (BNB testnet for Windows, Polygon for macOS) in a single campaign is a new variation. The dual-chain approach may allow independent operator control over each platform's infrastructure, or represent operational separation between two distinct actors sharing a delivery mechanism.

---

## 5. Splunk Detection Searches

**Detect PowerShell or bash spawned from browser → service install with RtkAudioService name (ClickFix + stealer install):**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where (Processes.process_name="sc.exe" OR Processes.process_name="services.exe")
    AND match(Processes.process, "(?i)rtkaudioservice|RtkAudioService")
  by Processes.dest Processes.user Processes.parent_process_name
     Processes.process_name Processes.process Processes.process_id
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

**Detect service binary path mismatch for RtkAudioService (service name masquerade):**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Services
  where Services.service_name="RtkAudioService"
    AND NOT Services.service_dll_path IN ("*RtkAudioService.exe","*Realtek*","*RTKAUDIO*",
        "C:\\Windows\\System32\\*","C:\\Program Files\\Realtek\\*",
        "C:\\Program Files (x86)\\Realtek\\*")
  by Services.dest Services.user Services.service_name Services.service_dll_path Services.start_type
| `drop_dm_object_name(Services)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=97
| table firstTime lastTime dest user service_name service_dll_path start_type risk_score
```

**Detect DoH queries to known resolvers from non-browser processes (RtkAudioService C2 resolution evasion):**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_host IN (
      "cloudflare-dns.com","1dot1dot1dot1.cloudflare-dns.com",
      "dns.google","dns64.dns.google",
      "doh.opendns.com","doh.familyshield.opendns.com",
      "dns.quad9.net","dns10.quad9.net","dns11.quad9.net",
      "doh.cleanbrowsing.org","security-filter-dns.cleanbrowsing.org",
      "dns.adguard-dns.com","family.adguard-dns.com",
      "doh.mullvad.net","doh.sb","doh.dns.sb",
      "anycast.dns.nextdns.io","dns.nextdns.io",
      "unfiltered.adguard-dns.com"
    )
    AND All_Traffic.dest_port=443
    AND NOT All_Traffic.app IN ("chrome","firefox","msedge","brave","safari","chromium","opera","vivaldi")
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_host All_Traffic.app All_Traffic.process_name
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_name, "(?i)powershell|pwsh|wscript|cscript|mshta|rundll32"), 90,
    match(process_name, "(?i)RtkAudioService"), 97,
    match(process_name, "(?i)python|node"), 70,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime src dest_host process_name app risk_score
```

**Network IOC: Connections to RtkAudioService stealer C2 infrastructure:**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_host IN ("ultranetqwm[.]cc","ultranetqwm.cc")
     OR All_Traffic.dest IN ("212.87.222.10")
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_host All_Traffic.dest_port All_Traffic.app
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=97
| table firstTime lastTime src dest dest_host dest_port app risk_score
```

**BNB Smart Chain and Polygon RPC connections from non-browser processes (EtherHiding payload retrieval):**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_host IN (
      "bsc-dataseed.binance.org","bsc-dataseed1.binance.org","bsc-dataseed2.binance.org",
      "bsc-dataseed1.defibit.io","bsc-dataseed2.defibit.io",
      "data-seed-prebsc-1-s1.binance.org","data-seed-prebsc-2-s1.binance.org",
      "data-seed-prebsc-1-s2.binance.org","bsc-testnet.bnbchain.org",
      "bsc-rpc.publicnode.com","bsc-testnet-rpc.publicnode.com",
      "bsc-mainnet.public.blastapi.io","bsc-testnet.public.blastapi.io",
      "polygon-rpc.com","polygon.drpc.org","polygon-mainnet.public.blastapi.io",
      "poly-rpc.gateway.pokt.network","rpc-mainnet.matic.network"
    )
    AND NOT All_Traffic.app IN ("chrome","firefox","msedge","brave","safari","chromium","opera","vivaldi")
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_host All_Traffic.dest_port All_Traffic.app All_Traffic.process_name
| `drop_dm_object_name(All_Traffic)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    match(process_name, "(?i)powershell|wscript|mshta|rundll32"), 90,
    match(process_name, "(?i)python|node"), 75,
    1=1, 65)
| where risk_score >= 65
| table firstTime lastTime src dest_host process_name app risk_score
```

---

## 6. Executive Summary

A new financially motivated campaign reported December 2-3, 2026 combines two established evasion techniques — ClickFix social engineering and EtherHiding blockchain-based payload delivery — to deliver separate malware families to Windows and macOS targets. Victims reach a compromised website displaying a fake reCAPTCHA verification overlay. The ClickFix mechanism pastejacks a command the user pastes and runs; the resulting process fetches the malware payload URL or C2 address from an attacker-controlled smart contract rather than a traditional server.

For Windows victims, the payload is the RtkAudioService Stealer, which installs as a Windows service masquerading as the legitimate Realtek HD Audio Manager service and harvests credentials from 66+ browsers, cryptocurrency wallets, Steam sessions, and developer tools including Cursor IDE. The stealer uses DNS-over-HTTPS (DoH) to resolve its C2 hostname, bypassing DNS-layer monitoring, with a Telegraph page as a fallback C2 resolver. For macOS victims, an unnamed backdoor is delivered via a separate compromised site, with its C2 URL stored in a Polygon smart contract.

The use of two separate blockchain networks (BNB Smart Chain testnet for Windows, Polygon for macOS) in a single campaign is novel. Infrastructure rotation requires only a smart contract state update rather than re-registering new domains. Five new IOCs are added to the repository: 4 domains and 1 IP. Existing detections for ClickFix (execution/clickfix_user_execution_lure.md) and EtherHiding Ethereum endpoints (command_and_control/etherhiding_ethereum_smart_contract_c2.md) provide partial coverage; the EtherHiding detection has been updated to include BNB Smart Chain endpoints, and a new DNS-over-HTTPS C2 resolution detection has been created.

---

## References

- [Point Wild — On-Chain and Out of Reach: ClickFix Campaign Delivers Windows and macOS Malware from the Blockchain (2026-12-03)](https://www.pointwild.com/threat-intelligence/on-chain-and-out-of-reach-clickfix-campaign-delivers-windows-and-macos-malware-from-the-blockchain/)
- [Threadlinqs — TL-2026-7453: RtkAudioService EtherHiding ClickFix Campaign (2026-12-02)](https://threadlinqs.com/advisories/TL-2026-7453)
- [MITRE ATT&CK — T1102.002 Web Service: Bidirectional Communication](https://attack.mitre.org/techniques/T1102/002/)
- [MITRE ATT&CK — T1543.003 Create or Modify System Process: Windows Service](https://attack.mitre.org/techniques/T1543/003/)
- [MITRE ATT&CK — T1036.004 Masquerading: Masquerade Task or Service](https://attack.mitre.org/techniques/T1036/004/)
- [MITRE ATT&CK — T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [Detection: ClickFix User Execution Lure](../../detections/execution/clickfix_user_execution_lure.md)
- [Detection: EtherHiding Ethereum Smart Contract C2 (updated)](../../detections/command_and_control/etherhiding_ethereum_smart_contract_c2.md)
- [Detection: DNS-over-HTTPS C2 Resolution (new)](../../detections/command_and_control/dns_over_https_doh_c2_resolution.md)
