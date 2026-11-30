---
title: "UAT-12643: Overlord RAT with Solana Blockchain C2 Dead Drop Targeting Crypto, VoIP, and Finance"
source: Cisco Talos
date: 2026-11-18
tags:
  - overlord-rat
  - solana-blockchain
  - c2-dead-drop
  - clipboard-hijacker
  - infostealer
  - north-korea-linked
mitre_tactics:
  - TA0002
  - TA0003
  - TA0005
  - TA0009
  - TA0011
iocs:
  domains: []
  ips:
    - 41[.]216[.]188[.]11
  hashes: []
---

# UAT-12643: Overlord RAT with Solana Blockchain C2 Dead Drop Targeting Crypto, VoIP, and Finance

## Summary

Cisco Talos published research (November 18, 2026) on UAT-12643, an unattributed threat actor
with low-confidence links to North Korean operations and overlaps with the Lazarus Group
cluster tracked as UNK_DeadDrop. The actor deploys a multi-tool malware framework that uses
the **Solana blockchain as a C2 dead drop**: the RAT queries Solana RPC endpoints to retrieve
the live WebSocket C2 server address stored in Solana wallet transaction memo fields — a
technique that makes the C2 infrastructure sinkhole-resistant via standard DNS intervention.

The campaign targets cryptocurrency holders, gaming platform users (Steam, Discord gaming),
VoIP users, and finance/accounting professionals primarily in Europe.

## Toolset

| Tool | Description |
|------|-------------|
| **Overlord RAT** | Open-source Go-based RAT; survives Windows resets; crashes systems on forced termination |
| **"Good Game" infostealer** | Python-based stealer targeting browser credentials, crypto wallets, gaming accounts |
| **Clipboard hijacker** | `%APPDATA%\MsgEdgeUpdate.exe`; replaces cryptocurrency wallet addresses on clipboard |

## Attack Chain

1. Victim delivers initial access via phishing, trojanized gaming client, or fake VoIP installer.
2. Overlord RAT is installed; it creates persistence under `Recovery\OEM\` with `ResetConfig.xml`.
3. The clipboard hijacker `MsgEdgeUpdate.exe` is dropped to `%APPDATA%` with registry autorun
   key `Zoipers`.
4. Overlord RAT issues Solana RPC calls (`getSignatures`, `getTransaction`) against a
   known Solana wallet address to retrieve the current WebSocket C2 IP:port stored in
   transaction memo fields.
5. RAT establishes WebSocket C2 to `41[.]216[.]188[.]11:5173`.
6. The "Good Game" Python stealer beacons to `41[.]216[.]188[.]11` on ports 5656/5959.
7. HTTP staging/payload download occurs on `41[.]216[.]188[.]11:8000`.

## Solana Blockchain C2 Technique

The Overlord RAT uses a novel C2 resolution technique:

1. The RAT has a hardcoded Solana wallet public key (operator-controlled).
2. Using the `getSignatures` Solana RPC method, it retrieves recent transaction signatures
   associated with that wallet.
3. Using `getTransaction` on each signature, it reads the transaction's memo field.
4. The memo field contains the current WebSocket C2 server address in plaintext or lightly
   obfuscated form.
5. The RAT connects to the retrieved address via WebSocket.

This technique shares similarities with other blockchain dead-drop C2 methods observed in
Glassworm (Solana memos), MALFEX (Solana memos via npm packages), and EtherHiding (Ethereum
smart contracts), and is distinct from the Polygon-based SmartLoader technique.

## Technical Details

| Attribute | Value |
|-----------|-------|
| C2 IP | `41[.]216[.]188[.]11` |
| WebSocket C2 port | 5173/TCP |
| HTTP staging port | 8000/TCP |
| Python stealer ports | 5656/TCP, 5959/TCP |
| Clipboard hijacker path | `%APPDATA%\MsgEdgeUpdate.exe` |
| Registry autorun key name | `Zoipers` |
| Persistence path | `Recovery\OEM\` |
| Persistence config | `ResetConfig.xml` |
| Blockchain C2 methods | `getSignatures`, `getTransaction` (Solana RPC) |
| RAT base | Open-source Overlord RAT (Go) |

## MITRE ATT&CK Mapping

| Tactic | Technique | Description |
|--------|-----------|-------------|
| Execution (TA0002) | T1059.006 — Python | "Good Game" Python stealer execution |
| Persistence (TA0003) | T1547.001 — Registry Run Keys | `Zoipers` autorun key for clipboard hijacker |
| Persistence (TA0003) | T1176 / T1543 | Recovery\OEM\ path persistence |
| Defense Evasion (TA0005) | T1036.005 — Match Legitimate Name | `MsgEdgeUpdate.exe` masquerades as Microsoft Edge update |
| Collection (TA0009) | T1115 — Clipboard Data | Clipboard hijacker replaces cryptocurrency addresses |
| Collection (TA0009) | T1555.003 — Credentials from Web Browsers | "Good Game" stealer targets browser credential stores |
| Command and Control (TA0011) | T1102.002 — Web Service: Bidirectional Communication | Solana blockchain RPC as C2 dead drop for server address |
| Command and Control (TA0011) | T1071.001 — Application Layer Protocol: Web Protocols | WebSocket C2 on port 5173 |
| Command and Control (TA0011) | T1008 — Fallback Channels | Blockchain lookup provides sinkhole-resistant C2 fallback |

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Exploitation |
| Installation |
| Command & Control |
| Actions on Objectives |

## IOCs

### IP Addresses

| Indicator | Ports | Context |
|-----------|-------|---------|
| `41[.]216[.]188[.]11` | 5173/TCP (WebSocket C2), 8000/TCP (HTTP staging), 5656/5959/TCP (Python stealer) | UAT-12643 Overlord RAT C2 and staging server |

### Host Artifacts

| Artifact | Value |
|----------|-------|
| Clipboard hijacker | `%APPDATA%\MsgEdgeUpdate.exe` |
| Registry autorun key | `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` → `Zoipers` |
| Persistence directory | `%SystemDrive%\Recovery\OEM\` |
| Persistence config | `ResetConfig.xml` |
| Blockchain C2 RPC methods | `getSignatures`, `getTransaction` to Solana mainnet endpoints |

## Threat Actor Assessment

Cisco Talos attributes UAT-12643 with **low confidence** to North Korean cyber operations,
based on targeting overlaps with Lazarus Group (cryptocurrency and gaming sector focus) and
infrastructure overlaps with the UNK_DeadDrop cluster. The use of open-source tooling
(Overlord RAT is publicly available on GitHub) and European-focused targeting are consistent
with DPRK financially motivated operations, but do not constitute firm attribution.

The Solana blockchain dead-drop technique has now been independently observed in at least
three distinct campaigns (Glassworm, MALFEX/Murizada, UAT-12643), suggesting it is becoming
a standard evasion technique in financially motivated cybercrime.

## Detection Guidance

- Monitor for non-browser processes connecting to Solana RPC endpoints
  (`api.mainnet-beta.solana.com`, `mainnet.helius-rpc.com`, `rpc.ankr.com/solana`).
- Alert on DNS queries and network connections to `41[.]216[.]188[.]11`.
- Hunt for `MsgEdgeUpdate.exe` in `%APPDATA%` paths — this is not a legitimate Microsoft file.
- Alert on registry `Run` key creation with the value name `Zoipers`.
- Monitor for file writes to `Recovery\OEM\` paths outside of Windows recovery operations.
- Detect WebSocket connections on TCP port 5173 from non-browser or non-developer processes.

## References

- [Cisco Talos — UAT-12643: Overlord RAT and Solana Blockchain C2 (2026-11-18)](https://blog.talosintelligence.com/uat-12643-overlord-rat-solana-blockchain-c2/)
- [MITRE ATT&CK T1102.002 — Web Service: Bidirectional Communication](https://attack.mitre.org/techniques/T1102/002/)
- [MITRE ATT&CK T1008 — Fallback Channels](https://attack.mitre.org/techniques/T1008/)
- [Overlord RAT (GitHub — open-source Go RAT)](https://github.com/Leviathancode/OverlordRat)
- [Glassworm Solana C2 comparison — CrowdStrike (2026-05-26)](https://www.crowdstrike.com/en-us/blog/inside-crowdstrike-takedown-of-a-developer-targeting-botnet/)
- [MALFEX Solana memo C2 — Checkmarx (2026-10)](https://checkmarx.com/zero-post/malfex-npm-malware-campaign-three-payloads-and-an-adversary-that-signs-their-work/)
