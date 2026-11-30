# UAT-12643 Overlord RAT — Solana Blockchain C2 Dead Drop and MsgEdgeUpdate Clipboard Hijacker

## Description

Detects the UAT-12643 threat actor's use of Solana blockchain RPC calls as a C2 dead drop
to retrieve the live WebSocket server address, and associated host-based indicators of the
Overlord RAT and clipboard hijacker payload. The actor (North Korea-linked, low confidence)
targets cryptocurrency holders, gaming platform users, VoIP users, and finance/accounting
professionals in Europe.

**Technique overview:** The Overlord RAT (open-source Go-based) calls `getSignatures` and
`getTransaction` against Solana mainnet RPC endpoints to read the current WebSocket C2 IP
from operator-controlled wallet transaction memo fields — an approach that makes the C2
address immune to DNS sinkholing. The technique is architecturally identical to methods
observed in Glassworm (developer-targeting botnet) and MALFEX (npm supply chain), confirming
it is an emerging standard evasion approach.

**What this detection covers:**
1. Non-browser, non-developer-tool processes connecting to Solana mainnet RPC endpoints
   (distinct from the Glassworm detection which focuses on `node`, `npm`, `pip`, `python`).
2. Network connections to the confirmed C2 IP `41.216.188.11` on ports 5173, 8000, 5656, 5959.
3. Registry autorun key creation using the name `Zoipers` (clipboard hijacker persistence).
4. Presence of `MsgEdgeUpdate.exe` in `%APPDATA%` paths — not a legitimate Microsoft file.

**False positives:** Blockchain analytics, DeFi, or crypto application development may
legitimately query Solana RPC endpoints. The registry key name `Zoipers` has no known
legitimate application. The C2 IP rules have no expected false positives.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Command and Control |
| Tactic ID | TA0011 |
| Technique | Web Service: Bidirectional Communication |
| Technique ID | T1102.002 |

Secondary techniques: T1008 (Fallback Channels), T1071.001 (Application Layer Protocol:
Web Protocols — WebSocket C2), T1547.001 (Registry Run Keys — Zoipers clipboard hijacker),
T1115 (Clipboard Data — cryptocurrency address replacement), T1036.005 (MsgEdgeUpdate.exe
masquerade)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Command & Control |
| Actions on Objectives |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Network_Traffic.All_Traffic
where (
    (All_Traffic.dest IN ("41.216.188.11") AND
     All_Traffic.dest_port IN ("5173","8000","5656","5959"))
    OR (All_Traffic.dest IN
        ("api.mainnet-beta.solana.com","mainnet.helius-rpc.com","rpc.ankr.com") AND
     All_Traffic.app NOT IN ("chrome","firefox","msedge","brave","safari","node","python","npm"))
)
by All_Traffic.src All_Traffic.dest All_Traffic.dest_port All_Traffic.app
   All_Traffic.transport
| `drop_dm_object_name(All_Traffic)`
| rename src as src_ip, dest as dest_ip
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=case(
    dest_ip="41.216.188.11" AND dest_port="5173", 95,
    dest_ip="41.216.188.11", 90,
    match(dest_ip, "(?:api\.mainnet-beta\.solana\.com|mainnet\.helius-rpc\.com|rpc\.ankr\.com)"),
        75,
    1=1, 50)
| where risk_score >= 75
| table firstTime lastTime src_ip dest_ip dest_port app transport risk_score
```

**Supplemental registry hunt for Zoipers autorun (clipboard hijacker persistence):**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Registry
where Registry.registry_path="*\\CurrentVersion\\Run*"
  AND Registry.registry_value_name="Zoipers"
by Registry.dest Registry.user Registry.registry_path
   Registry.registry_value_name Registry.registry_value_data
| `drop_dm_object_name(Registry)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=95
| table firstTime lastTime dest user registry_path registry_value_name registry_value_data risk_score
```

**Supplemental filesystem hunt for MsgEdgeUpdate.exe:**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
from datamodel=Endpoint.Filesystem
where Filesystem.file_name="MsgEdgeUpdate.exe"
  AND Filesystem.file_path="*\\AppData\\Roaming*"
by Filesystem.dest Filesystem.user Filesystem.file_path Filesystem.file_name
| `drop_dm_object_name(Filesystem)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=90
| table firstTime lastTime dest user file_path file_name risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `41.216.188.11` on port 5173 (WebSocket C2) | 95 | Exact confirmed C2 IP:port; no legitimate use |
| `41.216.188.11` on any port | 90 | Confirmed C2 IP; staging/stealer channels |
| `Zoipers` registry Run key | 95 | No legitimate application uses this key name; confirmed clipboard hijacker persistence |
| `MsgEdgeUpdate.exe` in `%APPDATA%` | 90 | Not a legitimate Microsoft file; exact clipboard hijacker artifact |
| Non-developer/non-browser querying Solana RPC | 75 | Blockchain dead-drop C2 lookup; FP possible in crypto/DeFi dev environments |

## Associated Threat Actors

| Actor | References |
|-------|-----------|
| UAT-12643 (North Korea-linked, low confidence; overlaps UNK_DeadDrop / Lazarus) | [Cisco Talos — UAT-12643 Overlord RAT Solana C2 (2026-11-18)](https://blog.talosintelligence.com/uat-12643-overlord-rat-solana-blockchain-c2/) |
| Glassworm (Solana memo dead-drop, developer-targeting botnet) | [CrowdStrike — Disrupting Glassworm (2026-05-26)](https://www.crowdstrike.com/en-us/blog/inside-crowdstrike-takedown-of-a-developer-targeting-botnet/) |
| Murizada / MALFEX (Solana memo dead-drop via npm, October 2026) | [Checkmarx MALFEX Report](https://checkmarx.com/zero-post/malfex-npm-malware-campaign-three-payloads-and-an-adversary-that-signs-their-work/) |

## References

- [Cisco Talos — UAT-12643: Overlord RAT and Solana Blockchain C2 (2026-11-18)](https://blog.talosintelligence.com/uat-12643-overlord-rat-solana-blockchain-c2/)
- [MITRE ATT&CK T1102.002 — Web Service: Bidirectional Communication](https://attack.mitre.org/techniques/T1102/002/)
- [MITRE ATT&CK T1008 — Fallback Channels](https://attack.mitre.org/techniques/T1008/)
- [MITRE ATT&CK T1115 — Clipboard Data](https://attack.mitre.org/techniques/T1115/)
- [Overlord RAT (open-source Go RAT)](https://github.com/Leviathancode/OverlordRat)
- [Glassworm Solana C2 comparison](https://www.crowdstrike.com/en-us/blog/inside-crowdstrike-takedown-of-a-developer-targeting-botnet/)
