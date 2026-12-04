# DNS-over-HTTPS (DoH) C2 Domain Resolution from Non-Browser Processes

## Description

Detects malware resolving its command-and-control hostname using DNS-over-HTTPS (DoH) rather than the system resolver. Because DoH sends DNS queries as encrypted HTTPS requests to a DoH provider (Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9, etc.), it completely bypasses enterprise DNS monitoring, RPZ sinkholes, and DNS firewall products. The resolved hostname never appears in Windows DNS event logs, DNS resolver logs, or network-layer DNS traffic — the only observable artifact is an HTTPS connection from the malware process to a DoH provider endpoint. First observed as an evasion technique in financially motivated malware around 2023; adopted in December 2026 by the RtkAudioService stealer (ClickFix/EtherHiding campaign) which resolves `ultranetqwm[.]cc` via DoH and falls back to a Telegraph page for the C2 IP if DoH is blocked. Expected false positives: browsers universally use DoH and are excluded from this rule; a small number of privacy-focused VPN clients and DNS resolvers on managed endpoints (Cloudflare WARP, NextDNS desktop app) may generate benign hits from their own process names — scope with known-good process allow-list as needed.

## MITRE ATT&CK Mapping

| Field | Value |
|-------|-------|
| Tactic | Command and Control |
| Tactic ID | TA0011 |
| Technique | Application Layer Protocol: DNS |
| Technique ID | T1071.004 |

Secondary techniques: T1573.001 (Encrypted Channel: Symmetric Cryptography — DoH encrypts DNS over TLS/HTTPS), T1008 (Fallback Channels — DoH as primary with traditional or dead-drop fallback)

## Lockheed Martin Kill Chain

| Phase |
|-------|
| Command & Control |

## Splunk Detection Query

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_port=443
    AND All_Traffic.dest_host IN (
      "cloudflare-dns.com",
      "1dot1dot1dot1.cloudflare-dns.com",
      "dns.cloudflare.com",
      "dns.google",
      "dns64.dns.google",
      "doh.opendns.com",
      "doh.familyshield.opendns.com",
      "doh.cleanbrowsing.org",
      "security-filter-dns.cleanbrowsing.org",
      "adult-filter-dns.cleanbrowsing.org",
      "dns.quad9.net",
      "dns10.quad9.net",
      "dns11.quad9.net",
      "dns.adguard-dns.com",
      "family.adguard-dns.com",
      "unfiltered.adguard-dns.com",
      "doh.mullvad.net",
      "doh.sb",
      "doh.dns.sb",
      "anycast.dns.nextdns.io",
      "dns.nextdns.io",
      "doh.dnswarden.com",
      "basic.rethinkdns.com",
      "doh.tiar.app",
      "odvr.nic.cz",
      "doh.ffmuc.net",
      "doh.libredns.gr"
    )
    AND NOT All_Traffic.app IN (
      "chrome","firefox","msedge","brave","safari",
      "chromium","opera","vivaldi","iexplore",
      "cloudflare-warp","warp-svc","nextdns",
      "dnscrypt-proxy","stubby","unbound"
    )
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_host All_Traffic.dest_port
     All_Traffic.app All_Traffic.process_name
| `drop_dm_object_name(All_Traffic)`
| eval risk_score=case(
    match(process_name, "(?i)RtkAudioService|RtkAudio"), 97,
    match(process_name, "(?i)powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32"), 90,
    match(process_name, "(?i)certutil|bitsadmin|curl\.exe|wget\.exe"), 85,
    match(process_name, "(?i)python[23]?\.exe|node\.exe|npm"), 70,
    1=1, 65)
| where risk_score >= 65
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| table firstTime lastTime src dest_host process_name app risk_score
```

**Supplemental: Correlate DoH connection with subsequent network connection to resolved C2 (chain detection)**

```spl
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Network_Traffic.All_Traffic
  where All_Traffic.dest_host IN ("cloudflare-dns.com","dns.google","dns.quad9.net",
      "doh.opendns.com","dns.adguard-dns.com","doh.mullvad.net","doh.sb",
      "anycast.dns.nextdns.io","1dot1dot1dot1.cloudflare-dns.com","doh.cleanbrowsing.org")
    AND NOT All_Traffic.app IN ("chrome","firefox","msedge","brave","safari","chromium","opera","vivaldi")
  by All_Traffic.src All_Traffic.process_name _time
| `drop_dm_object_name(All_Traffic)`
| rename _time as doh_time
| join src [
    | tstats `security_content_summariesonly` count min(_time) as c2_time
      from datamodel=Network_Traffic.All_Traffic
      where All_Traffic.dest_port IN (80,443,8080,8443)
        AND NOT All_Traffic.dest_host IN ("cloudflare-dns.com","dns.google","dns.quad9.net",
            "doh.opendns.com","dns.adguard-dns.com","doh.mullvad.net","doh.sb",
            "anycast.dns.nextdns.io","1dot1dot1dot1.cloudflare-dns.com","doh.cleanbrowsing.org")
      by All_Traffic.src All_Traffic.dest All_Traffic.dest_host
    | `drop_dm_object_name(All_Traffic)`
  ]
| eval doh_then_c2_gap=c2_time-doh_time
| where doh_then_c2_gap >= 0 AND doh_then_c2_gap <= 60
| eval risk_score=90
| `security_content_ctime(doh_time)`
| table src process_name doh_time dest_host c2_time doh_then_c2_gap risk_score
```

## Risk Score Logic

| Condition | Score | Rationale |
|-----------|-------|-----------|
| `RtkAudioService` process connecting to DoH provider | 97 | Campaign-specific IOC match; Realtek audio service has no reason to perform DNS lookups via HTTPS |
| PowerShell / wscript / mshta / LOLBin connecting to DoH | 90 | Script interpreters have no legitimate use of DoH; near-certain evasion attempt |
| certutil / curl / bitsadmin / wget connecting to DoH | 85 | LOLBin-based C2 resolution; downloading via LOLBin after DoH resolution is a strong malware indicator |
| Python / node connecting to DoH | 70 | Could be legitimate in developer environments; scope with process ancestry and asset group |
| Unknown non-browser process connecting to DoH | 65 | Anomalous; investigate process lineage and destination resolved |
| DoH connection followed by outbound HTTPS within 60s from same process | 90 | Chain detection: DoH resolution followed immediately by connection to resolved host strongly indicates C2 staging |

## Associated Threat Actors

| Actor | Relationship to Detection |
|-------|--------------------------|
| Unattributed ClickFix/EtherHiding campaign (Dec 2026) | RtkAudioService stealer uses DoH to resolve `ultranetqwm[.]cc` C2; falls back to Telegraph dead-drop IP if DoH blocked; PointWild Dec 2026 |
| Lazarus Group / DPRK-nexus | DPRK implants increasingly adopt DoH for C2 hostname resolution to bypass enterprise DNS monitoring in hardened environments; observed in several 2026 campaigns |
| Various financially motivated actors | DoH adoption is growing across commodity malware as enterprise DNS inspection products improve; expect broader use across stealers, RATs, and loaders through 2027 |

## References

- [PointWild — ClickFix/EtherHiding RtkAudioService Stealer (2026-12-03)](https://www.pointwild.com/threat-intelligence/on-chain-and-out-of-reach-clickfix-campaign-delivers-windows-and-macos-malware-from-the-blockchain/)
- [MITRE ATT&CK — T1071.004 Application Layer Protocol: DNS](https://attack.mitre.org/techniques/T1071/004/)
- [MITRE ATT&CK — T1008 Fallback Channels](https://attack.mitre.org/techniques/T1008/)
- [IETF RFC 8484 — DNS Queries over HTTPS (DoH)](https://www.rfc-editor.org/rfc/rfc8484)
- [Threat Intel Report — ClickFix/EtherHiding RtkAudioService Dec 2026](../../threat-intel/2026-12-02_pointwild-clickfix-etherhiding-rtkaudioservice-stealer-macos-backdoor.md)
