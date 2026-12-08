---
scraped_at: "2026-12-08T00:00:00Z"
source_url: "https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/"
report_type: threat-intel
severity: high
title: "HashiCorp GitHub Bot Account Compromise: Credential-Stealing Workflows Across 12 Repositories — Possible Release-Signing Key Theft"
---

## 1. IOCs

No specific network or file IOCs (domains, IPs, hashes) were extractable from available sources at collection time. Two HashiCorp GitHub bot accounts were compromised. Any HashiCorp software release published before full credential rotation should be considered potentially untrusted. Aikido Security discovered the compromise.

## 2. TTPs (MITRE ATT&CK)

| Tactic | Technique ID | Technique Name | Usage |
|--------|-------------|----------------|-------|
| Initial Access | TA0001 | T1078.004 | Valid Accounts: Cloud Accounts — GitHub bot account credentials compromised |
| Execution | TA0002 | T1072 | Software Deployment Tools — malicious GitHub Actions workflows deployed to run credential-stealing code |
| Credential Access | TA0006 | T1552.001 | Unsecured Credentials: Credentials in Files — workflow exfiltrates GitHub secrets and signing keys |
| Collection | TA0009 | T1213 | Data from Information Repositories — workflows read repository secrets |
| Impact | TA0040 | T1195.002 | Supply Chain Compromise: Software Supply Chain — release-signing keys potentially stolen, risking integrity of future releases |

## 3. Malware & Tools

- **Malicious GitHub Actions workflows**: Attacker injected credential-stealing steps into GitHub Actions CI/CD workflows across 12 HashiCorp repositories after gaining control of two bot accounts. Workflows ran during CI execution to harvest GitHub repository secrets.
- **Potential signing key exposure**: Security researchers at Aikido Security indicated the breach may have exposed release-signing credentials, meaning consumers of HashiCorp software (Terraform, Vault, Consul, Packer, Nomad, etc.) should treat existing releases with caution until HashiCorp confirms full credential rotation and re-signs releases.

## 4. Threat Actor / Campaign Attribution

No specific threat actor named in available sources. The targeting of a major open-source infrastructure software vendor's signing infrastructure is consistent with supply chain attack patterns seen in prior 2026 campaigns (TeamPCP, Miasma, etc.).

**Affected repositories**: 12 HashiCorp GitHub repositories (specific names not stated in available sources; all HashiCorp-maintained repos should be treated as potentially affected until confirmation).

## 5. Splunk Detection Searches

```spl
`comment("Detect HashiCorp software running on endpoints that may have been installed from compromised releases — look for Terraform/Vault binary execution with unexpected network connections")`
| tstats `security_content_summariesonly` count min(_time) as firstTime max(_time) as lastTime
  from datamodel=Endpoint.Processes
  where Processes.process_name IN ("terraform","vault","consul","packer","nomad","waypoint")
  by Processes.dest Processes.user Processes.parent_process_name Processes.process_name Processes.process
| `drop_dm_object_name(Processes)`
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=40
| table firstTime lastTime dest user parent_process_name process_name process risk_score
```

```spl
`comment("Detect GitHub Actions workflow runs that access org-wide or repo secrets — potential credential exfiltration indicator if unexpected env usage")`
index=github_audit OR index=github sourcetype=github:audit
  action IN ("workflows.run","secrets.access","org.secretstore_access","repo.create_actions_secret")
| stats count min(_time) as firstTime max(_time) as lastTime by actor repo action
| where count >= 2
| `security_content_ctime(firstTime)`
| `security_content_ctime(lastTime)`
| eval risk_score=70
| table firstTime lastTime actor repo action count risk_score
```

## 6. Executive Summary

BleepingComputer (December 7, 2026) reported that two HashiCorp GitHub bot accounts were compromised by an attacker who injected credential-stealing GitHub Actions workflows into **12 HashiCorp repositories**. Security researchers at **Aikido Security** discovered the breach and warned that the stolen credentials may include **release-signing keys**, which would allow an attacker to publish cryptographically signed malicious releases of HashiCorp software — including Terraform, Vault, Consul, and other widely-used infrastructure tools.

**Recommended actions:**
1. If your environment runs HashiCorp software (Terraform, Vault, Consul, Packer, Nomad), **pin to known-good versions** (prior to the compromise window) until HashiCorp issues an official incident report and confirms credential rotation
2. Verify release signatures against HashiCorp's published signing key fingerprints
3. Monitor any HashiCorp binary executions in your environment for unexpected network connections
4. Subscribe to HashiCorp's security advisories for incident follow-up

## References

- BleepingComputer: https://www.bleepingcomputer.com/news/security/hashicorp-github-breach-exposes-keys-used-to-publish-software/
- SC World brief: https://scworld.com/brief/hashicorp-bot-accounts-compromised-in-credential-theft-incident
- MITRE ATT&CK T1195.002: https://attack.mitre.org/techniques/T1195/002/
