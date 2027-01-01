# Windows Endpoint Security Assessment

A practical, evidence-based Windows endpoint security assessment documenting the inspection of a Windows 10 computer, its security configuration, installed software, accounts, services, firewall policies, and system security posture.

This project demonstrates a structured approach to endpoint security assessment, security configuration review, evidence collection, risk identification, and technical documentation using native Windows tools and PowerShell.

## Project Overview

The objective of this project is to assess the security posture of a Windows endpoint, identify potential security weaknesses and configuration risks, and develop evidence-based recommendations for improving its security.

The assessment follows a phased approach:

1. Establish an initial system baseline.
2. Review security configuration and system inventory.
3. Document findings and assess potential risks.
4. Investigate identified areas of concern.
5. Develop and validate remediation recommendations.
6. Produce a final security assessment.

The work is conducted using a combination of Windows PowerShell, built-in Windows security utilities, system configuration interfaces, and manual analysis.

## Assessment Environment

| Component | Details |
|---|---|
| Device | Dell Latitude E7450 |
| Operating System | Windows 10 Pro |
| OS Build | 19045 |
| Processor | Intel Core i5-5300U |
| Memory | Approximately 8 GB RAM |
| Assessment Tools | Windows PowerShell and native Windows utilities |
| Assessment Type | Manual Windows endpoint security assessment |

*Host-specific identifiers and sensitive information are intentionally excluded from public documentation.*

## Assessment Progress

### Phase 1 — Initial Security Assessment

**Report:** [`Reports/initial-security-assessment.md`](Reports/initial-security-assessment.md)

The initial assessment established a baseline of the endpoint's system configuration and security posture.

Areas examined included:

- System hardware and operating system information.
- Running processes and services.
- Windows Defender security status.
- Network connections and activity.
- Startup applications and persistence locations.
- Local user accounts and account privileges.
- Windows security configuration.

### Phase 2 — Security Configuration and Inventory

**Report:** [`Phase 2/Phase-2-Security-Configuration-and-Inventory.md`](Phase%202/Phase-2-Security-Configuration-and-Inventory.md)

This phase focused on a deeper review of the endpoint's security configuration and installed components.

Areas examined included:

- Windows Defender and Windows Firewall services.
- Effective firewall profile configuration.
- Inbound firewall rules and application permissions.
- Local accounts and administrator group membership.
- Installed applications and software versions.
- Scheduled tasks and potential persistence mechanisms.
- TPM availability.
- BitLocker drive encryption status.
- Secure Boot and firmware-related checks.
- Operating system and hardware compatibility considerations.

### Findings Register

**Document:** [`Findings-Register.md`](Findings-Register.md)

A separate register consolidates 17 identified observations requiring validation, investigation, or remediation planning.

The findings cover:

- Legacy applications and software support concerns.
- Potentially unauthorised or unverified activation-related components.
- Unencrypted system storage.
- Windows 10 support and Extended Security Updates status.
- TPM and Secure Boot verification.
- Local administrator privileges and account policy.
- Remote access software and firewall permissions.
- Software inventory inconsistencies.

The findings are prioritised for investigation. Their presence does not, by itself, establish that the endpoint has been compromised.

## Tools and Commands Used

The assessment relies primarily on native Windows tools, including:

| Tool / Command | Purpose |
|---|---|
| PowerShell | System inspection and security configuration review |
| `Get-Service` | Review security-related Windows services |
| `Get-NetFirewallProfile` | Inspect firewall profile configuration |
| `Get-NetFirewallRule` | Examine firewall rules |
| `Get-LocalUser` | Review local user accounts |
| `Get-LocalGroupMember` | Inspect local group membership |
| `Get-ScheduledTask` | Review scheduled tasks |
| `Get-ItemProperty` | Inspect installed application inventory |
| `Get-Tpm` | Check TPM availability and status |
| `manage-bde -status` | Inspect BitLocker encryption status |
| `Confirm-SecureBootUEFI` | Check Secure Boot status where supported |
| `Get-HotFix` | Review installed Windows updates |

Commands were selected to collect evidence and inspect the endpoint without making unnecessary system changes.

## Key Observations

The assessment has identified several areas requiring further attention:

- The system drive is not protected by BitLocker.
- Windows did not detect a TPM during the assessment.
- Secure Boot status and firmware boot mode remain undetermined.
- Windows 10 ESU enrolment requires verification.
- Several legacy applications require support and patch-status review.
- KMS-related firewall and scheduled-task entries require provenance investigation.
- The primary local account has administrator privileges.
- Certain remote-access and application firewall permissions require review.

These observations are documented in the individual reports and findings register.

## Assessment Methodology

The project follows an evidence-first approach:

1. **Discovery:** Identify the target system and establish its baseline.
2. **Inspection:** Collect configuration, inventory, account, service, and network evidence.
3. **Analysis:** Examine observations for security implications and potential risks.
4. **Documentation:** Record commands, outputs, findings, and limitations.
5. **Validation:** Investigate uncertain observations before classifying them as confirmed security issues.
6. **Remediation planning:** Develop recommendations based on validated evidence.
7. **Verification:** Reassess the endpoint after approved changes.

No remediation is assumed to have occurred simply because a recommendation has been documented.

## Current Project Status

| Area | Status |
|---|---|
| Initial security assessment | Completed |
| Security configuration and inventory review | Completed |
| Findings register | Documented |
| Investigation of flagged components | Pending |
| Vulnerability assessment | Pending |
| Remediation and hardening | Pending |
| Post-remediation verification | Pending |
| Final security posture report | Pending |

## Scope and Limitations

This is a practical endpoint security assessment, not a claim of complete security certification.

The documented work does not constitute:

- A comprehensive digital forensic investigation.
- A full malware reverse-engineering exercise.
- A comprehensive authenticated vulnerability scan.
- A penetration test.
- A guarantee that the endpoint is free from compromise.

Findings are limited to the evidence collected and retained during the assessment. Where a result is inconclusive, it is explicitly treated as unverified rather than presented as fact.

## Project Objectives and Learning Outcomes

This project is intended to demonstrate practical capabilities in:

- Windows endpoint security administration.
- PowerShell-based system inspection.
- Security configuration auditing.
- Firewall policy analysis.
- User and privilege management.
- Software inventory and lifecycle review.
- Persistence mechanism investigation.
- Security risk identification and prioritisation.
- Technical reporting and evidence-based recommendations.

It also serves as a practical learning record for developing skills in defensive security, security operations, and endpoint protection.

## Repository Structure

```text
Windows-Security-Assessment-/
│
├── Reports/
│   └── initial-security-assessment.md
│
├── Phase 2/
│   └── Phase-2-Security-Configuration-and-Inventory.md
│
├── Findings-Register.md
│
└── README.md
```

Additional reports, evidence summaries, and remediation documentation will be added as the assessment progresses.

## Disclaimer

This project is conducted for educational and defensive cybersecurity purposes on an authorised Windows endpoint.

All findings are documented for security improvement, learning, and portfolio demonstration. Sensitive host information, account identifiers, and other potentially identifying details are excluded from public documentation.

---

**Project:** Windows Endpoint Security Assessment  
**Repository:** [Iykepeters/Windows-Security-Assessment-](https://github.com/Iykepeters/Windows-Security-Assessment-)
