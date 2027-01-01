
# Findings Register — Windows Endpoint Security Assessment

**Assessment date:** 31 December 2026  
**Target:** Dell Latitude E7450 / Windows 10 Pro, build ##### 
**Register status:** Open — observations require validation and/or remediation planning.

> **Important:** Priority is a triage order, not a confirmed severity rating. Findings based on inventory or configuration observations are not proof of exploitation or compromise. No remediation actions were performed during evidence collection.

## 1. Findings summary

| ID | Finding | Priority | Evidence status |
|---|---|---|---|
| F-01 | KMS-related firewall rule and scheduled tasks | High | Observed; provenance unverified |
| F-02 | Legacy Adobe Reader 9 installation | High review | Inventory observed; patch status unverified |
| F-03 | Adobe AIR legacy runtime | High review | Inventory observed; necessity/support unverified |
| F-04 | Microsoft Office 2013 installation | High review | Inventory observed; patch/support unverified |
| F-05 | C: drive not encrypted with BitLocker | High impact | Configuration directly observed |
| F-06 | Windows 10 ESU enrolment unknown | High impact | Unverified |
| F-07 | TPM not detected by Windows | Medium | Command result observed; cause unknown |
| F-08 | Secure Boot and firmware boot mode unknown | Medium | Checks inconclusive |
| F-09 | DELL account is a local administrator | Medium | Group membership directly observed |
| F-10 | DELL account PasswordRequired=False | Medium | Account property observed; actual password state not established |
| F-11 | Chrome Remote Desktop Host and firewall permissions | Medium | Installation/rule observed; intended use and scope unverified |
| F-12 | Intel Optane Pinning Explorer Extensions | Medium | Inventory observed; relevance unverified |
| F-13 | Windows 11 Installation Assistant on unsupported-generation CPU | Medium | Inventory and CPU model observed |
| F-14 | Packet Tracer Public-profile firewall permissions | Low | Rule observed; operational need unverified |
| F-15 | HP printer installer Public-profile firewall permissions | Low | Rules observed; operational need unverified |
| F-16 | Duplicate HP Unified IO entries | Low | Duplicate inventory entries observed |
| F-17 | Duplicate WebTest Safe Exam Browser entries | Low | Duplicate inventory entries observed |

## 2. Detailed findings

### F-01 — KMS-related firewall rule and scheduled tasks

**Priority:** High  
**Category:** Potential persistence / software provenance

**Evidence:**
- Inbound firewall rule named `KMS-R@1n`, Profile `Any`.
- Scheduled task `Office15ProPlus` under `\R@1n-KMS\`, state Running.
- Scheduled task `Windows64Professional` under `\R@1n-KMS\`, state Running.
- Both tasks were attributed to the local DELL account in the captured listing.

**Assessment:** The correlated names suggest a KMS-based Windows/Office activation utility may have been installed or used. Unauthorised activation tools can create unwanted persistence or introduce untrusted components. The evidence does not establish malware or compromise.

**Recommendation:** Establish the software's origin, authorisation, executable paths, digital signatures and purpose during a controlled investigation. Preserve evidence before considering removal. Do not disable the tasks or firewall rule until dependencies and legitimacy are understood.

**Status:** Open — investigate provenance.

### F-02 — Adobe Reader 9

**Priority:** High review  
**Category:** Legacy software

**Evidence:** Installed application inventory reported Adobe Reader 9, version 9.0.0.

**Assessment:** This is a legacy release. Its current support and patch status should be verified before relying on it to open untrusted documents.

**Recommendation:** Determine whether it is required. If not, plan removal; otherwise replace it with a currently supported PDF reader and verify update status.

**Status:** Open — verify necessity and support.

### F-03 — Adobe AIR

**Priority:** High review  
**Category:** Legacy runtime

**Evidence:** Two Adobe AIR entries were observed, versions 1.0.8.4990 and 1.0.4990.

**Assessment:** Legacy runtime presence warrants review, but the inventory alone does not show whether it is actively used or vulnerable.

**Recommendation:** Identify dependent applications and verify whether the runtime is required. Remove only after dependency checks.

**Status:** Open — verify necessity and provenance.

### F-04 — Microsoft Office 2013

**Priority:** High review  
**Category:** Legacy productivity software

**Evidence:** Microsoft Office Professional Plus 2013, version 15.0.4420.1017, appeared in the installed software inventory, including a duplicate entry.

**Assessment:** An older Office release requires support and patch-status verification. The inventory does not establish the exact installed security update level.

**Recommendation:** Confirm support status, update state, licensing/provenance and business need. Plan migration to a supported Office release if appropriate.

**Status:** Open — verify support and patch state.

### F-05 — C: drive not encrypted

**Priority:** High impact  
**Category:** Data-at-rest protection

**Evidence:** `manage-bde -status` reported:
- Fully Decrypted.
- 0.0% encrypted.
- Protection Off.
- No key protectors.

**Assessment:** Data stored on C: is not protected by BitLocker. Physical access to the device or storage could expose data.

**Recommendation:** Assess BitLocker/device-encryption capability and recovery-key arrangements. Before enabling encryption, verify TPM/firmware support, backup and recovery access, and organisational requirements. Do not start encryption until the recovery plan is ready.

**Status:** Open — remediation planning required.

### F-06 — Windows 10 ESU enrolment unknown

**Priority:** High impact  
**Category:** Operating system lifecycle

**Evidence:** The system is Windows 10 Pro, build 19045. Standard Windows 10 support ended on 14 October 2025. ESU enrolment was not verified. Installed updates alone do not prove ESU enrolment.

**Assessment:** Without applicable security updates, the endpoint may be exposed to vulnerabilities addressed after standard support ended.

**Recommendation:** Verify eligibility and ESU enrolment through the appropriate Windows settings/licensing channel. Confirm the latest applicable updates.

**Status:** Open — verify ESU status.

### F-07 — TPM not detected by Windows

**Priority:** Medium  
**Category:** Hardware-backed security

**Evidence:** `Get-Tpm` reported `TpmPresent=False`, `TpmReady=False`, `TpmEnabled=False`, and `TpmActivated=False`.

**Assessment:** Windows did not detect a TPM. This does not distinguish between absent hardware, disabled firmware configuration or an access/firmware issue.

**Recommendation:** Check the exact model's hardware and BIOS capabilities before deciding whether TPM-dependent controls are available.

**Status:** Open — determine cause.

### F-08 — Secure Boot and firmware boot mode unknown

**Priority:** Medium  
**Category:** Boot integrity

**Evidence:**
- `Confirm-SecureBootUEFI` returned `PlatformNotSupportedException` / unsupported platform.
- `PEFirmwareType` query returned no value.

**Assessment:** The checks were inconclusive. They do not prove Secure Boot is disabled.

**Recommendation:** Establish boot mode and Secure Boot support using an appropriate read-only method and firmware configuration review.

**Status:** Open — verify.

### F-09 — DELL account has administrator privileges

**Priority:** Medium  
**Category:** Least privilege

**Evidence:** `Get-LocalGroupMember -Group "Administrators"` listed `HOSTNAME_REDACTED\LOCAL_ADMIN_ACCOUNT`.

**Assessment:** The everyday DELL account has local administrative membership, increasing the impact of account compromise or accidental execution of privileged software.

**Recommendation:** Evaluate a standard daily-use account and separate administrative credentials. Confirm recovery access before changing group membership.

**Status:** Open — evaluate least privilege.

### F-10 — DELL account PasswordRequired=False

**Priority:** Medium  
**Category:** Account policy

**Evidence:** `Get-LocalUser` returned `PasswordRequired=False` for DELL.

**Assessment:** This property means the account is not configured to require a password. It does not prove the account currently has no password.

**Recommendation:** Verify actual sign-in configuration and local password policy. Avoid publishing account-sensitive details.

**Status:** Open — verify policy.

### F-11 — Chrome Remote Desktop Host and firewall permissions

**Priority:** Medium  
**Category:** Remote access

**Evidence:** Chrome Remote Desktop Host appeared in the installed software inventory. A corresponding firewall rule with broad profile scope was observed.

**Assessment:** Remote access software can be legitimate, but should be enabled only when required and appropriately controlled.

**Recommendation:** Confirm whether remote access is intentionally used, who can access the device, and whether firewall scope can be restricted safely.

**Status:** Open — verify intended use and exposure.

### F-12 — Intel Optane Pinning Explorer Extensions

**Priority:** Medium  
**Category:** Legacy component

**Evidence:** Intel Optane Pinning Explorer Extensions version 16.8.3.1003 appeared in the inventory.

**Assessment:** The component may be associated with older Intel storage functionality. The inventory does not establish whether it is required by this device.

**Recommendation:** Verify hardware dependency and vendor support before considering removal.

**Status:** Open — verify relevance.

### F-13 — Windows 11 Installation Assistant

**Priority:** Medium  
**Category:** Upgrade compatibility

**Evidence:** Windows 11 Installation Assistant appeared in the software inventory. The processor is an Intel Core i5-5300U.

**Assessment:** This fifth-generation processor is outside Microsoft's officially supported Windows 11 processor list. The presence of the assistant does not mean the device is eligible for a supported upgrade.

**Recommendation:** Do not force an unsupported upgrade. Plan an OS/device lifecycle path based on supported hardware and security-update eligibility.

**Status:** Open — compatibility review.

### F-14 — Cisco Packet Tracer Public-profile permissions

**Priority:** Low  
**Category:** Firewall rule review

**Evidence:** Packet Tracer inbound firewall rules with Public-profile permissions were observed.

**Assessment:** The rule may be required for application functionality, but Public-profile access should be justified.

**Recommendation:** Confirm application use and whether a narrower profile or scope is sufficient.

**Status:** Open — review rule necessity.

### F-15 — HP printer installer Public-profile permissions

**Priority:** Low  
**Category:** Firewall rule review

**Evidence:** Multiple HP Networked Printer Installer rules with Public-profile permissions were observed.

**Assessment:** Printer discovery or installation may require network access, but Public-profile permissions should be reviewed.

**Recommendation:** Confirm printer usage and restrict permissions to the required network profile and application path where practical.

**Status:** Open — review rule necessity.

### F-16 — Duplicate HP Unified IO entries

**Priority:** Low  
**Category:** Software inventory hygiene

**Evidence:** Duplicate HP Unified IO entries appeared in the inventory.

**Assessment:** Duplicate uninstall records may be benign and do not establish duplicate running software.

**Recommendation:** Verify installed components and dependencies before removing any entry.

**Status:** Open — verify.

### F-17 — Duplicate WebTest Safe Exam Browser entries

**Priority:** Low  
**Category:** Software inventory hygiene

**Evidence:** Duplicate WebTest Safe Exam Browser entries appeared in the inventory.

**Assessment:** Duplicate inventory entries may reflect multiple components or installer records.

**Recommendation:** Verify actual installation and usage before cleanup.

**Status:** Open — verify.

## 3. Broader security baseline observations

The following are context observations, not additional confirmed vulnerabilities:

- Microsoft Defender and Windows Firewall services were running.
- All firewall profiles were enabled with inbound block defaults.
- Built-in Administrator and Guest accounts were disabled.
- TPM was not detected by Windows.
- C: was fully decrypted.
- Secure Boot status and firmware boot mode were undetermined.
- Windows 10 ESU enrolment was unverified.
- BIOS version was A04, dated 13 May 2015; no BIOS update was performed.

## 4. Remediation sequencing recommendation

1. Preserve evidence and investigate the KMS-related rule/tasks before removing or disabling anything.
2. Verify Windows 10 ESU status and current security update coverage.
3. Review and plan replacement/removal of legacy software.
4. Plan data-at-rest protection, including encryption capability and recovery arrangements.
5. Review account privilege and password policy.
6. Review remote-access and Public-profile firewall permissions.
7. Clean up duplicate or obsolete software only after confirming dependencies.
8. Validate every change and document before/after results.

## 5. Assessment limitations

This register is based on manual endpoint configuration and inventory checks. It does not claim that the device is compromised, malware-free, or free of exploitable vulnerabilities. No comprehensive malware scan, forensic acquisition, authenticated vulnerability scan, or penetration test is documented here.

**Overall status:** Findings recorded; validation and remediation have not yet been performed.
