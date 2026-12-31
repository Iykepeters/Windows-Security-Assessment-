# Windows Personal Computer Security Assessment

**Project:** Personal PC Security Assessment  
**Assessment type:** Defensive Security Audit / Endpoint Security Assessment  
**Platform:** Windows 10 Pro (64-bit)  
**Assessment date:** 31 December 2026  
**Device:** Dell Latitude E7450  
**Assessment status:** Initial reconnaissance and configuration assessment conducted; further verification and remediation pending.

---

## 1. Executive Summary

This project documents a hands-on security assessment of a personal Windows computer. The objective was to evaluate the device's security posture, identify potentially exploitable weaknesses, review suspicious configurations, and establish a remediation plan.

The assessment involved:

- System reconnaissance and hardware identification.
- Windows user and administrator account enumeration.
- Running process and network connection review.
- Startup application inspection.
- Microsoft Defender verification.
- Windows Firewall configuration assessment.
- Firewall inbound exception review.
- Installed software inventory.
- Scheduled task and persistence mechanism enumeration.
- Firmware, TPM and disk encryption checks.

### Preliminary assessment

The computer has several positive security configurations:

- Microsoft Defender is enabled.
- Real-time protection is enabled.
- Windows Firewall is running.
- All three firewall profiles are enabled.
- Effective inbound firewall policy is set to Block.
- The built-in Administrator and Guest accounts are disabled.

However, several weaknesses and observations require further attention:

1. The system drive is not encrypted.
2. Windows does not currently detect a TPM.
3. The everyday user account has administrator privileges.
4. The everyday account reports that a password is not required.
5. Several legacy software applications are installed.
6. KMS-related firewall and scheduled task entries were identified.
7. BIOS and Secure Boot configuration require further verification.
8. Windows 10 Extended Security Updates (ESU) enrollment remains unverified.

**Important:** No confirmed malware infection or successful system compromise was established during the assessment. Findings are based on the evidence collected, not assumptions.

---

## 2. System Information and Environment

| Attribute | Observed value |
|---|---|
| Manufacturer | Dell |
| Model | Latitude E7450 |
| Operating system | Windows 10 Pro |
| Windows version | 22H2 |
| OS build | 19045 |
| Architecture | 64-bit |
| Processor | Intel Core i5-5300U @ 2.30 GHz |
| Logical processors | 4 |
| RAM | Approximately 7.89 GB |
| BIOS version | A04 |
| BIOS date | 13 May 2015 |
| System drive | Approximately 464.64 GB |

### Operating system consideration

Windows 10 reached the end of standard support on 14 October 2025.

Extended Security Updates may provide eligible devices with additional security updates, but enrollment was not confirmed during this assessment.

This creates an important operating-system lifecycle consideration.

---

## 3. Phase 1 — Initial Reconnaissance

### 3.1 System and hardware identification

The initial reconnaissance established the device model, operating system, processor, memory, BIOS version and other system characteristics.

**Key observations:**

- Dell Latitude E7450.
- Windows 10 Pro, build 19045.
- Fifth-generation Intel processor.
- BIOS version A04, dated 2015.
- Approximately 8 GB RAM.

**Security consideration:**

The BIOS is considerably older than the hardware's later firmware releases. Firmware support and available updates should be reviewed through Dell's official support resources.

### 3.2 User account reconnaissance

The local accounts were enumerated to identify active and disabled accounts.

The built-in Administrator account and Guest account were disabled.

The DELL account was enabled and had administrator privileges.

### 3.3 Process enumeration

Running processes were reviewed to identify applications and services executing on the computer.

Processes observed included:

- `MsMpEng.exe`
- `explorer.exe`
- `dwm.exe`
- `svchost.exe`
- `csrss.exe`
- `msedgewebview2.exe`
- `OneDrive.Sync.Service`
- `WhatsApp.Root.exe`

**Observation:**

The presence of these processes does not independently establish malicious activity. Process legitimacy should be evaluated using executable paths, digital signatures, parent processes and behaviour.

### 3.4 Network connection reconnaissance

Established TCP connections were reviewed.

The computer showed a local address communicating with multiple remote addresses.

This can be normal behaviour associated with browsers, cloud services, application updates and other outbound connections.

No confirmed malicious connection was established from the available evidence.

### 3.5 Startup application inspection

Startup entries were reviewed.

Items identified included:

- OneDrive.
- Microsoft Edge Update.
- MicrosoftEdgeAutoLaunch.
- Windows Security Health.
- Dell touchpad software (`Apoint.exe`).
- Realtek and Waves audio components.
- An HP installer shortcut.

The HP shortcut was associated with:

`C:\Program Files (x86)\HP\csiInstaller\...\Setup.exe`

Its argument was:

`/ForcedUninstall`

The executable's Authenticode signature was subsequently verified as valid and associated with Hewlett-Packard Company.

**Assessment:** No evidence from this check established that the HP executable was malicious.

---

## 4. Phase 2 — Windows Security Configuration

### 4.1 Microsoft Defender and Firewall services

**Command executed:**

```powershell
Get-Service WinDefend, mpssvc, wscsvc |
Select-Object Name, Status, StartType
```

**Results:**

| Service | Status | Startup type |
|---|---|---|
| WinDefend | Running | Automatic |
| mpssvc | Running | Automatic |
| wscsvc | Running | Automatic |

**Interpretation:**

- `WinDefend`: Microsoft Defender Antivirus service.
- `mpssvc`: Windows Defender Firewall service.
- `wscsvc`: Windows Security Center service.

All three services were running with automatic startup configuration.

**Assessment:** Positive security configuration.

### 4.2 Microsoft Defender protection status

The earlier assessment reported:

| Protection setting | Result |
|---|---|
| AntivirusEnabled | True |
| RealTimeProtectionEnabled | True |
| BehaviorMonitorEnabled | True |
| IoavProtectionEnabled | True |
| AntispywareEnabled | True |

The antivirus signatures were last reported updated on 30 December 2026.

**Assessment:** Defender protection was active at the time of inspection. Signature currency should be checked again during remediation.

### 4.3 Firewall profile configuration

**Command executed:**

```powershell
Get-NetFirewallProfile |
Select-Object Name, Enabled,
DefaultInboundAction, DefaultOutboundAction
```

**Results:**

The three firewall profiles were enabled.

The initial output showed `NotConfigured` for the default actions.

To establish the effective configuration, the following command was executed:

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore |
Select-Object Name, Enabled,
DefaultInboundAction, DefaultOutboundAction
```

**Effective results:**

| Profile | Enabled | Inbound action | Outbound action |
|---|---|---|---|
| Domain | True | Block | Allow |
| Private | True | Block | Allow |
| Public | True | Block | Allow |

**Interpretation:**

The effective policy blocks unsolicited inbound connections by default while allowing outbound connections unless another rule blocks them.

**Assessment:** Positive firewall baseline.

### 4.4 Firewall inbound exception enumeration

**Command executed:**

```powershell
Get-NetFirewallRule -PolicyStore ActiveStore `
-Enabled True -Direction Inbound -Action Allow |
Select-Object DisplayName, Profile, Direction, Action |
Format-Table -AutoSize
```

The command identified multiple application-specific and Windows system firewall exceptions.

Notable entries included:

- KMS-R@1n.
- Chrome Remote Desktop Host.
- Packet Tracer Executable.
- HP Networked Printer Installer.
- Microsoft Teams.
- Zoom Video Meeting.
- Node.js JavaScript Runtime.
- Microsoft Edge mDNS.
- Windows network discovery services.

**Interpretation:**

An enabled inbound firewall exception does not automatically indicate an exposed service or vulnerability.

The associated executable, port, protocol, scope and actual listening state must be considered.

These entries were recorded for subsequent review rather than immediately disabled.

---

## 5. User Accounts and Privilege Assessment

### 5.1 Local user enumeration

**Command executed:**

```powershell
Get-LocalUser |
Select-Object Name, Enabled, LastLogon, PasswordRequired
```

**Results:**

| Account | Enabled | Password required |
|---|---|---|
| Administrator | False | True |
| DefaultAccount | False | False |
| DELL | True | False |
| Guest | False | False |
| WDAGUtilityAccount | False | True |

**Observations:**

- Only the DELL account was enabled.
- The built-in Administrator account was disabled.
- The Guest account was disabled.
- The DELL account reported `PasswordRequired = False`.

`PasswordRequired = False` does not prove that the account has no password. It indicates that Windows does not enforce a password requirement through that account setting.

**Finding U-01:** The DELL account's password configuration requires verification.

### 5.2 Local administrator group enumeration

**Command executed:**

```powershell
Get-LocalGroupMember -Group "Administrators"
```

**Results:**

```text
DESKTOP-B4N88GG\Administrator
DESKTOP-B4N88GG\DELL
```

**Interpretation:**

Both accounts are members of the local Administrators group.

Although the built-in Administrator account is disabled, the active DELL account retains administrative privileges.

**Finding U-02:** The everyday user account has administrator privileges.

**Security implication:**

If malicious software executes under an administrator account, the potential impact can be greater than when it executes under a standard user account.

---

## 6. Firmware, TPM and Disk Encryption Assessment

### 6.1 Secure Boot verification

**Command executed:**

```powershell
Confirm-SecureBootUEFI
```

**Result:**

```text
Cmdlet not supported on this platform:
0xC0000002
```

**Interpretation:**

Windows could not retrieve Secure Boot status through this command.

This does not establish that Secure Boot is disabled.

### 6.2 Firmware boot mode

**Command executed:**

```powershell
Get-ItemProperty `
"HKLM:\SYSTEM\CurrentControlSet\Control" |
Select-Object PEFirmwareType
```

**Result:**

The command returned a blank value.

**Assessment:** Boot mode remains unverified.

### 6.3 TPM verification

**Command executed:**

```powershell
Get-Tpm | Format-List *
```

**Results:**

| Property | Result |
|---|---|
| TpmPresent | False |
| TpmReady | False |
| TpmEnabled | False |
| TpmActivated | False |
| TpmOwned | False |
| ManufacturerId | 0 |

**Interpretation:**

Windows did not detect a TPM.

Further firmware and hardware verification is required before concluding that the device lacks TPM hardware.

### 6.4 BitLocker and drive encryption

**Command executed:**

```powershell
manage-bde -status
```

**Results:**

| Property | Result |
|---|---|
| Volume | C: |
| Size | 464.64 GB |
| BitLocker version | None |
| Conversion status | Fully Decrypted |
| Encryption percentage | 0.0% |
| Encryption method | None |
| Protection status | Protection Off |
| Key protectors | None Found |

**Finding F-01:** The system drive is not encrypted.

**Security implication:**

Physical access to the storage device could allow an attacker to access data without relying on the normal Windows sign-in process.

This is a significant data confidentiality weakness.

---

## 7. Software Inventory and Preliminary Vulnerability Review

### 7.1 Installed application enumeration

**Command executed:**

```powershell
Get-ItemProperty `
HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, `
HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
Select-Object DisplayName, DisplayVersion, Publisher |
Where-Object {$_.DisplayName} |
Sort-Object DisplayName
```

The inventory identified applications across several categories.

**Development and technical tools:**

- Git 2.49.0
- Node.js 26.5.0
- PostgreSQL 17
- Oracle VirtualBox 7.2.4
- Npcap 1.86
- Wireshark 4.6.4

**Networking and security learning:**

- Cisco Packet Tracer 8.2.2
- Npcap
- Wireshark
- VirtualBox

**Browsers:**

- Google Chrome 160.0.8195.44
- Microsoft Edge 159.0.4402.55
- Mozilla Firefox 145.0

**Productivity:**

- Microsoft Office Professional Plus 2013
- Microsoft Teams Meeting Add-in
- Microsoft Outlook components
- Microsoft Word, Excel and PowerPoint components

**Other software:**

- Adobe Reader 9
- Adobe AIR
- Chrome Remote Desktop Host
- HP Unified IO
- Dell Touchpad
- VLC Media Player
- WebTest Safe Exam Browser

### 7.2 Software review observations

| ID | Application | Observation |
|---|---|---|
| SW-01 | Adobe Reader 9 | Legacy release; security review required |
| SW-02 | Adobe AIR | Legacy runtime; two entries |
| SW-03 | Microsoft Office 2013 | Older productivity suite; support status requires review |
| SW-04 | Chrome Remote Desktop Host | Remote-access capability |
| SW-05 | Intel Optane Pinning Explorer Extensions | Hardware relevance and necessity require review |
| SW-06 | Windows 11 Installation Assistant | Present on hardware that does not meet the normal supported processor requirements |
| SW-07 | HP Unified IO | Duplicate entries |
| SW-08 | WebTest Safe Exam Browser | Two registered entries |

**Important:** These are preliminary software risk observations. Version inventory alone does not prove that a specific application is vulnerable. Further version, support lifecycle and vulnerability database verification is necessary.

---

## 8. Persistence Mechanism Assessment

### 8.1 Scheduled task enumeration

**Command executed:**

```powershell
Get-ScheduledTask |
ForEach-Object {
    [PSCustomObject]@{
        TaskName  = $_.TaskName
        TaskPath  = $_.TaskPath
        State     = $_.State
        Author    = $_.Author
        Execute   = ($_.Actions.Execute -join '; ')
        Arguments = ($_.Actions.Arguments -join '; ')
    }
} |
Format-Table -AutoSize
```

The inventory identified Windows system tasks and scheduled tasks associated with installed applications.

Examples included:

- Microsoft Edge Update tasks.
- OneDrive reporting and update tasks.
- Google Updater.
- Npcap watchdog.
- Zoom updater.
- Firefox background updates.
- Microsoft Office maintenance tasks.
- Windows Defender scheduled scans.
- Windows Update orchestration tasks.
- Realtek audio tasks.

### 8.2 KMS-related scheduled tasks

Two notable tasks were identified:

| Task name | Task path | State |
|---|---|---|
| Office15ProPlus | `\R@1n-KMS\` | Running |
| Windows64Professional | `\R@1n-KMS\` | Running |

These tasks are associated with the DELL user account.

The earlier firewall enumeration also identified:

`KMS-R@1n`

**Finding P-01:** KMS-related persistence entries are present.

**Assessment:**

The combination of the firewall exception and scheduled tasks strongly suggests the presence or previous use of an unofficial KMS activation utility.

Unofficial activation tools can introduce security risks, including persistent execution and bundled unwanted software.

However, these observations alone do not establish that the utility is malicious or that the computer has been compromised.

The scheduled task executable paths, arguments, signatures and associated files must be examined during the dedicated investigation stage.

---

## 9. Digital Signature Verification

The HP installer executable was checked using PowerShell Authenticode verification.

**Command executed:**

```powershell
Get-AuthenticodeSignature `
"C:\Program Files (x86)\HP\csiInstaller\8c0c6b8e-5f52-48bc-afe5-e43403a7d16e\Setup.exe" |
Format-List Status, StatusMessage, SignerCertificate
```

**Result:**

```text
Status        : Valid
StatusMessage : Signature verified.
```

The signer was Hewlett-Packard Company.

The certificate displayed a validity period ending in 2016.

**Assessment:**

Windows successfully verified the executable's signature. This supports its association with HP, but a valid signature alone does not guarantee that software is safe or that it is appropriate to retain.

---

## 10. Findings Register

The following register consolidates observations from the assessment.

| ID | Finding | Preliminary priority | Status |
|---|---|---|---|
| F-01 | System drive fully decrypted | High | Confirmed |
| U-01 | DELL account does not require a password according to account policy | Medium | Requires verification |
| U-02 | Everyday account belongs to Administrators | Medium | Confirmed |
| P-01 | KMS-related scheduled tasks | High | Requires investigation |
| D-01 | KMS-R@1n inbound firewall exception | High | Observed |
| SW-01 | Adobe Reader 9 installed | High | Requires vulnerability review |
| SW-02 | Adobe AIR installed | High | Requires lifecycle review |
| SW-03 | Office 2013 installed | High | Requires lifecycle review |
| F-02 | TPM not detected by Windows | Medium | Confirmed detection result |
| F-03 | Secure Boot status unknown | Medium | Unverified |
| F-04 | BIOS A04 from 2015 | Medium | Update review required |
| D-02 | Chrome Remote Desktop Host | Medium | Requires verification |
| D-03 | Packet Tracer Public firewall permissions | Low | Deferred |
| D-04 | HP printer installer Public firewall permissions | Low | Deferred |
| SW-04 | Duplicate HP Unified IO entries | Low | Review required |
| SW-05 | Duplicate Safe Exam Browser entries | Low | Review required |

Priorities are preliminary assessment judgments, not validated CVSS scores.

---

## 11. Outstanding Verification

The following work remains necessary before a final security conclusion:

1. Verify Windows 10 ESU enrollment and update status.
2. Establish firmware boot mode.
3. Establish Secure Boot status.
4. Determine whether the device has TPM hardware and whether it is available in firmware.
5. Review the KMS scheduled task executable paths and signatures.
6. Verify the Chrome Remote Desktop configuration.
7. Verify the installed software against current vulnerability and support information.
8. Complete the listening-port and UDP endpoint review.
9. Review the relevant firewall exceptions.
10. Review remaining persistence mechanisms and scheduled task actions.

---

## 12. Recommended Remediation Priorities

Remediation should begin after the remaining evidence is collected.

| Priority | Recommended action |
|---|---|
| 1 | Investigate KMS-related scheduled tasks and associated files |
| 2 | Address legacy and unsupported applications |
| 3 | Establish a secure disk encryption strategy |
| 4 | Review account password policy and administrator privileges |
| 5 | Verify Windows security updates and ESU eligibility |
| 6 | Verify TPM, UEFI and Secure Boot availability |
| 7 | Review unnecessary remote-access and inbound firewall permissions |
| 8 | Review BIOS update availability through Dell |

No remediation changes were performed as part of the documented assessment.

---

## 13. Conclusion

The assessment established that the computer has an active antivirus service and a correctly enabled Windows Firewall with effective inbound blocking.

However, the device also presents meaningful security weaknesses, particularly the absence of disk encryption, the use of an administrator account for everyday activity, and the presence of legacy software.

The KMS-related firewall and scheduled task entries deserve further investigation because they indicate a persistent activation utility.

At this stage, there is insufficient evidence to conclude that the system is infected or compromised.

The next phase should focus on validating the outstanding findings and then implementing a prioritised hardening plan.

**Assessment principle:** Identify, collect evidence, verify, classify, remediate and retest.

---

## 14. Technical Skills Demonstrated

- Windows endpoint reconnaissance.
- PowerShell system administration.
- Windows user and privilege enumeration.
- Microsoft Defender configuration assessment.
- Windows Firewall policy analysis.
- Firewall rule enumeration.
- TCP connection reconnaissance.
- Startup application inspection.
- Installed software inventory.
- Scheduled task enumeration.
- Authenticode signature verification.
- TPM and BitLocker assessment.
- Preliminary security risk classification.
- Technical documentation and evidence management.

**Project status:** Assessment in progress. Remediation and post-remediation validation pending.
