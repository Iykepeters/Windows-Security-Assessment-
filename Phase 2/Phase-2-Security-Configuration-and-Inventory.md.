# Phase 2: Security Configuration and Inventory

**Project:** Windows Endpoint Security Assessment  
**Target:** Dell Latitude #####  
**Operating System:** Windows 10 Pro, Build ##### 
**Assessment date:** 31 December 2026  
**Assessment type:** Manual endpoint security configuration and inventory review

## 1. Objectives

This phase evaluates the security configuration of the Windows endpoint and identifies potential weaknesses requiring further investigation.

The assessment covers:

- Windows security services.
- Windows Defender and firewall configuration.
- Inbound firewall permissions.
- Local user accounts and administrative privileges.
- Installed applications and legacy software.
- Scheduled tasks and potential persistence mechanisms.

No system configuration was changed during evidence collection.

## 2. Windows Security Services

### Command

```powershell
Get-Service WinDefend, mpssvc, wscsvc |
Select-Object Name, Status, StartType
```

### Observations

| Service | Status | Startup |
|---|---|---|
| WinDefend | Running | Automatic |
| mpssvc | Running | Automatic |
| wscsvc | Running | Automatic |

### Assessment

Windows Defender Antivirus, Windows Firewall and Windows Security Center services were running with automatic startup configuration.

**Result:** Positive security baseline observation.

## 3. Windows Firewall Configuration

### Command

```powershell
Get-NetFirewallProfile
```

Effective policy was subsequently inspected using:

```powershell
Get-NetFirewallProfile -PolicyStore ActiveStore
```

### Observations

| Profile | Enabled | Inbound | Outbound |
|---|---|---|---|
| Domain | True | Block | Allow |
| Private | True | Block | Allow |
| Public | True | Block | Allow |

### Assessment

All three firewall profiles were enabled. Effective policy blocks unsolicited inbound connections by default while permitting outbound connections.

**Result:** Positive security control.

### Inbound Firewall Rule Review

The inbound allowed-rule inventory contained entries associated with:

- Windows networking and system services.
- Network discovery and device connectivity.
- HP network printer installation.
- Microsoft Office and communication applications.
- Cisco Packet Tracer.
- Chrome Remote Desktop.
- Zoom and Microsoft Teams.
- Node.js and browser applications.
- A rule named `KMS-R@1n`.

The `KMS-R@1n` rule, configured for all profiles, was recorded for further investigation.

Other rules requiring contextual review include Chrome Remote Desktop, Packet Tracer on the Public profile, and HP printer installer permissions on the Public profile.

**Assessment:** The presence of an allowed rule does not establish that a service is malicious or exposed to the internet. Rules require contextual validation.

## 4. Local User Account Audit

### Commands

```powershell
Get-LocalUser |
Select-Object Name, Enabled, LastLogon, PasswordRequired
```

```powershell
Get-LocalGroupMember -Group "Administrators"
```

### Observations

| Account | Enabled | Password required |
|---|---|---|
| Administrator | No | True |
| DefaultAccount | No | False |
| DELL | Yes | False |
| Guest | No | False |
| WDAGUtilityAccount | No | True |

The Administrators group contained:

- DESKTOP-######\Administrator
- DESKTOP-######\DELL

### Assessment

The built-in Administrator and Guest accounts were disabled.

The DELL account was enabled and had administrative privileges.

The `PasswordRequired=False` property indicates that the account configuration does not require a password. It does not independently establish whether the account currently has a password.

**Recommendations:**

1. Verify the actual account sign-in and password policy.
2. Evaluate the use of a standard daily account.
3. Retain administrative privileges only where operationally necessary.

## 5. Installed Software Inventory

### Command

```powershell
Get-ItemProperty `
HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*, `
HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* |
Select-Object DisplayName, DisplayVersion, Publisher |
Where-Object {$_.DisplayName} |
Sort-Object DisplayName
```

### Applications flagged for review

| Application | Observed version | Review reason |
|---|---|---|
| Adobe Reader 9 | 9.0.0 | Legacy application |
| Adobe AIR | 1.0.8.4990 / 1.0.4990 | Legacy runtime |
| Microsoft Office 2013 | 15.0.4420.1017 | Older Office release |
| Chrome Remote Desktop Host | 159.0.8154.7 | Remote access capability |
| Intel Optane Pinning Explorer Extensions | 16.8.3.1003 | Legacy component |
| Windows 11 Installation Assistant | Installed | Compatibility and upgrade review |

Other applications identified included Wireshark, Npcap, Cisco Packet Tracer, VirtualBox, PostgreSQL, Git, Node.js, Chrome and Firefox.

Duplicate entries were also observed for HP Unified IO and WebTest Safe Exam Browser.

### Assessment

The inventory identifies applications requiring support-status and usage verification. It does not constitute a vulnerability scan, and no CVEs were confirmed by this inventory alone.

## 6. Scheduled Tasks and Persistence Review

### Command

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

### Observations

The inventory contained scheduled tasks associated with:

- Microsoft Windows maintenance.
- Microsoft Defender.
- Microsoft Office.
- Microsoft Edge.
- OneDrive.
- Google applications.
- Mozilla Firefox.
- Zoom.
- Realtek audio.
- Npcap.

Two entries require further investigation:

| Task | Task path | State |
|---|---|---|
| Office15ProPlus | \R@1n-KMS\ | Running |
| Windows64Professional | \R@1n-KMS\ | Running |

These entries correlate with the `KMS-R@1n` inbound firewall rule.

### Assessment

The combination suggests that a KMS-based activation utility may have been installed or used.

This is a security investigation priority because unauthorised activation utilities can introduce unwanted software or persistence mechanisms.

However, these observations alone do not establish malware infection or compromise.

## 7. Deferred Findings Register

| ID | Finding | Priority |
|---|---|---|
| D-01 | KMS-R@1n inbound firewall exception | High |
| P-01 | Two scheduled tasks under R@1n-KMS | High |
| SW-01 | Adobe Reader 9 | High review |
| SW-02 | Adobe AIR | High review |
| SW-03 | Microsoft Office 2013 | High review |
| D-02 | Chrome Remote Desktop firewall permissions | Medium |
| U-01 | DELL account password requirement setting | Medium |
| U-02 | DELL account has administrator privileges | Medium |
| SW-04 | Chrome Remote Desktop Host | Medium |
| SW-05 | Intel Optane legacy component | Medium |
| SW-06 | Windows 11 Installation Assistant | Medium |
| D-03 | Packet Tracer Public-profile permissions | Low |
| D-04 | HP printer installer Public-profile permissions | Low |
| SW-07 | Duplicate HP Unified IO entries | Low |
| SW-08 | Duplicate Safe Exam Browser entries | Low |

Priorities indicate review order, not confirmed exploitability.

## 8. Overall Phase 2 Assessment

### Positive observations

- Windows Defender service running.
- Windows Firewall service running.
- Windows Security Center running.
- All firewall profiles enabled.
- Effective inbound firewall default set to Block.
- Built-in Administrator and Guest accounts disabled.

### Areas requiring further investigation

- KMS-related scheduled tasks and firewall exception.
- Legacy software and support status.
- Administrative privileges on the everyday account.
- Remote access permissions.
- Duplicate and potentially unnecessary software entries.

### Scope limitations

This phase was a manual configuration and inventory review. It was not a full malware analysis, penetration test, forensic investigation or CVE-based vulnerability scan.

No remediation changes were made.

**Phase 2 status: Evidence collection completed. Consolidation and remediation planning pending.**
