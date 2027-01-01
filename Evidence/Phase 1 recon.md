Phase 1: Reconnaissance and asset discovery
Objective: Build an accurate inventory of your computer, its operating environment, users, running processes, services and network configuration.

By the end of this phase, we should be able to answer:
- What exactly are we protecting?
- What software and services are running?
- Who has access?
- What is the machine's network identity?
- Are there any immediately suspicious indicators?



Step 1 — Prepare your assessment workspace
First, create a folder where we'll store our assessment evidence.
1. Press Win + E.
2. Open Documents.
3. Create a folder called PC_Security_Assessment.
4. Inside it, create these subfolders:

PC_Security_Assessment/
│
├── 01_Reconnaissance/
├── 02_System_Audit/
├── 03_Network_Assessment/
├── 04_Vulnerability_Assessment/
├── 05_Endpoint_Investigation/
├── 06_Penetration_Testing/
├── 07_Remediation/
└── 08_Final_Report/

Step 2 — Collect system information
Open Windows PowerShell as Administrator:
1. Click Start.
2. Search for PowerShell.
3. Right-click Windows PowerShell.
4. Select Run as administrator.
We will use PowerShell because it gives us direct access to Windows system information.

Run this command:

# 1. Computer identity
Write-Host "`n=== COMPUTER IDENTITY ==="
hostname
whoami

# 2. Operating system
Write-Host "`n=== OPERATING SYSTEM ==="
Get-CimInstance Win32_OperatingSystem |
Select-Object Caption, Version, BuildNumber, OSArchitecture, LastBootUpTime |
Format-List

# 3. Hardware information
Write-Host "`n=== HARDWARE ==="
Get-CimInstance Win32_ComputerSystem |
Select-Object Manufacturer, Model,
@{Name="RAM_GB";Expression={[math]::Round($_.TotalPhysicalMemory/1GB,2)}} |
Format-List

# 4. Processor
Write-Host "`n=== PROCESSOR ==="
Get-CimInstance Win32_Processor |
Select-Object Name, NumberOfCores, NumberOfLogicalProcessors |
Format-List

# 5. BIOS information
Write-Host "`n=== BIOS ==="
Get-CimInstance Win32_BIOS |
Select-Object Manufacturer, SMBIOSBIOSVersion, ReleaseDate |
Format-List


What we're investigating
Information                   	Why it matters
Hostname	                      Identifies the target
Windows version	                Helps identify patch and support status
Build number	                  Helps establish OS security baseline
RAM and processor	              Establishes hardware profile
BIOS version	                  Helps investigate firmware security
Last boot time	                Provides system uptime context
Current user	                  Identifies the account running the assessment

Step 3 — Inspect user accounts

Next, execute:

Write-Host "`n=== LOCAL USER ACCOUNTS ==="
Get-LocalUser |
Select-Object Name, Enabled, LastLogon, PasswordRequired |
Format-Table -AutoSize

Write-Host "`n=== ADMINISTRATORS ==="
Get-LocalGroupMember -Group "Administrators"

What am we looking for?

- Accounts you don't recognize.
- Disabled accounts that might need investigation.
- Unexpected administrator accounts.
- Accounts that don't require passwords.
Don't disable or delete anything yet. We are gathering evidence.


Step 4 — Inspect running processes and services
Run:

# Running processes
Get-Process |
Sort-Object CPU -Descending |
Select-Object -First 20 Name, Id, CPU

# Running services
Get-Service |
Where-Object Status -eq "Running" |
Sort-Object DisplayName |
Select-Object DisplayName, Name, Status
