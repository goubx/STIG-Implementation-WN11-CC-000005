# Windows 11 STIG 06: V-253350 (WN11-CC-000005)

**Status:** Published
**STIG:** DISA Microsoft Windows 11 Security Technical Implementation Guide v2r7
**Finding:** V-253350 (WN11-CC-000005)

Part of the [DISA STIG Implementation with PowerShell](https://github.com/goubx/DISA-STIG-Implementation-w-PowerShell-series-) series.

---

## Overview

This entry hardens a stock Azure Windows 11 VM against one finding from the DISA Microsoft Windows 11 STIG v2r7 using PowerShell. The workflow:

1. Scan an unhardened Azure VM with Tenable's DISA STIG compliance audit.
2. Pick a failed finding from the Audit tab.
3. Remediate it manually to confirm the fix path.
4. Translate that fix into an idempotent PowerShell function.
5. Rescan to confirm the finding moves to passed.

Registry-based finding under `HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization`. The manual fix is a single GPO toggle; the PowerShell equivalent is a short `Set-ItemProperty` script.

---

## Target Platform

| Field            | Value                          |
|------------------|--------------------------------|
| OS               | Windows 11 Pro                 |
| Azure VM         | Standard                       |
| Private IP       | 10.1.0.102                     |
| Domain joined    | No                             |

---

## Tools Used

| Tool                          | Purpose                                       |
|-------------------------------|-----------------------------------------------|
| Tenable Nessus                | Scanning with the DISA STIG audit             |
| Windows PowerShell ISE        | Remediation engine                            |
| Local Group Policy Editor     | Manual remediation pass                       |
| Registry Editor               | State verification before and after the fix   |
| STIG-A-View                   | Finding reference (Check + Fix text)          |
| Azure                         | Lab VM hosting                                |

---

## Lab Setup

The lab uses a stock Azure Windows 11 VM with Windows Defender Firewall disabled so the Tenable scanner can reach the host across the lab network:

![Firewall disabled on the target VM](screenshots/01-firewall-disabled.png)

> Note: this is a lab-only step. In production you would scope firewall rules to permit the scan engine rather than disabling the firewall outright.

---

## Scan Configuration

The Tenable scan that produced this finding uses the Advanced Network Scan template, configured once and reused across all findings in this series:

1. **Scans, Create Scan, Advanced Network Scan**
2. Name: `GOUB-STIG-IMPLEMENTATION`
3. Target: the VM's private IP (`10.1.0.102`)
4. Scanner: internal scan engine
5. Credentials: local administrator on the VM

### Compliance audit

Under the Compliance tab, the DISA Microsoft Windows 11 STIG v2r7 audit is added:

![Tenable Compliance tab with the Windows 11 STIG audit added](screenshots/02-tenable-compliance.png)

### Plugin scoping

To keep the scan fast and focused on STIG findings only, every plugin family is disabled except one:

1. Plugins, filter for `policy`, enable **Policy Compliance**.
2. Inside Policy Compliance, enable only **Windows Compliance Checks** (Plugin ID 21156).

![Policy Compliance family enabled](screenshots/03-tenable-plugins-policy.png)

![Only Windows Compliance Checks enabled inside the family](screenshots/04-tenable-plugin-selected.png)

---

## Initial Scan

The scan against the Azure VM returned 146 failed audits out of 263 total checks. STIG findings on a default Windows 11 image are dense, which makes this a good source of remediation work.

The finding this repo documents:

> **WN11-CC-000005** : Camera access from the lock screen must be disabled.

Without this control, the camera can be invoked from the lock screen before the user has authenticated. That's a privacy exposure (anyone with physical access can point the machine's camera at something) and a small but real reduction of the authentication boundary for that hardware.

---

## Finding Details

Pulled from the STIG-A-View entry and cross-checked against the Tenable audit detail:

| Field            | Value                          |
|------------------|--------------------------------|
| STIG ID          | WN11-CC-000005                 |
| Vulnerability ID | V-253350                       |
| Severity         | Medium (CAT II)                |
| CCI              | CCI-000381                     |
| Rule ID          | SV-253350r958478_rule          |

![STIG-A-View entry for V-253350 with Check Text and Fix Text](screenshots/06-stigaview-finding.png)

![Tenable audit detail page for WN11-CC-000005 with reference information](screenshots/06a-audit-detail.png)

**Why it matters:** With no policy set, the lock screen exposes the camera as an available function before the user authenticates. Physical access to a locked device becomes a way to use the camera (invasion of privacy, incidental capture of what's in front of the device) without ever proving identity. The STIG's remedy is to remove that pre-authentication surface entirely.

**Fix per DISA:**
> Configure the policy value for Computer Configuration > Administrative Templates > Control Panel > Personalization > "Prevent enabling lock screen camera" to "Enabled".

Translated to the registry:

| Field         | Value                                                              |
|---------------|--------------------------------------------------------------------|
| Hive          | HKEY_LOCAL_MACHINE                                                 |
| Path          | `\SOFTWARE\Policies\Microsoft\Windows\Personalization`             |
| Value Name    | NoLockScreenCamera                                                 |
| Value Type    | REG_DWORD                                                          |
| Value Data    | 0x00000001 (1)                                                     |

---

## Step 1: Manual Remediation

Before touching anything, I opened Registry Editor (`regedit.exe`) and navigated to `HKLM\SOFTWARE\Policies\Microsoft\Windows\` to confirm the current state. The `Personalization` subkey did not exist at all:

![Registry Editor showing the Policies\Microsoft\Windows tree with no Personalization subkey](screenshots/07-initial-state.png)

Missing key = the check fails, which matches what Tenable reported.

Opened Local Group Policy Editor (`gpedit.msc`) and navigated to:

> Computer Configuration > Administrative Templates > Control Panel > Personalization

Then set **"Prevent enabling lock screen camera"** to **Enabled**:

![Group Policy Editor showing the policy set to Enabled](screenshots/08-manual-fix.png)

Back in Registry Editor, the `Personalization` key now exists and holds a `NoLockScreenCamera` DWORD set to `0x00000001`, confirming the GPO push landed at the registry level:

![Registry Editor showing NoLockScreenCamera set to 1 after the GPO change](screenshots/08a-registry-post-gpo.png)

After rerunning the Tenable scan, the finding passes:

![Tenable scan showing WN11-CC-000005 passed after manual remediation](screenshots/09-scan-passed-manual.png)

The manual fix works. Now to translate it into a script.

---

## Step 2: Capture the Registry Export

The correct registry state, after the GPO change, is:

```reg
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\Personalization]
"NoLockScreenCamera"=dword:00000001
```

That tells the script exactly what to produce: the `Windows\Personalization` key under `Policies\Microsoft`, a DWORD named `NoLockScreenCamera`, and the value `0x00000001`.

---

## Step 3: Revert and Re-verify

I reverted the Group Policy setting back to "Not Configured" and reran the scan. The finding is failed again, as expected:

![Tenable scan showing WN11-CC-000005 failed after reverting](screenshots/10-scan-failed-after-revert.png)

Now there's a clean baseline to validate the script against.

---

## Step 4: PowerShell Remediation

```powershell
function Set-StigRule-V253350 {
    <#
    .SYNOPSIS
        V-253350: Camera access from the lock screen must be disabled.

    .DESCRIPTION
        Severity:        CAT II (Medium)
        STIG ID:         WN11-CC-000005
        CCI:             CCI-000381
        Tenable Plugin:  Windows Compliance Checks (21156)
        Reference:       DISA Microsoft Windows 11 STIG v2r7

        Prevents the camera from being invoked from the lock screen. Sets
        NoLockScreenCamera to 1 under the Personalization policy key, which
        is the registry change Group Policy makes when enabling "Prevent
        enabling lock screen camera".

    .EXAMPLE
        Set-StigRule-V253350
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param()

    $RegPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization'
    $Name    = 'NoLockScreenCamera'
    $Desired = 1   # 1 = Enabled (block camera on lock screen)

    # Create the registry path if it does not exist
    if (-not (Test-Path $RegPath)) {
        New-Item -Path $RegPath -Force | Out-Null
        Write-Host "Created registry path: $RegPath"
    }

    # Apply the NoLockScreenCamera value
    Set-ItemProperty -Path $RegPath -Name $Name -Value $Desired -Type DWord -Force
    Write-Host "Set $Name to $Desired in $RegPath"

    # Verify
    $Current = (Get-ItemProperty -Path $RegPath -Name $Name).$Name
    if ($Current -eq $Desired) {
        Write-Host "Compliant: $Name = $Current"
    } else {
        Write-Warning "Non-compliant: $Name = $Current, expected $Desired"
    }
}
```

What it does, in order:

1. **Check path.** `Test-Path` confirms whether the `Personalization` policy key exists.
2. **Create if missing.** `New-Item -Force` creates the key and any missing parents.
3. **Set the value.** `Set-ItemProperty` writes `NoLockScreenCamera` as a DWord with the desired data (1).
4. **Verify.** Reads the value back and emits a Compliant or Non-compliant line.

Running it from an elevated PowerShell ISE session against the reverted baseline:

![PowerShell ISE running the remediation script with successful output](screenshots/11-powershell-script.png)

Output:

```
Created registry path: HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization
Set NoLockScreenCamera to 1 in HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization
Compliant: NoLockScreenCamera = 1
```

The `Created registry path` line appears on this run because reverting the GPO also removed the `Personalization` key from the registry, so the script had to create it from scratch before writing the value. The `Test-Path` / `New-Item` guard is what makes that possible without a hand-crafted first step.

---

## Step 5: Final Validation

After rerunning the same Tenable scan, the finding passes:

![Final Tenable scan showing WN11-CC-000005 passed after PowerShell remediation](screenshots/12-scan-passed-final.png)

---

## Result

| Stage                        | WN11-CC-000005 |
|------------------------------|----------------|
| Initial scan                 | Failed         |
| After manual remediation     | Passed         |
| After reverting              | Failed         |
| After PowerShell remediation | Passed         |

The finding was cleared both by hand and programmatically, with the scan-pass state proven against a clean baseline both times.

---

## Notes

### Operational impact
The setting blocks the camera app from being launched off the lock screen. Users can still use the camera normally after signing in; nothing about the camera hardware, drivers, or Windows Hello face sign-in is touched. No services restart, no reboot required.

### N/A on devices without a camera
DISA's Check and Fix text both note that if the device has no camera, the finding is N/A. In this lab the Azure VM has no physical camera, but the STIG audit still evaluates the registry value on the target regardless, so the fix applies and the check passes cleanly.

### Registry key had to be created
On the baseline VM the `Personalization` policy key did not exist under `Policies\Microsoft\Windows`, so both the GPO push and the script had to create it before writing the value. This is the case where the `Test-Path` guard in the script actually fires; on a partially hardened image where the key already exists, only the value write would run.

---

## References

- [DISA STIG Library](https://public.cyber.mil/stigs/)
- [STIG-A-View entry for V-253350](https://www.stigaview.com/products/windows-11/v2r7/V-253350/)
- [Tenable Plugin Database](https://www.tenable.com/plugins/search)
