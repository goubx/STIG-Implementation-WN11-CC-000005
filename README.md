# STIG-Implementation-WN11-CC-000005

# Initial Scan Results 

Initial scan results show that over 146 audits failed out of 263.

[image]

The failed audit I will be remediating is:

> WN11-CC-000005 - Camera access from the lock screen must be disabled.

 There are a number of reasons why this is a big security risk within an organization, such as an invasion of privacy from unathorized actors.

 ## I will now do research on the failed audit STIG to see what i can find

 [image]

 After doing some research, I found the STIG ID on stigaview.com.

 I will now go ahead with the manual remediation path suggested by first confirming in the registry that this is not set up:

I will start this by first:

 ```
If the device does not have a camera, this is NA.

If the following registry value does not exist or is not configured as specified, this is a finding:

Registry Hive: HKEY_LOCAL_MACHINE
Registry Path: \SOFTWARE\Policies\Microsoft\Windows\Personalization\

Value Name: NoLockScreenCamera

Value Type: REG_DWORD
Value: 1
```

Then, after that, I will go into Group Policy and enable it by:

```
Configure the policy value for Computer Configuration >> Administrative Templates >> Control Panel >> Personalization >> "Prevent enabling lock screen camera" to "Enabled".
```
## Manual Remediation 

First I will enter the registry editor and see if the value exists or not

[image]

As you can see above, the path does not exist which confirms the vulnerbality.

Now I will move into group policy and make the necessary configurations.

[image]

As you can see above, I have configured the 'prevent enabling lock screen camera' setting to enabled.

And as you can see below, the correct path is present within the registry editor.

## Manual scan results

I will now start a manual scan to confirm the manual remediation was successful.








[image]

Manual remediation was successful, with the audit now listed as a pass.

I will now undo the manual scan remediations and confirm it was done successfully with a failed scan result.

As you can see below, the manual remediation was successfully removed, and now I can begin the pragmatic remediation through pwoershell.

## Pragmatic remediation

Below is the PowerShell script i developed through claude to ensure a pass from the audit. 

```powershell

#>

# STIG WN11-CC-000005: Camera access from the lock screen must be disabled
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
```

I will now run another scan to confirm whether or not the script was succesful in generating a pass from the audit scan.
