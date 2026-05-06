# StigFixes.ps1
# Dispatch table of automated fixes for Windows STIG rules, keyed by Rule_Ver
# (e.g. "WN10-CC-000005"). Rule_Ver is stable across CKL refreshes; Vuln_Num
# is not, so always key by Rule_Ver.
#
# Each entry has:
#   Description : short human-readable summary of what the fix does
#   Apply       : scriptblock that applies the change (must throw on failure)
#   Verify      : scriptblock returning $true if the system is now compliant
#
# Add new fixes by appending to $script:StigFixes below. Run as Administrator.

function Set-RegistryValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [Microsoft.Win32.RegistryValueKind]$Kind = 'DWord'
    )
    if (-not (Test-Path $Path)) {
        New-Item -Path $Path -Force | Out-Null
    }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Kind -Force | Out-Null
}

function Test-RegistryValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Expected
    )
    $item = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    if ($null -eq $item) { return $false }
    return ($item.$Name -eq $Expected)
}

function Set-AuditPolicy {
    param(
        [Parameter(Mandatory)][string]$Subcategory,
        [ValidateSet('enable','disable')][string]$Success = 'disable',
        [ValidateSet('enable','disable')][string]$Failure = 'disable'
    )
    $args = @('/set', "/subcategory:$Subcategory", "/success:$Success", "/failure:$Failure")
    $out = & auditpol.exe @args 2>&1
    if ($LASTEXITCODE -ne 0) { throw "auditpol failed: $out" }
}

function Test-AuditPolicy {
    param(
        [Parameter(Mandatory)][string]$Subcategory,
        [string]$Success,
        [string]$Failure
    )
    $out = & auditpol.exe /get /subcategory:"$Subcategory" 2>&1
    if ($LASTEXITCODE -ne 0) { return $false }
    $matched = $out | Select-String -SimpleMatch $Subcategory | Select-Object -Last 1
    if (-not $matched) { return $false }
    $line = $matched.ToString()
    if ($Success) {
        if ($Success -eq 'enable' -and $line -notmatch 'Success') { return $false }
        if ($Success -eq 'disable' -and $line -match 'Success') { return $false }
    }
    if ($Failure) {
        if ($Failure -eq 'enable' -and $line -notmatch 'Failure') { return $false }
        if ($Failure -eq 'disable' -and $line -match 'Failure') { return $false }
    }
    return $true
}

# ---------------------------------------------------------------------------
# Fix dispatch table. Keyed by Rule_Ver.
# ---------------------------------------------------------------------------
$script:StigFixes = @{

    'WN10-CC-000005' = @{
        Description = 'Disable lock screen camera (NoLockScreenCamera = 1)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name 'NoLockScreenCamera' -Value 1 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name 'NoLockScreenCamera' -Expected 1 }
    }

    'WN10-CC-000010' = @{
        Description = 'Disable lock screen slideshow (NoLockScreenSlideshow = 1)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name 'NoLockScreenSlideshow' -Value 1 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Personalization' -Name 'NoLockScreenSlideshow' -Expected 1 }
    }

    'WN10-CC-000020' = @{
        Description = 'Disable convenience PIN sign-in (AllowDomainPINLogon = 0)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'AllowDomainPINLogon' -Value 0 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' -Name 'AllowDomainPINLogon' -Expected 0 }
    }

    'WN10-CC-000030' = @{
        Description = 'Disable IP source routing (DisableIPSourceRouting = 2)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'DisableIPSourceRouting' -Value 2 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -Name 'DisableIPSourceRouting' -Expected 2 }
    }

    'WN10-CC-000038' = @{
        Description = 'Disable WDigest credential caching (UseLogonCredential = 0)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -Value 0 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name 'UseLogonCredential' -Expected 0 }
    }

    'WN10-CC-000180' = @{
        Description = 'Disable Autoplay for non-volume devices (NoAutoplayfornonVolume = 1)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' -Name 'NoAutoplayfornonVolume' -Value 1 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer' -Name 'NoAutoplayfornonVolume' -Expected 1 }
    }

    'WN10-CC-000185' = @{
        Description = 'Set Autoplay default behavior to do nothing (NoAutorun = 1)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoAutorun' -Value 1 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoAutorun' -Expected 1 }
    }

    'WN10-CC-000190' = @{
        Description = 'Disable Autoplay on all drives (NoDriveTypeAutoRun = 0xFF)'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Value 255 }
        Verify = { Test-RegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name 'NoDriveTypeAutoRun' -Expected 255 }
    }

    'WN10-AU-000500' = @{
        Description = 'Application event log size >= 32768 KB'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' -Name 'MaxSize' -Value 32768 }
        Verify = {
            $item = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' -Name 'MaxSize' -ErrorAction SilentlyContinue
            $item -and $item.MaxSize -ge 32768
        }
    }

    'WN10-AU-000505' = @{
        Description = 'Security event log size >= 1024000 KB'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -Name 'MaxSize' -Value 1024000 }
        Verify = {
            $item = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -Name 'MaxSize' -ErrorAction SilentlyContinue
            $item -and $item.MaxSize -ge 1024000
        }
    }

    'WN10-AU-000510' = @{
        Description = 'System event log size >= 32768 KB'
        Apply  = { Set-RegistryValue -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' -Name 'MaxSize' -Value 32768 }
        Verify = {
            $item = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' -Name 'MaxSize' -ErrorAction SilentlyContinue
            $item -and $item.MaxSize -ge 32768
        }
    }

    'WN10-AU-000005' = @{
        Description = 'Audit Credential Validation - Failure (auditpol)'
        Apply  = { Set-AuditPolicy -Subcategory 'Credential Validation' -Failure enable }
        Verify = { Test-AuditPolicy -Subcategory 'Credential Validation' -Failure enable }
    }

    'WN10-AU-000010' = @{
        Description = 'Audit Credential Validation - Success (auditpol)'
        Apply  = { Set-AuditPolicy -Subcategory 'Credential Validation' -Success enable }
        Verify = { Test-AuditPolicy -Subcategory 'Credential Validation' -Success enable }
    }

    'WN10-AU-000030' = @{
        Description = 'Audit Other Logon/Logoff Events - Success'
        Apply  = { Set-AuditPolicy -Subcategory 'Other Logon/Logoff Events' -Success enable }
        Verify = { Test-AuditPolicy -Subcategory 'Other Logon/Logoff Events' -Success enable }
    }

    'WN10-AU-000035' = @{
        Description = 'Audit Other Logon/Logoff Events - Failure'
        Apply  = { Set-AuditPolicy -Subcategory 'Other Logon/Logoff Events' -Failure enable }
        Verify = { Test-AuditPolicy -Subcategory 'Other Logon/Logoff Events' -Failure enable }
    }

    'WN10-SO-000005' = @{
        Description = 'Account lockout duration >= 15 minutes'
        Apply  = { & net.exe accounts /lockoutduration:15 | Out-Null; if ($LASTEXITCODE) { throw 'net accounts failed' } }
        Verify = {
            $out = & net.exe accounts
            if ($LASTEXITCODE) { return $false }
            $line = $out | Select-String 'Lockout duration'
            if (-not $line) { return $false }
            $val = ($line.ToString() -split '\s+')[-1]
            $n = 0
            ([int]::TryParse($val, [ref]$n)) -and ($n -ge 15)
        }
    }

    'WN10-SO-000010' = @{
        Description = 'Account lockout threshold <= 3 invalid attempts'
        Apply  = { & net.exe accounts /lockoutthreshold:3 | Out-Null; if ($LASTEXITCODE) { throw 'net accounts failed' } }
        Verify = {
            $out = & net.exe accounts
            if ($LASTEXITCODE) { return $false }
            $line = $out | Select-String 'Lockout threshold'
            if (-not $line) { return $false }
            $val = ($line.ToString() -split '\s+')[-1]
            $n = 0
            if ([int]::TryParse($val, [ref]$n)) { ($n -ge 1 -and $n -le 3) } else { $false }
        }
    }

    'WN10-SO-000015' = @{
        Description = 'Reset account lockout counter after >= 15 minutes'
        Apply  = { & net.exe accounts /lockoutwindow:15 | Out-Null; if ($LASTEXITCODE) { throw 'net accounts failed' } }
        Verify = {
            $out = & net.exe accounts
            if ($LASTEXITCODE) { return $false }
            $line = $out | Select-String 'Lockout observation window'
            if (-not $line) { return $false }
            $val = ($line.ToString() -split '\s+')[-1]
            $n = 0
            if ([int]::TryParse($val, [ref]$n)) { ($n -ge 15) } else { $false }
        }
    }
}

function Get-StigFix {
    param([Parameter(Mandatory)][string]$RuleVer)
    return $script:StigFixes[$RuleVer]
}

function Test-StigFixAvailable {
    param([Parameter(Mandatory)][string]$RuleVer)
    return $script:StigFixes.ContainsKey($RuleVer)
}

function Invoke-StigFix {
    param([Parameter(Mandatory)][string]$RuleVer)
    $fix = $script:StigFixes[$RuleVer]
    if (-not $fix) {
        return [pscustomobject]@{ RuleVer = $RuleVer; Success = $false; Verified = $false; Message = "No automated fix registered for $RuleVer" }
    }
    try {
        & $fix.Apply
    } catch {
        return [pscustomobject]@{ RuleVer = $RuleVer; Success = $false; Verified = $false; Message = "Apply failed: $($_.Exception.Message)" }
    }
    $verified = $false
    try { $verified = [bool](& $fix.Verify) } catch { $verified = $false }
    $msg = if ($verified) { "Applied and verified: $($fix.Description)" } else { "Applied but verification failed: $($fix.Description)" }
    return [pscustomobject]@{ RuleVer = $RuleVer; Success = $true; Verified = $verified; Message = $msg }
}
