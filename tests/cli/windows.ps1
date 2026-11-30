# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# restate on Windows, end to end, as an administrator would run it:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File tests\cli\windows.ps1 restate.exe
#
# Run by CI on its Windows runners, x64 and Arm64. Everything is made in a
# directory of its own under %TEMP% and removed after. Where it runs elevated
# it also takes a shadow copy of the drive that directory is on, for capture
# --from-snapshot, and checks that the copy is deleted again.
param([Parameter(Mandatory = $true)][string]$Bin)

$ErrorActionPreference = 'Continue'
$Bin = (Resolve-Path $Bin).Path
$Work = Join-Path $env:TEMP ("restate-windows-" + [guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory $Work | Out-Null
Set-Location $Work
$script:Pass = 0
$script:Fail = 0

function Ok { $script:Pass++ }
function Fail([string]$what, [string]$detail = '') {
    $script:Fail++
    Write-Host "  FAIL $what" -ForegroundColor Red
    if ($detail) { $detail -split "`n" | Select-Object -First 8 | ForEach-Object { Write-Host "        $_" } }
}
# Run restate with its arguments; its exit code, standard output and error.
function Run {
    $out = Join-Path $Work 'out.txt'
    $err = Join-Path $Work 'err.txt'
    $p = Start-Process -FilePath $Bin -ArgumentList $args -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $out -RedirectStandardError $err
    $script:Out = Get-Content -Raw $out -ErrorAction SilentlyContinue
    $script:Err = Get-Content -Raw $err -ErrorAction SilentlyContinue
    if ($null -eq $script:Out) { $script:Out = '' }
    if ($null -eq $script:Err) { $script:Err = '' }
    return $p.ExitCode
}
function Expect([int]$want, [string]$what) {
    $got = Run @args
    if ($got -eq $want) { Ok } else { Fail "$what (exit $got, wanted $want)" $script:Err }
}
function Check([bool]$cond, [string]$what) { if ($cond) { Ok } else { Fail $what } }
function Contains([string]$hay, [string]$needle, [string]$what) {
    if ($hay -and $hay.Contains($needle)) { Ok } else { Fail "$what (no `"$needle`")" $hay }
}

$elevated = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ""
Write-Host "restate on Windows ($Bin)$(if ($elevated) { ', elevated' })"
Write-Host ""

# --- What it is ----------------------------------------------------------
Expect 0 '--version' --version
Contains $script:Out 'restate ' '--version names it'
Expect 0 'features' features --json
$f = $script:Out | ConvertFrom-Json
Check ($f.system -eq 'windows') 'features says the system is windows'
Check ($null -ne $f.windows) 'features has its windows object'
Check ($f.programs.curl -eq $true) "features finds Windows' curl"

# --- The rules ----------------------------------------------------------
Expect 0 'classify Windows paths' classify --os windows /pagefile.sys /Windows/System32/notepad.exe `
    /Windows/System32/config/SOFTWARE /Windows/System32/config/SAM /Users/u/AppData/Local/Temp/x `
    /Users/u/Documents/d
Contains $script:Out "ephemeral`t/pagefile.sys" 'the paging file is ephemeral'
Contains $script:Out "baseline`t/Windows/System32/notepad.exe" 'Windows itself is baseline'
Contains $script:Out "state`t/Windows/System32/config/SOFTWARE" 'the hives are state'
Contains $script:Out "identity`t/Windows/System32/config/SAM" 'SAM is identity'
Contains $script:Out "ephemeral`t/Users/u/AppData/Local/Temp/x" 'a user temp is ephemeral'
Contains $script:Out "state`t/Users/u/Documents/d" 'documents are state'

# --- A tree with what NTFS keeps of a file ---------------------------------
$tree = Join-Path $Work 'tree'
New-Item -ItemType Directory $tree, "$tree\sub", "$tree\ünïcødé" | Out-Null
Set-Content -NoNewline -Path "$tree\plain.txt" -Value 'plain'
Set-Content -NoNewline -Path "$tree\sub\deeper.txt" -Value 'deeper'
Set-Content -NoNewline -Path "$tree\ünïcødé\näme.txt" -Value 'unicode'
Set-Content -NoNewline -Path "$tree\marked.txt" -Value 'downloaded'
Set-Content -Path "$tree\marked.txt" -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3"
Set-Content -NoNewline -Path "$tree\hidden.txt" -Value 'hidden'
(Get-Item "$tree\hidden.txt").Attributes = 'Hidden'
Set-Content -NoNewline -Path "$tree\ro.txt" -Value 'read only'
(Get-Item "$tree\ro.txt").Attributes = 'ReadOnly'
Set-Content -NoNewline -Path "$tree\acl.txt" -Value 'acl'
icacls "$tree\acl.txt" /grant 'Guests:(R)' | Out-Null
$deep = $tree
for ($i = 0; $i -lt 12; $i++) { $deep = Join-Path $deep ('d' * 25) }
New-Item -ItemType Directory "\\?\$deep" -Force | Out-Null
Set-Content -NoNewline -LiteralPath "\\?\$deep\long.txt" -Value 'past MAX_PATH'
# A relative link, as mklink makes it (PowerShell's New-Item resolves the
# target against the current directory first).
cmd /c mklink "$tree\link.txt" plain.txt 2>&1 | Out-Null
$links = (Get-Item "$tree\link.txt" -ErrorAction SilentlyContinue).LinkType -eq 'SymbolicLink'
if (-not $links) { Write-Host '  - symlinks not made here (no privilege, no developer mode)' }

# --- An image ---------------------------------------------------------------
Expect 0 'capture an image' capture -q -r $tree -o "$Work\one.tar.gz"
Expect 0 'list it' list "$Work\one.tar.gz"
Contains $script:Out 'marked.txt' 'it lists the files'
$back = Join-Path $Work 'back'
New-Item -ItemType Directory $back | Out-Null
Expect 0 'restore it' restore -q --allow-unverified --root $back "$Work\one.tar.gz"
Check ((Get-Content -Raw "$back\plain.txt") -eq 'plain') 'a file comes back'
Check ((Get-Content -Raw "$back\ünïcødé\näme.txt") -eq 'unicode') 'a Unicode name comes back'
Check ((Get-Content -Raw -LiteralPath "\\?\$($deep.Replace($tree, $back))\long.txt") -eq 'past MAX_PATH') `
    'a path past MAX_PATH comes back'
Check ((Get-Content -Path "$back\marked.txt" -Stream Zone.Identifier) -contains 'ZoneId=3') `
    'an alternate data stream comes back'
Check (((Get-Item -Force "$back\hidden.txt").Attributes -band 'Hidden') -ne 0) 'hidden comes back'
Check (((Get-Item "$back\ro.txt").Attributes -band 'ReadOnly') -ne 0) 'read-only comes back'
Contains ((icacls "$back\acl.txt") -join "`n") 'Guests:(R)' "an ACL's own entry comes back"
if ($links) {
    Check ((Get-Item "$back\link.txt").LinkType -eq 'SymbolicLink') 'a symlink comes back as one'
    Check (@((Get-Item "$back\link.txt").Target)[0] -eq 'plain.txt') 'pointing where it did'
}

# --- A repository ---------------------------------------------------------
Expect 0 'init a repository' init "$Work\repo"
Expect 0 'capture into it' capture -q -r $tree -o "$Work\repo"
Set-Content -NoNewline -Path "$tree\plain.txt" -Value 'changed'
Expect 0 'capture into it again' capture -q -r $tree -o "$Work\repo"
Expect 0 'its snapshots' snapshots "$Work\repo"
$names = @($script:Out -split "`n" | Where-Object { $_ -match '^\d{8}T' } |
    ForEach-Object { ($_ -split '\s+')[0] })
Check ($names.Count -eq 2) 'two snapshots'
Expect 0 'check it, every byte' check --read-all "$Work\repo"
Contains $script:Err 'the repository is whole' 'it is whole'
$code = Run diff "$Work\repo::$($names[0])" "$Work\repo::$($names[1])"
Check ($code -eq 1) "diff the two: they differ (exit $code)"
Contains $script:Out 'plain.txt' 'in the file that changed'
$back2 = Join-Path $Work 'back2'
New-Item -ItemType Directory $back2 | Out-Null
Expect 0 'restore the newest' restore -q --allow-unverified --root $back2 "$Work\repo"
Check ((Get-Content -Raw "$back2\plain.txt") -eq 'changed') 'the newest content'

# --- A secret file is held to who may read it --------------------------------
Set-Content -NoNewline -Path "$Work\open.token" -Value ('rsp_' + ('A' * 43))
icacls "$Work\open.token" /grant 'Users:(R)' | Out-Null
Expect 2 'a token anyone may read' snapshots https://127.0.0.1:1/v1/x --repository-token-file "$Work\open.token"
Contains $script:Err 'no one else can read or write' 'says why'

# --- A shadow copy ----------------------------------------------------------
if ($elevated) {
    $before = @(Get-CimInstance Win32_ShadowCopy).Count
    Expect 0 'capture --from-snapshot' capture --from-snapshot -r $tree -o "$Work\snap.tar.gz"
    Contains $script:Err 'reading from the snapshot restate-' 'it reads from its shadow copy'
    Contains $script:Err 'NTFS or ReFS volume' 'of the volume'
    Check (@(Get-CimInstance Win32_ShadowCopy).Count -eq $before) 'and deletes it after'
    Expect 0 'list that one' list "$Work\snap.tar.gz"
    Contains $script:Out 'marked.txt' 'with the files in it'
} else {
    Write-Host '  - capture --from-snapshot not run: it needs an elevated prompt'
}

Write-Host ""
Set-Location $env:TEMP
Get-ChildItem -Recurse -Force $Work -ErrorAction SilentlyContinue | ForEach-Object {
    try { $_.Attributes = 'Normal' } catch { }
}
Remove-Item -Recurse -Force -LiteralPath "\\?\$Work" -ErrorAction SilentlyContinue
if ($script:Fail -eq 0) {
    Write-Host "  ok: $($script:Pass) Windows checks passed" -ForegroundColor Green
    exit 0
}
Write-Host "  $($script:Fail) of $($script:Pass + $script:Fail) Windows checks failed" -ForegroundColor Red
exit 1
