# Copyright (c) 2026 Bryan C. Everly
# SPDX-License-Identifier: BSD-2-Clause
#
# Install restate's Windows package as a user would, check it, run the
# end-to-end tests against what it installed, and remove it, as the release
# does on a clean runner of the package's own processor:
#
#   powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify-windows-msi.ps1 `
#       restate-VERSION-windows-ARCH.msi VERSION ARCH
#
# ARCH is x86_64 or aarch64. Run it elevated. It refuses a machine with
# restate in C:\Program Files\restate already.
param(
    [Parameter(Mandatory = $true)][string]$Msi,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Arch
)
$ErrorActionPreference = 'Stop'

function Ok([string]$what) { Write-Host "  ok $what" -ForegroundColor Green }
function Die([string]$what) { Write-Host "  FAIL $what" -ForegroundColor Red; exit 1 }

$Msi = (Resolve-Path $Msi).Path
$Dir = Join-Path $env:ProgramFiles 'restate'
$Exe = Join-Path $Dir 'restate.exe'
$Jobs = Join-Path $env:ProgramData 'restate\jobs.d'
if (Test-Path $Exe) { Die "$Exe is there already" }

$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/i', "`"$Msi`"", '/qn', '/norestart',
    '/l*v', "`"$env:TEMP\restate-install.log`"")
if ($p.ExitCode -ne 0) {
    Get-Content "$env:TEMP\restate-install.log" -Tail 40
    Die "msiexec /i exited $($p.ExitCode)"
}
Ok "installed $(Split-Path -Leaf $Msi)"

if (-not (Test-Path $Exe)) { Die "no $Exe" }
$said = (& $Exe --version | Select-Object -First 1)
if ($said -ne "restate $Version") { Die "restate --version says '$said', not 'restate $Version'" }
Ok "it runs: $said"
$crypto = (& $Exe --version | Select-String -Pattern '^Cryptography: OpenSSL .* self-test passed$')
if (-not $crypto) { Die "restate's OpenSSL self-test did not pass: $(& $Exe --version | Select-Object -Skip 3)" }
Ok "its OpenSSL passes its ML-KEM self-test"

# The processor it is for, from its PE header: 0x8664 x64, 0xAA64 Arm64.
$bytes = [System.IO.File]::ReadAllBytes($Exe)
$pe = [BitConverter]::ToInt32($bytes, 0x3c)
$machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
$want = @{ 'x86_64' = 0x8664; 'aarch64' = 0xAA64 }[$Arch]
if ($machine -ne $want) { Die ("it is for machine 0x{0:X4}, not {1}'s" -f $machine, $Arch) }
Ok "it is $Arch's"

$key = Get-ItemProperty 'HKLM:\SOFTWARE\restate' -ErrorAction SilentlyContinue
if (-not $key -or $key.InstallPath.TrimEnd('\') -ne $Dir -or $key.Version -ne $Version) {
    Die 'HKLM\SOFTWARE\restate does not name it'
}
Ok 'HKLM\SOFTWARE\restate names where it is'
$path = [Environment]::GetEnvironmentVariable('PATH', 'Machine') -split ';' | ForEach-Object { $_.TrimEnd('\') }
if ($path -notcontains $Dir) { Die "$Dir is not on the system PATH" }
Ok "$Dir is on the system PATH"

if (-not (Test-Path $Jobs)) { Die "no $Jobs" }
$sddl = (Get-Acl $Jobs).Sddl
if ($sddl -notmatch 'D:P' -or $sddl -match ';;;(BU|AU|WD|IU)\)') {
    Die "$Jobs is open to more than SYSTEM and the Administrators: $sddl"
}
Ok "$Jobs is SYSTEM's and the Administrators' alone"

$tests = Join-Path $PSScriptRoot '..\tests\cli\windows.ps1'
& powershell -NoProfile -ExecutionPolicy Bypass -File $tests $Exe
if ($LASTEXITCODE -ne 0) { Die 'the end-to-end tests failed against what it installed' }
Ok 'the end-to-end tests pass against what it installed'

$p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList @('/x', "`"$Msi`"", '/qn', '/norestart')
if ($p.ExitCode -ne 0) { Die "msiexec /x exited $($p.ExitCode)" }
if (Test-Path $Exe) { Die "$Exe is still there" }
if (Test-Path 'HKLM:\SOFTWARE\restate') { Die 'HKLM\SOFTWARE\restate is still there' }
$path = [Environment]::GetEnvironmentVariable('PATH', 'Machine') -split ';' | ForEach-Object { $_.TrimEnd('\') }
if ($path -contains $Dir) { Die "$Dir is still on the system PATH" }
Ok 'removing it takes it all away'
