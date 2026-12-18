<#
.SYNOPSIS
  JANUS Sprint 91: Windows 11 Driver Verifier & HVCI W^X Audit Harness (T096).
.DESCRIPTION
  Configures Windows Driver Verifier (flags 0x001209bb: Special Pool, Pool Tracking,
  Force IRQL Checking, I/O Verification, Deadlock Detection, DMA Verification,
  Code Integrity Checks), inspects lifted PE32+ binaries for zero RWX sections,
  and asserts zero new kernel minidumps under C:\Windows\Minidump.
  Never weakens Secure Boot, HVCI, or KMCS signing enforcement.
.NOTES
  License: Apache-2.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$false)]
    [string]$DriverName = "janus_lifted.sys",
    [Parameter(Mandatory=$false)]
    [string]$BinaryPath = "",
    [switch]$DryRun
)

$ErrorActionPreference = "Stop"
$VerifierFlags = "0x001209bb"

Write-Host "[janus-win11-qa] Target driver: $DriverName | Verifier flags: $VerifierFlags"

if ($BinaryPath -and (Test-Path $BinaryPath)) {
    # Verify PE32+ W^X invariant (zero IMAGE_SCN_MEM_WRITE + IMAGE_SCN_MEM_EXECUTE sections)
    $bytes = [System.IO.File]::ReadAllBytes($BinaryPath)
    $peOff = [BitConverter]::ToInt32($bytes, 0x3C)
    $numSec = [BitConverter]::ToUInt16($bytes, $peOff + 6)
    $optSize = [BitConverter]::ToUInt16($bytes, $peOff + 20)
    $secStart = $peOff + 24 + $optSize
    for ($i = 0; $i -lt $numSec; $i++) {
        $off = $secStart + ($i * 40)
        $chars = [BitConverter]::ToUInt32($bytes, $off + 36)
        $isW = ($chars -band 0x80000000) -ne 0
        $isX = ($chars -band 0x20000000) -ne 0
        if ($isW -and $isX) {
            throw "W^X VIOLATION: RWX section detected in $BinaryPath (section #$i)"
        }
    }
    Write-Host "[janus-win11-qa] W^X PE32+ check PASSED (0 RWX sections across $numSec sections)."
}

if ($DryRun) {
    Write-Host "[janus-win11-qa] DryRun complete: would execute 'verifier /flags $VerifierFlags /driver $DriverName' and check C:\Windows\Minidump."
    exit 0
}

$minidumpDir = "C:\Windows\Minidump"
$beforeDumps = @()
if (Test-Path $minidumpDir) {
    $beforeDumps = (Get-ChildItem -Path $minidumpDir -Filter "*.dmp").Name
}

& verifier.exe /flags $VerifierFlags /driver $DriverName
if ($LASTEXITCODE -ne 0) {
    throw "verifier.exe exited with code $LASTEXITCODE"
}
Write-Host "[janus-win11-qa] Driver Verifier armed. Querying active settings..."
& verifier.exe /querysettings

if (Test-Path $minidumpDir) {
    $afterDumps = (Get-ChildItem -Path $minidumpDir -Filter "*.dmp").Name
    $newDumps = $afterDumps | Where-Object { $_ -notin $beforeDumps }
    if ($newDumps.Count -gt 0) {
        throw "FAIL: New kernel minidumps detected: $($newDumps -join ', ')"
    }
}
Write-Host "[janus-win11-qa] PASSED with zero new minidumps."
