<#
.SYNOPSIS
    Import a client mTLS certificate (.p12/.pfx) into the current Windows
    user's certificate store, for Chrome/Edge to present on nginx's mTLS
    handshake.

.DESCRIPTION
    Scope: Windows only, Chrome/Edge via the Windows certificate store
    (CurrentUser\My) — this does NOT handle Firefox (separate NSS db),
    Linux, or macOS.

    Imports with certutil -importpfx ... NoExport, which marks the private
    key non-exportable from the store going forward, then deletes the local
    .p12 file (unless -KeepFile is passed).

.CAVEATS (read before relying on this for anything sensitive)
    - NoExport prevents FUTURE re-export from the Windows store. It does
      nothing about the plaintext key that already existed in the .p12 file
      on disk and in this process's memory during import — those exposure
      windows are inherent to a "server generates the key" issuance model.
    - Remove-Item below deletes the file's directory entry, not a
      guaranteed secure erase. On SSDs (wear-leveling/TRIM) and many
      journaling filesystems, the underlying bytes can remain recoverable
      until overwritten by unrelated writes. There is no portable, reliable
      "secure delete" from PowerShell without OS/hardware-specific tooling.
      This is a known, accepted residual risk — not a solved problem.
    - The .p12 passphrase must reach you through a channel your organization
      already trusts (ideally a different channel than the .p12 file
      itself). This script does not fetch or transmit either one.

.PARAMETER PfxPath
    Path to the delivered .p12/.pfx file.

.PARAMETER KeepFile
    Skip deleting the .p12 after import (for troubleshooting only).

.EXAMPLE
    .\install-client-cert.ps1 -PfxPath C:\Users\alice\Downloads\alice.p12
#>
param(
    [Parameter(Mandatory = $true)][string]$PfxPath,
    [switch]$KeepFile
)

if (-not (Test-Path $PfxPath)) {
    Write-Error "File not found: $PfxPath"
    exit 1
}

$securePwd = Read-Host -Prompt "Enter the .p12 passphrase" -AsSecureString
$bstr = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($securePwd)
try {
    $plainPwd = [Runtime.InteropServices.Marshal]::PtrToStringUni($bstr)
} finally {
    [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($bstr)
}

# -user       : CurrentUser store (no admin elevation needed)
# My          : the personal certificate store
# NoExport    : mark the imported private key non-exportable going forward
Write-Host "Importing $PfxPath into CurrentUser\My ..."
certutil -importpfx -user -p $plainPwd My $PfxPath NoExport
$importExit = $LASTEXITCODE
$plainPwd = $null

if ($importExit -ne 0) {
    Write-Error "certutil -importpfx failed (exit code $importExit)."
    exit $importExit
}

Write-Host "Verifying import ..."
certutil -store -user My

if (-not $KeepFile) {
    Write-Host "Deleting local .p12 (best-effort — see script header caveats) ..."
    Remove-Item -Path $PfxPath -Force
} else {
    Write-Host "Keeping $PfxPath (per -KeepFile)."
}

Write-Host "Done. Confirm the expected certificate/thumbprint appears above."
