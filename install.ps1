$ErrorActionPreference = 'Stop'

$Repo = 'tranhoangtu-it/clawleak'
$InstallDir = if ($env:CLAWLEAK_INSTALL_DIR) { $env:CLAWLEAK_INSTALL_DIR } else { Join-Path $HOME '.local\bin' }
$BaseUrl = "https://github.com/$Repo/releases/latest/download"

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw 'Node.js >= 20 is required to run clawleak.'
}

$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("clawleak-" + [System.Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $TmpDir -Force | Out-Null

try {
  $CliTmp = Join-Path $TmpDir 'cli.cjs'
  $SumsTmp = Join-Path $TmpDir 'SHA256SUMS.txt'
  Invoke-WebRequest -Uri "$BaseUrl/cli.cjs" -OutFile $CliTmp
  Invoke-WebRequest -Uri "$BaseUrl/SHA256SUMS.txt" -OutFile $SumsTmp

  $Match = (Get-Content $SumsTmp | Where-Object { $_ -match 'dist/cli\.cjs' } | Select-Object -First 1)
  if ($Match) {
    $Expected = ($Match -split '\s+')[0].ToLowerInvariant()
    $Actual = (Get-FileHash -Path $CliTmp -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($Actual -ne $Expected) {
      throw "SHA-256 mismatch: expected $Expected, got $Actual"
    }
  }

  New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
  Copy-Item -Path $CliTmp -Destination (Join-Path $InstallDir 'clawleak.cjs') -Force
  $CmdPath = Join-Path $InstallDir 'clawleak.cmd'
  Set-Content -Path $CmdPath -Value "@echo off`r`nnode `"%~dp0clawleak.cjs`" %*`r`n" -Encoding Ascii
  Write-Host "Installed clawleak to $CmdPath"
  if ($env:PATH -notlike "*$InstallDir*") {
    Write-Host "Add $InstallDir to your PATH or invoke `"$CmdPath`" directly."
  }
} finally {
  Remove-Item -Path $TmpDir -Recurse -Force -ErrorAction SilentlyContinue
}
