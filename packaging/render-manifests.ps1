<#
.SYNOPSIS
  Fills in the winget manifests and the Scoop manifest for a release.

.EXAMPLE
  pwsh packaging/render-manifests.ps1 -Version 0.2.0 -Zip dist/WinXcode-0.2.0-win64.zip `
       -Installer dist/WinXcode-0.2.0-setup.exe -Output dist/manifests

  Writes winget manifests to <Output>/winget/ and a Scoop manifest to <Output>/scoop/winxcode.json,
  with the real SHA-256 of the two files. The winget manifests are what `wingetcreate submit` or a
  pull request to microsoft/winget-pkgs takes; the Scoop manifest replaces bucket/winxcode.json.
#>
param(
    [Parameter(Mandatory)][string]$Version,
    [Parameter(Mandatory)][string]$Zip,
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][string]$Output
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot

$zipHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Zip).Hash.ToLowerInvariant()
$installerHash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Installer).Hash.ToUpperInvariant()

$wingetOut = Join-Path $Output 'winget'
New-Item -ItemType Directory -Force -Path $wingetOut | Out-Null
foreach ($template in Get-ChildItem (Join-Path $PSScriptRoot 'winget') -Filter '*.template') {
    $text = Get-Content -Raw -LiteralPath $template.FullName
    $text = $text.Replace('@VERSION@', $Version).Replace('@INSTALLER_SHA256@', $installerHash)
    $name = $template.Name -replace '\.template$', ''
    # Unix line endings, as winget-pkgs expects.
    [IO.File]::WriteAllText((Join-Path $wingetOut $name), ($text -replace "`r`n", "`n"))
}

$scoop = Get-Content -Raw -LiteralPath (Join-Path $root 'bucket/winxcode.json') | ConvertFrom-Json
$scoop.version = $Version
$scoop.architecture.'64bit'.url = "https://github.com/theclasscoder-eng/WinXcode/releases/download/v$Version/" + (Split-Path -Leaf $Zip)
$scoop.architecture.'64bit'.hash = $zipHash
$scoopOut = Join-Path $Output 'scoop'
New-Item -ItemType Directory -Force -Path $scoopOut | Out-Null
$json = ($scoop | ConvertTo-Json -Depth 8) -replace "`r`n", "`n"
[IO.File]::WriteAllText((Join-Path $scoopOut 'winxcode.json'), $json + "`n")

Write-Host "zip       $zipHash"
Write-Host "installer $installerHash"
Write-Host "manifests written to $Output"
