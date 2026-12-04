#Requires -Version 5.1

[CmdletBinding()]
param(
    [string]$Version = $env:KFUSE_VERSION,
    [string]$InstallDir = $env:KFUSE_INSTALL_DIR,
    [switch]$DryRun,
    [switch]$NoPathUpdate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
[Net.ServicePointManager]::SecurityProtocol = (
    [Net.ServicePointManager]::SecurityProtocol -bor
    [Net.SecurityProtocolType]::Tls12
)

$repo = "sambaram/kfuse"
$defaultReleasesBase = "https://github.com/$repo/releases/download"

function Write-InstallerMessage {
    param([string]$Message)
    Write-Host "kfuse-install: $Message"
}

function Fail-Install {
    param([string]$Message)
    throw "kfuse-install: error: $Message"
}

function Get-NormalizedVersion {
    param([string]$Value)

    if ([string]::IsNullOrWhiteSpace($Value)) {
        Fail-Install "release version must not be empty"
    }
    $Value = $Value.Trim()
    if ($Value.StartsWith("v")) {
        $tag = $Value
        $version = $Value.Substring(1)
    }
    else {
        $tag = "v$Value"
        $version = $Value
    }
    if ($version -notmatch "^[0-9A-Za-z._-]+$") {
        Fail-Install "invalid release version"
    }
    return [pscustomobject]@{ Tag = $tag; Version = $version }
}

function Get-LatestTag {
    $headers = @{
        Accept = "application/vnd.github+json"
        "User-Agent" = "kfuse-installer"
    }
    $token = $env:GITHUB_TOKEN
    if ([string]::IsNullOrWhiteSpace($token)) {
        $token = $env:GH_TOKEN
    }
    if (-not [string]::IsNullOrWhiteSpace($token)) {
        $headers.Authorization = "Bearer $token"
    }
    try {
        $release = Invoke-RestMethod `
            -Uri "https://api.github.com/repos/$repo/releases/latest" `
            -Headers $headers
    }
    catch {
        if ([string]::IsNullOrWhiteSpace($token)) {
            Fail-Install "could not query GitHub releases; set GITHUB_TOKEN to avoid rate limits"
        }
        Fail-Install "could not query GitHub releases"
    }
    if ([string]::IsNullOrWhiteSpace($release.tag_name)) {
        Fail-Install "GitHub returned no release tag"
    }
    return [string]$release.tag_name
}

function Get-ProcessorArchitecture {
    $value = $env:PROCESSOR_ARCHITEW6432
    if ([string]::IsNullOrWhiteSpace($value)) {
        $value = $env:PROCESSOR_ARCHITECTURE
    }
    switch ($value.ToUpperInvariant()) {
        "AMD64" { return "amd64" }
        "ARM64" { return "arm64" }
        default { Fail-Install "unsupported Windows architecture: $value" }
    }
}

function Invoke-Download {
    param(
        [string]$Uri,
        [string]$OutFile
    )
    $parameters = @{
        Uri = $Uri
        OutFile = $OutFile
    }
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        $parameters.UseBasicParsing = $true
    }
    Invoke-WebRequest @parameters
}

function Get-ExpectedChecksum {
    param(
        [string]$ChecksumsPath,
        [string]$AssetName
    )
    foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
        if ($line -match "^[ \t]*([0-9a-fA-F]{64})[ \t]+\*?(\S+)[ \t]*$") {
            if ([string]::Equals(
                [IO.Path]::GetFileName($Matches[2]),
                $AssetName,
                [StringComparison]::OrdinalIgnoreCase
            )) {
                return $Matches[1].ToLowerInvariant()
            }
        }
    }
    Fail-Install "checksums.txt has no entry for $AssetName"
}

function Test-PathEntry {
    param(
        [string[]]$Entries,
        [string]$Target
    )
    $normalizedTarget = $Target.TrimEnd("\")
    foreach ($entry in $Entries) {
        if ([string]::IsNullOrWhiteSpace($entry)) {
            continue
        }
        $expanded = [Environment]::ExpandEnvironmentVariables($entry).Trim().TrimEnd("\")
        if ([string]::Equals($expanded, $normalizedTarget, [StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
    }
    return $false
}

function Add-InstallDirToPath {
    param([string]$Directory)
    if ($NoPathUpdate) {
        return
    }

    $normalized = $Directory.TrimEnd("\")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if (-not [string]::IsNullOrWhiteSpace($userPath)) {
        $userEntries = $userPath -split ";"
    }
    else {
        $userEntries = @()
    }
    if (-not (Test-PathEntry -Entries $userEntries -Target $normalized)) {
        $newUserPath = if ([string]::IsNullOrWhiteSpace($userPath)) {
            $normalized
        }
        else {
            "$userPath;$normalized"
        }
        [Environment]::SetEnvironmentVariable("Path", $newUserPath, "User")
    }

    $processEntries = $env:Path -split ";"
    if (-not (Test-PathEntry -Entries $processEntries -Target $normalized)) {
        $env:Path = if ([string]::IsNullOrWhiteSpace($env:Path)) {
            $normalized
        }
        else {
            "$env:Path;$normalized"
        }
    }
}

if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) {
    Fail-Install "this installer is for Windows; use scripts/install.sh on macOS or Linux"
}

$architecture = Get-ProcessorArchitecture
if ([string]::IsNullOrWhiteSpace($Version)) {
    $Version = Get-LatestTag
}
$normalizedVersion = Get-NormalizedVersion $Version
$tag = $normalizedVersion.Tag
$version = $normalizedVersion.Version
$asset = "kfuse_${version}_windows_${architecture}.zip"

$releasesBase = $env:KFUSE_RELEASES_BASE
if ([string]::IsNullOrWhiteSpace($releasesBase)) {
    $releasesBase = $defaultReleasesBase
}
$releasesBase = $releasesBase.TrimEnd("/")
$archiveUrl = "$releasesBase/$tag/$asset"
$checksumsUrl = "$releasesBase/$tag/checksums.txt"

if ([string]::IsNullOrWhiteSpace($InstallDir)) {
    if ([string]::IsNullOrWhiteSpace($HOME)) {
        Fail-Install "HOME is not set; set KFUSE_INSTALL_DIR"
    }
    $InstallDir = Join-Path $HOME "bin"
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir)

if ($DryRun) {
    Write-Output "platform: windows/$architecture"
    Write-Output "version: $version"
    Write-Output "tag: $tag"
    Write-Output "asset: $asset"
    Write-Output "download: $archiveUrl"
    Write-Output "checksums: $checksumsUrl"
    Write-Output "install_dir: $InstallDir"
    return
}

$tempRoot = Join-Path `
    ([IO.Path]::GetFullPath([IO.Path]::GetTempPath())) `
    ("kfuse-install-" + [guid]::NewGuid().ToString("N"))
$tempFull = [IO.Path]::GetFullPath($tempRoot)
$tempBase = [IO.Path]::GetFullPath([IO.Path]::GetTempPath()).TrimEnd("\") + "\"
if (-not $tempFull.StartsWith($tempBase, [StringComparison]::OrdinalIgnoreCase)) {
    Fail-Install "unsafe temporary directory"
}

New-Item -ItemType Directory -Path $tempFull | Out-Null
try {
    $archive = Join-Path $tempFull $asset
    $checksums = Join-Path $tempFull "checksums.txt"

    Write-InstallerMessage "installing kfuse $tag (windows/$architecture)"
    try {
        Invoke-Download -Uri $archiveUrl -OutFile $archive
    }
    catch {
        Fail-Install "failed to download $archiveUrl"
    }
    try {
        Invoke-Download -Uri $checksumsUrl -OutFile $checksums
    }
    catch {
        Fail-Install "failed to download $checksumsUrl"
    }

    $expected = Get-ExpectedChecksum -ChecksumsPath $checksums -AssetName $asset
    $actual = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not [string]::Equals($expected, $actual, [StringComparison]::Ordinal)) {
        Fail-Install "SHA-256 mismatch for $asset"
    }
    Write-InstallerMessage "verified SHA-256 checksum"

    $extractDir = Join-Path $tempFull "extract"
    New-Item -ItemType Directory -Path $extractDir | Out-Null
    Expand-Archive -LiteralPath $archive -DestinationPath $extractDir -Force
    $binary = Get-ChildItem -LiteralPath $extractDir -Filter "kfuse.exe" -File -Recurse |
        Select-Object -First 1
    if ($null -eq $binary) {
        Fail-Install "archive did not contain kfuse.exe"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $destination = Join-Path $InstallDir "kfuse.exe"
    $stagedDestination = Join-Path $InstallDir (".kfuse-" + [guid]::NewGuid().ToString("N") + ".exe")
    Copy-Item -LiteralPath $binary.FullName -Destination $stagedDestination
    Move-Item -LiteralPath $stagedDestination -Destination $destination -Force

    Add-InstallDirToPath -Directory $InstallDir
    Write-InstallerMessage "installed kfuse $tag to $destination"
    if (-not $NoPathUpdate) {
        Write-InstallerMessage "$InstallDir is on the User PATH; open a new terminal if needed"
    }
}
finally {
    if (Test-Path -LiteralPath $tempFull) {
        Remove-Item -LiteralPath $tempFull -Recurse -Force -ErrorAction SilentlyContinue
    }
}
