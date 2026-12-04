#Requires -Version 5.1

[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$installer = Join-Path $PSScriptRoot "install.ps1"
$tempRoot = Join-Path ([IO.Path]::GetTempPath()) (
    "kfuse-install-test-" + [guid]::NewGuid().ToString("N")
)
$server = $null
$oldReleasesBase = $env:KFUSE_RELEASES_BASE

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "FAIL: $Message"
    }
}

try {
    $releaseRoot = Join-Path $tempRoot "releases"
    $releaseDir = Join-Path $releaseRoot "v0.9.9"
    $stageDir = Join-Path $tempRoot "stage"
    $installDir = Join-Path $tempRoot "bin"
    New-Item -ItemType Directory -Path $releaseDir, $stageDir, $installDir -Force | Out-Null

    [IO.File]::WriteAllText((Join-Path $stageDir "kfuse.exe"), "fake-kfuse-ok")
    $asset = "kfuse_0.9.9_windows_amd64.zip"
    $archive = Join-Path $releaseDir $asset
    Compress-Archive -LiteralPath (Join-Path $stageDir "kfuse.exe") -DestinationPath $archive
    $hash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -LiteralPath (Join-Path $releaseDir "checksums.txt") -Value "$hash  $asset"

    $listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
    $listener.Start()
    $port = ([Net.IPEndPoint]$listener.LocalEndpoint).Port
    $listener.Stop()
    $serverOut = Join-Path $tempRoot "server.out"
    $serverErr = Join-Path $tempRoot "server.err"
    $server = Start-Process `
        -FilePath "python" `
        -ArgumentList @(
            "-m", "http.server", [string]$port,
            "--bind", "127.0.0.1",
            "--directory", $releaseRoot
        ) `
        -RedirectStandardOutput $serverOut `
        -RedirectStandardError $serverErr `
        -PassThru `
        -WindowStyle Hidden

    $ready = $false
    for ($attempt = 0; $attempt -lt 50; $attempt++) {
        if ($server.HasExited) {
            break
        }
        $tcp = [Net.Sockets.TcpClient]::new()
        try {
            $task = $tcp.ConnectAsync("127.0.0.1", $port)
            if ($task.Wait(100) -and $tcp.Connected) {
                $ready = $true
                break
            }
        }
        finally {
            $tcp.Dispose()
        }
        Start-Sleep -Milliseconds 100
    }
    Assert-True $ready "local release server did not start"

    $env:KFUSE_RELEASES_BASE = "http://127.0.0.1:$port"
    & powershell -NoProfile -ExecutionPolicy Bypass -File $installer `
        -Version 0.9.9 `
        -InstallDir $installDir `
        -NoPathUpdate
    Assert-True ($LASTEXITCODE -eq 0) "installer exited nonzero"

    $installed = Join-Path $installDir "kfuse.exe"
    Assert-True (Test-Path -LiteralPath $installed) "kfuse.exe was not installed"
    Assert-True (
        [IO.File]::ReadAllText($installed) -eq "fake-kfuse-ok"
    ) "installed binary content was incorrect"

    Set-Content -LiteralPath (Join-Path $releaseDir "checksums.txt") -Value (("0" * 64) + "  $asset")
    $tamperedDir = Join-Path $tempRoot "bin-tampered"
    $failed = $false
    try {
        & powershell -NoProfile -ExecutionPolicy Bypass -File $installer `
            -Version 0.9.9 `
            -InstallDir $tamperedDir `
            -NoPathUpdate
        $failed = $LASTEXITCODE -ne 0
    }
    catch {
        $failed = $true
    }
    Assert-True $failed "tampered checksum was accepted"
    Assert-True (
        -not (Test-Path -LiteralPath (Join-Path $tamperedDir "kfuse.exe"))
    ) "tampered archive was installed"

    Write-Output "install.ps1: all checks passed"
}
finally {
    $env:KFUSE_RELEASES_BASE = $oldReleasesBase
    if ($null -ne $server -and -not $server.HasExited) {
        Stop-Process -Id $server.Id -Force
        $server.WaitForExit()
    }
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
