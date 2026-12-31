# Nightjar installer for Windows.
#
# Downloads a verified release asset from GitHub, verifies its SHA-256
# checksum from the same release, and installs nightjar.exe into
# %LOCALAPPDATA%\Nightjar\bin. No elevation required; shell profiles,
# hooks, services, and keys are never touched.
#
# Examples:
#   .\install.ps1                          Latest stable release
#   .\install.ps1 -Version v1.2.3          Specific release (v optional)
#   .\install.ps1 -Uninstall               Remove the installed binary only
param(
    [string]$Version,
    [switch]$Uninstall,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Repo = 'jayanthkumarak/nightjar'
$SupportedTargets = 'windows_amd64 windows_arm64'
$TempRoot = $null
$ExitCode = 0

function Show-Help {
    Write-Host 'Usage:'
    Write-Host '  .\install.ps1 [-Version VERSION]   Install latest stable release, or VERSION (leading v optional)'
    Write-Host '  .\install.ps1 -Uninstall           Remove the installed binary only'
    Write-Host '  .\install.ps1 -Help'
    Write-Host ''
    Write-Host 'Installs to %LOCALAPPDATA%\Nightjar\bin. Re-running upgrades in place and'
    Write-Host 'keeps the previous binary as nightjar.prev.exe next to the new one.'
    Write-Host ''
    Write-Host 'Trust model:'
    Write-Host '  - The asset and checksums.txt come from the same GitHub release of'
    Write-Host '    jayanthkumarak/nightjar; SHA-256 must match or install aborts.'
    Write-Host '  - If gh is present and authenticated, GitHub attestation is also'
    Write-Host '    verified; otherwise trust is same-origin checksum only (warned).'
    Write-Host '  - No elevation, no profile/hook/service/key changes; -Uninstall'
    Write-Host '    removes only nightjar.exe and its .prev from the install dir.'
}

function Resolve-LatestTag {
    $headers = @{ 'User-Agent' = 'nightjar-installer' }
    try {
        $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $headers
        if ($release.tag_name) { return [string]$release.tag_name }
    } catch { }
    try {
        $response = Invoke-WebRequest -Uri "https://github.com/$Repo/releases/latest" -MaximumRedirection 0 -Headers $headers -UseBasicParsing
        $location = $response.Headers.Location
        if (-not $location) { $location = $response.Headers['Location'] }
        if ($location) { return (($location -split '/')[-1]) }
    } catch { }
    throw "release not found: could not resolve the latest release for $Repo. See https://github.com/$Repo/releases"
}

try {
    if ($Help) {
        Show-Help
        return
    }

    if ([string]::IsNullOrWhiteSpace($env:LOCALAPPDATA)) {
        throw 'LOCALAPPDATA is not set; cannot determine install directory'
    }
    $InstallDir = Join-Path (Join-Path $env:LOCALAPPDATA 'Nightjar') 'bin'
    $InstalledBin = Join-Path $InstallDir 'nightjar.exe'
    $PrevBin = Join-Path $InstallDir 'nightjar.prev.exe'

    if ($Uninstall) {
        foreach ($name in @('nightjar.exe', 'nightjar.prev.exe', 'nightjar.prev')) {
            $path = Join-Path $InstallDir $name
            if (Test-Path -LiteralPath $path -PathType Leaf) {
                Remove-Item -LiteralPath $path -Force
                Write-Host "Removed: $path"
            }
        }
        Write-Host 'Preserved data: your database and config under %USERPROFILE%\.nightjar were not touched.'
        Write-Host "nightjar uninstall: done (only files in $InstallDir were removed)."
        return
    }

    if ([Environment]::OSVersion.Platform -ne 'Win32NT') {
        throw "unsupported operating system: this installer is Windows-only. Supported targets: $SupportedTargets"
    }
    $Arch = $null
    switch ($env:PROCESSOR_ARCHITECTURE) {
        'AMD64' { $Arch = 'amd64' }
        'ARM64' { $Arch = 'arm64' }
        default { throw "unsupported architecture: '$env:PROCESSOR_ARCHITECTURE'. Supported targets: $SupportedTargets" }
    }

    $RawVersion = $Version
    if ([string]::IsNullOrWhiteSpace($RawVersion)) {
        $RawVersion = Resolve-LatestTag
    }
    $VersionNum = $RawVersion.Trim()
    if ($VersionNum.StartsWith('v')) { $VersionNum = $VersionNum.Substring(1) }
    if ([string]::IsNullOrWhiteSpace($VersionNum) -or $VersionNum -notmatch '^[A-Za-z0-9.+-]+$' -or $VersionNum.Contains('..')) {
        throw "invalid version: '$RawVersion' (expected a tag like v1.2.3)"
    }
    $Tag = "v$VersionNum"
    $Asset = "nightjar_${VersionNum}_windows_${Arch}.zip"
    $BaseUrl = "https://github.com/$Repo/releases/download/$Tag"

    $TempRoot = Join-Path ([IO.Path]::GetTempPath()) ('nightjar-install-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $TempRoot -Force | Out-Null
    $AssetPath = Join-Path $TempRoot $Asset
    $ChecksumsPath = Join-Path $TempRoot 'checksums.txt'
    $ExtractDir = Join-Path $TempRoot 'extract'
    New-Item -ItemType Directory -Path $ExtractDir -Force | Out-Null

    Write-Host "Downloading $Asset"
    Write-Host "  from $BaseUrl/$Asset"
    try {
        Invoke-WebRequest -Uri "$BaseUrl/$Asset" -OutFile $AssetPath -UseBasicParsing
    } catch {
        throw "release not found or asset unavailable: $Asset in release $Tag of $Repo ($BaseUrl/$Asset). See https://github.com/$Repo/releases"
    }
    try {
        Invoke-WebRequest -Uri "$BaseUrl/checksums.txt" -OutFile $ChecksumsPath -UseBasicParsing
    } catch {
        throw "release not found or checksums unavailable: checksums.txt in release $Tag of $Repo ($BaseUrl/checksums.txt). See https://github.com/$Repo/releases"
    }

    $Expected = $null
    foreach ($line in Get-Content -LiteralPath $ChecksumsPath) {
        $parts = @($line.Trim() -split '\s+' | Where-Object { $_ -ne '' })
        if ($parts.Count -ge 2) {
            $name = $parts[1].TrimStart('*')
            if ($name.StartsWith('./')) { $name = $name.Substring(2) }
            if ($name -eq $Asset) { $Expected = $parts[0]; break }
        }
    }
    if ([string]::IsNullOrWhiteSpace($Expected)) {
        throw "checksums.txt in release $Tag of $Repo does not list $Asset; aborting before install"
    }
    $Actual = (Get-FileHash -LiteralPath $AssetPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $Expected = $Expected.ToLowerInvariant()
    if ($Actual -ne $Expected) {
        throw "SHA-256 mismatch for $Asset`: expected $Expected, got $Actual; aborting before install"
    }
    Write-Host "SHA-256 verified: $Asset"

    $gh = Get-Command gh -ErrorAction SilentlyContinue
    if ($null -ne $gh) {
        $authed = $false
        try {
            $null = & gh auth status 2>$null
            $authed = ($LASTEXITCODE -eq 0)
        } catch { $authed = $false }
        if ($authed) {
            Write-Host 'Verifying GitHub attestation...'
            try {
                & gh attestation verify $AssetPath --repo $Repo
                if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
            } catch {
                throw "GitHub attestation verification failed for $Asset; aborting before install"
            }
            Write-Host 'GitHub attestation verified.'
        } else {
            Write-Warning 'gh CLI is present but not authenticated; skipping attestation. Trust is same-origin checksum only (asset and checksums.txt from the same GitHub release).'
        }
    } else {
        Write-Warning "gh CLI not found; skipping attestation. Trust is same-origin checksum only (asset and checksums.txt from the same GitHub release). With gh installed you can run: gh attestation verify $Asset --repo $Repo"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [System.IO.Compression.ZipFile]::OpenRead($AssetPath)
    try {
        foreach ($entry in $zip.Entries) {
            $entryPath = $entry.FullName
            if ([System.IO.Path]::IsPathRooted($entryPath) -or $entryPath -match '(^|[/\\])\.\.([/\\]|$)') {
                throw "archive $Asset contains a traversal or rooted path entry: $entryPath; aborting before install"
            }
        }
    } finally {
        $zip.Dispose()
    }
    Expand-Archive -LiteralPath $AssetPath -DestinationPath $ExtractDir -Force
    $Found = Get-ChildItem -LiteralPath $ExtractDir -Recurse -Filter 'nightjar.exe' -File | Select-Object -First 1
    if ($null -eq $Found) {
        throw "archive $Asset did not contain a nightjar.exe binary; aborting before install"
    }

    New-Item -ItemType Directory -Path $InstallDir -Force | Out-Null
    $Staged = Join-Path $InstallDir ".nightjar.new.$PID.tmp.exe"
    Copy-Item -LiteralPath $Found.FullName -Destination $Staged -Force
    $SmokeOutput = $null
    try {
        $SmokeOutput = & $Staged --version
        if ($LASTEXITCODE -ne 0) { throw "exit code $LASTEXITCODE" }
    } catch {
        throw "staged binary failed --version smoke check; existing installation untouched"
    }
    $HadPrev = $false
    if (Test-Path -LiteralPath $InstalledBin -PathType Leaf) {
        Move-Item -LiteralPath $InstalledBin -Destination $PrevBin -Force
        $HadPrev = $true
    }
    try {
        Move-Item -LiteralPath $Staged -Destination $InstalledBin -Force
    } catch {
        if ($HadPrev -and (Test-Path -LiteralPath $PrevBin -PathType Leaf)) {
            Move-Item -LiteralPath $PrevBin -Destination $InstalledBin -Force
        }
        throw "failed to install the new binary to $InstalledBin (previous binary restored when present)"
    }

    Write-Host "Installed: $InstalledBin"
    if (Test-Path -LiteralPath $PrevBin -PathType Leaf) {
        Write-Host "Previous binary retained as: $PrevBin"
    }
    Write-Host ($SmokeOutput -join "`n")

    Write-Host ''
    Write-Host 'Next steps:'
    $UserPath = [Environment]::GetEnvironmentVariable('Path', 'User')
    if ($UserPath -like "*$InstallDir*") {
        Write-Host "  $InstallDir is already on your user PATH."
    } else {
        Write-Host '  Add the install directory to your PATH (not done for you), for example:'
        Write-Host "    `$env:Path = `"$InstallDir;`$env:Path`""
        Write-Host '    (current session; for a permanent change use Settings > System > Environment Variables)'
    }
    Write-Host '  Run: nightjar init'
    Write-Host '  Run: nightjar doctor'
    Write-Host '  No shell profiles, hooks, services, or keys were modified.'
} catch {
    [Console]::Error.WriteLine("nightjar-install: error: $($_.Exception.Message)")
    $ExitCode = 1
} finally {
    if ($null -ne $TempRoot -and (Test-Path -LiteralPath $TempRoot)) {
        Remove-Item -LiteralPath $TempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}

if ($ExitCode -ne 0) { exit $ExitCode }
