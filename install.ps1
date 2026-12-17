# mercat zero-dependency Windows installer
# Installs a static mercat.exe into %LOCALAPPDATA%\mercat\bin (no Go, Node, Python, Docker, or CGO).
$ErrorActionPreference = "Stop"

$Repo = if ($env:MERCAT_REPO) { $env:MERCAT_REPO } else { "airalabs-hq/mercat" }
$InstallDir = if ($env:MERCAT_INSTALL_DIR) { $env:MERCAT_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "mercat\bin" }
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

$ZipName = "mercat_windows_amd64.zip"
$BaseUrl = "https://github.com/$Repo/releases/latest/download"
$ReleaseUrl = "$BaseUrl/$ZipName"
$ChecksumsUrl = "$BaseUrl/checksums.txt"
$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("mercat-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null

try {
    $ZipPath = Join-Path $TmpDir $ZipName
    try {
        Invoke-WebRequest -Uri $ReleaseUrl -OutFile $ZipPath -UseBasicParsing
        $ChecksumsPath = Join-Path $TmpDir "checksums.txt"
        try {
            Invoke-WebRequest -Uri $ChecksumsUrl -OutFile $ChecksumsPath -UseBasicParsing
        } catch {
            throw "SHA-256 checksum verification failed: unable to download $ChecksumsUrl."
        }
        $MatchLine = Get-Content $ChecksumsPath | Where-Object { $_ -match "\s+\*?$([regex]::Escape($ZipName))$" } | Select-Object -First 1
        if (-not $MatchLine) {
            throw "SHA-256 checksum verification failed: missing entry for $ZipName in checksums.txt."
        }
        $ExpectedHash = ($MatchLine -split "\s+")[0].ToLowerInvariant()
        $ActualHash = (Get-FileHash -Path $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($ActualHash -ne $ExpectedHash) {
            throw "SHA-256 checksum verification failed: mismatch for $ZipName (expected $ExpectedHash, got $ActualHash)."
        }
        Expand-Archive -Path $ZipPath -DestinationPath $TmpDir -Force
        $ExeSrc = Join-Path $TmpDir "mercat.exe"
        if (-not (Test-Path $ExeSrc)) {
            throw "Expected mercat.exe inside $ZipName."
        }
        Copy-Item -Path $ExeSrc -Destination (Join-Path $InstallDir "mercat.exe") -Force
        Write-Host "Installed prebuilt binary (SHA-256 verified): $(Join-Path $InstallDir 'mercat.exe')"
    } catch {
        if ($_.Exception.Message -like "*SHA-256 checksum*") { throw }
        if (-not (Get-Command go -ErrorAction SilentlyContinue)) {
            throw "Failed to download prebuilt binary ($ReleaseUrl) and 'go' is not installed."
        }
        Write-Host "Building mercat from source (CGO_ENABLED=0)..."
        $env:CGO_ENABLED = "0"
        $env:GOBIN = $InstallDir
        go install "github.com/$Repo/cmd/mercat@latest"
        Write-Host "Installed: $(Join-Path $InstallDir 'mercat.exe')"
    }

    $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($UserPath -notlike "*$InstallDir*") {
        $NewPath = if ([string]::IsNullOrWhiteSpace($UserPath)) { $InstallDir } else { "$UserPath;$InstallDir" }
        [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
        $env:Path = "$env:Path;$InstallDir"
        Write-Host "Added $InstallDir to User PATH."
    }
} finally {
    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue
}
