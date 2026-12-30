<#
.SYNOPSIS
  AEGIS Air-Gapped Offline Deployment Bundle Kit (Windows PowerShell 5.1 compatible).

.DESCRIPTION
  Supports two modes:
    - export: Builds/pulls all production Docker images, saves them to a .tar.gz (or .tar)
              archive, copies docker-compose.prod.yml, deploy/Caddyfile, .env.example,
              optional models/*.gguf, and writes SHA256SUMS.txt.
    - load:   Verifies SHA256SUMS.txt checksums, runs `docker load`, and prints the exact
              offline bring-up commands.

.EXAMPLE
  .\scripts\airgap_bundle.ps1 export -OutputDir .\dist\aegis-airgap-bundle -DryRun

.EXAMPLE
  .\scripts\airgap_bundle.ps1 load -InputDir .\dist\aegis-airgap-bundle -DryRun
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true, Position = 0)]
    [ValidateSet("export", "load")]
    [string]$Mode,

    [string]$OutputDir = "",
    [string]$InputDir = "",
    [switch]$IncludeModels,
    [switch]$SkipLlmImage,
    [switch]$NoCompress,
    [switch]$SkipVerify,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$ProdCompose = Join-Path $RepoRoot "docker-compose.prod.yml"
$Caddyfile = Join-Path $RepoRoot "deploy\Caddyfile"
$EnvExample = Join-Path $RepoRoot ".env.example"
$ModelsDir = Join-Path $RepoRoot "models"

$LocalImages = @(
    "aegis/guard-proxy:latest",
    "aegis/blue-core:latest",
    "aegis/soc-dashboard:latest"
)

$UpstreamImages = @(
    "redis:7-alpine",
    "qdrant/qdrant:v1.13.4",
    "caddy:2-alpine"
)

$LlmImage = "ghcr.io/ggml-org/llama.cpp:server-cuda"

function Get-LowerSha256 {
    param([Parameter(Mandatory = $true)][string]$FilePath)
    return (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Compress-FileGzip {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )
    $srcStream = [System.IO.File]::OpenRead($SourcePath)
    try {
        $dstStream = [System.IO.File]::Create($DestinationPath)
        try {
            $gzipStream = New-Object System.IO.Compression.GZipStream(
                $dstStream,
                [System.IO.Compression.CompressionLevel]::Optimal
            )
            try {
                $srcStream.CopyTo($gzipStream)
            } finally {
                $gzipStream.Dispose()
            }
        } finally {
            $dstStream.Dispose()
        }
    } finally {
        $srcStream.Dispose()
    }
}

function Invoke-Export {
    $targetDir = $OutputDir
    if ([string]::IsNullOrWhiteSpace($targetDir)) {
        $targetDir = Join-Path $RepoRoot "dist\aegis-airgap-bundle"
    }
    $targetDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($targetDir)

    foreach ($req in @($ProdCompose, $Caddyfile, $EnvExample)) {
        if (-not (Test-Path -LiteralPath $req -PathType Leaf)) {
            throw "Required file missing: $req"
        }
    }

    $archiveName = "aegis-images.tar.gz"
    if ($NoCompress) {
        $archiveName = "aegis-images.tar"
    }

    $allImages = @()
    $allImages += $LocalImages
    $allImages += $UpstreamImages
    if (-not $SkipLlmImage) {
        $allImages += $LlmImage
    }

    Write-Host "[AEGIS airgap export]"
    Write-Host "  Repo root:       $RepoRoot"
    Write-Host "  Output dir:      $targetDir"
    Write-Host "  Image archive:   $archiveName"
    Write-Host "  Include models:  $($IncludeModels.IsPresent)"
    Write-Host "  Skip LLM image:  $($SkipLlmImage.IsPresent)"
    Write-Host "  Images ($($allImages.Count)):"
    foreach ($img in $allImages) {
        Write-Host "    - $img"
    }

    if ($DryRun) {
        Write-Host "[DRY-RUN] Would build local production images via: docker compose -f docker-compose.prod.yml build"
        Write-Host "[DRY-RUN] Would pull upstream images and save $($allImages.Count) images to $(Join-Path $targetDir $archiveName)"
        Write-Host "[DRY-RUN] Would copy docker-compose.prod.yml, deploy/Caddyfile, .env.example and generate SHA256SUMS.txt"
        if ($IncludeModels) {
            Write-Host "[DRY-RUN] Would copy $ModelsDir\*.gguf (if present) into $(Join-Path $targetDir 'models')"
        }
        return
    }

    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "docker CLI is required for export."
    }

    New-Item -ItemType Directory -Path (Join-Path $targetDir "deploy") -Force | Out-Null

    Write-Host "Building local production images..."
    $savedEnv = @{
        UPSTREAM_URL   = $env:UPSTREAM_URL
        REDIS_PASSWORD = $env:REDIS_PASSWORD
        SOC_API_KEY    = $env:SOC_API_KEY
        SESSION_SECRET = $env:SESSION_SECRET
    }
    try {
        if ([string]::IsNullOrEmpty($env:UPSTREAM_URL))   { $env:UPSTREAM_URL = "http://upstream:8080" }
        if ([string]::IsNullOrEmpty($env:REDIS_PASSWORD)) { $env:REDIS_PASSWORD = "placeholder-build-only" }
        if ([string]::IsNullOrEmpty($env:SOC_API_KEY))    { $env:SOC_API_KEY = "placeholder-build-only" }
        if ([string]::IsNullOrEmpty($env:SESSION_SECRET)) { $env:SESSION_SECRET = "placeholder-build-only" }

        Push-Location $RepoRoot
        try {
            & docker compose -f $ProdCompose build
            if ($LASTEXITCODE -ne 0) {
                throw "docker compose build failed with exit code $LASTEXITCODE"
            }
        } finally {
            Pop-Location
        }
    } finally {
        foreach ($k in $savedEnv.Keys) {
            if ($null -eq $savedEnv[$k]) {
                Remove-Item -Path ("Env:" + $k) -ErrorAction SilentlyContinue
            } else {
                Set-Item -Path ("Env:" + $k) -Value $savedEnv[$k]
            }
        }
    }

    Write-Host "Pulling upstream images..."
    foreach ($img in $UpstreamImages) {
        & docker pull $img
        if ($LASTEXITCODE -ne 0) { throw "docker pull $img failed ($LASTEXITCODE)" }
    }
    if (-not $SkipLlmImage) {
        & docker pull $LlmImage
        if ($LASTEXITCODE -ne 0) { throw "docker pull $LlmImage failed ($LASTEXITCODE)" }
    }

    $rawTarPath = Join-Path $targetDir "aegis-images.tar"
    $finalArchivePath = Join-Path $targetDir $archiveName
    Write-Host "Saving Docker image archive ($finalArchivePath)..."
    & docker save -o $rawTarPath @allImages
    if ($LASTEXITCODE -ne 0) { throw "docker save failed ($LASTEXITCODE)" }

    if (-not $NoCompress) {
        Compress-FileGzip -SourcePath $rawTarPath -DestinationPath $finalArchivePath
        Remove-Item -LiteralPath $rawTarPath -Force
    }

    Copy-Item -LiteralPath $ProdCompose -Destination (Join-Path $targetDir "docker-compose.prod.yml") -Force
    Copy-Item -LiteralPath $Caddyfile -Destination (Join-Path $targetDir "deploy\Caddyfile") -Force
    Copy-Item -LiteralPath $EnvExample -Destination (Join-Path $targetDir ".env.example") -Force

    $manifestFiles = New-Object System.Collections.Generic.List[string]
    $manifestFiles.Add($archiveName)
    $manifestFiles.Add("docker-compose.prod.yml")
    $manifestFiles.Add("deploy/Caddyfile")
    $manifestFiles.Add(".env.example")

    if ($IncludeModels) {
        $dstModels = Join-Path $targetDir "models"
        New-Item -ItemType Directory -Path $dstModels -Force | Out-Null
        $ggufFiles = @()
        if (Test-Path -LiteralPath $ModelsDir -PathType Container) {
            $ggufFiles = @(Get-ChildItem -LiteralPath $ModelsDir -Filter "*.gguf" -File)
        }
        if ($ggufFiles.Count -eq 0) {
            Write-Warning "No .gguf files found in $ModelsDir; skipping model copy."
        } else {
            foreach ($modelFile in $ggufFiles) {
                Write-Host "Copying model: $($modelFile.Name)"
                Copy-Item -LiteralPath $modelFile.FullName -Destination (Join-Path $dstModels $modelFile.Name) -Force
                $manifestFiles.Add("models/$($modelFile.Name)")
            }
        }
    }

    Write-Host "Generating SHA256SUMS.txt..."
    $sumLines = New-Object System.Collections.Generic.List[string]
    foreach ($rel in $manifestFiles) {
        $fullPath = Join-Path $targetDir ($rel -replace "/", "\")
        $digest = Get-LowerSha256 -FilePath $fullPath
        $sumLines.Add("$digest  $rel")
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    $lfContent = ($sumLines -join "`n") + "`n"
    [System.IO.File]::WriteAllText((Join-Path $targetDir "SHA256SUMS.txt"), $lfContent, $utf8NoBom)

    Write-Host "Air-gap bundle exported successfully to: $targetDir"
}

function Invoke-Load {
    $srcDir = $InputDir
    if ([string]::IsNullOrWhiteSpace($srcDir)) {
        $srcDir = Join-Path $RepoRoot "dist\aegis-airgap-bundle"
    }
    $srcDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($srcDir)

    $archivePath = ""
    $gzCandidate = Join-Path $srcDir "aegis-images.tar.gz"
    $tarCandidate = Join-Path $srcDir "aegis-images.tar"
    if (Test-Path -LiteralPath $gzCandidate -PathType Leaf) {
        $archivePath = $gzCandidate
    } elseif (Test-Path -LiteralPath $tarCandidate -PathType Leaf) {
        $archivePath = $tarCandidate
    }

    Write-Host "[AEGIS airgap load]"
    Write-Host "  Input dir:       $srcDir"
    Write-Host "  Skip verify:     $($SkipVerify.IsPresent)"
    if ([string]::IsNullOrEmpty($archivePath)) {
        Write-Host "  Image archive:   <auto-detect aegis-images.tar[.gz]>"
    } else {
        Write-Host "  Image archive:   $archivePath"
    }

    if ($DryRun) {
        $displayArchive = $archivePath
        if ([string]::IsNullOrEmpty($displayArchive)) {
            $displayArchive = Join-Path $srcDir "aegis-images.tar.gz"
        }
        Write-Host "[DRY-RUN] Would verify $(Join-Path $srcDir 'SHA256SUMS.txt')"
        Write-Host "[DRY-RUN] Would run: docker load -i $displayArchive"
        Write-Host "[DRY-RUN] Next steps on air-gapped host:"
        Write-Host "  Set-Location '$srcDir'"
        Write-Host "  Copy-Item .env.example .env   # set UPSTREAM_URL, REDIS_PASSWORD, SOC_API_KEY, ADMIN_PASSWORD, SESSION_SECRET"
        Write-Host "  docker compose -f docker-compose.prod.yml up -d --no-build --pull never"
        return
    }

    if (-not (Test-Path -LiteralPath $srcDir -PathType Container)) {
        throw "Input directory not found: $srcDir"
    }
    if ([string]::IsNullOrEmpty($archivePath)) {
        throw "Neither aegis-images.tar.gz nor aegis-images.tar found in $srcDir"
    }

    if (-not $SkipVerify) {
        $sumsFile = Join-Path $srcDir "SHA256SUMS.txt"
        if (-not (Test-Path -LiteralPath $sumsFile -PathType Leaf)) {
            throw "SHA256SUMS.txt not found in $srcDir (pass -SkipVerify to bypass)"
        }
        Write-Host "Verifying SHA-256 checksums..."
        $lines = Get-Content -LiteralPath $sumsFile -Encoding UTF8
        foreach ($line in $lines) {
            if ([string]::IsNullOrWhiteSpace($line)) { continue }
            if ($line -notmatch '^([0-9a-fA-F]{64})\s+\*?(.+)$') {
                throw "Malformed SHA256SUMS.txt line: $line"
            }
            $expected = $Matches[1].ToLowerInvariant()
            $rel = $Matches[2].Trim()
            if ($rel.StartsWith("/") -or $rel.StartsWith("\") -or $rel -match '(^|[\\/])\.\.([\\/]|$)' -or $rel -match '^[A-Za-z]:') {
                throw "Unsafe relative path in SHA256SUMS.txt: $rel"
            }
            $fullPath = Join-Path $srcDir ($rel -replace "/", "\")
            if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
                throw "Missing file listed in SHA256SUMS.txt: $rel"
            }
            $actual = Get-LowerSha256 -FilePath $fullPath
            if ($actual -ne $expected) {
                throw "SHA-256 mismatch for $rel (expected $expected, got $actual)"
            }
            Write-Host "  OK  $rel"
        }
    }

    if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
        throw "docker CLI is required for load."
    }

    Write-Host "Loading Docker images from $archivePath..."
    & docker load -i $archivePath
    if ($LASTEXITCODE -ne 0) { throw "docker load failed ($LASTEXITCODE)" }

    Write-Host ""
    Write-Host "Air-gap images loaded successfully."
    Write-Host "Bring up AEGIS offline with:"
    Write-Host "  Set-Location '$srcDir'"
    Write-Host "  Copy-Item .env.example .env"
    Write-Host "  # Edit .env: set UPSTREAM_URL, REDIS_PASSWORD, SOC_API_KEY, ADMIN_PASSWORD, SESSION_SECRET"
    Write-Host "  docker compose -f docker-compose.prod.yml up -d --no-build --pull never"
}

if ($Mode -eq "export") {
    Invoke-Export
} else {
    Invoke-Load
}
