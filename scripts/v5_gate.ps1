param(
    [switch]$RunLegacyV4
)

$ErrorActionPreference = 'Stop'
$env:RUSTFLAGS = '-D warnings'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Invoke-Cargo {
    param([string[]]$Arguments)
    Push-Location $repoRoot
    try {
        & cargo +1.96.0 @Arguments
        if ($LASTEXITCODE -ne 0) {
            throw "cargo +1.96.0 $($Arguments -join ' ') failed with exit code $LASTEXITCODE"
        }
    } finally {
        Pop-Location
    }
}

Write-Host '=== [1/5] Code hygiene, line budget (<=450), path/secret & git diff checks ==='
$rsFiles = Get-ChildItem -Recurse -Include *.rs -Path (Join-Path $repoRoot 'crates'), (Join-Path $repoRoot 'optee') |
    Where-Object { $_.FullName -notmatch '\\target\\' -and $_.FullName -notmatch '\\vendor\\' }

$maxLines = 0
$maxFile = ''
$overLimit = @()
$deadCodeHits = @()
$ignoreHits = @()

foreach ($f in $rsFiles) {
    $lines = @(Get-Content -LiteralPath $f.FullName)
    $count = $lines.Count
    $rel = $f.FullName.Substring($repoRoot.Length + 1)
    if ($count -gt $maxLines) {
        $maxLines = $count
        $maxFile = $rel
    }
    if ($count -gt 450) {
        $overLimit += "$rel ($count lines)"
    }
    $raw = $lines -join "`n"
    if ($rel -match '(^|\\)src\\' -and $raw -match '#!?\[allow\(dead_code\)\]') {
        $deadCodeHits += $rel
    }
    if ($raw -match '#\[ignore\b') {
        $ignoreHits += $rel
    }
}

if ($overLimit.Count -gt 0) {
    throw "Rust files exceeding 450-line budget:`n$($overLimit -join "`n")"
}
if ($deadCodeHits.Count -gt 0) {
    throw "Forbidden allow(dead_code) in src/:`n$($deadCodeHits -join "`n")"
}
if ($ignoreHits.Count -gt 0) {
    throw "Forbidden #[ignore] in .rs files:`n$($ignoreHits -join "`n")"
}
Write-Host "Rust hygiene OK: $($rsFiles.Count) files checked; max = $maxLines lines ($maxFile); 0 allow(dead_code) in src/; 0 #[ignore]."

Push-Location $repoRoot
try {
    & git diff --check
    if ($LASTEXITCODE -ne 0) {
        throw "git diff --check failed with exit code $LASTEXITCODE"
    }
    & git diff --cached --check
    if ($LASTEXITCODE -ne 0) {
        throw "git diff --cached --check failed with exit code $LASTEXITCODE"
    }

    $committedRange = $null
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $headSha = (& git rev-parse --verify HEAD 2>$null)
        if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($headSha)) {
            $headSha = $headSha.Trim()
            if (-not [string]::IsNullOrWhiteSpace($env:GITHUB_BASE_REF)) {
                $baseRef = "origin/$($env:GITHUB_BASE_REF)"
                $baseSha = (& git rev-parse --verify $baseRef 2>$null)
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($baseSha)) {
                    $mb = (& git merge-base $baseRef HEAD 2>$null)
                    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($mb)) {
                        $committedRange = "$($mb.Trim())..HEAD"
                    }
                }
            }
            if ($null -eq $committedRange) {
                $mainSha = (& git rev-parse --verify origin/main 2>$null)
                if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($mainSha) -and $mainSha.Trim() -ne $headSha) {
                    $mb = (& git merge-base origin/main HEAD 2>$null)
                    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($mb)) {
                        $committedRange = "$($mb.Trim())..HEAD"
                    }
                }
            }
            if ($null -eq $committedRange) {
                $null = (& git rev-parse --verify HEAD~1 2>$null)
                if ($LASTEXITCODE -eq 0) {
                    $committedRange = 'HEAD~1..HEAD'
                }
            }
        }
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if ($null -ne $committedRange) {
        & git diff --check $committedRange
        if ($LASTEXITCODE -ne 0) {
            throw "git diff --check $committedRange failed with exit code $LASTEXITCODE"
        }
    } else {
        Write-Host 'Skipping committed-range git diff --check on root/shallow commit.'
    }

    $tracked = & git ls-files
    if ($LASTEXITCODE -ne 0) {
        throw 'git ls-files failed'
    }
    $winUserRx = '[A-Za-z]:' + '[/\\]' + 'Users' + '[/\\]'
    $winWorkRx = '[A-Za-z]:' + '[/\\]' + 'my_work' + '[/\\]'
    $linUserRx = '/home/' + 'wyd' + '(/|\b)'
    $pathHits = @()
    foreach ($rel in $tracked) {
        $full = Join-Path $repoRoot ($rel -replace '/', '\')
        if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
        $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
        if ($ext -in @('.png', '.jpg', '.jpeg', '.bin', '.ta', '.tar', '.gz', '.zip', '.ssz', '.pdf')) { continue }
        $content = Get-Content -LiteralPath $full -Raw -ErrorAction SilentlyContinue
        if ($null -eq $content) { continue }
        if ($content -match $winUserRx -or $content -match $winWorkRx -or $content -match $linUserRx) {
            $pathHits += $rel
        }
    }
    if ($pathHits.Count -gt 0) {
        throw "Personal machine path detected in tracked files:`n$($pathHits -join "`n")"
    }
} finally {
    Pop-Location
}

Write-Host '=== [2/5] Running scripts/v5_audit.ps1 ==='
& (Join-Path $PSScriptRoot 'v5_audit.ps1')

Write-Host '=== [3/5] Workspace --all-targets & #![no_std] checks across all 3 feature profiles ==='
Invoke-Cargo @('check', '--workspace', '--all-targets', '--locked')
Invoke-Cargo @('check', '--workspace', '--all-targets', '--locked', '--features', 'experimental-suites')
Invoke-Cargo @('check', '-p', 'tz-signer-core', '-p', 'tz-signer-http', '-p', 'tz-admin-cli', '-p', 'tz-signer-tests', '--all-targets', '--locked', '--features', 'experimental-suites,v25-dev-unlocked')
Invoke-Cargo @('check', '--manifest-path', 'crates/keccak256_v25/Cargo.toml', '--no-default-features', '--locked')
Invoke-Cargo @('check', '--manifest-path', 'crates/lean_xmss_v25/Cargo.toml', '--no-default-features', '--locked')
Invoke-Cargo @('check', '--manifest-path', 'crates/tz-v5/Cargo.toml', '--no-default-features', '--locked')
Invoke-Cargo @('check', '--manifest-path', 'crates/tz-v5/Cargo.toml', '--no-default-features', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('check', '-p', 'tz-signer-wire', '--no-default-features', '--locked')
Invoke-Cargo @('check', '-p', 'tz-signer-wire', '--no-default-features', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('check', '-p', 'tz-signer-core', '--no-default-features', '--locked')
Invoke-Cargo @('check', '-p', 'tz-signer-core', '--no-default-features', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('check', '-p', 'tz-signer-core', '--no-default-features', '--features', 'experimental-suites,v25-dev-unlocked', '--locked')

Write-Host '=== [4/5] Standalone crate tests (keccak256_v25, lean_xmss_v25, tz-v5) ==='
Invoke-Cargo @('test', '--manifest-path', 'crates/keccak256_v25/Cargo.toml', '--locked')
Invoke-Cargo @('test', '--manifest-path', 'crates/lean_xmss_v25/Cargo.toml', '--locked')
Invoke-Cargo @('test', '--manifest-path', 'crates/tz-v5/Cargo.toml', '--locked')
Invoke-Cargo @('test', '--manifest-path', 'crates/tz-v5/Cargo.toml', '--features', 'experimental-suites', '--locked')

Write-Host '=== [5/5] Workspace tests across default, experimental-suites, and v25-dev-unlocked ==='
Invoke-Cargo @('test', '--workspace', '--locked')

Invoke-Cargo @('test', '-p', 'tz-signer-wire', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('test', '-p', 'tz-signer-core', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('test', '-p', 'tz-signer-http', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('test', '-p', 'tz-admin-cli', '--features', 'experimental-suites', '--locked')
Invoke-Cargo @('test', '-p', 'tz-signer-tests', '--features', 'experimental-suites', '--locked')

Invoke-Cargo @('test', '-p', 'tz-signer-core', '--features', 'experimental-suites,v25-dev-unlocked', '--locked')
Invoke-Cargo @('test', '-p', 'tz-signer-http', '--features', 'experimental-suites,v25-dev-unlocked', '--locked')
Invoke-Cargo @('test', '-p', 'tz-admin-cli', '--features', 'experimental-suites,v25-dev-unlocked', '--locked')
Invoke-Cargo @('test', '-p', 'tz-signer-tests', '--features', 'experimental-suites,v25-dev-unlocked', '--locked')

if ($RunLegacyV4) {
    Write-Host 'Running legacy V4 suites explicitly. These suites require the V4 PQ production gate and are excluded from the V5 default gate.'
    Invoke-Cargo @('test', '-p', 'tz-admin-cli', '--features', 'legacy-v4-tests', '--locked')
    Invoke-Cargo @('test', '-p', 'tz-signer-core', '--features', 'legacy-v4-tests', '--locked')
    Invoke-Cargo @('test', '-p', 'tz-signer-http', '--features', 'legacy-v4-tests', '--locked')
    Invoke-Cargo @('test', '-p', 'tz-signer-tests', '--features', 'legacy-v4-tests', '--locked')
}

Write-Host 'V5 gate PASSED.'
