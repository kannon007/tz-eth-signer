$ErrorActionPreference = 'Stop'
$env:RUSTFLAGS = '-D warnings'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$out = Join-Path $env:TEMP 'tz-v5-audit'
if (Test-Path -LiteralPath $out) {
    Remove-Item -LiteralPath $out -Recurse -Force
}
New-Item -ItemType Directory -Force $out | Out-Null

function Invoke-CargoCapture {
    param([string]$Name, [string[]]$Arguments)
    $path = Join-Path $out $Name
    $errPath = Join-Path $out ($Name + '.stderr')
    $old = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    Push-Location $repoRoot
    try {
        & cargo +1.96.0 @Arguments 1> $path 2> $errPath
        $code = $LASTEXITCODE
    } finally {
        Pop-Location
        $ErrorActionPreference = $old
    }
    if ($code -ne 0) {
        $errTail = (Get-Content -LiteralPath $errPath -Tail 40 -ErrorAction SilentlyContinue) -join "`n"
        $outTail = (Get-Content -LiteralPath $path -Tail 40 -ErrorAction SilentlyContinue) -join "`n"
        throw "cargo command failed for $Name (exit $code):`n$errTail`n$outTail"
    }
    return (Get-Content -LiteralPath $path -Raw)
}

function Assert-TreeAbsent {
    param([string]$Label, [string]$TreeText, [string[]]$ForbiddenPatterns)
    foreach ($pat in $ForbiddenPatterns) {
        if ($TreeText -match $pat) {
            throw "G1 isolation failure in [$Label]: found forbidden pattern '$pat'"
        }
    }
}

function Assert-TreePresent {
    param([string]$Label, [string]$TreeText, [string[]]$RequiredPatterns)
    foreach ($pat in $RequiredPatterns) {
        if ($TreeText -notmatch $pat) {
            throw "G1 reachability failure in [$Label]: missing required pattern '$pat'"
        }
    }
}

function Get-Sha256Hex {
    param([string]$FilePath)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($FilePath)
    try {
        $bytes = $sha.ComputeHash($stream)
        return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $stream.Dispose()
        $sha.Dispose()
    }
}

function Assert-ThreadpoolOnlyUnderBlstNoThreads {
    param([string]$Label, [string]$InverseTreeText)
    if ($InverseTreeText -notmatch 'blst feature "no-threads"') {
        throw "G1 TA inverse check failed in [$Label]: missing 'blst feature `"no-threads`"'"
    }
    $stack = New-Object System.Collections.Generic.List[object]
    $directParents = New-Object System.Collections.Generic.HashSet[string]
    $sawRoot = $false
    foreach ($rawLine in ($InverseTreeText -split "`r?`n")) {
        $line = $rawLine.Trim()
        if ($line.Length -eq 0) { continue }
        if ($line -notmatch '^(\d+)(.+)$') {
            throw "G1 TA inverse check failed in [$Label]: unparseable line '$line'"
        }
        $depth = [int]$Matches[1]
        $node = $Matches[2].Trim()
        while ($stack.Count -gt 0 -and $stack[$stack.Count - 1].Depth -ge $depth) {
            $stack.RemoveAt($stack.Count - 1)
        }
        $isTp = $node.StartsWith('threadpool ')
        if ($depth -eq 0) {
            if (-not $isTp) {
                throw "G1 TA inverse check failed in [$Label]: unexpected root node '$node'"
            }
            $sawRoot = $true
            $stack.Add([PSCustomObject]@{ Depth = $depth; IsTp = $true })
        } elseif ($stack.Count -gt 0 -and $stack[$stack.Count - 1].IsTp) {
            if ($isTp) {
                $stack.Add([PSCustomObject]@{ Depth = $depth; IsTp = $true })
            } else {
                $crateName = ($node -split '\s+')[0]
                [void]$directParents.Add($crateName)
                $stack.Add([PSCustomObject]@{ Depth = $depth; IsTp = $false })
            }
        } else {
            $stack.Add([PSCustomObject]@{ Depth = $depth; IsTp = $false })
        }
    }
    $parents = @($directParents)
    if (-not $sawRoot -or $parents.Count -ne 1 -or $parents[0] -ne 'blst') {
        $joined = ($parents | Sort-Object) -join ', '
        throw "G1 TA inverse check failed in [$Label]: expected unique direct parent 'blst', got [$joined]"
    }
}

Write-Host '=== [1/5] Toolchain & workspace check ==='
$rust = & rustc +1.96.0 --version
Set-Content -Path (Join-Path $out 'rustc-version.txt') -Value $rust
[void](Invoke-CargoCapture 'workspace-check.txt' @('check', '--workspace', '--locked'))

Write-Host '=== [2/5] G1 dependency-tree isolation across all manifests ==='
$defaultForbidden = @('\btz-v5\b', '\blean_xmss_v25\b', '\bkeccak256_v25\b', '\btest-utils\b')
$taHostForbidden = @('\btokio\b', '\bserde_json\b', '\baxum\b', '\brayon\b', '\btest-utils\b', 'feature "std"')
$expRequired = @('\btz-v5\b', '\blean_xmss_v25\b', '\bkeccak256_v25\b')
$taTarget = 'aarch64-unknown-linux-gnu'

$coreTree = Invoke-CargoCapture 'core-tree-default.txt' @('tree', '-p', 'tz-signer-core', '-e', 'normal', '--locked')
Assert-TreeAbsent 'core-tree-default' $coreTree $defaultForbidden

$wireTree = Invoke-CargoCapture 'wire-tree-default.txt' @('tree', '-p', 'tz-signer-wire', '-e', 'normal', '--locked')
Assert-TreeAbsent 'wire-tree-default' $wireTree $defaultForbidden

$httpTree = Invoke-CargoCapture 'http-tree-default.txt' @('tree', '-p', 'tz-signer-http', '-e', 'normal', '--locked')
Assert-TreeAbsent 'http-tree-default' $httpTree $defaultForbidden

$cliTree = Invoke-CargoCapture 'cli-tree-default.txt' @('tree', '-p', 'tz-admin-cli', '-e', 'normal', '--locked')
Assert-TreeAbsent 'cli-tree-default' $cliTree $defaultForbidden

$taDefaultInv = Invoke-CargoCapture 'ta-tree-default-inv.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--target', $taTarget, '--locked', '-e', 'normal,features', '-i', 'threadpool', '--prefix', 'depth')
Assert-ThreadpoolOnlyUnderBlstNoThreads 'ta-tree-default' $taDefaultInv
$taDefaultTree = Invoke-CargoCapture 'ta-tree-default.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--target', $taTarget, '--locked', '-e', 'normal,features', '--prune', 'threadpool')
Assert-TreeAbsent 'ta-tree-default' $taDefaultTree ($defaultForbidden + $taHostForbidden)

$taExpInv = Invoke-CargoCapture 'ta-tree-exp-inv.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--features', 'experimental-suites', '--target', $taTarget, '--locked', '-e', 'normal,features', '-i', 'threadpool', '--prefix', 'depth')
Assert-ThreadpoolOnlyUnderBlstNoThreads 'ta-tree-exp' $taExpInv
$taExpTree = Invoke-CargoCapture 'ta-tree-exp.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--features', 'experimental-suites', '--target', $taTarget, '--locked', '-e', 'normal,features', '--prune', 'threadpool')
Assert-TreePresent 'ta-tree-exp' $taExpTree $expRequired
Assert-TreeAbsent 'ta-tree-exp' $taExpTree $taHostForbidden

$taDevInv = Invoke-CargoCapture 'ta-tree-dev-inv.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--features', 'experimental-suites,v25-dev-unlocked', '--target', $taTarget, '--locked', '-e', 'normal,features', '-i', 'threadpool', '--prefix', 'depth')
Assert-ThreadpoolOnlyUnderBlstNoThreads 'ta-tree-dev' $taDevInv
$taDevTree = Invoke-CargoCapture 'ta-tree-dev.txt' @('tree', '--manifest-path', 'crates/tz-signer-ta/Cargo.toml', '--features', 'experimental-suites,v25-dev-unlocked', '--target', $taTarget, '--locked', '-e', 'normal,features', '--prune', 'threadpool')
Assert-TreePresent 'ta-tree-dev' $taDevTree $expRequired
Assert-TreeAbsent 'ta-tree-dev' $taDevTree $taHostForbidden

$qemuDefaultTree = Invoke-CargoCapture 'qemu-tree-default.txt' @('tree', '--manifest-path', 'optee/qemu-harness/Cargo.toml', '-e', 'normal', '--locked')
Assert-TreeAbsent 'qemu-tree-default' $qemuDefaultTree @('\btz-v5\b', '\blean_xmss_v25\b', '\bkeccak256_v25\b')

Write-Host '=== [3/5] Production PQ fail-closed gate & build default ==='
$tzV5Lib = Get-Content -LiteralPath (Join-Path $repoRoot 'crates\tz-v5\src\lib.rs') -Raw
if ($tzV5Lib -notmatch 'pub const fn production_pq_enabled\(\) -> bool \{\s*false\s*\}') {
    throw 'tz_v5::production_pq_enabled() must return false'
}
[void](Invoke-CargoCapture 'tz-v5-gate-test.txt' @('test', '--manifest-path', 'crates/tz-v5/Cargo.toml', '--locked', 'pq_gate_remains_closed'))

$buildSh = Get-Content -LiteralPath (Join-Path $repoRoot 'optee\scripts\build_ta_and_http.sh') -Raw
if ($buildSh -notmatch 'TA_FEATURES="\$\{TA_FEATURES:-\}"') {
    throw 'optee/scripts/build_ta_and_http.sh must default TA_FEATURES="${TA_FEATURES:-}"'
}
if ($buildSh -notmatch 'HARNESS_FEATURES="\$\{HARNESS_FEATURES:-\}"') {
    throw 'optee/scripts/build_ta_and_http.sh must default HARNESS_FEATURES="${HARNESS_FEATURES:-}"'
}

Write-Host '=== [4/5] Prototype removal, dead-symbol & panic-free invariants ==='
foreach ($removedDir in @('offline-v5', 'tools')) {
    if (Test-Path -LiteralPath (Join-Path $repoRoot $removedDir)) {
        throw "Removed prototype directory still exists: $removedDir"
    }
}

$rsFiles = Get-ChildItem -Recurse -Include *.rs -Path (Join-Path $repoRoot 'crates'), (Join-Path $repoRoot 'optee') |
    Where-Object { $_.FullName -notmatch '\\target\\' -and $_.FullName -notmatch '\\vendor\\' }

$bannedSymbols = @('V25Registry', 'offline-v5', 'v5_isolated_qemu', 'QEMU_V5_ONLY', 'compute_payload_signing_root_v25')
foreach ($f in $rsFiles) {
    $raw = Get-Content -LiteralPath $f.FullName -Raw
    foreach ($sym in $bannedSymbols) {
        if ($raw -match [regex]::Escape($sym)) {
            throw "Forbidden legacy/prototype symbol '$sym' found in $($f.FullName)"
        }
    }
}

$panicFreeWire = @(
    'crates\tz-signer-wire\src\pq_v25.rs',
    'crates\tz-signer-wire\src\pq_v25_ext.rs',
    'crates\tz-signer-wire\src\admin_auth_v25.rs'
)
foreach ($rel in $panicFreeWire) {
    $raw = Get-Content -LiteralPath (Join-Path $repoRoot $rel) -Raw
    if ($raw -match 'assert_eq!') {
        throw "Forbidden assert_eq! found in panic-free wire file $rel"
    }
}

$cliSrcFiles = @(Get-ChildItem -Recurse -Include *.rs -Path (Join-Path $repoRoot 'crates\tz-admin-cli\src'))
foreach ($f in $cliSrcFiles) {
    $raw = Get-Content -LiteralPath $f.FullName -Raw
    if ($raw -match 'unwrap_or\(1\)') {
        throw "Forbidden unwrap_or(1) nonce fallback found in $($f.FullName)"
    }
}

$cliRsPath = Join-Path $repoRoot 'crates\tz-admin-cli\src\cli.rs'
$cliRsRaw = Get-Content -LiteralPath $cliRsPath -Raw
$forbiddenSecretFields = '(?m)\b(pq_psk|password|bls_sk|xmss_seed|vrf_seed|backup_x25519_sk|backup_pq_psk)\s*:'
$forbiddenSecretLong = 'long\s*=\s*"(pq-psk|password|bls-sk|xmss-seed|vrf-seed|backup-x25519-sk|backup-pq-psk)"'
$forbiddenSecretFlags = '--(pq-psk|password|bls-sk|xmss-seed|vrf-seed|backup-x25519-sk|backup-pq-psk)(?![A-Za-z0-9_-])'
if ($cliRsRaw -match $forbiddenSecretFields -or $cliRsRaw -match $forbiddenSecretLong -or $cliRsRaw -match $forbiddenSecretFlags) {
    throw "Forbidden plaintext secret CLI flag detected in crates/tz-admin-cli/src/cli.rs ($($Matches[0]))"
}

Write-Host '=== [5/5] Test vector MANIFEST integrity & audit checksums ==='
$manifestPath = Join-Path $repoRoot 'test-vectors\MANIFEST.json'
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
$xmssVec = $manifest.sources.lean_xmss
$vecDir = Join-Path $repoRoot ($xmssVec.local_dir -replace '/', '\')
$vecCount = 0
foreach ($prop in $xmssVec.files.PSObject.Properties) {
    $vp = Join-Path $vecDir $prop.Name
    if (-not (Test-Path -LiteralPath $vp)) {
        throw "Missing lean_xmss vector file: $vp"
    }
    $len = (Get-Item -LiteralPath $vp).Length
    if ($len -ne $prop.Value.bytes) {
        throw "Vector byte length mismatch for $($prop.Name): $len != $($prop.Value.bytes)"
    }
    $sha = Get-Sha256Hex -FilePath $vp
    if ($sha -ne $prop.Value.sha256.ToLowerInvariant()) {
        throw "Vector SHA-256 mismatch for $($prop.Name): $sha != $($prop.Value.sha256)"
    }
    $vecCount++
}

$hashes = Get-ChildItem -LiteralPath $out -File |
    Where-Object { $_.Name -ne 'SHA256SUMS.txt' } |
    Sort-Object -Property Name |
    ForEach-Object {
        [PSCustomObject]@{
            Algorithm = 'SHA256'
            Hash      = Get-Sha256Hex -FilePath $_.FullName
            File      = $_.Name
        }
    }
$hashes | Format-Table -AutoSize | Out-String -Width 4096 | Set-Content -Path (Join-Path $out 'SHA256SUMS.txt')

Write-Host "V5 audit PASSED: G1 isolation (8 trees), PQ fail-closed gate, 0 banned/panic/fallback/plaintext-secret-flag hits, $vecCount/5 vectors verified. Scratch logs in $out"
