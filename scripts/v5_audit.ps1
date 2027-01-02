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

function Get-Sha256HexBytes {
    param([byte[]]$Data)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = $sha.ComputeHash($Data)
        return ([System.BitConverter]::ToString($bytes) -replace '-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

Write-Host '=== [1/7] Toolchain & workspace check ==='
$rust = & rustc +1.96.0 --version
Set-Content -Path (Join-Path $out 'rustc-version.txt') -Value $rust
[void](Invoke-CargoCapture 'workspace-check.txt' @('check', '--workspace', '--locked'))

Write-Host '=== [2/7] G1 dependency-tree isolation across all manifests ==='
$defaultForbidden = @('\btz-v5\b', '\blean_xmss_v25\b', '\bkeccak256_v25\b', '\btest-utils\b', '\btz-test-support\b')
$taHostForbidden = @('\btokio\b', '\bserde_json\b', '\baxum\b', '\brayon\b', '\btest-utils\b', '\btz-test-support\b', 'feature "std"')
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
Assert-TreeAbsent 'qemu-tree-default' $qemuDefaultTree @('\btz-v5\b', '\blean_xmss_v25\b', '\bkeccak256_v25\b', '\btz-test-support\b')

Write-Host '=== [3/7] Production PQ fail-closed gate & build default ==='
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

Write-Host '=== [4/7] Prototype removal, dead-symbol, anti-resurrection & panic-free invariants ==='
foreach ($removedPath in @(
    'offline-v5',
    'tools',
    'optee\scripts\v4_qemu_verify.py',
    'optee\scripts\v4_mtls_qemu_smoke.py',
    'crates\tz-signer-core\src\crypto\xmss.rs'
)) {
    if (Test-Path -LiteralPath (Join-Path $repoRoot $removedPath)) {
        throw "Removed legacy/prototype path must not exist: $removedPath"
    }
}

$rsFiles = Get-ChildItem -Recurse -Include *.rs -Path (Join-Path $repoRoot 'crates'), (Join-Path $repoRoot 'optee') |
    Where-Object { $_.FullName -notmatch '\\target\\' -and $_.FullName -notmatch '\\vendor\\' }

$bannedSymbols = @(
    'V25Registry',
    'offline-v5',
    'v5_isolated_qemu',
    'QEMU_V5_ONLY',
    'compute_payload_signing_root_v25',
    'CMD_EXPORT_PUBLIC_LEAVES',
    'CMD_DERIVE_R0',
    'CMD_FINALIZE_TREE',
    'SCHEME_LEAN_XMSS',
    'SCHEME_DUAL_BLS_XMSS',
    'legacy-v4-tests',
    'legacy-v4-bench'
)
foreach ($f in $rsFiles) {
    $raw = Get-Content -LiteralPath $f.FullName -Raw
    $rel = $f.FullName.Substring($repoRoot.Length + 1)
    foreach ($sym in $bannedSymbols) {
        if ($sym -eq 'CMD_FINALIZE_TREE') {
            if ($raw -match '\bCMD_FINALIZE_TREE\b') {
                throw "Forbidden legacy/prototype symbol '$sym' found in $($f.FullName)"
            }
        } elseif ($raw -match [regex]::Escape($sym)) {
            throw "Forbidden legacy/prototype symbol '$sym' found in $($f.FullName)"
        }
    }
    if ($rel -match '^crates\\[^\\]+\\src\\' -and $raw -match '/api/v1/pq/') {
        throw "Forbidden legacy V4 PQ route '/api/v1/pq/' found in $rel"
    }
}

$cargoTomls = Get-ChildItem -Recurse -Filter 'Cargo.toml' -Path $repoRoot |
    Where-Object { $_.FullName -notmatch '\\target\\' -and $_.FullName -notmatch '\\vendor\\' }
foreach ($ct in $cargoTomls) {
    $raw = Get-Content -LiteralPath $ct.FullName -Raw
    if ($raw -match 'leanEthereum/leanVM\.git' -or $raw -match '283686575c4e81790591d2c6e3ed21c69c0e3bbe') {
        throw "Forbidden legacy leanVM Git dependency found in $($ct.FullName)"
    }
    if ($raw -match '(?m)\bgit\s*=') {
        throw "Forbidden Git dependency ('git =') found in $($ct.FullName)"
    }
}

$panicFreeWire = @(
    'crates\tz-signer-wire\src\pq_v25.rs',
    'crates\tz-signer-wire\src\pq_v25_ext.rs',
    'crates\tz-signer-wire\src\pq_v25_handover.rs',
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

Write-Host '=== [5/7] Test vector MANIFEST integrity ==='
$manifestPath = Join-Path $repoRoot 'test-vectors\MANIFEST.json'
$manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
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

Write-Host '=== [6/7] Repository Markdown relative link audit (hash-pinned upstream exclusions) ==='
$waiverPath = Join-Path $repoRoot 'audit\scanner_waivers.json'
if (-not (Test-Path -LiteralPath $waiverPath)) {
    throw "Missing auditable waiver manifest: $waiverPath"
}
$waiverDoc = [System.IO.File]::ReadAllText($waiverPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
$utf8 = [System.Text.Encoding]::UTF8

$mdExclusions = @{}
foreach ($ex in $waiverDoc.immutable_markdown_link_exclusions) {
    $exRel = $ex.path
    $exFull = Join-Path $repoRoot ($exRel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $exFull -PathType Leaf)) {
        throw "Missing immutable Markdown exclusion file: $exRel"
    }
    $diskSha = Get-Sha256Hex -FilePath $exFull
    if ($diskSha -ne $ex.file_sha256.ToLowerInvariant()) {
        throw "Hash drift on excluded spec ${exRel}: disk=$diskSha != waiver=$($ex.file_sha256)"
    }
    $manifestSha = $manifest.sources.($ex.manifest_source_key).sha256.ToLowerInvariant()
    if ($diskSha -ne $manifestSha) {
        throw "MANIFEST mismatch on excluded spec ${exRel}: disk=$diskSha != manifest=$manifestSha"
    }
    $mdExclusions[$exRel] = @($ex.expected_upstream_links | ForEach-Object { "$($_.line):$($_.target)" })
}

Push-Location $repoRoot
try {
    $mdFiles = @(& git ls-files '*.md')
    if ($LASTEXITCODE -ne 0) { throw 'git ls-files *.md failed' }
    $trackedAll = @(& git ls-files)
    if ($LASTEXITCODE -ne 0) { throw 'git ls-files failed' }
} finally {
    Pop-Location
}

$linkRx = [regex]'!?\[[^\]]*\]\(([^)]+)\)'
$inlineCodeRx = [regex]'`[^`]*`'
$repoDocCount = 0
$repoLinkCount = 0
$excludedLinkCount = 0
$brokenLinks = New-Object System.Collections.Generic.List[string]

foreach ($rel in $mdFiles) {
    $full = Join-Path $repoRoot ($rel -replace '/', '\')
    $text = [System.IO.File]::ReadAllText($full, $utf8) -replace "`r`n", "`n"
    $lines = $text -split "`n"
    $inFence = $false
    $foundLinks = New-Object System.Collections.Generic.List[string]
    $foundParts = New-Object System.Collections.Generic.List[object]
    for ($idx = 0; $idx -lt $lines.Length; $idx++) {
        $line = $lines[$idx]
        $trimmed = $line.TrimStart()
        if ($trimmed.StartsWith('```') -or $trimmed.StartsWith('~~~')) {
            $inFence = -not $inFence
            continue
        }
        if ($inFence) { continue }
        $cleaned = $inlineCodeRx.Replace($line, '')
        foreach ($m in $linkRx.Matches($cleaned)) {
            $raw = $m.Groups[1].Value.Trim()
            if ($raw.StartsWith('<') -and $raw.EndsWith('>')) {
                $raw = $raw.Substring(1, $raw.Length - 2).Trim()
            }
            $target = if ($raw.Length -gt 0) { ($raw -split '\s+')[0] } else { '' }
            if ($target.Length -eq 0 -or $target -match '^(?:https?://|mailto:|#)') { continue }
            $pathPart = ($target -split '#', 2)[0]
            if ($pathPart.Length -eq 0) { continue }
            $ln = $idx + 1
            $foundLinks.Add("${ln}:${pathPart}")
            $foundParts.Add([PSCustomObject]@{ Line = $ln; Path = $pathPart })
        }
    }
    if ($mdExclusions.ContainsKey($rel)) {
        $expectedStr = $mdExclusions[$rel] -join '|'
        $foundStr = ($foundLinks.ToArray()) -join '|'
        if ($foundStr -ne $expectedStr) {
            throw "Upstream link drift in hash-pinned ${rel}: found=[$foundStr] != expected=[$expectedStr]"
        }
        $excludedLinkCount += $foundLinks.Count
    } else {
        $repoDocCount++
        $parentDir = [System.IO.Path]::GetDirectoryName($full)
        foreach ($item in $foundParts) {
            $repoLinkCount++
            $resolved = [System.IO.Path]::GetFullPath((Join-Path $parentDir ($item.Path -replace '/', '\')))
            if (-not (Test-Path -LiteralPath $resolved)) {
                $brokenLinks.Add("${rel}:$($item.Line) -> $($item.Path)")
            }
        }
    }
}
if ($brokenLinks.Count -gt 0) {
    throw ("Broken repository Markdown relative links:`n" + ($brokenLinks -join "`n"))
}
Write-Host "Markdown link audit PASSED: $repoDocCount repo docs ($repoLinkCount links, 0 broken); $($mdExclusions.Count) hash-pinned immutable upstream spec excluded ($excludedLinkCount upstream-relative links)"

Write-Host '=== [7/7] Auditable zero-secret & zero-personal-path scan (hash-pinned waivers) ==='
$secretWaivers = @{}
foreach ($w in $waiverDoc.secret_scanner_waivers) {
    $wRel = $w.path
    $wLine = [int]$w.line
    $wFull = Join-Path $repoRoot ($wRel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $wFull -PathType Leaf)) {
        throw "Waived file missing: $wRel"
    }
    $lfText = [System.IO.File]::ReadAllText($wFull, $utf8) -replace "`r`n", "`n"
    $lfSha = Get-Sha256HexBytes -Data ($utf8.GetBytes($lfText))
    if ($lfSha -ne $w.file_sha256_lf.ToLowerInvariant()) {
        throw "Waiver file hash drift on ${wRel}: disk=$lfSha != waiver=$($w.file_sha256_lf)"
    }
    $wLines = $lfText -split "`n"
    if ($wLine -lt 1 -or $wLine -gt $wLines.Length) {
        throw "Waiver line out of range: ${wRel}:${wLine}"
    }
    $lineSha = Get-Sha256HexBytes -Data ($utf8.GetBytes($wLines[$wLine - 1].Trim()))
    if ($lineSha -ne $w.line_sha256.ToLowerInvariant()) {
        throw "Waiver line hash drift on ${wRel}:${wLine}: disk=$lineSha != waiver=$($w.line_sha256)"
    }
    $wKey = "${wRel}:${wLine}"
    if ($secretWaivers.ContainsKey($wKey)) {
        throw "Duplicate secret waiver entry: $wKey"
    }
    $secretWaivers[$wKey] = $w
}

$pemRx = [regex]'-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----'
$tokenRxs = @(
    @('SK_KEY', [regex]'\bsk-[A-Za-z0-9_-]{20,}\b'),
    @('GITHUB_TOKEN', [regex]'\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b'),
    @('SLACK_TOKEN', [regex]'\bxox[baprs]-[A-Za-z0-9-]{10,}\b'),
    @('TG_BOT_TOKEN', [regex]'\b\d{8,10}:[A-Za-z0-9_-]{35}\b')
)
$kvRx = [regex]'(?i)\b(PRIVATE_KEY|SECRET_KEY|MNEMONIC|PASSWORD|PASSWD|SSH_PASS|AUTH_TOKEN|DB_PASS)\s*([:=])\s*([''"`]?)([^\s''"`\r\n]{6,})\3'
$uriAuthRx = [regex]'([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@''"<>]*:)([^@\s/''"<>]{4,})(@[A-Za-z0-9.-]+)'
$pathRxs = @(
    @('WIN_USER_PATH', [regex]('[A-Za-z]:[/\\]' + 'Users' + '[/\\][A-Za-z0-9._-]+')),
    @('WIN_WORK_PATH', [regex]('[A-Za-z]:[/\\]' + 'my_work' + '[/\\]')),
    @('MAC_USER_PATH', [regex]('/' + 'Users' + '/[A-Za-z0-9._-]+/')),
    @('LINUX_HOME_PATH', [regex]('/' + 'home' + '/[a-z_][a-z0-9_-]*/'))
)
$placeholders = @('<redacted>', 'redacted', 'example', 'changeme', 'none', 'null', '<password>', 'your_password', 'xxx', '******')
$skipExt = @('.png', '.jpg', '.jpeg', '.gif', '.ico', '.pdf', '.bin', '.ta', '.tar', '.gz', '.zip', '.ssz')

$unwaivedHits = New-Object System.Collections.Generic.List[string]
$matchedWaivers = New-Object System.Collections.Generic.HashSet[string]

foreach ($rel in $trackedAll) {
    $full = Join-Path $repoRoot ($rel -replace '/', '\')
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) { continue }
    $ext = [System.IO.Path]::GetExtension($full).ToLowerInvariant()
    if ($ext -in $skipExt) { continue }
    $content = [System.IO.File]::ReadAllText($full, $utf8) -replace "`r`n", "`n"
    $lines = $content -split "`n"
    for ($idx = 0; $idx -lt $lines.Length; $idx++) {
        $line = $lines[$idx]
        $ln = $idx + 1
        if ($pemRx.IsMatch($line)) {
            $unwaivedHits.Add("${rel}:${ln}: PEM private key marker")
        }
        foreach ($pair in $tokenRxs) {
            if ($pair[1].IsMatch($line)) {
                $unwaivedHits.Add("${rel}:${ln}: $($pair[0])")
            }
        }
        $mKv = $kvRx.Match($line)
        if ($mKv.Success) {
            $val = $mKv.Groups[4].Value.ToLowerInvariant()
            if ($val -notin $placeholders) {
                $wKey = "${rel}:${ln}"
                if ($secretWaivers.ContainsKey($wKey)) {
                    [void]$matchedWaivers.Add($wKey)
                } else {
                    $unwaivedHits.Add("${rel}:${ln}: Unwaived $($mKv.Groups[1].Value) assignment")
                }
            }
        }
        $mUri = $uriAuthRx.Match($line)
        if ($mUri.Success -and ($mUri.Groups[2].Value.ToLowerInvariant() -notin $placeholders)) {
            $unwaivedHits.Add("${rel}:${ln}: Plaintext URI password")
        }
        foreach ($pair in $pathRxs) {
            if ($pair[1].IsMatch($line)) {
                $unwaivedHits.Add("${rel}:${ln}: Personal path ($($pair[0]))")
            }
        }
    }
}

$staleWaivers = @($secretWaivers.Keys | Where-Object { -not $matchedWaivers.Contains($_) } | Sort-Object)
if ($unwaivedHits.Count -gt 0) {
    throw ("Secret & personal-path audit FAILED (unwaived hits):`n" + ($unwaivedHits -join "`n"))
}
if ($staleWaivers.Count -gt 0) {
    throw ("Secret & personal-path audit FAILED (stale/unused waivers):`n" + ($staleWaivers -join "`n"))
}
Write-Host "Secret & personal-path audit PASSED: $($trackedAll.Count) tracked files, 0 unwaived hits, $($matchedWaivers.Count)/$($secretWaivers.Count) hash-pinned ERC-2335 false-positive waivers verified"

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

Write-Host "V5 audit PASSED: G1 isolation (8 trees), PQ fail-closed gate, 0 banned/panic/fallback/plaintext-secret-flag hits, $vecCount/5 vectors, $repoDocCount docs ($repoLinkCount links, 0 broken), and $($matchedWaivers.Count)/$($secretWaivers.Count) hash-pinned secret waivers verified. Scratch logs in $out"
