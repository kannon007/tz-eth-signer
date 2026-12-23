param(
    [Alias('RepoRoot')]
    [string]$RepoDir = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path,
    [string]$BaseRefOverride = '',
    [switch]$TestRangeLogic
)

$ErrorActionPreference = 'Stop'

function Invoke-GitProbe {
    param([string]$Dir, [string[]]$GitArgs)
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& git -C $Dir @GitArgs 2>$null)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if ($code -ne 0) {
        return $null
    }
    if ($null -eq $out) {
        return ''
    }
    return (($out -join "`n").Trim())
}

function Resolve-CommittedDiffRange {
    param([string]$Dir, [string]$GithubBaseRef)

    $headSha = Invoke-GitProbe -Dir $Dir -GitArgs @('rev-parse', '--verify', 'HEAD')
    if ([string]::IsNullOrWhiteSpace($headSha)) {
        return $null
    }

    $candidate = $null
    if (-not [string]::IsNullOrWhiteSpace($GithubBaseRef)) {
        $baseRef = "origin/$GithubBaseRef"
        $baseSha = Invoke-GitProbe -Dir $Dir -GitArgs @('rev-parse', '--verify', $baseRef)
        if (-not [string]::IsNullOrWhiteSpace($baseSha)) {
            $candidate = Invoke-GitProbe -Dir $Dir -GitArgs @('merge-base', $baseRef, 'HEAD')
        }
    }
    if ([string]::IsNullOrWhiteSpace($candidate)) {
        $mainSha = Invoke-GitProbe -Dir $Dir -GitArgs @('rev-parse', '--verify', 'origin/main')
        if (-not [string]::IsNullOrWhiteSpace($mainSha)) {
            $candidate = Invoke-GitProbe -Dir $Dir -GitArgs @('merge-base', 'origin/main', 'HEAD')
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($candidate) -and $candidate -ne $headSha) {
        return "$candidate..HEAD"
    }

    $parentSha = Invoke-GitProbe -Dir $Dir -GitArgs @('rev-parse', '--verify', '--quiet', 'HEAD~1')
    if (-not [string]::IsNullOrWhiteSpace($parentSha)) {
        return 'HEAD~1..HEAD'
    }
    return $null
}

function Invoke-GitDiffCheck {
    param([string]$Dir, [string]$GithubBaseRef)

    & git -C $Dir diff --check
    if ($LASTEXITCODE -ne 0) {
        throw "git diff --check failed with exit code $LASTEXITCODE"
    }
    & git -C $Dir diff --cached --check
    if ($LASTEXITCODE -ne 0) {
        throw "git diff --cached --check failed with exit code $LASTEXITCODE"
    }

    $committedRange = Resolve-CommittedDiffRange -Dir $Dir -GithubBaseRef $GithubBaseRef
    if ($null -ne $committedRange) {
        Write-Host "Checking committed diff range: $committedRange"
        & git -C $Dir diff --check $committedRange
        if ($LASTEXITCODE -ne 0) {
            throw "git diff --check $committedRange failed with exit code $LASTEXITCODE"
        }
    } else {
        Write-Host 'Skipping committed-range git diff --check on single-root/no-parent commit.'
    }
    return $committedRange
}

function Invoke-GitChecked {
    param([string]$Dir, [string[]]$GitArgs)
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& git -C $Dir @GitArgs 2>&1)
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if ($code -ne 0) {
        throw "git $($GitArgs -join ' ') failed (exit $code): $($out -join "`n")"
    }
}

function Write-LfFile {
    param([string]$Path, [string]$Text)
    [System.IO.File]::WriteAllBytes($Path, [System.Text.Encoding]::ASCII.GetBytes($Text))
}

function Assert-DiffCheckFails {
    param([string]$Label, [string]$Dir, [string]$GithubBaseRef, [string]$ExpectedRange)
    $resolved = Resolve-CommittedDiffRange -Dir $Dir -GithubBaseRef $GithubBaseRef
    if ($resolved -ne $ExpectedRange) {
        throw "[$Label] expected resolved range '$ExpectedRange', got '$resolved'"
    }
    $failed = $false
    $oldEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $null = (& git -C $Dir diff --check $resolved 2>&1)
        if ($LASTEXITCODE -ne 0) {
            $failed = $true
        }
    } finally {
        $ErrorActionPreference = $oldEap
    }
    if (-not $failed) {
        throw "[$Label] expected git diff --check '$resolved' to detect trailing whitespace, but it exited 0"
    }
    Write-Host "  [PASS] ${Label}: range=$resolved detected trailing whitespace"
}

function Test-GitDiffRangeLogic {
    $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("tz-diff-range-test-" + [Guid]::NewGuid().ToString('N'))
    $bareDir = Join-Path $tmpRoot 'origin.git'
    $workDir = Join-Path $tmpRoot 'work'
    New-Item -ItemType Directory -Force -Path $bareDir, $workDir | Out-Null
    try {
        Invoke-GitChecked -Dir $bareDir -GitArgs @('init', '--bare')
        Invoke-GitChecked -Dir $workDir -GitArgs @('init')
        Invoke-GitChecked -Dir $workDir -GitArgs @('config', 'user.name', 'ci-test')
        Invoke-GitChecked -Dir $workDir -GitArgs @('config', 'user.email', 'ci-test@example.invalid')
        Invoke-GitChecked -Dir $workDir -GitArgs @('config', 'commit.gpgsign', 'false')
        Invoke-GitChecked -Dir $workDir -GitArgs @('config', 'core.autocrlf', 'false')
        Invoke-GitChecked -Dir $workDir -GitArgs @('remote', 'add', 'origin', $bareDir)
        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '-B', 'main')

        # Base commit A on main (clean), commit B (trailing whitespace), commit C (fixed) -> push origin/main
        Write-LfFile -Path (Join-Path $workDir 'f.txt') -Text "base`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'f.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'commit A clean')

        Write-LfFile -Path (Join-Path $workDir 'f.txt') -Text "bad trailing   `n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'f.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'commit B trailing whitespace')
        $commitB = Invoke-GitProbe -Dir $workDir -GitArgs @('rev-parse', 'HEAD')

        Write-LfFile -Path (Join-Path $workDir 'f.txt') -Text "clean again`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'f.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'commit C clean')
        $mainTip = Invoke-GitProbe -Dir $workDir -GitArgs @('rev-parse', 'HEAD')
        Invoke-GitChecked -Dir $workDir -GitArgs @('push', 'origin', 'main')
        Invoke-GitChecked -Dir $workDir -GitArgs @('fetch', 'origin')

        Write-Host '=== P2-1 Git Diff Range Regression Tests ==='

        # Scenario 1: Feature branch (merge-base != HEAD) with trailing whitespace in an EARLIER commit (not HEAD)
        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '-b', 'feat-early-ws', 'main')
        Write-LfFile -Path (Join-Path $workDir 'a.txt') -Text "earlier commit bad   `n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'a.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'feat commit 1 bad ws')
        Write-LfFile -Path (Join-Path $workDir 'b.txt') -Text "later commit clean`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'b.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'feat commit 2 clean')
        Assert-DiffCheckFails -Label 'Scenario 1 (feature branch earlier commit ws)' -Dir $workDir -GithubBaseRef '' -ExpectedRange "$mainTip..HEAD"

        # Scenario 2: Historical ancestor of origin/main (merge-base == HEAD) with trailing whitespace on HEAD
        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '--detach', $commitB)
        Assert-DiffCheckFails -Label 'Scenario 2 (historical ancestor merge-base==HEAD)' -Dir $workDir -GithubBaseRef '' -ExpectedRange 'HEAD~1..HEAD'

        # Scenario 3: PR base ref (GITHUB_BASE_REF=release/base) with trailing whitespace in an earlier branch commit
        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '-b', 'release/base', 'main')
        Write-LfFile -Path (Join-Path $workDir 'rel.txt') -Text "release base`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'rel.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'release base commit')
        $relTip = Invoke-GitProbe -Dir $workDir -GitArgs @('rev-parse', 'HEAD')
        Invoke-GitChecked -Dir $workDir -GitArgs @('push', 'origin', 'release/base')
        Invoke-GitChecked -Dir $workDir -GitArgs @('fetch', 'origin')

        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '-b', 'pr-over-release', 'release/base')
        Write-LfFile -Path (Join-Path $workDir 'p1.txt') -Text "pr commit 1 bad   `n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'p1.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'pr commit 1 bad ws')
        Write-LfFile -Path (Join-Path $workDir 'p2.txt') -Text "pr commit 2 clean`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'p2.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'pr commit 2 clean')
        Assert-DiffCheckFails -Label 'Scenario 3 (GITHUB_BASE_REF earlier commit ws)' -Dir $workDir -GithubBaseRef 'release/base' -ExpectedRange "$relTip..HEAD"

        # Scenario 4: Clean feature branch passes cleanly
        Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', '-b', 'feat-clean', 'main')
        Write-LfFile -Path (Join-Path $workDir 'clean.txt') -Text "all clean`n"
        Invoke-GitChecked -Dir $workDir -GitArgs @('add', 'clean.txt')
        Invoke-GitChecked -Dir $workDir -GitArgs @('commit', '-m', 'clean commit')
        $cleanRange = Invoke-GitDiffCheck -Dir $workDir -GithubBaseRef ''
        if ($cleanRange -ne "$mainTip..HEAD") {
            throw "[Scenario 4] expected range '$mainTip..HEAD', got '$cleanRange'"
        }
        Write-Host "  [PASS] Scenario 4 (clean feature branch): range=$cleanRange passed"

        # Scenario 5: Real script invocation WITHOUT -BaseRefOverride honors $env:GITHUB_BASE_REF
        $shellExe = (Get-Process -Id $PID).Path
        $baseShellArgs = if ($PSVersionTable.PSEdition -eq 'Desktop') {
            @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath, '-RepoDir', $workDir)
        } else {
            @('-NoProfile', '-File', $PSCommandPath, '-RepoDir', $workDir)
        }
        $prevGithubBaseRef = $env:GITHUB_BASE_REF
        try {
            $oldEap = $ErrorActionPreference
            $ErrorActionPreference = 'Continue'
            try {
                # 5a: origin/main + 2-commit feature branch (commit 1 trailing ws, HEAD clean), GITHUB_BASE_REF='main'
                Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', 'feat-early-ws')
                $env:GITHUB_BASE_REF = 'main'
                $out5a = (& $shellExe @baseShellArgs 2>&1)
                $code5a = $LASTEXITCODE
                $text5a = ($out5a -join "`n")
                if ($code5a -eq 0) {
                    throw "[Scenario 5a] expected non-zero exit when earlier commit has trailing whitespace"
                }
                if ($text5a -notmatch [regex]::Escape("Checking committed diff range: $mainTip..HEAD")) {
                    throw "[Scenario 5a] expected range '$mainTip..HEAD' (not HEAD~1..HEAD), got:`n$text5a"
                }

                # 5b: release/base + 2-commit PR branch (commit 1 trailing ws, HEAD clean), GITHUB_BASE_REF='release/base'
                # Proves default empty -BaseRefOverride does NOT clobber $env:GITHUB_BASE_REF and fall back to origin/main.
                Invoke-GitChecked -Dir $workDir -GitArgs @('checkout', 'pr-over-release')
                $env:GITHUB_BASE_REF = 'release/base'
                $out5b = (& $shellExe @baseShellArgs 2>&1)
                $code5b = $LASTEXITCODE
                $text5b = ($out5b -join "`n")
                if ($code5b -eq 0) {
                    throw "[Scenario 5b] expected non-zero exit when earlier PR commit has trailing whitespace"
                }
                if ($text5b -notmatch [regex]::Escape("Checking committed diff range: $relTip..HEAD")) {
                    throw "[Scenario 5b] expected range '$relTip..HEAD' from GITHUB_BASE_REF (not origin/main '$mainTip..HEAD'), got:`n$text5b"
                }
            } finally {
                $ErrorActionPreference = $oldEap
            }
        } finally {
            $env:GITHUB_BASE_REF = $prevGithubBaseRef
        }
        Write-Host "  [PASS] Scenario 5 (real CLI without -BaseRefOverride honors GITHUB_BASE_REF): main=$mainTip..HEAD, release/base=$relTip..HEAD both detected earlier-commit whitespace"
    } finally {
        if (Test-Path -LiteralPath $tmpRoot) {
            Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

if ($TestRangeLogic) {
    Test-GitDiffRangeLogic
} else {
    $effectiveBaseRef = if (-not [string]::IsNullOrWhiteSpace($BaseRefOverride)) {
        $BaseRefOverride.Trim()
    } else {
        $env:GITHUB_BASE_REF
    }
    [void](Invoke-GitDiffCheck -Dir $RepoDir -GithubBaseRef $effectiveBaseRef)
}
