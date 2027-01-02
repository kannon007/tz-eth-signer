#!/usr/bin/env python3
"""Cross-platform V5 Clean-Slate audit, hygiene, G1 isolation, and gate runner."""
from __future__ import annotations

import argparse, hashlib, json, os, pathlib, re, shutil, stat, subprocess, sys, tempfile

TA_TARGET = "aarch64-unknown-linux-gnu"
REMOVED_PATHS = ("offline-v5", "tools", "optee/scripts/v4_qemu_verify.py", "optee/scripts/v4_mtls_qemu_smoke.py", "crates/tz-signer-core/src/crypto/xmss.rs")
BANNED_SYMBOLS = (
    "V25Registry", "offline-v5", "v5_isolated_qemu", "QEMU_V5_ONLY", "compute_payload_signing_root_v25",
    "CMD_EXPORT_PUBLIC_LEAVES", "CMD_DERIVE_R0", "SCHEME_LEAN_XMSS", "SCHEME_DUAL_BLS_XMSS", "legacy-v4-tests", "legacy-v4-bench",
)
PANIC_FREE_WIRE = (
    "crates/tz-signer-wire/src/pq_v25.rs", "crates/tz-signer-wire/src/pq_v25_ext.rs",
    "crates/tz-signer-wire/src/pq_v25_handover.rs", "crates/tz-signer-wire/src/admin_auth_v25.rs",
)
DEFAULT_FORBIDDEN = re.compile(r"\b(?:tz-v5|lean_xmss_v25|keccak256_v25|test-utils|tz-test-support)\b")
TA_HOST_FORBIDDEN = re.compile(r'\b(?:tokio|serde_json|axum|rayon|test-utils|tz-test-support)\b|feature "std"')
QEMU_FORBIDDEN = re.compile(r"\b(?:tz-v5|lean_xmss_v25|keccak256_v25|tz-test-support)\b")
EXP_REQUIRED = ("tz-v5", "lean_xmss_v25", "keccak256_v25")
PLACEHOLDERS = {"<redacted>", "redacted", "example", "changeme", "none", "null", "<password>", "your_password", "xxx", "******"}
SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".bin", ".ta", ".tar", ".gz", ".zip", ".ssz"}
EXP_PKGS = ("tz-signer-wire", "tz-signer-core", "tz-signer-http", "tz-admin-cli", "tz-signer-tests")
DEV_PKGS = ("tz-signer-core", "tz-signer-http", "tz-admin-cli", "tz-signer-tests")
BUILD_MATRIX = (
    "check --workspace --all-targets --locked",
    "check --workspace --all-targets --locked --features experimental-suites",
    "check -p tz-signer-core -p tz-signer-http -p tz-admin-cli -p tz-signer-tests --all-targets --locked --features experimental-suites,v25-dev-unlocked",
    "check --manifest-path crates/keccak256_v25/Cargo.toml --no-default-features --locked",
    "check --manifest-path crates/lean_xmss_v25/Cargo.toml --no-default-features --locked",
    "check --manifest-path crates/tz-v5/Cargo.toml --no-default-features --locked",
    "check --manifest-path crates/tz-v5/Cargo.toml --no-default-features --features experimental-suites --locked",
    "check -p tz-signer-wire --no-default-features --locked",
    "check -p tz-signer-wire --no-default-features --features experimental-suites --locked",
    "check -p tz-signer-core --no-default-features --locked",
    "check -p tz-signer-core --no-default-features --features experimental-suites --locked",
    "check -p tz-signer-core --no-default-features --features experimental-suites,v25-dev-unlocked --locked",
)
TEST_MATRIX = (
    "test --manifest-path crates/keccak256_v25/Cargo.toml --locked",
    "test --manifest-path crates/lean_xmss_v25/Cargo.toml --locked",
    "test --manifest-path crates/tz-v5/Cargo.toml --locked",
    "test --manifest-path crates/tz-v5/Cargo.toml --features experimental-suites --locked",
    "test --workspace --locked",
    *(f"test -p {pkg} --features experimental-suites --locked" for pkg in EXP_PKGS),
    *(f"test -p {pkg} --features experimental-suites,v25-dev-unlocked --locked" for pkg in DEV_PKGS),
)

def fail(msg: str) -> None: raise SystemExit(msg)
def sha256_bytes(data: bytes) -> str: return hashlib.sha256(data).hexdigest()
def load_json(path: pathlib.Path) -> dict: return json.loads(path.read_text(encoding="utf-8"))
def tc_prefix(tool: str, tc: str | None) -> list[str]:
    t = (tc or "").strip().lstrip("+")
    return [tool, f"+{t}"] if t else [tool]

def run_cargo(repo: pathlib.Path, args: list[str], tc: str | None, capture: bool = False) -> str:
    cmd = tc_prefix("cargo", tc) + args
    res = subprocess.run(cmd, cwd=repo, env={**os.environ, "RUSTFLAGS": "-D warnings"}, capture_output=capture, text=capture, encoding="utf-8" if capture else None)
    if res.returncode != 0:
        tail = "\n".join((res.stderr + "\n" + res.stdout).splitlines()[-40:]) if capture else ""
        fail(f"cargo failed ({res.returncode}): {' '.join(cmd)}" + (f"\n{tail}" if tail else ""))
    return res.stdout if capture else ""

def git_run(repo: pathlib.Path, args: list[str], check: bool = True) -> str | None:
    res = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8")
    if res.returncode != 0:
        if check: fail(f"git {' '.join(args)} failed ({res.returncode}):\n{res.stdout}{res.stderr}")
        return None
    return res.stdout

def git_ls_files(repo: pathlib.Path, pattern: str | None = None) -> list[str]:
    out = git_run(repo, ["-c", "core.quotepath=false", "ls-files"] + ([pattern] if pattern else [])) or ""
    return [line for line in out.splitlines() if line]

def check_hygiene(repo: pathlib.Path) -> None:
    print("=== [hygiene] Rust line budget, dead-code/ignore, anti-resurrection & static invariants ===")
    errs = [f"Removed legacy/prototype path exists: {r}" for r in REMOVED_PATHS if (repo / r).exists()]
    rs_files = sorted(p for base in ("crates", "optee") if (repo / base).exists() for p in (repo / base).rglob("*.rs") if not ({"target", "vendor"} & set(p.relative_to(repo).parts)))
    max_lines = (0, "")
    for p in rs_files:
        rel, text = p.relative_to(repo), p.read_text(encoding="utf-8")
        rs = rel.as_posix()
        if (n := len(text.splitlines())) > max_lines[0]: max_lines = (n, rs)
        if n > 850: errs.append(f"Line budget exceeded ({n} > 850): {rs}")
        if "src" in rel.parts and re.search(r"#!?\[allow\(dead_code\)\]", text): errs.append(f"Forbidden allow(dead_code) in src/: {rs}")
        if re.search(r"#\[ignore\b", text): errs.append(f"Forbidden #[ignore] in: {rs}")
        errs.extend(f"Forbidden symbol '{s}' in: {rs}" for s in BANNED_SYMBOLS if s in text)
        if re.search(r"\bCMD_FINALIZE_TREE\b", text): errs.append(f"Forbidden symbol 'CMD_FINALIZE_TREE' in: {rs}")
        if len(rel.parts) >= 3 and rel.parts[0] == "crates" and rel.parts[2] == "src" and "/api/v1/pq/" in text:
            errs.append(f"Forbidden legacy V4 PQ route '/api/v1/pq/' in: {rs}")
    for ct in sorted(repo.rglob("Cargo.toml")):
        if {"target", "vendor"} & set(ct.relative_to(repo).parts): continue
        ct_text, ct_rel = ct.read_text(encoding="utf-8"), ct.relative_to(repo).as_posix()
        if "leanEthereum/leanVM.git" in ct_text or "283686575c4e81790591d2c6e3ed21c69c0e3bbe" in ct_text:
            errs.append(f"Forbidden legacy leanVM Git dep in: {ct_rel}")
        if re.search(r"(?m)\bgit\s*=", ct_text): errs.append(f"Forbidden Git dep ('git =') in: {ct_rel}")
    errs.extend(f"Forbidden assert_eq! in wire file: {w}" for w in PANIC_FREE_WIRE if "assert_eq!" in (repo / w).read_text(encoding="utf-8"))
    errs.extend(f"Forbidden unwrap_or(1) in: {f.relative_to(repo).as_posix()}" for f in sorted((repo / "crates/tz-admin-cli/src").rglob("*.rs")) if "unwrap_or(1)" in f.read_text(encoding="utf-8"))
    for cli_rel in ("crates/tz-admin-cli/src/cli.rs", "crates/tz-admin-cli/src/cli_v25.rs"):
        cli_text = (repo / cli_rel).read_text(encoding="utf-8")
        for pat in (
            r"(?m)\b(?:pq_psk|password|bls_sk|xmss_seed|vrf_seed|backup_x25519_sk|backup_pq_psk)\s*:",
            r'long\s*=\s*"(?:pq-psk|password|bls-sk|xmss-seed|vrf-seed|backup-x25519-sk|backup-pq-psk)"',
            r"--(?:pq-psk|password|bls-sk|xmss-seed|vrf-seed|backup-x25519-sk|backup-pq-psk)(?![A-Za-z0-9_-])",
        ):
            if m := re.search(pat, cli_text): errs.append(f"Forbidden plaintext secret CLI flag in {cli_rel}: {m.group(0)}")
    if not re.search(r"pub const fn production_pq_enabled\(\) -> bool \{\s*false\s*\}", (repo / "crates/tz-v5/src/lib.rs").read_text(encoding="utf-8")):
        errs.append("tz_v5::production_pq_enabled() must return false")
    build_sh = (repo / "optee/scripts/build_ta_and_http.sh").read_text(encoding="utf-8")
    errs.extend(f"build_ta_and_http.sh must default {r}" for r in ('TA_FEATURES="${TA_FEATURES:-}"', 'HARNESS_FEATURES="${HARNESS_FEATURES:-}"') if r not in build_sh)
    if errs: fail("Hygiene audit FAILED:\n" + "\n".join(errs))
    print(f"Hygiene PASSED: {len(rs_files)} .rs files; max = {max_lines[0]} lines ({max_lines[1]}); 0 violations.")

def check_manifest(repo: pathlib.Path) -> None:
    print("=== [manifest] Test vector MANIFEST.json integrity ===")
    xmss = load_json(repo / "test-vectors/MANIFEST.json")["sources"]["lean_xmss"]
    base = repo / xmss["local_dir"]
    for name, meta in xmss["files"].items():
        p = base / name
        if not p.is_file(): fail(f"Missing lean_xmss vector file: {p}")
        data = p.read_bytes()
        if len(data) != meta["bytes"]: fail(f"Vector byte length mismatch for {name}: {len(data)} != {meta['bytes']}")
        if (digest := sha256_bytes(data)) != meta["sha256"].lower(): fail(f"Vector SHA-256 mismatch for {name}: {digest} != {meta['sha256']}")
    print(f"MANIFEST PASSED: {len(xmss['files'])}/5 lean_xmss vectors verified.")

def check_links(repo: pathlib.Path) -> None:
    print("=== [links] Repository Markdown relative link audit (hash-pinned exclusions) ===")
    waivers, manifest = load_json(repo / "audit/scanner_waivers.json"), load_json(repo / "test-vectors/MANIFEST.json")
    exclusions: dict[str, list[tuple[int, str]]] = {}
    for item in waivers["immutable_markdown_link_exclusions"]:
        rel, p = item["path"], repo / item["path"]
        if not p.is_file(): fail(f"Missing immutable Markdown exclusion file: {rel}")
        disk_sha = sha256_bytes(p.read_bytes())
        if disk_sha != item["file_sha256"].lower(): fail(f"Hash drift on excluded spec {rel}: disk={disk_sha} != waiver={item['file_sha256']}")
        if disk_sha != manifest["sources"][item["manifest_source_key"]]["sha256"].lower(): fail(f"MANIFEST mismatch on excluded spec {rel}")
        exclusions[rel] = [(int(e["line"]), e["target"]) for e in item["expected_upstream_links"]]
    link_re, inline_re = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)"), re.compile(r"`[^`]*`")
    repo_docs = repo_links = excl_links = 0
    broken: list[str] = []
    for rel in git_ls_files(repo, "*.md"):
        p = repo / rel
        if not p.is_file(): continue
        in_fence, found = False, []
        for ln, line in enumerate(p.read_text(encoding="utf-8").splitlines(), start=1):
            if line.lstrip().startswith(("```", "~~~")): in_fence = not in_fence
            elif not in_fence:
                for m in link_re.finditer(inline_re.sub("", line)):
                    raw = m.group(1).strip()
                    raw = raw[1:-1].strip() if raw.startswith("<") and raw.endswith(">") else raw
                    target = raw.split()[0] if raw else ""
                    if target and not target.startswith(("http://", "https://", "mailto:", "#")) and (part := target.split("#", 1)[0]):
                        found.append((ln, part))
        if rel in exclusions:
            if found != exclusions[rel]: fail(f"Upstream link drift in hash-pinned {rel}: found={found} != expected={exclusions[rel]}")
            excl_links += len(found)
        else:
            repo_docs += 1
            repo_links += len(found)
            broken.extend(f"{rel}:{ln} -> {pt}" for ln, pt in found if not (p.parent / pt).resolve().exists())
    if broken: fail("Broken repository Markdown relative links:\n" + "\n".join(broken))
    print(f"Markdown link audit PASSED: {repo_docs} repo docs ({repo_links} links, 0 broken); {len(exclusions)} excluded ({excl_links} upstream links).")

def check_secrets(repo: pathlib.Path) -> None:
    print("=== [secrets] Zero-secret & zero-personal-path scan (hash-pinned waivers) ===")
    waiver_map: dict[tuple[str, int], dict] = {}
    for w in load_json(repo / "audit/scanner_waivers.json")["secret_scanner_waivers"]:
        rel, ln, p = w["path"], int(w["line"]), repo / w["path"]
        if not p.is_file(): fail(f"Waived file missing: {rel}")
        lf = p.read_bytes().replace(b"\r\n", b"\n")
        if (lf_sha := sha256_bytes(lf)) != w["file_sha256_lf"].lower(): fail(f"Waiver file hash drift on {rel}: disk={lf_sha} != waiver={w['file_sha256_lf']}")
        lines = lf.decode("utf-8").splitlines()
        if not (1 <= ln <= len(lines)): fail(f"Waiver line out of range: {rel}:{ln}")
        if (l_sha := sha256_bytes(lines[ln - 1].strip().encode("utf-8"))) != w["line_sha256"].lower(): fail(f"Waiver line hash drift on {rel}:{ln}")
        if (key := (rel, ln)) in waiver_map: fail(f"Duplicate secret waiver entry: {rel}:{ln}")
        waiver_map[key] = w
    pem_re = re.compile("-----BEGIN " + r"[A-Z0-9 ]*PRIVATE KEY-----")
    token_res = (
        ("SK_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
        ("GITHUB_TOKEN", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
        ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
        ("TG_BOT_TOKEN", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    )
    kv_re = re.compile(r"(?i)\b(PRIVATE_KEY|SECRET_KEY|MNEMONIC|PASSWORD|PASSWD|SSH_PASS|AUTH_TOKEN|DB_PASS)\s*([:=])\s*(['\"`]?)([^\s'\"`\r\n]{6,})\3")
    uri_re = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://[^/\s:@'\"<>]*:)([^@\s/'\"<>]{4,})(@[A-Za-z0-9.-]+)")
    path_res = (
        ("WIN_USER_PATH", re.compile(r"[A-Za-z]:[/\\]" + "Users" + r"[/\\][A-Za-z0-9._-]+")),
        ("WIN_WORK_PATH", re.compile(r"[A-Za-z]:[/\\]" + "my_work" + r"[/\\]")),
        ("MAC_USER_PATH", re.compile("/" + "Users" + r"/[A-Za-z0-9._-]+/")),
        ("LINUX_HOME_PATH", re.compile("/" + "home" + r"/[a-z_][a-z0-9_-]*/")),
    )
    tracked, unwaived, matched = git_ls_files(repo), [], set()
    for rel in tracked:
        p = repo / rel
        if not p.is_file() or p.suffix.lower() in SKIP_EXT: continue
        for ln, line in enumerate(p.read_text(encoding="utf-8", errors="ignore").splitlines(), start=1):
            if pem_re.search(line): unwaived.append(f"{rel}:{ln}: PEM private key marker")
            unwaived.extend(f"{rel}:{ln}: {name}" for name, pat in token_res if pat.search(line))
            if (m := kv_re.search(line)) and m.group(4).lower() not in PLACEHOLDERS:
                if (key := (rel, ln)) in waiver_map: matched.add(key)
                else: unwaived.append(f"{rel}:{ln}: Unwaived {m.group(1)} assignment")
            if (m := uri_re.search(line)) and m.group(2).lower() not in PLACEHOLDERS: unwaived.append(f"{rel}:{ln}: Plaintext URI password")
            unwaived.extend(f"{rel}:{ln}: Personal path ({name})" for name, pat in path_res if pat.search(line))
    if unwaived: fail("Secret & personal-path audit FAILED (unwaived hits):\n" + "\n".join(unwaived))
    if stale := sorted(set(waiver_map) - matched): fail("Secret & personal-path audit FAILED (stale waivers):\n" + "\n".join(f"{r}:{l}" for r, l in stale))
    print(f"Secret & personal-path audit PASSED: {len(tracked)} tracked files, 0 unwaived hits, {len(matched)}/{len(waiver_map)} waivers verified.")

def assert_threadpool_only_under_blst(label: str, inv: str) -> None:
    if 'blst feature "no-threads"' not in inv: fail(f"G1 TA inverse check failed [{label}]: missing blst no-threads\n{inv}")
    stack, parents, saw_root = [], set(), False
    for raw in inv.splitlines():
        if not (line := raw.strip()): continue
        if not (m := re.match(r"^(\d+)(.+)$", line)): fail(f"G1 TA inverse check failed [{label}]: unparseable {line!r}")
        depth, node = int(m.group(1)), m.group(2).strip()
        while stack and stack[-1][0] >= depth: stack.pop()
        is_tp = node.startswith("threadpool ")
        if depth == 0:
            if not is_tp: fail(f"G1 TA inverse check failed [{label}]: unexpected root {node!r}")
            saw_root = True
            stack.append((depth, True))
        elif stack and stack[-1][1] and not is_tp:
            parents.add(node.split()[0])
            stack.append((depth, False))
        else:
            stack.append((depth, bool(stack and stack[-1][1] and is_tp)))
    if not saw_root or parents != {"blst"}: fail(f"G1 TA inverse check failed [{label}]: expected {{'blst'}}, got {sorted(parents)}\n{inv}")

def check_g1(repo: pathlib.Path, tc: str | None) -> None:
    print("=== [g1] G1 dependency-tree isolation (8 trees) & PQ fail-closed gate ===")
    print(subprocess.run(tc_prefix("rustc", tc) + ["--version"], capture_output=True, text=True, check=True).stdout.strip())
    for pkg in ("tz-signer-core", "tz-signer-wire", "tz-signer-http", "tz-admin-cli"):
        if m := DEFAULT_FORBIDDEN.search(run_cargo(repo, ["tree", "-p", pkg, "-e", "normal", "--locked"], tc, capture=True)):
            fail(f"G1 isolation failure in [{pkg}]: found forbidden {m.group(0)!r}")
    ta_base = ["tree", "--manifest-path", "crates/tz-signer-ta/Cargo.toml", "--target", TA_TARGET, "--locked", "-e", "normal,features"]
    for label, feat_args, is_default in (("ta-default", [], True), ("ta-experimental-suites", ["--features", "experimental-suites"], False), ("ta-v25-dev-unlocked", ["--features", "experimental-suites,v25-dev-unlocked"], False)):
        assert_threadpool_only_under_blst(label, run_cargo(repo, ta_base + feat_args + ["-i", "threadpool", "--prefix", "depth"], tc, capture=True))
        pruned = run_cargo(repo, ta_base + feat_args + ["--prune", "threadpool"], tc, capture=True)
        if is_default:
            if m := (DEFAULT_FORBIDDEN.search(pruned) or TA_HOST_FORBIDDEN.search(pruned)): fail(f"G1 failure in [{label}]: {m.group(0)!r}")
        else:
            for req in EXP_REQUIRED:
                if not re.search(rf"\b{re.escape(req)}\b", pruned): fail(f"G1 reachability failure in [{label}]: missing {req!r}")
            if m := TA_HOST_FORBIDDEN.search(pruned): fail(f"G1 host/std violation in [{label}]: {m.group(0)!r}")
    if m := QEMU_FORBIDDEN.search(run_cargo(repo, ["tree", "--manifest-path", "optee/qemu-harness/Cargo.toml", "-e", "normal", "--locked"], tc, capture=True)):
        fail(f"G1 isolation failure in [qemu-harness]: found forbidden {m.group(0)!r}")
    run_cargo(repo, ["test", "--manifest-path", "crates/tz-v5/Cargo.toml", "--locked", "pq_gate_remains_closed"], tc, capture=True)
    print("G1 isolation PASSED: 8/8 dependency trees and pq_gate_remains_closed verified.")

def resolve_committed_diff_range(repo: pathlib.Path, base_ref: str = "", explicit: str = "") -> str | None:
    if explicit and ".." in explicit: return explicit
    if explicit and explicit != "AUTO": base_ref = explicit
    if not base_ref:
        if pr_base := os.environ.get("PR_BASE_SHA", "").strip(): return f"{pr_base}...HEAD"
        if (before := os.environ.get("PUSH_BEFORE_SHA", "").strip()) and before != "0" * 40:
            if git_run(repo, ["cat-file", "-e", f"{before}^{{commit}}"], check=False) is not None: return f"{before}..HEAD"
    if not (head_sha := (git_run(repo, ["rev-parse", "--verify", "HEAD"], check=False) or "").strip()): return None
    candidate = ""
    if gh_ref := (base_ref or os.environ.get("GITHUB_BASE_REF", "")).strip():
        if git_run(repo, ["rev-parse", "--verify", f"origin/{gh_ref}"], check=False):
            candidate = (git_run(repo, ["merge-base", f"origin/{gh_ref}", "HEAD"], check=False) or "").strip()
    if not candidate and git_run(repo, ["rev-parse", "--verify", "origin/main"], check=False):
        candidate = (git_run(repo, ["merge-base", "origin/main", "HEAD"], check=False) or "").strip()
    if candidate and candidate != head_sha: return f"{candidate}..HEAD"
    return "HEAD~1..HEAD" if git_run(repo, ["rev-parse", "--verify", "--quiet", "HEAD~1"], check=False) else None

def check_diff_range(repo: pathlib.Path, base_ref: str = "", explicit: str = "") -> str | None:
    git_run(repo, ["diff", "--check"])
    git_run(repo, ["diff", "--cached", "--check"])
    if committed := resolve_committed_diff_range(repo, base_ref, explicit):
        print(f"Checking committed diff range: {committed}")
        git_run(repo, ["diff", "--check", committed])
    else:
        print("Skipping committed-range git diff --check on single-root/no-parent commit.")
    return committed

def test_diff_range_logic() -> None:
    print("=== [test-diff-range] Git diff range regression tests (5/5 scenarios) ===")
    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="tz-diff-range-test-"))
    bare_dir, work_dir = tmp_root / "origin.git", tmp_root / "work"
    bare_dir.mkdir(), work_dir.mkdir()
    def commit_file(name: str, text: str, msg: str) -> str:
        (work_dir / name).write_bytes(text.encode("ascii"))
        git_run(work_dir, ["add", name]), git_run(work_dir, ["commit", "-m", msg])
        return (git_run(work_dir, ["rev-parse", "HEAD"]) or "").strip()
    def assert_fails(label: str, base_ref: str, expected: str) -> None:
        if (resolved := resolve_committed_diff_range(work_dir, base_ref=base_ref)) != expected: fail(f"[{label}] expected '{expected}', got '{resolved}'")
        if subprocess.run(["git", "-C", str(work_dir), "diff", "--check", resolved], capture_output=True).returncode == 0: fail(f"[{label}] expected diff --check to fail")
        print(f"  [PASS] {label}: range={resolved}")
    prev = {k: os.environ.pop(k, None) for k in ("GITHUB_BASE_REF", "PR_BASE_SHA", "PUSH_BEFORE_SHA")}
    try:
        git_run(bare_dir, ["init", "--bare"]), git_run(work_dir, ["init"])
        for k, v in (("user.name", "ci-test"), ("user.email", "ci-test@example.invalid"), ("commit.gpgsign", "false"), ("core.autocrlf", "false")):
            git_run(work_dir, ["config", k, v])
        git_run(work_dir, ["remote", "add", "origin", str(bare_dir)]), git_run(work_dir, ["checkout", "-B", "main"])
        commit_file("f.txt", "base\n", "A")
        commit_b = commit_file("f.txt", "bad trailing   \n", "B")
        main_tip = commit_file("f.txt", "clean again\n", "C")
        git_run(work_dir, ["push", "origin", "main"]), git_run(work_dir, ["fetch", "origin"])
        git_run(work_dir, ["checkout", "-b", "feat-early-ws", "main"])
        commit_file("a.txt", "earlier bad   \n", "f1"), commit_file("b.txt", "later clean\n", "f2")
        assert_fails("Scenario 1 (feature branch earlier commit ws)", "", f"{main_tip}..HEAD")
        git_run(work_dir, ["checkout", "--detach", commit_b])
        assert_fails("Scenario 2 (historical ancestor merge-base==HEAD)", "", "HEAD~1..HEAD")
        git_run(work_dir, ["checkout", "-b", "release/base", "main"])
        rel_tip = commit_file("rel.txt", "release base\n", "rel")
        git_run(work_dir, ["push", "origin", "release/base"]), git_run(work_dir, ["fetch", "origin"])
        git_run(work_dir, ["checkout", "-b", "pr-over-release", "release/base"])
        commit_file("p1.txt", "pr 1 bad   \n", "p1"), commit_file("p2.txt", "pr 2 clean\n", "p2")
        assert_fails("Scenario 3 (GITHUB_BASE_REF earlier commit ws)", "release/base", f"{rel_tip}..HEAD")
        git_run(work_dir, ["checkout", "-b", "feat-clean", "main"])
        commit_file("clean.txt", "all clean\n", "clean")
        if (clean_range := check_diff_range(work_dir)) != f"{main_tip}..HEAD": fail(f"[Scenario 4] expected '{main_tip}..HEAD', got '{clean_range}'")
        print(f"  [PASS] Scenario 4 (clean feature branch): range={clean_range}")
        for tag, br, gh_ref, tip in (("5a", "feat-early-ws", "main", main_tip), ("5b", "pr-over-release", "release/base", rel_tip)):
            git_run(work_dir, ["checkout", br])
            env = {k: v for k, v in os.environ.items() if k not in ("PR_BASE_SHA", "PUSH_BEFORE_SHA")} | {"GITHUB_BASE_REF": gh_ref}
            res = subprocess.run([sys.executable, str(pathlib.Path(__file__).resolve()), "--diff-range", "--repo-dir", str(work_dir)], env=env, capture_output=True, text=True, encoding="utf-8")
            if res.returncode == 0 or f"Checking committed diff range: {tip}..HEAD" not in (res.stdout + res.stderr):
                fail(f"[Scenario {tag}] failed (rc={res.returncode}):\n{res.stdout}{res.stderr}")
        print(f"  [PASS] Scenario 5 (CLI honors GITHUB_BASE_REF): main={main_tip}..HEAD, release/base={rel_tip}..HEAD")
    finally:
        for k, v in prev.items():
            if v is not None: os.environ[k] = v
        shutil.rmtree(tmp_root, onerror=lambda fn, p, _: (os.chmod(p, stat.S_IWRITE), fn(p)))

def run_matrix(repo: pathlib.Path, tc: str | None, label: str, cmds: tuple[str, ...]) -> None:
    print(f"=== [{label}] Running {len(cmds)} cargo commands ===")
    for cmd in cmds: run_cargo(repo, cmd.split(), tc)
    print(f"{label} PASSED ({len(cmds)}/{len(cmds)}).")

def main() -> None:
    if hasattr(sys.stdout, "reconfigure"): sys.stdout.reconfigure(line_buffering=True)
    p = argparse.ArgumentParser(description="Unified cross-platform V5 audit and gate runner")
    p.add_argument("--repo-dir", type=pathlib.Path, default=pathlib.Path(__file__).resolve().parent.parent)
    p.add_argument("--toolchain", default="", help="Optional rustup toolchain (e.g. 1.96.0)")
    p.add_argument("--base-ref", default="", help="Optional base branch override for --diff-range")
    p.add_argument("--diff-range", nargs="?", const="AUTO", default=None)
    for flag in ("hygiene", "test-diff-range", "manifest", "links", "secrets", "g1", "build-matrix", "test-matrix", "audit", "gate", "all"):
        p.add_argument(f"--{flag}", action="store_true")
    args = p.parse_args()
    full = args.gate or args.all
    steps = {
        "hygiene": args.hygiene or args.audit or full, "diff": args.diff_range is not None or full,
        "test_diff": args.test_diff_range or full, "manifest": args.manifest or args.audit or full,
        "links": args.links or args.audit or full, "secrets": args.secrets or args.audit or full,
        "g1": args.g1 or args.audit or full, "build": args.build_matrix or full, "test": args.test_matrix or full,
    }
    if not any(steps.values()): p.error("Select at least one check flag (e.g. --hygiene, --audit, --gate, --all)")
    repo, tc = args.repo_dir.resolve(), args.toolchain or None
    if steps["hygiene"]: check_hygiene(repo)
    if steps["diff"]: check_diff_range(repo, args.base_ref, args.diff_range or "AUTO")
    if steps["test_diff"]: test_diff_range_logic()
    if steps["manifest"]: check_manifest(repo)
    if steps["links"]: check_links(repo)
    if steps["secrets"]: check_secrets(repo)
    if steps["g1"]: check_g1(repo, tc)
    if args.audit and not steps["build"]: run_cargo(repo, ["check", "--workspace", "--locked"], tc)
    if steps["build"]: run_matrix(repo, tc, "build-matrix", BUILD_MATRIX)
    if steps["test"]: run_matrix(repo, tc, "test-matrix", TEST_MATRIX)
    print("ALL SELECTED V5 AUDIT/GATE CHECKS PASSED.")

if __name__ == "__main__":
    main()
