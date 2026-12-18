#!/usr/bin/env python3
"""Deterministic read-only 4-layer system auditor & memory query CLI.

Zero third-party dependencies (Python 3.9+ stdlib only).
Strictly read-only: never modifies files, never reads privacy/secret directories.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

PRIVACY_DIR_NAMES = {
    ".ssh", ".aws", ".azure", ".gnupg", ".kube",
    ".sandbox-secrets", "secrets", "private",
    "指纹浏览器", "tencent files", "clash verge",
    "vpn", "cookies", "documents", "downloads", "pictures", "videos",
    "music", "onedrive", "wps cloud", "wps cloud files",
    "appdata", "application data", "local settings", "steam",
    "kugou", "i4tools9", "b站下载", "无畏契约高光", "5edemocache",
    "csgodemocache", "gamepp wonderful moment", "windowsapps",
    "node_modules", ".venv", "venv", "__pycache__", ".git",
}

DIR_STATS_SKIP_NAMES = {
    ".ssh", ".aws", ".azure", ".gnupg", ".kube",
    ".sandbox-secrets", "secrets", "private",
}

SECRET_FILENAME_RE = re.compile(
    r"(?i)(^\.env|\.env$|secret|token|auth\.json|oauth|cred|cookie|passwd|password|\.pem$|\.key$|\.p12$|\.pfx$|id_rsa|id_ed25519)"
)

SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_-]{20,}|xox[baprs]-[0-9A-Za-z-]+|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)


def _is_sensitive_dir_name(name: str) -> bool:
    low = name.lower()
    return low in DIR_STATS_SKIP_NAMES or low.endswith(("-private", "_private", "-secrets", "_secrets"))


def is_safe_path(path: pathlib.Path) -> bool:
    for part in path.parts:
        low = part.lower()
        if low in PRIVACY_DIR_NAMES or low.endswith(("-private", "_private", "-secrets", "_secrets")):
            return False
    if SECRET_FILENAME_RE.search(path.name):
        return False
    return True


def redact_secrets(text: str) -> str:
    return SECRET_VALUE_RE.sub("<REDACTED_KEY>", text)


def est_tokens(text: str) -> int:
    cjk = sum(1 for c in text if "\u4e00" <= c <= "\u9fff")
    other = len(text) - cjk
    return int(cjk * 1.2 + other * 0.28)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_roots(roots=None):
    """Resolve workspace roots from explicit overrides, env vars, or generic home fallbacks."""
    ov = dict(roots or {})
    home = pathlib.Path(
        ov.get("HOME")
        or os.environ.get("SYS_COMPRESS_HOME")
        or str(pathlib.Path.home())
    )
    ai_ws = pathlib.Path(
        ov.get("D_AI")
        or ov.get("AI_WORKSPACE")
        or os.environ.get("SYS_COMPRESS_AI_WORKSPACE")
        or str(home / "ai-workspace")
    )
    codex_dir = pathlib.Path(
        ov.get("D_CODEX")
        or ov.get("CODEX_DIR")
        or os.environ.get("SYS_COMPRESS_CODEX_DIR")
        or str(home / ".codex-shared")
    )
    platform_dir = pathlib.Path(
        ov.get("E_AI")
        or ov.get("PLATFORM_DIR")
        or os.environ.get("SYS_COMPRESS_PLATFORM_DIR")
        or str(home / "ai-platform")
    )
    return {
        "HOME": home,
        "D_AI": ai_ws,
        "D_CODEX": codex_dir,
        "E_AI": platform_dir,
    }


def dir_stats(path: pathlib.Path, max_files: int = 100000):
    if not path.exists():
        return {"exists": False, "bytes": 0, "files": 0, "dirs": 0, "capped": False}
    if path.is_file():
        return {"exists": True, "bytes": path.stat().st_size, "files": 1, "dirs": 0, "capped": False}
    total_bytes, files, dirs, capped = 0, 0, 0, False
    stack = [str(path)]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if entry.is_symlink():
                        continue
                    if _is_sensitive_dir_name(entry.name):
                        continue
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            dirs += 1
                            stack.append(entry.path)
                        else:
                            files += 1
                            total_bytes += entry.stat(follow_symlinks=False).st_size
                            if files >= max_files:
                                capped = True
                                return {"exists": True, "bytes": total_bytes, "files": files, "dirs": dirs, "capped": capped}
                    except OSError:
                        pass
        except OSError:
            pass
    return {"exists": True, "bytes": total_bytes, "files": files, "dirs": dirs, "capped": capped}


def parse_memory_blocks(path: pathlib.Path):
    """Split a markdown memory file into searchable logical entries."""
    if not path.exists() or not is_safe_path(path):
        return []
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    blocks = []
    cur_start = 1
    cur_lines = []

    def flush(end_line: int):
        if not cur_lines:
            return
        body = "\n".join(cur_lines).strip()
        if not body:
            return
        dates = re.findall(r"202\d-\d{2}-\d{2}", body)
        blocks.append({
            "source": str(path),
            "start_line": cur_start,
            "end_line": end_line,
            "date": dates[0] if dates else "",
            "text": redact_secrets(body),
        })

    for idx, line in enumerate(lines, 1):
        is_new_section = line.startswith("## ") or bool(re.match(r"^- 202\d-\d{2}-\d{2}[｜|·\s]", line))
        if is_new_section and cur_lines:
            flush(idx - 1)
            cur_start = idx
            cur_lines = [line]
        else:
            if not cur_lines:
                cur_start = idx
            cur_lines.append(line)
    flush(len(lines))
    return blocks


def default_memory_paths(home: pathlib.Path = None, roots=None):
    merged = dict(roots or {})
    if home is not None and "HOME" not in merged:
        merged["HOME"] = str(home)
    resolved = resolve_roots(merged)
    candidates = []

    env_paths = os.environ.get("SYS_COMPRESS_MEMORY_PATHS", "")
    if env_paths:
        for raw in env_paths.split(os.pathsep):
            item = raw.strip()
            if item:
                candidates.append(pathlib.Path(item))

    candidates.extend([
        resolved["D_AI"] / "GrokBotOps" / "共享项目记忆.md",
        resolved["D_CODEX"] / "shared" / "MEMORY.md",
        resolved["D_AI"] / "GrokBotOps" / "archive",
        resolved["D_CODEX"] / "shared" / "archive",
    ])

    out = []
    seen = set()
    for c in candidates:
        if c.is_file():
            key = str(c)
            if key not in seen:
                seen.add(key)
                out.append(c)
        elif c.is_dir():
            for child in sorted(c.glob("*.md")):
                key = str(child)
                if key not in seen:
                    seen.add(key)
                    out.append(child)
    return out


def query_memory(query: str, paths=None, limit: int = 5, roots=None):
    """Deterministic keyword + bigram scored lookup over memory & archive files."""
    if paths is None:
        paths = default_memory_paths(roots=roots)
    q_low = query.strip().lower()
    if not q_low:
        return []
    terms = [t for t in re.split(r"[\s,，、/|]+", q_low) if t]
    # Also extract CJK bigrams for Chinese natural-language recall
    cjk_seq = "".join(re.findall(r"[\u4e00-\u9fff]+", q_low))
    bigrams = {cjk_seq[i:i + 2] for i in range(max(0, len(cjk_seq) - 1))} if len(cjk_seq) >= 2 else set()

    hits = []
    for p in paths:
        for blk in parse_memory_blocks(pathlib.Path(p)):
            low = blk["text"].lower()
            score = 0.0
            if q_low in low:
                score += 10.0
            for t in terms:
                cnt = low.count(t)
                if cnt:
                    score += 3.0 + min(cnt, 4) * 0.5
            for bg in bigrams:
                if bg in low:
                    score += 1.0
            if score > 0:
                hits.append({**blk, "score": round(score, 2)})
    hits.sort(key=lambda x: (x["score"], x["date"] or "0000-00-00"), reverse=True)
    return hits[:limit]


def run_audit(roots=None):
    """Compute a fast, deterministic 4-layer quantitative ledger."""
    resolved = resolve_roots(roots)
    home = resolved["HOME"]
    d_ai = resolved["D_AI"]
    d_codex = resolved["D_CODEX"]
    e_ai = resolved["E_AI"]

    # Layer 2: Startup Memory Tax
    mem_files = [
        d_ai / "GrokBotOps" / "共享项目记忆.md",
        d_codex / "shared" / "MEMORY.md",
        home / ".codex" / "AGENTS.md",
        home / ".codex" / "rules" / "default.rules",
        home / ".dsh" / "AGENTS.md",
    ]
    memory_metrics = []
    total_mem_tokens = 0
    for mf in mem_files:
        if mf.exists() and is_safe_path(mf):
            txt = mf.read_text(encoding="utf-8", errors="replace")
            tok = est_tokens(txt)
            total_mem_tokens += tok
            memory_metrics.append({
                "path": str(mf),
                "bytes": mf.stat().st_size,
                "lines": len(txt.splitlines()),
                "est_tokens": tok,
            })

    # Layer 1: Skills duplication (.agents vs .cursor) & broken configs
    agents_sk = home / ".agents" / "skills"
    cursor_sk = home / ".cursor" / "skills-cursor"
    agents_names = {p.name for p in agents_sk.iterdir() if p.is_dir()} if agents_sk.exists() else set()
    cursor_names = {p.name for p in cursor_sk.iterdir() if p.is_dir()} if cursor_sk.exists() else set()
    overlap_skills = sorted(agents_names & cursor_names)

    agents_meta_tokens = 0
    if agents_sk.exists():
        for sk in agents_sk.rglob("SKILL.md"):
            txt = sk.read_text(encoding="utf-8", errors="replace")
            m = re.match(r"^---\s*\n(.*?)\n---", txt, re.S)
            agents_meta_tokens += est_tokens(m.group(1)) if m else 25

    # Broken/empty configs check
    gemini_mcp = home / ".gemini" / "config" / "mcp_config.json"
    gemini_mcp_valid = False
    if gemini_mcp.exists():
        try:
            json.loads(gemini_mcp.read_text(encoding="utf-8"))
            gemini_mcp_valid = True
        except Exception:
            gemini_mcp_valid = False

    # Count hooks wired to TokenTracker
    tt_hooks = 0
    for hp in [home / ".claude" / "settings.json", home / ".gemini" / "settings.json"]:
        if hp.exists():
            raw = hp.read_text(encoding="utf-8", errors="replace")
            tt_hooks += raw.lower().count("tokentracker")
    codex_cfg = home / ".codex" / "config.toml"
    codex_cfg_raw = codex_cfg.read_text(encoding="utf-8", errors="replace") if codex_cfg.exists() else ""
    if "tokentracker" in codex_cfg_raw.lower():
        tt_hooks += 1

    # Layer 3: Loose files in HOME & temp leaks
    ignore_home = {
        item.strip().lower()
        for item in os.environ.get("SYS_COMPRESS_IGNORE_HOME_FILES", "").split(",")
        if item.strip()
    }
    loose_home = [
        p for p in home.iterdir()
        if p.is_file()
        and not p.name.startswith(".")
        and not p.name.lower().startswith("ntuser")
        and p.name.lower() not in ignore_home
    ] if home.exists() else []
    loose_home_mb = round(sum(p.stat().st_size for p in loose_home) / (1024 * 1024), 2)

    temp_dir = d_ai / "Cache" / "temp"
    vs_leak_pat = re.compile(r"^[a-z0-9]{8}\.[a-z0-9]{3}$")
    vs_leaks = [d for d in temp_dir.iterdir() if d.is_dir() and vs_leak_pat.match(d.name)] if temp_dir.exists() else []

    validations_mb = round(sum(
        dir_stats(e_ai / name)["bytes"]
        for name in ("phase1-validation", "phase2-validation", "phase3-validation")
    ) / (1024 * 1024), 2) if e_ai.exists() else 0.0

    lima_mb = round(dir_stats(home / ".claude-cage" / "state" / "lima")["bytes"] / (1024 * 1024), 2)

    return {
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "layer1_toolchain": {
            "agents_skills_count": len(agents_names),
            "agents_cursor_overlap_count": len(overlap_skills),
            "agents_startup_meta_tokens": agents_meta_tokens,
            "gemini_mcp_config_valid_json": gemini_mcp_valid,
            "tokentracker_hook_refs": tt_hooks,
        },
        "layer2_memory": {
            "files": memory_metrics,
            "total_est_tokens": total_mem_tokens,
        },
        "layer3_inventory": {
            "home_loose_files_count": len(loose_home),
            "home_loose_files_mb": loose_home_mb,
            "vs_temp_leak_dirs_count": len(vs_leaks),
            "ai_platform_validations_mb": validations_mb,
            "claude_cage_lima_mb": lima_mb,
        },
    }


def _cli_roots(args):
    ov = {}
    if getattr(args, "home", ""):
        ov["HOME"] = args.home
    if getattr(args, "ai_workspace", ""):
        ov["D_AI"] = args.ai_workspace
    if getattr(args, "codex_dir", ""):
        ov["D_CODEX"] = args.codex_dir
    if getattr(args, "platform_dir", ""):
        ov["E_AI"] = args.platform_dir
    return ov or None


def main(argv=None):
    parser = argparse.ArgumentParser(description="Deterministic 4-layer read-only system auditor & memory query CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_audit = sub.add_parser("audit", help="Run read-only quantitative audit")
    p_audit.add_argument("--home", default="", help="Override HOME root (or set SYS_COMPRESS_HOME)")
    p_audit.add_argument("--ai-workspace", default="", help="Override AI workspace root (or set SYS_COMPRESS_AI_WORKSPACE)")
    p_audit.add_argument("--codex-dir", default="", help="Override Codex shared root (or set SYS_COMPRESS_CODEX_DIR)")
    p_audit.add_argument("--platform-dir", default="", help="Override AI platform root (or set SYS_COMPRESS_PLATFORM_DIR)")
    p_audit.add_argument("--json", action="store_true", help="Emit strict JSON only")

    p_q = sub.add_parser("mem-query", help="Deterministic query across active + archived shared memories")
    p_q.add_argument("query", help="Keywords or Chinese phrase")
    p_q.add_argument("--limit", type=int, default=5)
    p_q.add_argument("--path", action="append", default=[], help="Optional explicit memory file(s)")
    p_q.add_argument("--ai-workspace", default="", help="Override AI workspace root (or set SYS_COMPRESS_AI_WORKSPACE)")
    p_q.add_argument("--codex-dir", default="", help="Override Codex shared root (or set SYS_COMPRESS_CODEX_DIR)")
    p_q.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    roots = _cli_roots(args)

    if args.cmd == "audit":
        res = run_audit(roots=roots)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(f"=== 4-Layer Read-Only Audit ({res['timestamp']}) ===")
            l1 = res["layer1_toolchain"]
            l2 = res["layer2_memory"]
            l3 = res["layer3_inventory"]
            print(f"[L1] .agents skills={l1['agents_skills_count']} (overlap w/ Cursor={l1['agents_cursor_overlap_count']}), meta~={l1['agents_startup_meta_tokens']} tok")
            print(f"[L1] .gemini mcp_config valid JSON={l1['gemini_mcp_config_valid_json']}, TokenTracker hook refs={l1['tokentracker_hook_refs']}")
            print(f"[L2] Startup memory total~={l2['total_est_tokens']:,} tok across {len(l2['files'])} files:")
            for f in l2["files"]:
                print(f"     - {f['bytes']:7d}B (~{f['est_tokens']:5d} tok) | {f['path']}")
            print(f"[L3] $HOME loose files={l3['home_loose_files_count']} ({l3['home_loose_files_mb']} MB)")
            print(f"[L3] VS temp leaks={l3['vs_temp_leak_dirs_count']} dirs, AI platform validations={l3['ai_platform_validations_mb']} MB, .claude-cage/lima={l3['claude_cage_lima_mb']} MB")
        return 0

    if args.cmd == "mem-query":
        paths = [pathlib.Path(p) for p in args.path] if args.path else None
        hits = query_memory(args.query, paths=paths, limit=args.limit, roots=roots)
        if args.json:
            print(json.dumps({"query": args.query, "count": len(hits), "hits": hits}, ensure_ascii=False, indent=2))
        else:
            print(f"=== mem-query: '{args.query}' ({len(hits)} hits) ===")
            for i, h in enumerate(hits, 1):
                preview = h["text"].replace("\n", " ")[:240]
                print(f"{i}. [score={h['score']}] {h['source']}:{h['start_line']}-{h['end_line']} ({h['date']})")
                print(f"   {preview}")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
