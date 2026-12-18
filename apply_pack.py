#!/usr/bin/env python3
"""Transactional compression & one-click rollback engine.

Hard invariants:
1. Defaults to --dry-run (zero side effects unless --execute is explicitly passed).
2. Zero-interference boundary guard blocks any frozen/live/privacy/secret path.
3. Archive-only: never hard-deletes user files; every move is logged for 1-click rollback.
4. Full byte-for-byte pre-snapshot with SHA-256 before any file edit.
5. Automatic post-assertions; any failure triggers immediate automatic rollback.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

PACK_DIR = pathlib.Path(__file__).resolve().parent

# Hard frozen & privacy boundaries (lowercase backslash-normalized substrings)
FROZEN_BOUNDARY_SUBSTRINGS = (
    "\\profiles\\",
    "-private",
    "_private",
    "-secrets",
    "_secrets",
    "live-python",
    "active-venv",
    "\\surfcore\\src",
    "\\surfcore\\state",
    "\\surfcore\\config.json",
    "\\.grokbot",
    "\\.ssh",
    "\\.aws",
    "\\.azure",
    "\\.gnupg",
    "\\.kube",
    ".sandbox-secrets",
    "\\secrets\\",
    "指纹浏览器",
    "tencent files",
    "clash verge",
)

SECRET_BASENAMES = {
    "auth.json",
    "oauth_creds.json",
    "google_accounts.json",
    ".env",
}


class BoundaryViolation(RuntimeError):
    pass


class AssertionFailure(RuntimeError):
    pass


def write_utf8_lf(path: pathlib.Path, text: str):
    with path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extra_frozen_substrings(extra_frozen=None):
    items = []
    env_raw = os.environ.get("SYS_COMPRESS_FROZEN_SUBSTRINGS", "")
    if env_raw:
        items.extend(x.strip() for x in env_raw.split(",") if x.strip())
    if extra_frozen:
        items.extend(str(x).strip() for x in extra_frozen if str(x).strip())
    return tuple(x.replace("/", "\\").lower() for x in items)


def assert_not_frozen(path: pathlib.Path, extra_frozen=None):
    resolved_str = str(path.resolve()) if path.exists() else str(path)
    norm = resolved_str.replace("/", "\\").lower()
    base = path.name.lower()
    if base in SECRET_BASENAMES or base.startswith(".env.") or base.endswith(".env"):
        raise BoundaryViolation(f"Blocked secret file: {path}")
    for sub in FROZEN_BOUNDARY_SUBSTRINGS + _extra_frozen_substrings(extra_frozen):
        if sub in norm:
            raise BoundaryViolation(f"Blocked frozen/privacy boundary ({sub}): {path}")


def default_roots(overrides=None):
    """Resolve roots from explicit overrides, env vars, or clean generic defaults."""
    ov = dict(overrides or {})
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
    devtools_dir = pathlib.Path(
        ov.get("D_DEVTOOLS")
        or ov.get("DEVTOOLS_DIR")
        or os.environ.get("SYS_COMPRESS_DEVTOOLS_DIR")
        or str(home / "devtools")
    )
    platform_dir = pathlib.Path(
        ov.get("E_AI")
        or ov.get("PLATFORM_DIR")
        or os.environ.get("SYS_COMPRESS_PLATFORM_DIR")
        or str(home / "ai-platform")
    )
    arc_c = pathlib.Path(
        ov.get("ARCHIVE_C")
        or os.environ.get("SYS_COMPRESS_ARCHIVE_C")
        or str(home / "_sys_archive")
    )
    arc_d = pathlib.Path(
        ov.get("ARCHIVE_D")
        or os.environ.get("SYS_COMPRESS_ARCHIVE_D")
        or str(ai_ws / "_sys_archive")
    )
    arc_e = pathlib.Path(
        ov.get("ARCHIVE_E")
        or os.environ.get("SYS_COMPRESS_ARCHIVE_E")
        or str(platform_dir / "_sys_archive")
    )
    snap_root = pathlib.Path(
        ov.get("SNAPSHOT_ROOT")
        or os.environ.get("SYS_COMPRESS_SNAPSHOT_ROOT")
        or str(PACK_DIR / "snapshots")
    )
    return {
        "HOME": str(home),
        "D_AI": str(ai_ws),
        "D_CODEX": str(codex_dir),
        "D_DEVTOOLS": str(devtools_dir),
        "E_AI": str(platform_dir),
        "ARCHIVE_C": str(arc_c),
        "ARCHIVE_D": str(arc_d),
        "ARCHIVE_E": str(arc_e),
        "SNAPSHOT_ROOT": str(snap_root),
        "SIMULATE_SYSTEM": bool(ov.get("SIMULATE_SYSTEM", False)),
    }


def patch_codex_toml(raw: str) -> str:
    """Section-aware surgical optimization of .codex/config.toml."""
    disable_mcps = {"mcp_servers.bilibili-favorites", "mcp_servers.agent-desktop"}
    disable_plugins = {
        'plugins."documents@openai-primary-runtime"',
        'plugins."pdf@openai-primary-runtime"',
        'plugins."spreadsheets@openai-primary-runtime"',
        'plugins."presentations@openai-primary-runtime"',
        'plugins."template-creator@openai-primary-runtime"',
    }

    lines = raw.splitlines(keepends=True)
    out = []
    cur_section = ""
    section_has_enabled = set()

    # Pre-scan which sections already have enabled = ...
    sec = ""
    for line in lines:
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if m:
            sec = m.group(1).strip()
            continue
        if re.match(r"^\s*enabled\s*=", line):
            section_has_enabled.add(sec)

    for line in lines:
        nl = "\r\n" if line.endswith("\r\n") else "\n"
        m = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if m:
            cur_section = m.group(1).strip()
            out.append(line)
            if cur_section in disable_mcps and cur_section not in section_has_enabled:
                out.append(f"enabled = false{nl}")
            continue

        # 1. Strip dead TokenTracker --previous-notify chain while preserving native notify
        if cur_section == "" and re.match(r"^\s*notify\s*=", line) and "tokentracker" in line.lower():
            m_exe = re.search(r'"([^"]*codex-computer-use\.exe)"', line)
            if m_exe:
                out.append(f'notify = [ "{m_exe.group(1)}", "turn-ended" ]{nl}')
            else:
                out.append(f"# archived-notify: {line}")
            continue

        # 2. Disable selected MCP servers
        if cur_section in disable_mcps and re.match(r"^\s*enabled\s*=", line):
            out.append(f"enabled = false{nl}")
            continue

        # 3. Flip node_repl worker to lazy boot
        if cur_section == "mcp_servers.node_repl.env" and re.match(r"^\s*NODE_REPL_LAZY_TRUSTED_WORKER\s*=", line):
            out.append(f'NODE_REPL_LAZY_TRUSTED_WORKER = "1"{nl}')
            continue

        # 4. Disable heavy office plugins globally
        if cur_section in disable_plugins and re.match(r"^\s*enabled\s*=", line):
            out.append(f"enabled = false{nl}")
            continue

        out.append(line)

    return "".join(out)


def patch_remove_tokentracker_hooks(raw_json: str) -> str:
    data = json.loads(raw_json)
    hooks = data.get("hooks")
    if isinstance(hooks, dict):
        new_hooks = {}
        for ev, groups in hooks.items():
            if not isinstance(groups, list):
                new_hooks[ev] = groups
                continue
            kept_groups = []
            for grp in groups:
                if isinstance(grp, dict) and isinstance(grp.get("hooks"), list):
                    kept_h = [
                        h for h in grp["hooks"]
                        if "tokentracker" not in json.dumps(h, ensure_ascii=False).lower()
                    ]
                    if kept_h:
                        grp_copy = dict(grp)
                        grp_copy["hooks"] = kept_h
                        kept_groups.append(grp_copy)
                else:
                    if "tokentracker" not in json.dumps(grp, ensure_ascii=False).lower():
                        kept_groups.append(grp)
            if kept_groups:
                new_hooks[ev] = kept_groups
        if new_hooks:
            data["hooks"] = new_hooks
        else:
            data.pop("hooks", None)
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


def compress_grokbotops_memory(raw: str, archive_rel: str, audit_cli: str) -> str:
    """Losslessly distill a large append-only log into a <=4KB Active Current-State Index."""
    lines = raw.splitlines()
    # Extract current workflow block if present
    wf_lines = []
    in_wf = False
    for line in lines:
        if line.startswith("## 当前工作流"):
            in_wf = True
            continue
        if in_wf and line.startswith("## "):
            break
        if in_wf and line.strip():
            wf_lines.append(line)

    # Extract latest dated bullet items and latest heading summary
    dated_all = [l for l in lines if re.match(r"^- 202\d-\d{2}-\d{2}", l)]
    latest_dated = dated_all[-3:]

    h2_headings = [l[3:].strip() for l in lines if l.startswith("## ") and not l.startswith("## 当前工作流")]
    recent_headings = [f"- `{h}`" for h in h2_headings[-5:]]

    parts = [
        "# 共享项目记忆（Active Index · 精简索引）",
        "",
        f"> **全量历史归档（100% 原始无损保留）**：`{archive_rel}`",
        f"> **按需确定性检索（禁止整读冷归档）**：`py -3 -X utf8 \"{audit_cli}\" mem-query \"<关键词>\"`",
        "> **写入铁律**：仅记录最新活跃基线与未结待办；历史完成态满 10 条即归档，本文上限 ≤ 4 KB。",
        "",
        "## 当前工作流",
        *(wf_lines or ["- 仅按需读取活跃索引；历史细节通过 `sys_audit.py mem-query` 检索。"]),
        "",
        "## 最新活跃记录",
        *(latest_dated if latest_dated else ["- 详见冷归档最新条目。"]),
        "",
        "## 归档主题索引",
        *(recent_headings if recent_headings else ["- 历史条目已完整归档至冷归档文件。"]),
        "",
    ]
    return "\n".join(parts)


def compress_codex_shared_memory(raw: str, archive_rel: str, audit_cli: str, codex_mem_path: str = "") -> str:
    """Losslessly distill Codex MEMORY.md into a <=2.5KB Active Baseline Index."""
    lines = raw.splitlines()
    dated_bullets = [l for l in lines if re.match(r"^- 202\d-\d{2}-\d{2}", l)]
    h2_headings = [l[3:].strip() for l in lines if l.startswith("## ")]
    mem_ref = codex_mem_path or "<CODEX_DIR>/shared/MEMORY.md"

    parts = [
        "# Codex 共享记忆（Active Baseline）",
        "",
        f"> **全量历史归档（100% 原文保留）**：`{archive_rel}`",
        f"> **按需检索**：`py -3 -X utf8 \"{audit_cli}\" mem-query \"<关键词>\"`",
        "> **约束**：仅保留活跃基线与未结待办（上限 ≤ 3 KB）；不写入账号凭证/Cookie/密钥；切换账号保留本文件。",
        "",
        "## 活跃基线约束",
        f"- 账号切换须保留 `~/.codex/AGENTS.md` 与 `{mem_ref}`，不以任何备份覆盖。",
        "",
        "## 最新记录摘要",
        *(dated_bullets[-3:] if dated_bullets else ["- 详见冷归档最新条目。"]),
        "",
        "## 冷归档主题索引",
        *([f"- `{h}`" for h in h2_headings[-5:]] if h2_headings else ["- 历史章节已完整保留于冷归档文件。"]),
        "",
    ]
    return "\n".join(parts)


def compress_codex_agents_md(
    audit_cli: str,
    codex_mem_path: str = "<CODEX_DIR>/shared/MEMORY.md",
    grok_mem_path: str = "<AI_WORKSPACE>/GrokBotOps/共享项目记忆.md",
) -> str:
    return "\n".join([
        "# 本机协作约定",
        "",
        "## 共享记忆（按需加载，严禁整读冷归档）",
        f"- **Codex 共享基线**：新会话仅按需读取精简索引 `{codex_mem_path}`（≤ 3 KB）。",
        f"- **跨工具协作基线**：仅涉及相关协作项目时读取精简索引 `{grok_mem_path}`（≤ 4 KB）。",
        f"- **历史细节按需检索**：严禁整文件读入 `archive\\*.md`，统一用确定性检索：`py -3 -X utf8 \"{audit_cli}\" mem-query \"<关键词>\"`。",
        "- **交接写入**：仅在有已核实的新决定、验收结论或下一步时，追加单条（日期、项目、事实、来源）；只记项目信息，严禁写入凭证/Cookie/密钥/隐私。",
        f"- **切换保护**：账号切换须保留本文件与 `{codex_mem_path}`，不以任何账号备份覆盖。",
        "",
    ])


def compress_dsh_agents_md(protocol_doc_path: str) -> str:
    return "\n".join([
        "# AGENTS.md — 用户级长期指令（DSH 精简常驻版）",
        "",
        "本文件对本机所有 DSH 会话生效；项目级 `AGENTS.md` 与用户当轮明确指令优先，但不得放宽安全边界。",
        "",
        "## 1. 身份与边界",
        "- **按需触发**：仅在用户明确点名处理 `codex-grok-bridge` 收件箱或给出任务 ID 时才读取桥接协议；未点名绝不扫描队列或轮询。",
        "- **安全铁律**：严禁泄露密钥/Cookie/本地凭据；文件写入先写临时文件再原子落盘，不覆盖既有结果。",
        "",
        "## 2. 按需协议指针（不常驻注入）",
        f"- 完整 `codex-grok-bridge` 锁协议与格式规范已归档至：`{protocol_doc_path}`（仅在用户点名处理文件桥时按需读取）。",
        "- 现代派单优先走本地服务协议，避免退回旧文件轮询。",
        "",
    ])


def build_plan(roots: dict, batches: list):
    """Build deterministic list of operations for requested batches."""
    home = pathlib.Path(roots["HOME"])
    d_ai = pathlib.Path(roots["D_AI"])
    d_codex = pathlib.Path(roots["D_CODEX"])
    d_dev = pathlib.Path(roots["D_DEVTOOLS"])
    e_ai = pathlib.Path(roots["E_AI"])
    arc_c = pathlib.Path(roots["ARCHIVE_C"])
    arc_d = pathlib.Path(roots["ARCHIVE_D"])
    arc_e = pathlib.Path(roots["ARCHIVE_E"])
    extra_frozen = roots.get("FROZEN_SUBSTRINGS")
    audit_cli = str(PACK_DIR / "sys_audit.py")
    date_tag = time.strftime("%Y%m%d")

    ops = []

    def add_move(batch, src: pathlib.Path, arc_root: pathlib.Path, category: str, desc: str):
        if src.exists():
            assert_not_frozen(src, extra_frozen=extra_frozen)
            ops.append({
                "batch": batch,
                "kind": "archive_move",
                "src": str(src),
                "dst_rel": f"{batch}/{category}/{src.name}",
                "arc_root": str(arc_root),
                "desc": desc,
            })

    # ================= P0: Startup Context Tax & Broken Configs =================
    if "P0" in batches:
        grok_mem = d_ai / "GrokBotOps" / "共享项目记忆.md"
        if grok_mem.exists():
            ops.append({
                "batch": "P0",
                "kind": "compress_memory",
                "target": str(grok_mem),
                "archive_file": str(d_ai / "GrokBotOps" / "archive" / f"共享项目记忆-archive-{date_tag}.md"),
                "mode": "grokbotops",
                "audit_cli": audit_cli,
                "max_bytes": 5500,
                "desc": "Distill 共享项目记忆.md into <=4KB Active Index + 100% verbatim cold archive",
            })

        codex_mem = d_codex / "shared" / "MEMORY.md"
        if codex_mem.exists():
            ops.append({
                "batch": "P0",
                "kind": "compress_memory",
                "target": str(codex_mem),
                "archive_file": str(d_codex / "shared" / "archive" / f"MEMORY-archive-{date_tag}.md"),
                "mode": "codex_shared",
                "audit_cli": audit_cli,
                "codex_mem_path": str(codex_mem),
                "max_bytes": 3800,
                "desc": "Distill MEMORY.md into <=2.5KB Active Index + 100% verbatim cold archive",
            })

        codex_agents = home / ".codex" / "AGENTS.md"
        if codex_agents.exists():
            ops.append({
                "batch": "P0",
                "kind": "rewrite_text",
                "target": str(codex_agents),
                "content": compress_codex_agents_md(
                    audit_cli,
                    codex_mem_path=str(codex_mem),
                    grok_mem_path=str(grok_mem),
                ),
                "desc": "Update .codex/AGENTS.md to Active Index + deterministic mem-query protocol",
            })

        gemini_mcp = home / ".gemini" / "config" / "mcp_config.json"
        if gemini_mcp.exists() and gemini_mcp.stat().st_size == 0:
            ops.append({
                "batch": "P0",
                "kind": "rewrite_json",
                "target": str(gemini_mcp),
                "content": json.dumps({"mcpServers": {}}, indent=2) + "\n",
                "desc": "Fix 0-byte invalid JSON .gemini/config/mcp_config.json",
            })

        # Archive .gemini zero-byte projects.json.*.tmp & .bak debris
        gem_dir = home / ".gemini"
        if gem_dir.exists():
            for p in sorted(gem_dir.iterdir()):
                if p.is_file() and (
                    re.match(r"^projects\.json\..+\.tmp$", p.name)
                    or re.match(r"^(settings|state)\.json\.bak", p.name)
                ):
                    add_move("P0", p, arc_c, "gemini-debris", f"Archive stale .gemini debris {p.name}")

        # Clean bloated .codex/rules/default.rules
        codex_rules = home / ".codex" / "rules" / "default.rules"
        if codex_rules.exists() and codex_rules.stat().st_size > 200:
            ops.append({
                "batch": "P0",
                "kind": "rewrite_text",
                "target": str(codex_rules),
                "content": f"# Cleaned {date_tag} (original archived in snapshot)\n",
                "desc": "Clean obsolete debug rules from .codex/rules/default.rules",
            })

        # Archive .codex debris (.guard, .bak, ..tmp)
        codex_dir = home / ".codex"
        if codex_dir.exists():
            for p in sorted(codex_dir.iterdir()):
                if p.is_file() and (
                    p.name.startswith(".codex-provisioning-") and p.name.endswith(".guard")
                    or p.name.startswith("..codex-global-state.json.bak.tmp-")
                    or p.name.startswith("config.toml.bak")
                    or p.name == ".codex-global-state.json.bak"
                ):
                    add_move("P0", p, arc_c, "codex-debris", f"Archive stale .codex debris {p.name}")

        # Archive Cursor-duplicated skills in ~/.agents/skills (keep custom codexhost-delegation)
        agents_sk = home / ".agents" / "skills"
        cursor_sk = home / ".cursor" / "skills-cursor"
        if agents_sk.exists() and cursor_sk.exists():
            cursor_names = {x.name for x in cursor_sk.iterdir() if x.is_dir()}
            for item in sorted(agents_sk.iterdir()):
                if item.is_dir() and item.name in cursor_names and item.name != "codexhost-delegation":
                    add_move("P0", item, arc_c, "agents-dup-cursor-skills", f"Archive Cursor-duplicated skill ~/.agents/skills/{item.name}")

    # ================= P1: Global MCPs, TokenTracker Hooks & Optional Zombie Task =================
    if "P1" in batches:
        codex_cfg = home / ".codex" / "config.toml"
        if codex_cfg.exists():
            ops.append({
                "batch": "P1",
                "kind": "patch_codex_toml",
                "target": str(codex_cfg),
                "desc": "Disable idle global MCPs (bilibili-favorites, agent-desktop) & 5 office plugins, enable lazy node_repl, strip dead TokenTracker notify chain",
            })

        for label, hp in [
            ("claude-settings", home / ".claude" / "settings.json"),
            ("gemini-settings", home / ".gemini" / "settings.json"),
        ]:
            if hp.exists() and "tokentracker" in hp.read_text(encoding="utf-8", errors="replace").lower():
                ops.append({
                    "batch": "P1",
                    "kind": "strip_tokentracker_hooks",
                    "target": str(hp),
                    "desc": f"Remove dormant TokenTracker hooks from {label} ({hp.name})",
                })

        # Optional: disable user-specified zombie scheduled task
        zombie_task = roots.get("ZOMBIE_TASK_NAME") or os.environ.get("SYS_COMPRESS_ZOMBIE_TASK", "").strip()
        if zombie_task:
            ops.append({
                "batch": "P1",
                "kind": "disable_scheduled_task",
                "task_name": zombie_task,
                "desc": f"Disable expired one-shot scheduled task {zombie_task}",
            })

        # Archive .codex staging / .tmp / .sandbox-bin.backup
        for sub, cat in [
            (home / ".codex" / "plugins" / ".remote-plugin-install-staging", "codex-staging"),
            (home / ".codex" / ".tmp", "codex-tmp"),
            (home / ".codex" / ".sandbox-bin.backup", "codex-sandbox-backup"),
        ]:
            add_move("P1", sub, arc_c, cat, f"Archive {sub}")

    # ================= P2a: High-Confidence Disk & Loose-File Archive =================
    if "P2a" in batches:
        # 1. Loose files in $HOME
        default_prefixes = ("deploy-", "scan-ssh", "gemini-", "open-gemini", "cage-shot")
        extra_prefixes = tuple(
            p.strip()
            for p in os.environ.get("SYS_COMPRESS_LOOSE_PREFIXES", "").split(",")
            if p.strip()
        )
        loose_prefixes = default_prefixes + extra_prefixes
        if home.exists():
            for p in sorted(home.iterdir()):
                if not p.is_file():
                    continue
                n = p.name
                if (
                    n.startswith(loose_prefixes)
                    or (n.startswith("v202") and n.endswith(".tar.gz"))
                    or n == "debug.log"
                ):
                    add_move("P2a", p, arc_c, "home-loose", f"Archive loose $HOME file {n}")

        # 2. Loose UUID .txt dumps & ad-hoc .ps1 in ~/agent-tools
        at_dir = home / "agent-tools"
        if at_dir.exists():
            for p in sorted(at_dir.iterdir()):
                if p.is_file() and (
                    re.match(r"^[0-9a-f]{8}-[0-9a-f-]+\.txt$", p.name)
                    or (p.suffix.lower() == ".ps1")
                ):
                    add_move("P2a", p, arc_c, "agent-tools-dumps", f"Archive agent-tools dump/script {p.name}")

        # 3. VS Installer temp leaks + VSTelem + vscode installer under <AI_WORKSPACE>/Cache/temp
        # Protected live runtimes are never matched and are guarded by assert_not_frozen().
        temp_dir = d_ai / "Cache" / "temp"
        if temp_dir.exists():
            vs_pat = re.compile(r"^[a-z0-9]{8}\.[a-z0-9]{3}$")
            for p in sorted(temp_dir.iterdir()):
                if p.is_dir() and (
                    vs_pat.match(p.name)
                    or p.name in ("VSTelem",)
                    or p.name.startswith("vscode-stable-user-x64-")
                ):
                    add_move("P2a", p, arc_d, "cache-temp-leaks", f"Archive VS/temp leak dir {p.name}")

        # 4. Obsolete duplicate caches
        for p, ar, cat in [
            (d_ai / "Cache" / "npm", arc_d, "obsolete-caches"),
            (d_ai / "Cache" / "pip", arc_d, "obsolete-caches"),
            (d_ai / "Cache" / "ms-playwright", arc_d, "obsolete-caches"),
            (d_dev / "npm-cache", arc_d, "obsolete-caches"),
            (e_ai / "caches" / "pip-cache", arc_e, "obsolete-caches"),
        ]:
            add_move("P2a", p, ar, cat, f"Archive obsolete duplicate cache {p}")

        # 5. Verified empty shell directories
        for p, ar in [
            (home / ".claude-cage-workspace", arc_c),
            (d_ai / "venvs", arc_d),
            (d_dev / "ChatGPT", arc_d),
            (d_dev / "Gemini", arc_d),
            (e_ai / "fonts", arc_e),
            (e_ai / "knowledge", arc_e),
        ]:
            if p.exists() and p.is_dir():
                try:
                    if not any(p.iterdir()):
                        add_move("P2a", p, ar, "empty-dirs", f"Archive empty shell dir {p}")
                except OSError:
                    pass

        # 6. Optional stale probes & user-specified stale paths
        stale_items = [
            (d_dev / "codex-probes", arc_d, "old-probes"),
            (d_dev / "deepseek-probes", arc_d, "old-probes"),
            (d_dev / "gemini-probes", arc_d, "old-probes"),
        ]
        for raw_sp in roots.get("STALE_PATHS", []):
            stale_items.append((pathlib.Path(raw_sp), arc_d, "user-stale"))
        env_stale = os.environ.get("SYS_COMPRESS_STALE_PATHS", "")
        if env_stale:
            for raw_sp in env_stale.split(os.pathsep):
                if raw_sp.strip():
                    stale_items.append((pathlib.Path(raw_sp.strip()), arc_d, "user-stale"))

        for p, ar, cat in stale_items:
            add_move("P2a", p, ar, cat, f"Archive stale path {p}")

    # ================= P2b: Heavy Cold Archive =================
    if "P2b" in batches:
        for name in ("phase1-validation", "phase2-validation", "phase3-validation"):
            add_move("P2b", e_ai / name, arc_e, "ai-platform-validations", f"Cold-archive finished {name}")
        add_move(
            "P2b",
            home / ".claude-cage" / "state" / "lima",
            arc_e,
            "claude-cage-lima",
            "Cold-archive unused Claude-Cage Lima VM to cold archive root",
        )

    # ================= P3: Cache Env Unification & DSH Context Compression =================
    if "P3" in batches:
        dsh_agents = home / ".dsh" / "AGENTS.md"
        if dsh_agents.exists():
            ops.append({
                "batch": "P3",
                "kind": "compress_memory",
                "target": str(dsh_agents),
                "archive_file": str(home / ".dsh" / "docs" / "codex-grok-bridge-protocol.md"),
                "mode": "dsh_agents",
                "audit_cli": audit_cli,
                "max_bytes": 1800,
                "desc": "Compress always-on .dsh/AGENTS.md + archive full bridge protocol for on-demand read",
            })

        transformers_cache = str(e_ai / "cache" / "huggingface" / "transformers")
        torch_home = str(e_ai / "cache" / "torch")
        ops.append({
            "batch": "P3",
            "kind": "set_user_env",
            "name": "TRANSFORMERS_CACHE",
            "value": transformers_cache,
            "desc": f"Unify TRANSFORMERS_CACHE -> {transformers_cache}",
        })
        ops.append({
            "batch": "P3",
            "kind": "set_user_env",
            "name": "TORCH_HOME",
            "value": torch_home,
            "desc": f"Unify TORCH_HOME -> {torch_home}",
        })

    return ops


def _get_user_env(name: str):
    if sys.platform != "win32":
        return os.environ.get(name)
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return val
    except FileNotFoundError:
        return None


def _set_user_env(name: str, value):
    if sys.platform != "win32":
        return
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_SET_VALUE) as k:
        if value is None:
            try:
                winreg.DeleteValue(k, name)
            except FileNotFoundError:
                pass
        else:
            winreg.SetValueEx(k, name, 0, winreg.REG_SZ, value)


def _unique_dst(base: pathlib.Path) -> pathlib.Path:
    if not base.exists():
        return base
    stem = base.name
    for i in range(1, 1000):
        cand = base.parent / f"{stem}__{i}"
        if not cand.exists():
            return cand
    raise RuntimeError(f"Could not find unique destination for {base}")


def execute_plan(roots: dict, batches: list, execute: bool = False, force_assert_fail: bool = False):
    ops = build_plan(roots, batches)
    run_id = time.strftime("%Y%m%d-%H%M%S")
    snap_root = pathlib.Path(roots["SNAPSHOT_ROOT"]) / run_id
    extra_frozen = roots.get("FROZEN_SUBSTRINGS")
    manifest = {
        "run_id": run_id,
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
        "batches": batches,
        "dry_run": not execute,
        "planned_count": len(ops),
        "records": [],
        "skipped_locked": [],
        "assertions": [],
        "status": "DRY_RUN" if not execute else "IN_PROGRESS",
    }

    if not execute:
        print(f"=== DRY-RUN PLAN (batches={batches}, total_ops={len(ops)}) ===")
        for idx, op in enumerate(ops, 1):
            print(f"  {idx:3d}. [{op['batch']}] {op['kind']:22s} | {op['desc']}")
        print("\n[DRY-RUN COMPLETE] Zero files modified. Re-run with --execute to apply.")
        return manifest

    snap_files_dir = snap_root / "files"
    snap_files_dir.mkdir(parents=True, exist_ok=True)
    sim_sys = bool(roots.get("SIMULATE_SYSTEM", False))

    def snapshot_file(target: pathlib.Path, seq: int) -> tuple:
        orig_sha = sha256_file(target)
        snap_path = snap_files_dir / f"{seq:03d}_{target.name}"
        shutil.copy2(target, snap_path)
        return str(snap_path), orig_sha

    try:
        for seq, op in enumerate(ops, 1):
            kind = op["kind"]

            if kind == "archive_move":
                src = pathlib.Path(op["src"])
                assert_not_frozen(src, extra_frozen=extra_frozen)
                if not src.exists():
                    continue
                dst = _unique_dst(pathlib.Path(op["arc_root"]) / run_id / op["dst_rel"])
                dst.parent.mkdir(parents=True, exist_ok=True)
                same_drive = src.drive.lower() == dst.drive.lower()
                try:
                    if same_drive:
                        os.rename(str(src), str(dst))
                    else:
                        shutil.move(str(src), str(dst))
                except PermissionError as lock_err:
                    # Rule 3 zero-interference: if a live process locks this item, leave it untouched.
                    manifest["skipped_locked"].append({
                        "src": str(src),
                        "batch": op["batch"],
                        "reason": str(lock_err),
                    })
                    continue
                manifest["records"].append({
                    "kind": "archive_move",
                    "src": str(src),
                    "dst": str(dst),
                    "batch": op["batch"],
                })

            elif kind == "compress_memory":
                target = pathlib.Path(op["target"])
                archive_file = pathlib.Path(op["archive_file"])
                assert_not_frozen(target, extra_frozen=extra_frozen)
                snap_path, orig_sha = snapshot_file(target, seq)
                raw = target.read_text(encoding="utf-8")
                archive_existed = archive_file.exists()
                archive_file.parent.mkdir(parents=True, exist_ok=True)
                if archive_existed:
                    archive_file = _unique_dst(archive_file)
                shutil.copy2(target, archive_file)
                arc_sha = sha256_file(archive_file)
                if arc_sha != orig_sha:
                    raise AssertionFailure(f"Archive SHA mismatch for {target}")

                if op["mode"] == "grokbotops":
                    compressed = compress_grokbotops_memory(raw, str(archive_file), op["audit_cli"])
                elif op["mode"] == "codex_shared":
                    compressed = compress_codex_shared_memory(
                        raw,
                        str(archive_file),
                        op["audit_cli"],
                        codex_mem_path=op.get("codex_mem_path", ""),
                    )
                elif op["mode"] == "dsh_agents":
                    compressed = compress_dsh_agents_md(str(archive_file))
                else:
                    raise ValueError(f"Unknown compress mode: {op['mode']}")

                write_utf8_lf(target, compressed)
                new_bytes = target.stat().st_size
                manifest["records"].append({
                    "kind": "edit_file_with_archive",
                    "target": str(target),
                    "snapshot": snap_path,
                    "orig_sha256": orig_sha,
                    "new_sha256": sha256_file(target),
                    "created_archive": str(archive_file),
                    "orig_bytes": len(raw.encode("utf-8")),
                    "new_bytes": new_bytes,
                    "batch": op["batch"],
                })
                if new_bytes > op["max_bytes"]:
                    raise AssertionFailure(f"Compressed {target} is {new_bytes}B > max {op['max_bytes']}B")

            elif kind in ("rewrite_text", "rewrite_json", "patch_codex_toml", "strip_tokentracker_hooks"):
                target = pathlib.Path(op["target"])
                assert_not_frozen(target, extra_frozen=extra_frozen)
                snap_path, orig_sha = snapshot_file(target, seq)
                raw = target.read_text(encoding="utf-8")

                if kind in ("rewrite_text", "rewrite_json"):
                    new_text = op["content"]
                elif kind == "patch_codex_toml":
                    new_text = patch_codex_toml(raw)
                elif kind == "strip_tokentracker_hooks":
                    new_text = patch_remove_tokentracker_hooks(raw)
                else:
                    raise ValueError(kind)

                write_utf8_lf(target, new_text)
                manifest["records"].append({
                    "kind": "edit_file",
                    "target": str(target),
                    "snapshot": snap_path,
                    "orig_sha256": orig_sha,
                    "new_sha256": sha256_file(target),
                    "edit_kind": kind,
                    "batch": op["batch"],
                })

            elif kind == "disable_scheduled_task":
                tname = op["task_name"]
                if sim_sys:
                    manifest["records"].append({
                        "kind": "disable_scheduled_task",
                        "task_name": tname,
                        "simulated": True,
                        "batch": op["batch"],
                    })
                else:
                    r = subprocess.run(
                        ["powershell", "-NoProfile", "-Command", f"Disable-ScheduledTask -TaskName '{tname}' | Out-Null"],
                        capture_output=True, text=True,
                    )
                    if r.returncode != 0:
                        raise AssertionFailure(f"Failed to disable task {tname}: {r.stderr.strip()}")
                    manifest["records"].append({
                        "kind": "disable_scheduled_task",
                        "task_name": tname,
                        "simulated": False,
                        "batch": op["batch"],
                    })

            elif kind == "set_user_env":
                nm, val = op["name"], op["value"]
                if sim_sys:
                    manifest["records"].append({
                        "kind": "set_user_env",
                        "name": nm,
                        "old_value": "<SIM>",
                        "new_value": val,
                        "simulated": True,
                        "batch": op["batch"],
                    })
                else:
                    old_val = _get_user_env(nm)
                    _set_user_env(nm, val)
                    manifest["records"].append({
                        "kind": "set_user_env",
                        "name": nm,
                        "old_value": old_val,
                        "new_value": val,
                        "simulated": False,
                        "batch": op["batch"],
                    })

        # Post-execution assertions
        if force_assert_fail:
            raise AssertionFailure("Forced assertion failure for rollback self-test")

        for rec in manifest["records"]:
            rk = rec["kind"]
            if rk == "archive_move":
                if not pathlib.Path(rec["dst"]).exists() or pathlib.Path(rec["src"]).exists():
                    raise AssertionFailure(f"Move verification failed: {rec['src']} -> {rec['dst']}")
                manifest["assertions"].append(f"OK move: {rec['src']} -> {rec['dst']}")
            elif rk == "edit_file_with_archive":
                arc_p = pathlib.Path(rec["created_archive"])
                if not arc_p.exists() or sha256_file(arc_p) != rec["orig_sha256"]:
                    raise AssertionFailure(f"Archive integrity check failed: {arc_p}")
                manifest["assertions"].append(f"OK lossless archive: {rec['target']} ({rec['orig_bytes']}B -> {rec['new_bytes']}B)")
            elif rk == "edit_file":
                tp = pathlib.Path(rec["target"])
                txt = tp.read_text(encoding="utf-8")
                ek = rec.get("edit_kind")
                if ek in ("rewrite_json", "strip_tokentracker_hooks"):
                    json.loads(txt)
                    if ek == "strip_tokentracker_hooks" and "tokentracker" in txt.lower():
                        raise AssertionFailure(f"TokenTracker hook still present in {tp}")
                elif ek == "patch_codex_toml":
                    if "tokentracker" in txt.lower():
                        raise AssertionFailure("TokenTracker still present in config.toml")
                    if 'NODE_REPL_LAZY_TRUSTED_WORKER = "1"' not in txt:
                        raise AssertionFailure("Lazy worker flag not set in config.toml")
                    if txt.count('"') % 2 != 0:
                        raise AssertionFailure("Unbalanced quotes in config.toml")
                manifest["assertions"].append(f"OK edit: {tp}")

        manifest["status"] = "COMMITTED"
        mpath = snap_root / "rollback_manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        print(
            f"=== COMMITTED run_id={run_id} (actions={len(manifest['records'])}, "
            f"skipped_locked={len(manifest['skipped_locked'])}, assertions={len(manifest['assertions'])}) ==="
        )
        print(f"Rollback manifest: {mpath}")
        return manifest

    except Exception as exc:
        manifest["status"] = f"FAILED_AUTO_ROLLBACK: {exc}"
        mpath = snap_root / "rollback_manifest.json"
        mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")
        rollback_run(mpath)
        raise


def rollback_run(manifest_path: pathlib.Path):
    """Exact reverse restoration of a committed or partially applied run."""
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    restored = 0
    for rec in reversed(data.get("records", [])):
        rk = rec["kind"]
        if rk == "archive_move":
            src = pathlib.Path(rec["src"])
            dst = pathlib.Path(rec["dst"])
            if dst.exists():
                src.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dst), str(src))
                restored += 1
        elif rk in ("edit_file", "edit_file_with_archive"):
            target = pathlib.Path(rec["target"])
            snap = pathlib.Path(rec["snapshot"])
            if snap.exists():
                shutil.copy2(snap, target)
                if sha256_file(target) != rec["orig_sha256"]:
                    raise AssertionFailure(f"Rollback SHA mismatch restoring {target}")
                restored += 1
            if rk == "edit_file_with_archive":
                arc = pathlib.Path(rec["created_archive"])
                if arc.exists():
                    arc.unlink()
        elif rk == "disable_scheduled_task" and not rec.get("simulated"):
            tname = rec["task_name"]
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", f"Enable-ScheduledTask -TaskName '{tname}' | Out-Null"],
                capture_output=True, text=True,
            )
            restored += 1
        elif rk == "set_user_env" and not rec.get("simulated"):
            _set_user_env(rec["name"], rec.get("old_value"))
            restored += 1

    data["rolled_back_at"] = time.strftime("%Y-%m-%d %H:%M:%S")
    data["restored_count"] = restored
    manifest_path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"=== ROLLBACK COMPLETE ({restored} actions reversed) from {manifest_path} ===")
    return restored


def main(argv=None):
    parser = argparse.ArgumentParser(description="Transactional compression & rollback execution pack")
    parser.add_argument("--batches", default="P0,P1,P2a,P3", help="Comma-separated batches: P0,P1,P2a,P2b,P3")
    parser.add_argument("--execute", action="store_true", help="Actually execute changes (default is strict dry-run)")
    parser.add_argument("--rollback", default="", help="Run ID or path to rollback_manifest.json to revert")
    parser.add_argument("--root-map", default="", help="Optional JSON file overriding roots (for isolated testing)")
    parser.add_argument("--home", default="", help="Override HOME root (or set SYS_COMPRESS_HOME)")
    parser.add_argument("--ai-workspace", default="", help="Override AI workspace root (or set SYS_COMPRESS_AI_WORKSPACE)")
    parser.add_argument("--codex-dir", default="", help="Override Codex shared root (or set SYS_COMPRESS_CODEX_DIR)")
    parser.add_argument("--devtools-dir", default="", help="Override DevTools root (or set SYS_COMPRESS_DEVTOOLS_DIR)")
    parser.add_argument("--platform-dir", default="", help="Override AI platform root (or set SYS_COMPRESS_PLATFORM_DIR)")
    args = parser.parse_args(argv)

    cli_overrides = {}
    if args.home:
        cli_overrides["HOME"] = args.home
    if args.ai_workspace:
        cli_overrides["D_AI"] = args.ai_workspace
    if args.codex_dir:
        cli_overrides["D_CODEX"] = args.codex_dir
    if args.devtools_dir:
        cli_overrides["D_DEVTOOLS"] = args.devtools_dir
    if args.platform_dir:
        cli_overrides["E_AI"] = args.platform_dir

    roots = default_roots(cli_overrides)
    if args.root_map:
        roots.update(json.loads(pathlib.Path(args.root_map).read_text(encoding="utf-8")))

    if args.rollback:
        mp = pathlib.Path(args.rollback)
        if not mp.exists():
            mp = pathlib.Path(roots["SNAPSHOT_ROOT"]) / args.rollback / "rollback_manifest.json"
        if not mp.exists():
            print(f"Manifest not found: {mp}", file=sys.stderr)
            return 2
        rollback_run(mp)
        return 0

    batches = [b.strip() for b in args.batches.split(",") if b.strip()]
    execute_plan(roots, batches, execute=args.execute)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
