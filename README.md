# System Compression & Optimization Pack (`sys-compress-pack`)

Zero-dependency (Python 3.9+ stdlib) deterministic audit, memory query, archival compression, and one-click rollback toolkit for Windows AI developer workspaces.

## Requirements

- Windows 10/11 (PowerShell 5.1+)
- Python 3.9+ (`py -3`) — zero third-party packages required

## Configuration (Environment Variables & CLI Flags)

All workspace paths default to clean subdirectories under `$HOME` (`~/ai-workspace`, `~/.codex-shared`, `~/devtools`, `~/ai-platform`, `~/_sys_archive`) and can be customized via environment variables, CLI flags, or `--root-map`:

| Environment Variable | CLI Flag | Purpose |
|---|---|---|
| `SYS_COMPRESS_HOME` | `--home` | Override user home root (default: `Path.home()`) |
| `SYS_COMPRESS_AI_WORKSPACE` | `--ai-workspace` | AI workspace root (memory logs & `Cache/temp`) |
| `SYS_COMPRESS_CODEX_DIR` | `--codex-dir` | Shared Codex directory (`shared/MEMORY.md` & archives) |
| `SYS_COMPRESS_DEVTOOLS_DIR` | `--devtools-dir` | Developer tools root (`apply_pack.py`) |
| `SYS_COMPRESS_PLATFORM_DIR` | `--platform-dir` | Local AI platform & model cache root |
| `SYS_COMPRESS_ARCHIVE_C` / `_D` / `_E` | `--root-map` | Archive destinations for reversible moves |
| `SYS_COMPRESS_MEMORY_PATHS` | `--path` | Extra `os.pathsep`-delimited memory files/dirs for `mem-query` |
| `SYS_COMPRESS_FROZEN_SUBSTRINGS` | `--root-map` | Comma-separated extra protected path substrings |
| `SYS_COMPRESS_ZOMBIE_TASK` | `--root-map` | Optional Windows scheduled task name to disable in `P1` |

## Quickstart & Commands

Run from the repository root:

```powershell
# 1. Read-only 4-layer quantitative audit (zero side effects)
py -3 -X utf8 .\sys_audit.py audit

# 2. Deterministic O(1)-context memory query (active + cold archives)
py -3 -X utf8 .\sys_audit.py mem-query "baseline" --limit 5

# 3. Run full isolated unit & sandbox rollback tests
py -3 -B -W default -X utf8 .\test_pack.py

# 4. Preview exact execution plan (default = strict dry-run, zero writes)
py -3 -X utf8 .\apply_pack.py --batches P0,P1,P2a,P3

# 5. Execute approved batches ONLY after explicit confirmation (archive-only + snapshot + assertions)
py -3 -X utf8 .\apply_pack.py --execute --batches P0,P1,P2a,P3

# 6. One-click rollback to exact pre-execution SHA-256
py -3 -X utf8 .\apply_pack.py --rollback <run_id>
```

## Safety Invariants

- **Dry-run by default**: `apply_pack.py` performs zero writes unless `--execute` is explicitly provided.
- **Archive-only**: Never hard-deletes files; every moved artifact and pre-edit file is recorded in `snapshots/<run_id>/rollback_manifest.json` with SHA-256 checksums.
- **Boundary guard**: Hard-blocks frozen production paths, `.ssh`, `.env`, credentials, and private state directories.
- **Automatic rollback**: Any failed post-assertion automatically rolls back all applied actions in reverse order.

## Batches

- `P0`: Compress shared memories (100% verbatim archive + Active Index), update `.codex/AGENTS.md`, fix 0-byte `.gemini/config/mcp_config.json`, clean `default.rules` & `.gemini`/`.codex` debris, archive Cursor-duplicated skills in `~/.agents/skills/`.
- `P1`: Disable idle global MCPs (`bilibili-favorites`, `agent-desktop`) & 5 Office plugins in `~/.codex/config.toml`, enable lazy `node_repl`, strip dead TokenTracker hooks/notify chains across Codex/Claude/Gemini, optionally disable configured expired scheduled tasks, archive `.codex` staging/`.tmp`/`.sandbox-bin.backup`.
- `P2a`: Archive loose `$HOME` scripts/tarballs, `agent-tools` UUID dumps, VS Installer temp leaks (strictly protecting live runtime directories), obsolete duplicate caches, empty dirs, and configured stale paths.
- `P2b`: Cold-archive finished `$SYS_COMPRESS_PLATFORM_DIR/phase{1,2,3}-validation` and unused `~/.claude-cage/state/lima` to `$SYS_COMPRESS_ARCHIVE_E`.
- `P3`: Compress `~/.dsh/AGENTS.md` (with verbatim archive) and unify `TRANSFORMERS_CACHE` & `TORCH_HOME` to `$SYS_COMPRESS_PLATFORM_DIR/cache/`.
