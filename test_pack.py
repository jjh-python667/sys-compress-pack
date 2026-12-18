#!/usr/bin/env python3
"""Isolated unit & end-to-end sandbox tests for sys_audit.py and apply_pack.py.

Zero side effects on real machine paths: all write/execute/rollback tests run inside
tempfile.TemporaryDirectory() with full SHA-256 verification.
"""
import json
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import apply_pack
import sys_audit


SAMPLE_CODEX_TOML = r'''model = "gpt-6.2-sol"
notify = [ "C:\\Users\\demo\\AppData\\Local\\OpenAI\\Codex\\runtimes\\cua_node\\94ae603ed694ace1\\bin\\node_modules\\@oai\\sky\\bin\\windows\\codex-computer-use.exe", "turn-ended", "--previous-notify", "[\"C:\\\\Tools\\\\TokenTracker\\\\EmbeddedServer\\\\node.exe\",\"C:\\\\Users\\\\demo\\\\.tokentracker\\\\bin\\\\notify.cjs\"]" ]

[mcp_servers.node_repl.env]
NODE_REPL_LAZY_TRUSTED_WORKER = "0"

[mcp_servers.bilibili-favorites]
command = 'C:\Program Files\nodejs\node.exe'
args = ['C:\Tools\mcp\server.mjs']

[mcp_servers.agent-desktop]
command = 'C:\Tools\agent-desktop.exe'
args = ["mcp"]

[mcp_servers.codexhost]
command = 'C:\Program Files\nodejs\node.exe'
args = ['C:\Tools\mcp\codexhost-mcp.mjs']

[plugins."documents@openai-primary-runtime"]
enabled = true

[plugins."pdf@openai-primary-runtime"]
enabled = true

[plugins."spreadsheets@openai-primary-runtime"]
enabled = true

[plugins."presentations@openai-primary-runtime"]
enabled = true

[plugins."template-creator@openai-primary-runtime"]
enabled = true

[plugins."gpt-niang-usage@gpt-niang-local"]
enabled = true
'''

SAMPLE_CLAUDE_SETTINGS = json.dumps({
    "hooks": {
        "SessionStart": [{"hooks": [{"type": "command", "command": "& 'C:\\Tools\\TokenTracker\\EmbeddedServer\\node.exe' 'C:\\Users\\demo\\.tokentracker\\bin\\notify.cjs' --source=claude"}]}],
        "Stop": [{"hooks": [{"type": "command", "command": "& 'C:\\Tools\\TokenTracker\\EmbeddedServer\\node.exe' 'C:\\Users\\demo\\.tokentracker\\bin\\notify.cjs' --source=claude"}]}],
        "CustomKeep": [{"hooks": [{"type": "command", "command": "echo keep-me"}]}],
    }
}, indent=2)

SAMPLE_GEMINI_SETTINGS = json.dumps({
    "security": {"auth": {"selectedType": "oauth-personal"}},
    "tools": {"enableHooks": True},
    "hooks": {
        "SessionEnd": [{"hooks": [{"name": "tokentracker", "type": "command", "command": "TokenTracker\\notify.cjs --source=gemini"}]}]
    },
}, indent=2)


class TestSysCompressPack(unittest.TestCase):
    def _build_sandbox(self, tmp: pathlib.Path):
        home = tmp / "home"
        d_ai = tmp / "ai_ws"
        d_codex = tmp / "codex_dir"
        d_dev = tmp / "devtools_dir"
        e_ai = tmp / "platform_dir"
        roots = {
            "HOME": str(home),
            "D_AI": str(d_ai),
            "D_CODEX": str(d_codex),
            "D_DEVTOOLS": str(d_dev),
            "E_AI": str(e_ai),
            "ARCHIVE_C": str(tmp / "arc_c"),
            "ARCHIVE_D": str(tmp / "arc_d"),
            "ARCHIVE_E": str(tmp / "arc_e"),
            "SNAPSHOT_ROOT": str(tmp / "snapshots"),
            "ZOMBIE_TASK_NAME": "SampleStaleResumeTask",
            "SIMULATE_SYSTEM": True,
        }

        # Populate realistic P0/P1/P2a/P2b/P3 fixtures
        (d_ai / "GrokBotOps").mkdir(parents=True)
        grok_mem_body = (
            "# 共享项目记忆\n\n## 当前工作流\n- 协调器派单，按需检索归档。\n\n## 已核实的项目记录\n"
            + "\n".join(f"- 2026-11-16｜历史条目{i}｜已完成测试并验证通过。来源：log-{i}" for i in range(180))
            + "\n\n## 2026-11-26 · 示例控制台基线\n- 示例服务运行于本地端口 8080。\n"
            + "\n- 2026-12-07｜示例公开站点｜线上基线验收完成。\n"
        )
        (d_ai / "GrokBotOps" / "共享项目记忆.md").write_text(grok_mem_body, encoding="utf-8")

        (d_codex / "shared").mkdir(parents=True)
        codex_mem_body = (
            "# Codex 共享记忆\n\n"
            + "\n".join(f"## 2026-12-03 · 历史 PR #{i}\n- 已合并上线。\n" for i in range(40))
            + "\n## 2026-11-26 · 示例控制台基线\n- 本地服务正常。\n"
            + "\n- 2026-12-07｜示例公开站点｜构建通过。\n"
        )
        (d_codex / "shared" / "MEMORY.md").write_text(codex_mem_body, encoding="utf-8")

        (home / ".codex" / "rules").mkdir(parents=True)
        (home / ".codex" / "AGENTS.md").write_text("# 本机协作约定\n先读全量记忆。\n", encoding="utf-8")
        (home / ".codex" / "config.toml").write_text(SAMPLE_CODEX_TOML, encoding="utf-8")
        (home / ".codex" / "rules" / "default.rules").write_text("prefix_rule(pattern=['pwsh'])\n" * 20, encoding="utf-8")
        (home / ".codex" / ".codex-provisioning-abc123.guard").write_text("", encoding="utf-8")
        (home / ".codex" / ".tmp" / "plugins").mkdir(parents=True)
        (home / ".codex" / ".tmp" / "plugins" / "junk.json").write_text("{}", encoding="utf-8")

        (home / ".gemini" / "config").mkdir(parents=True)
        (home / ".gemini" / "config" / "mcp_config.json").write_text("", encoding="utf-8")
        (home / ".gemini" / "settings.json").write_text(SAMPLE_GEMINI_SETTINGS, encoding="utf-8")
        (home / ".gemini" / "projects.json.1111.tmp").write_text("", encoding="utf-8")

        (home / ".claude").mkdir(parents=True)
        (home / ".claude" / "settings.json").write_text(SAMPLE_CLAUDE_SETTINGS, encoding="utf-8")

        # Duplicate skills (.agents vs .cursor) + 1 unique custom skill
        for sk in ("canvas", "review", "update-cursor-settings"):
            (home / ".agents" / "skills" / sk).mkdir(parents=True)
            (home / ".agents" / "skills" / sk / "SKILL.md").write_text(f"---\nname: {sk}\ndescription: dup\n---\n", encoding="utf-8")
            (home / ".cursor" / "skills-cursor" / sk).mkdir(parents=True)
            (home / ".cursor" / "skills-cursor" / sk / "SKILL.md").write_text(f"---\nname: {sk}\ndescription: newer\n---\n", encoding="utf-8")
        (home / ".agents" / "skills" / "codexhost-delegation").mkdir(parents=True)
        (home / ".agents" / "skills" / "codexhost-delegation" / "SKILL.md").write_text("---\nname: codexhost-delegation\n---\n", encoding="utf-8")

        # Loose HOME files & VS temp leaks & protected live runtime
        (home / "deploy-sample-run.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (home / "v20261208-sample.tar.gz").write_bytes(b"fake-tar-payload")
        (d_ai / "Cache" / "temp" / "0jcajl5r.gyg").mkdir(parents=True)
        (d_ai / "Cache" / "temp" / "0jcajl5r.gyg" / "InstallCleanup.exe").write_bytes(b"0" * 1024)
        (d_ai / "Cache" / "temp" / "live-python").mkdir(parents=True)
        (d_ai / "Cache" / "temp" / "live-python" / "python.exe").write_bytes(b"LIVE")

        # Empty dir + P2b fixtures + DSH AGENTS.md
        (home / ".claude-cage-workspace").mkdir(parents=True)
        (home / ".claude-cage" / "state" / "lima").mkdir(parents=True)
        (home / ".claude-cage" / "state" / "lima" / "disk.img").write_bytes(b"vm-data")
        (e_ai / "phase1-validation").mkdir(parents=True)
        (e_ai / "phase1-validation" / "blob.bin").write_bytes(b"val1")
        (home / ".dsh").mkdir(parents=True)
        (home / ".dsh" / "AGENTS.md").write_text("# AGENTS.md\n" + ("legacy bridge protocol\n" * 120), encoding="utf-8")

        return roots

    def test_privacy_and_secret_redaction(self):
        self.assertFalse(sys_audit.is_safe_path(pathlib.Path(r"C:\Users\demo\.ssh\id_ed25519")))
        self.assertFalse(sys_audit.is_safe_path(pathlib.Path(r"C:\workspace\app-private\runtime\db.sqlite")))
        self.assertFalse(sys_audit.is_safe_path(pathlib.Path(r"C:\workspace\codex\secrets\provider.env")))
        self.assertTrue(sys_audit.is_safe_path(pathlib.Path(r"C:\workspace\codex\shared\MEMORY.md")))
        fake_sk = "sk-" + "1234567890abcdef123456"
        fake_gh = "ghp_" + "abcdefghijklmnopqrstuvwxyz"
        fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
        redacted = sys_audit.redact_secrets(f"token {fake_sk} and {fake_gh} and {fake_aws}")
        self.assertNotIn("1234567890", redacted)
        self.assertNotIn("abcdef", redacted)
        self.assertNotIn("IOSFODNN7EXAMPLE", redacted)

    def test_frozen_boundary_hard_block(self):
        blocked = [
            pathlib.Path(r"C:\workspace\codex\profiles\acct1\config.toml"),
            pathlib.Path(r"C:\workspace\Cache\temp\live-python"),
            pathlib.Path(r"C:\workspace\app-private\runtime"),
            pathlib.Path(r"C:\Users\demo\.codex\auth.json"),
            pathlib.Path(r"C:\Users\demo\.gemini\.env"),
            pathlib.Path(r"C:\Users\demo\app\provider.env"),
            pathlib.Path(r"C:\Users\demo\.grokbot\local-exec-daemon.json"),
        ]
        for bp in blocked:
            with self.assertRaises(apply_pack.BoundaryViolation, msg=f"Should block {bp}"):
                apply_pack.assert_not_frozen(bp)

    def test_dry_run_has_zero_side_effects(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            roots = self._build_sandbox(tmp)
            cfg = pathlib.Path(roots["HOME"]) / ".codex" / "config.toml"
            before = apply_pack.sha256_file(cfg)
            res = apply_pack.execute_plan(roots, ["P0", "P1", "P2a", "P2b", "P3"], execute=False)
            self.assertEqual(res["status"], "DRY_RUN")
            self.assertGreater(res["planned_count"], 15)
            self.assertEqual(apply_pack.sha256_file(cfg), before)
            self.assertFalse(pathlib.Path(roots["ARCHIVE_C"]).exists())

            # Verify env-var configuration works cleanly for both sys_audit and apply_pack
            env_overrides = {
                "SYS_COMPRESS_HOME": roots["HOME"],
                "SYS_COMPRESS_AI_WORKSPACE": roots["D_AI"],
                "SYS_COMPRESS_CODEX_DIR": roots["D_CODEX"],
                "SYS_COMPRESS_DEVTOOLS_DIR": roots["D_DEVTOOLS"],
                "SYS_COMPRESS_PLATFORM_DIR": roots["E_AI"],
            }
            with mock.patch.dict(os.environ, env_overrides, clear=False):
                resolved = sys_audit.resolve_roots()
                self.assertEqual(str(resolved["D_AI"]), roots["D_AI"])
                self.assertEqual(str(resolved["D_CODEX"]), roots["D_CODEX"])
                self.assertEqual(str(resolved["E_AI"]), roots["E_AI"])
                audit_res = sys_audit.run_audit()
                self.assertEqual(audit_res["layer3_inventory"]["vs_temp_leak_dirs_count"], 1)
                pack_roots = apply_pack.default_roots()
                self.assertEqual(pack_roots["D_AI"], roots["D_AI"])
                self.assertEqual(pack_roots["E_AI"], roots["E_AI"])

    def test_full_execute_assertions_mem_query_and_exact_rollback(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            roots = self._build_sandbox(tmp)
            home = pathlib.Path(roots["HOME"])
            d_ai = pathlib.Path(roots["D_AI"])
            d_codex = pathlib.Path(roots["D_CODEX"])

            # Record pre-execution hashes
            tracked = [
                d_ai / "GrokBotOps" / "共享项目记忆.md",
                d_codex / "shared" / "MEMORY.md",
                home / ".codex" / "AGENTS.md",
                home / ".codex" / "config.toml",
                home / ".codex" / "rules" / "default.rules",
                home / ".gemini" / "config" / "mcp_config.json",
                home / ".gemini" / "settings.json",
                home / ".claude" / "settings.json",
                home / ".dsh" / "AGENTS.md",
            ]
            pre_hashes = {str(p): apply_pack.sha256_file(p) for p in tracked}

            # 1. Execute all batches in sandbox
            manifest = apply_pack.execute_plan(roots, ["P0", "P1", "P2a", "P2b", "P3"], execute=True)
            self.assertEqual(manifest["status"], "COMMITTED")

            # 2. Verify P0 memory compression + lossless archive + mem-query recall
            grok_mem = d_ai / "GrokBotOps" / "共享项目记忆.md"
            grok_rec = next(
                r for r in manifest["records"]
                if r.get("kind") == "edit_file_with_archive" and pathlib.Path(r["target"]) == grok_mem
            )
            grok_arc = pathlib.Path(grok_rec["created_archive"])
            self.assertLess(grok_mem.stat().st_size, 4500)
            self.assertEqual(apply_pack.sha256_file(grok_arc), pre_hashes[str(grok_mem)])
            hits = sys_audit.query_memory("历史条目142", paths=[grok_mem, grok_arc], limit=3)
            self.assertTrue(hits and "历史条目142" in hits[0]["text"])

            # 3. Verify P0 broken JSON fix & skill dedup (keeping codexhost-delegation!)
            self.assertEqual(json.loads((home / ".gemini" / "config" / "mcp_config.json").read_text(encoding="utf-8")), {"mcpServers": {}})
            self.assertTrue((home / ".agents" / "skills" / "codexhost-delegation").exists())
            self.assertFalse((home / ".agents" / "skills" / "canvas").exists())

            # 4. Verify P1 TOML & hooks cleanup
            new_toml = (home / ".codex" / "config.toml").read_text(encoding="utf-8")
            self.assertNotIn("TokenTracker", new_toml)
            self.assertIn('NODE_REPL_LAZY_TRUSTED_WORKER = "1"', new_toml)
            self.assertIn("enabled = false", new_toml)
            self.assertIn('[plugins."gpt-niang-usage@gpt-niang-local"]\nenabled = true', new_toml)
            claude_data = json.loads((home / ".claude" / "settings.json").read_text(encoding="utf-8"))
            self.assertIn("CustomKeep", claude_data["hooks"])
            self.assertNotIn("Stop", claude_data["hooks"])

            # 5. Verify P2a moved leaks while preserving LIVE runtime!
            self.assertFalse((d_ai / "Cache" / "temp" / "0jcajl5r.gyg").exists())
            self.assertTrue((d_ai / "Cache" / "temp" / "live-python" / "python.exe").exists())
            self.assertFalse((home / "deploy-sample-run.sh").exists())

            # 6. Verify 1-click rollback restores 100% exact SHA-256 & original files!
            mpath = tmp / "snapshots" / manifest["run_id"] / "rollback_manifest.json"
            restored = apply_pack.rollback_run(mpath)
            self.assertGreater(restored, 15)
            for p in tracked:
                self.assertEqual(apply_pack.sha256_file(p), pre_hashes[str(p)], f"Hash mismatch after rollback: {p}")
            self.assertTrue((home / ".agents" / "skills" / "canvas").exists())
            self.assertTrue((home / "deploy-sample-run.sh").exists())
            self.assertTrue((d_ai / "Cache" / "temp" / "0jcajl5r.gyg" / "InstallCleanup.exe").exists())
            self.assertFalse(grok_arc.exists())

    def test_locked_file_skipped_without_abort(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            roots = self._build_sandbox(tmp)
            guard = pathlib.Path(roots["HOME"]) / ".codex" / ".codex-provisioning-abc123.guard"
            orig_rename = apply_pack.os.rename

            def fake_rename(src, dst):
                if str(src).endswith(".codex-provisioning-abc123.guard"):
                    raise PermissionError("simulated WinError 32 live process lock")
                return orig_rename(src, dst)

            apply_pack.os.rename = fake_rename
            try:
                manifest = apply_pack.execute_plan(roots, ["P0"], execute=True)
            finally:
                apply_pack.os.rename = orig_rename

            self.assertEqual(manifest["status"], "COMMITTED")
            self.assertEqual(len(manifest["skipped_locked"]), 1)
            self.assertTrue(guard.exists())

    def test_auto_rollback_on_assertion_failure(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = pathlib.Path(td)
            roots = self._build_sandbox(tmp)
            home = pathlib.Path(roots["HOME"])
            cfg = home / ".codex" / "config.toml"
            before = apply_pack.sha256_file(cfg)
            with self.assertRaises(apply_pack.AssertionFailure):
                apply_pack.execute_plan(roots, ["P0", "P1"], execute=True, force_assert_fail=True)
            # Confirm auto-rollback restored original bytes
            self.assertEqual(apply_pack.sha256_file(cfg), before)
            self.assertTrue((home / ".agents" / "skills" / "canvas").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
