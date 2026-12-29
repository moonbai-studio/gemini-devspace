#!/usr/bin/env python3
"""Tests for bounded read-only file tools scoped strictly to allowedDirs."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from src.config import MCPConfig  # noqa: E402
from src import file_tools  # noqa: E402
from src.file_tools import FileAccessError, FileTools  # noqa: E402


class TestFileTools(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="gemini-devspace-files-")).resolve()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.home = self.tmp / "home"
        self.allowed = self.home / "docs"
        self.outside = self.home / "private"
        self.allowed.mkdir(parents=True)
        self.outside.mkdir(parents=True)

        (self.allowed / "hello.txt").write_text("line1\nhello world\nline3\n", encoding="utf-8")
        (self.allowed / "sub").mkdir()
        (self.allowed / "sub" / "note.md").write_text("Alpha needle beta\n", encoding="utf-8")
        (self.allowed / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
        (self.allowed / ".env").write_text("API_KEY=secret1234567890\n", encoding="utf-8")
        (self.allowed / ".env.local").write_text("DB_PASS=secret1234567890\n", encoding="utf-8")
        (self.allowed / "my.pem").write_text("secret cert\n", encoding="utf-8")
        (self.allowed / ".git").mkdir()
        (self.allowed / ".git" / "config").write_text("[core]\n", encoding="utf-8")
        (self.allowed / ".custom_hidden").mkdir()
        (self.allowed / ".custom_hidden" / "ok.txt").write_text("hidden ok\n", encoding="utf-8")
        (self.allowed / "binary.dat").write_bytes(b"\x00\x01\x02\x03binary")
        (self.outside / "secret.txt").write_text("outside secret\n", encoding="utf-8")

        self.cfg = MCPConfig(
            allowed_dirs=("~/docs",),
            exclude_paths=("~/docs/excluded",),
            allow_hidden_paths=("~/docs/.custom_hidden", "~/docs/.env"),
        )
        (self.allowed / "excluded").mkdir()
        (self.allowed / "excluded" / "skip.txt").write_text("excluded content\n", encoding="utf-8")

    def test_empty_allowed_dirs_fails_closed(self) -> None:
        tools = FileTools(MCPConfig(allowed_dirs=()), home=self.home)
        with self.assertRaises(FileAccessError):
            tools.run("list_dir", {})

    def test_list_read_search_within_allowed_dir(self) -> None:
        tools = FileTools(self.cfg, home=self.home)

        out, _ = tools.run("list_dir", {})
        data = json.loads(out)
        paths = {row["path"] for row in data["results"]}
        self.assertIn("~/docs/hello.txt", paths)
        self.assertIn("~/docs/.gitignore", paths)
        self.assertIn("~/docs/.custom_hidden", paths)
        # Blocked secrets / excluded dirs must not appear
        self.assertNotIn("~/docs/.env", paths)
        self.assertNotIn("~/docs/.env.local", paths)
        self.assertNotIn("~/docs/.git", paths)
        self.assertNotIn("~/docs/my.pem", paths)
        self.assertNotIn("~/docs/excluded", paths)

        out, _ = tools.run("read_file", {"path": "~/docs/hello.txt", "start_line": 2, "line_count": 1})
        read_data = json.loads(out)
        self.assertEqual(read_data["text"], "hello world")
        self.assertTrue(read_data["truncated"])

        out, _ = tools.run("search_files", {"query": "NEEDLE"})
        search_data = json.loads(out)
        self.assertEqual(len(search_data["results"]), 1)
        self.assertEqual(search_data["results"][0]["path"], "~/docs/sub/note.md")
        self.assertEqual(search_data["results"][0]["line"], 1)

    def test_outside_traversal_and_symlinks_blocked(self) -> None:
        tools = FileTools(self.cfg, home=self.home)

        # Direct outside path
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": str(self.outside / "secret.txt")})

        # '..' traversal attempt
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/../private/secret.txt"})

        # Excluded path
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/excluded/skip.txt"})

        # Hard-blocked hidden/secret files even if listed in allowHiddenPaths
        for blocked in ("~/docs/.env", "~/docs/.env.local", "~/docs/.git/config", "~/docs/my.pem"):
            with self.assertRaises(FileAccessError, msg=f"expected block for {blocked}"):
                tools.run("read_file", {"path": blocked})

        # Explicitly allowed non-secret hidden path works
        out, _ = tools.run("read_file", {"path": "~/docs/.custom_hidden/ok.txt"})
        self.assertIn("hidden ok", json.loads(out)["text"])

        # Symlink pointing outside allowedDirs rejected
        link_out = self.allowed / "escape_link.txt"
        link_out.symlink_to(self.outside / "secret.txt")
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/escape_link.txt"})

        # Symlink pointing inside allowedDirs also rejected by strict no-symlink policy
        link_in = self.allowed / "inner_link.txt"
        link_in.symlink_to(self.allowed / "hello.txt")
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/inner_link.txt"})

        # Neither symlink appears in list_dir
        listed = json.loads(tools.run("list_dir", {})[0])
        listed_paths = {row["path"] for row in listed["results"]}
        self.assertNotIn("~/docs/escape_link.txt", listed_paths)
        self.assertNotIn("~/docs/inner_link.txt", listed_paths)

    def test_binary_refused_and_redaction_happens_before_line_slicing(self) -> None:
        tools = FileTools(self.cfg, home=self.home)

        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/binary.dat"})

        key_doc = self.allowed / "notes.txt"
        key_doc.write_text(
            "intro\n-----BEGIN PRIVATE KEY-----\nSECRET_LINE_MIDDLE\n-----END PRIVATE KEY-----\noutro\n",
            encoding="utf-8",
        )
        # Slicing from line 2 must not leak SECRET_LINE_MIDDLE because redaction runs before slicing.
        out, _ = tools.run("read_file", {"path": "~/docs/notes.txt", "start_line": 2, "line_count": 5})
        text = json.loads(out)["text"]
        self.assertNotIn("SECRET_LINE_MIDDLE", text)
        self.assertIn("[REDACTED_PRIVATE_KEY]", text)

    def test_allowed_dirs_root_rejects_symlinks_and_sensitive_or_hidden_dirs(self) -> None:
        # 1. Direct symlink in allowedDirs must be rejected (never silently resolved)
        link_root = self.home / "docs_link"
        link_root.symlink_to(self.outside)
        with self.assertRaises(FileAccessError):
            FileTools(MCPConfig(allowed_dirs=("~/docs_link",)), home=self.home).run("list_dir", {})

        # Even if another valid dir is present, a symlink entry in allowedDirs must not be silently followed
        with self.assertRaises(FileAccessError):
            FileTools(MCPConfig(allowed_dirs=("~/docs", "~/docs_link")), home=self.home).run("list_dir", {})

        # 2. Intermediate symlink parent in allowedDirs must be rejected
        parent_link = self.home / "parent_link"
        parent_link.symlink_to(self.outside)
        nested = self.outside / "nested"
        nested.mkdir()
        (nested / "x.txt").write_text("escape\n", encoding="utf-8")
        with self.assertRaises(FileAccessError):
            FileTools(MCPConfig(allowed_dirs=("~/parent_link/nested",)), home=self.home).run("list_dir", {})

        # 3. Hard-blocked hidden/secret roots must be rejected even if listed in allowHiddenPaths
        ssh_dir = self.home / ".ssh"
        ssh_dir.mkdir()
        (ssh_dir / "config").write_text("Host example\n", encoding="utf-8")
        creds_dir = self.home / "credentials"
        creds_dir.mkdir()
        (creds_dir / "a.txt").write_text("secret\n", encoding="utf-8")

        for bad_root in ("~/.ssh", "~/docs/.git", "~/credentials"):
            cfg = MCPConfig(allowed_dirs=(bad_root,), allow_hidden_paths=(bad_root,))
            with self.assertRaises(FileAccessError, msg=f"expected block for root {bad_root}"):
                FileTools(cfg, home=self.home).run("list_dir", {})

        # 4. Ordinary hidden directory root requires explicit allowHiddenPaths (unless in SAFE_HIDDEN_DIRS)
        with self.assertRaises(FileAccessError):
            FileTools(MCPConfig(allowed_dirs=("~/docs/.custom_hidden",)), home=self.home).run("list_dir", {})

        # Explicitly allowed non-secret hidden root works
        ok_hidden_cfg = MCPConfig(
            allowed_dirs=("~/docs/.custom_hidden",),
            allow_hidden_paths=("~/docs/.custom_hidden",),
        )
        out, _ = FileTools(ok_hidden_cfg, home=self.home).run("list_dir", {})
        self.assertIn("~/docs/.custom_hidden/ok.txt", {r["path"] for r in json.loads(out)["results"]})

        # SAFE_HIDDEN_DIRS root (.github) works without allowHiddenPaths
        gh_dir = self.allowed / ".github"
        gh_dir.mkdir()
        (gh_dir / "ci.yml").write_text("name: ci\n", encoding="utf-8")
        out_gh, _ = FileTools(MCPConfig(allowed_dirs=("~/docs/.github",)), home=self.home).run("list_dir", {})
        self.assertIn("~/docs/.github/ci.yml", {r["path"] for r in json.loads(out_gh)["results"]})

    def test_scan_uses_pinned_dir_fd_without_toctou_escape(self) -> None:
        tools = FileTools(self.cfg, home=self.home)
        tools.prepare()
        target = self.allowed / "sub"
        real, root = tools.checked(target, allow_ancestor=True, is_dir=True)

        # Pin the directory fd, then concurrently swap the path on disk with a symlink to self.outside.
        moved = self.tmp / "sub_moved"
        with tools.opened(real, root, expect_dir=True) as pinned_fd:
            target.rename(moved)
            target.symlink_to(self.outside)
            try:
                listed = tools._scan(pinned_fd, real, root, recursive=False)
                searched = tools._scan(pinned_fd, real, root, recursive=True, query="outside")
                searched_orig = tools._scan(pinned_fd, real, root, recursive=True, query="needle")
            finally:
                target.unlink()
                moved.rename(target)

        listed_paths = {row["path"] for row in listed["results"]}
        self.assertIn("~/docs/sub/note.md", listed_paths)
        self.assertNotIn("~/docs/sub/secret.txt", listed_paths)
        # Must NOT have read self.outside/secret.txt despite path swap
        self.assertEqual(searched["results"], [])
        self.assertEqual(len(searched_orig["results"]), 1)
        self.assertEqual(searched_orig["results"][0]["path"], "~/docs/sub/note.md")

    def test_intermediate_symlink_in_request_path_blocked_before_resolve(self) -> None:
        tools = FileTools(self.cfg, home=self.home)

        # Intermediate directory symlink pointing INSIDE allowedDirs must still be rejected
        # before resolve() collapses it away.
        dir_link = self.allowed / "dir_link"
        dir_link.symlink_to(self.allowed / "sub")

        with self.assertRaises(FileAccessError) as ctx_file:
            tools.run("read_file", {"path": "~/docs/dir_link/note.md"})
        self.assertIn("symlink", str(ctx_file.exception).lower())

        # Relative path traversing the intermediate symlink must also be rejected
        with self.assertRaises(FileAccessError) as ctx_rel:
            tools.run("read_file", {"path": "dir_link/note.md"})
        self.assertIn("symlink", str(ctx_rel.exception).lower())

        # Directory tools targeting the symlink directly (with or without trailing slash)
        for target in ("~/docs/dir_link", "~/docs/dir_link/"):
            with self.assertRaises(FileAccessError, msg=f"expected symlink block for {target}"):
                tools.run("list_dir", {"path": target})
            with self.assertRaises(FileAccessError, msg=f"expected symlink block for {target}"):
                tools.run("search_files", {"path": target, "query": "needle"})

        # Nested intermediate symlink
        nested_link = self.allowed / "sub" / "loop_dir"
        nested_link.symlink_to(self.allowed / "sub")
        with self.assertRaises(FileAccessError):
            tools.run("read_file", {"path": "~/docs/sub/loop_dir/note.md"})

        # Dangling intermediate symlink must also report symlink rejection
        dangling_link = self.allowed / "dangling_dir"
        dangling_link.symlink_to(self.allowed / "does_not_exist")
        with self.assertRaises(FileAccessError) as ctx_dangling:
            tools.run("read_file", {"path": "~/docs/dangling_dir/file.txt"})
        self.assertIn("symlink", str(ctx_dangling.exception).lower())

    def test_scan_streams_entries_without_full_listdir_or_sorting(self) -> None:
        big_dir = self.allowed / "big"
        big_dir.mkdir()
        for i in range(25):
            (big_dir / f"item_{i:02d}.txt").write_text(f"payload {i}\n", encoding="utf-8")

        tools = FileTools(self.cfg, home=self.home)

        real_scandir = os.scandir
        consumed = 0

        class CountingScandir:
            def __init__(self, inner):
                self._inner = inner

            def __enter__(self):
                self._inner.__enter__()
                return self

            def __exit__(self, exc_type, exc, tb):
                return self._inner.__exit__(exc_type, exc, tb)

            def __iter__(self):
                return self

            def __next__(self):
                nonlocal consumed
                item = next(self._inner)
                consumed += 1
                return item

        def spying_scandir(path):
            return CountingScandir(real_scandir(path))

        # 1. Entry limit stops streaming early and never calls os.listdir
        with (
            mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be used")),
            mock.patch.object(os, "scandir", side_effect=spying_scandir),
            mock.patch.object(file_tools, "MAX_SCAN_ENTRIES", 5),
        ):
            out, _ = tools.run("list_dir", {"path": "~/docs/big"})
        data = json.loads(out)
        self.assertTrue(data["incomplete"])
        self.assertIn("scan limit or timeout", data["message"])
        self.assertEqual(data["scanned_entries"], 5)
        self.assertLessEqual(consumed, 6, "scandir must stop early without reading all 25 entries")

        # 2. Timeout stops streaming mid-directory without exhausting all entries
        consumed = 0
        clock = [100.0]

        def advancing_monotonic() -> float:
            # Exceed timeout after a few checks
            clock[0] += 0.4
            return clock[0]

        with (
            mock.patch.object(os, "listdir", side_effect=AssertionError("os.listdir must not be used")),
            mock.patch.object(os, "scandir", side_effect=spying_scandir),
            mock.patch.object(file_tools, "MAX_SCAN_SECONDS", 1.5),
            mock.patch.object(file_tools.time, "monotonic", side_effect=advancing_monotonic),
        ):
            out2, _ = tools.run("search_files", {"path": "~/docs/big", "query": "payload"})
        data2 = json.loads(out2)
        self.assertTrue(data2["incomplete"])
        self.assertIn("scan limit or timeout", data2["message"])
        self.assertLess(consumed, 10, "timeout must abort scandir iteration early")


if __name__ == "__main__":
    unittest.main()
