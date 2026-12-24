"""Exercise the same shallow checkout and push race as the release workflows."""

import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import record_mihomo_release as release


class ReleaseTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.remote = Path.cwd() / "remote.git"
        git = release.git
        git("init", "--bare", "--initial-branch=main", str(self.remote))
        git("init", "--initial-branch=main", "seed")
        markers = Path("seed/releases/mihomo")
        markers.mkdir(parents=True)
        (markers / "version.txt").write_bytes(b"v1.0.0\n")
        (markers / "alpha-commit.txt").write_bytes(b"a" * 40 + b"\n")
        git("-C", "seed", "add", ".")
        git("-C", "seed", "-c", "user.name=test", "-c", "user.email=test@example.org",
            "commit", "-m", "initial")
        git("-C", "seed", "push", str(self.remote), "main")
        git("clone", "--depth=1", self.remote.as_uri(), "runner")
        os.chdir("runner")

    def test_competing_push_preserves_both_records_and_local_index(self):
        git = release.git
        Path("unrelated").write_bytes(b"artifact")
        git("add", "unrelated")
        original_index = git("write-tree")
        push = subprocess.call
        results = []

        def race(args):
            if not results:
                with patch.object(subprocess, "call", push):
                    release.record("stable", "v1.0.1")
            results.append(push(args))
            return results[-1]

        with patch.object(subprocess, "call", race), patch.object(release.time, "sleep"):
            release.record("alpha", "b" * 40)
        self.assertEqual(results, [1, 0])
        self.assertEqual(git("write-tree"), original_index)
        self.assertEqual(git("show", "origin/main:releases/mihomo/version.txt"), "v1.0.1")
        self.assertEqual(git("show", "origin/main:releases/mihomo/alpha-commit.txt"), "b" * 40)
        self.assertEqual(git("diff", "--name-only", "HEAD", "origin/main").splitlines(),
                         ["releases/mihomo/alpha-commit.txt", "releases/mihomo/version.txt"])

    def test_idempotent_and_rejects_stale_same_channel(self):
        release.record("stable", "v1.0.2")
        tip = release.git("rev-parse", "origin/main")
        release.record("stable", "v1.0.2")
        with self.assertRaisesRegex(RuntimeError, "changed during the build"):
            release.record("stable", "v1.0.1")
        self.assertEqual(release.git("rev-parse", "origin/main"), tip)
