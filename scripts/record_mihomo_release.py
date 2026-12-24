"""Record one release on the latest main, leaving the build checkout untouched."""

import os
import re
import subprocess
import sys
import tempfile
import time


def git(*args, **kwargs):
    return subprocess.check_output(["git", *args], text=True, **kwargs).strip()


def record(channel, version):
    if channel == "alpha" and re.fullmatch(r"[0-9a-f]{40}", version):
        path = "releases/mihomo/alpha-commit.txt"
        subject = f"record latest Mihomo Alpha commit {version[:7]}"
    elif channel == "stable" and re.fullmatch(r"v[0-9]+(?:\.[0-9]+){2}(?:[-+][\w.-]+)?", version):
        path = "releases/mihomo/version.txt"
        subject = f"update Mihomo latest version to {version}"
    else:
        raise ValueError("Invalid Mihomo channel or version")

    original = git("rev-parse", f"HEAD:{path}")
    # Never stage upstream sources, build output or changes from other steps.
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, GIT_INDEX_FILE=os.path.join(tmp, "index"))
        blob = subprocess.check_output(
            ["git", "hash-object", "-w", "--stdin"], input=(version + "\n").encode("ascii")
        ).decode().strip()
        for attempt in range(5):
            git("fetch", "--no-tags", "origin", "refs/heads/main")
            base = git("rev-parse", "FETCH_HEAD")
            current = git("rev-parse", f"{base}:{path}")
            if current == blob:
                print(f"{path} is already current")
                return
            if current != original:
                raise RuntimeError(f"{path} changed during the build, refusing to overwrite it")

            git("read-tree", base, env=env)
            git("update-index", "--cacheinfo", f"100644,{blob},{path}", env=env)
            tree = git("write-tree", env=env)
            commit = git(
                "-c", "user.name=github-actions[bot]",
                "-c", "user.email=github-actions[bot]@users.noreply.github.com",
                "commit-tree", tree, "-p", base, "-m", f"chore(release): {subject}",
            )
            # A concurrent push between fetch and push requires a new parent.
            if subprocess.call(["git", "push", "origin", f"{commit}:refs/heads/main"]) == 0:
                return
            if attempt < 4:
                time.sleep(2 ** attempt)
    raise RuntimeError(f"Could not push {path} after five attempts")


if __name__ == "__main__":
    record(*sys.argv[1:])
