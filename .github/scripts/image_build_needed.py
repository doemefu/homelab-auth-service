"""Decide whether a push to main needs a new image (#99).

Prints two GITHUB_OUTPUT lines, `skip` and `reason`. `skip` is `true` only when
every path touched by every commit between the last successful "Build and Push"
run and HEAD is known not to reach the image. Any doubt (no baseline, unknown
commit, rewritten history, no changed path, git error) gives `false`: a needless
build is harmless, a skipped one loses a deploy.

The baseline is the last successful run, not the previous push: a pending run
is cancelled when a newer push arrives, and a failed run ships nothing. The
commits are read one by one instead of comparing the two trees, so a change and
its revert still count (the change may have been deployed by a run that failed
after the push).

Usage: image_build_needed.py --self-test | image_build_needed.py BASE HEAD
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SHA = re.compile(r"[0-9a-f]{40}")

# Anchored on purpose: `src/**` is copied into the image, including any *.md in it.
# git quotes unusual file names, so those never match and lead to a build.
NOT_IN_IMAGE = re.compile(
    r"[^/\"]+\.md"
    r"|LICENSE"
    r"|(docs|k8s|\.claude|\.github/ISSUE_TEMPLATE)/.+"
    r"|\.github/dependabot\.yml"
    r"|\.github/workflows/(ci|codeql)\.yml"
)


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout


def decide(repo, base, head):
    """Returns (skip, reason)."""
    if not SHA.fullmatch(base):
        return False, "no successful run to compare with"
    try:
        git(repo, "merge-base", "--is-ancestor", base, head)
        # -m lists the files of merge commits too; --no-renames shows the old path of a move.
        log = git(repo, "log", "-m", "--no-renames", "--name-only", "--format=", f"{base}..{head}")
    except subprocess.CalledProcessError:
        return False, f"{base} is not an ancestor of {head}"
    paths = sorted(set(filter(None, log.splitlines())))
    if not paths:
        return False, "no changed path found"
    relevant = [path for path in paths if not NOT_IN_IMAGE.fullmatch(path)]
    if relevant:
        return False, f"{len(relevant)} path(s) can change the image, first: {relevant[0]}"
    return True, f"{len(paths)} changed path(s) since {base[:7]}, none of them in the image"


def self_test():
    with tempfile.TemporaryDirectory() as repo:
        git(repo, "init", "--quiet", "--initial-branch=main")
        identity = ("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false")

        def commit(write=(), remove=(), copy=()):
            for source, target in copy:
                Path(repo, target).write_bytes(Path(repo, source).read_bytes())
            for path in write:
                file = Path(repo, path)
                file.parent.mkdir(parents=True, exist_ok=True)
                file.write_text(file.read_text() + "x\n" if file.exists() else f"{path}\n")
            for path in remove:
                Path(repo, path).unlink()
            git(repo, "add", "--all")
            git(repo, *identity, "commit", "--quiet", "--allow-empty", "-m", "c")
            return git(repo, "rev-parse", "HEAD").strip()

        start = commit(["src/A.java", "pom.xml", "README.md"])
        docs = commit(["README.md", "docs/a.md", "docs/img/a.png", ".claude/rules/r.md", "LICENSE"])
        meta = commit([".github/dependabot.yml", ".github/workflows/codeql.yml", "k8s/deployment.yaml"])
        code = commit(["src/A.java"])
        docs_after_code = commit(["docs/a.md"])
        revert = commit(["src/B.java"])
        # The docs change keeps the tree diff non-empty, so only the per-commit log can see src/B.java.
        reverted = commit(["docs/a.md"], ["src/B.java"])
        src_md = commit(["src/main/resources/note.md"])
        # Same bytes, so git would report a rename and hide the old path without --no-renames.
        moved = commit(remove=["src/main/resources/note.md"], copy=[("src/main/resources/note.md", "docs/note.md")])
        build_yml = commit([".github/workflows/build.yml"])
        nested = commit(["tools/README.md"])
        odd_name = commit(["src/ü.md"])
        empty = commit()
        git(repo, "checkout", "--quiet", "-b", "side", start)
        commit(["docs/side.md"])
        git(repo, "checkout", "--quiet", "-b", "merging", start)
        commit(["docs/merging.md"])
        git(repo, *identity, "merge", "--quiet", "--no-commit", "side")
        merge = commit(["src/A.java"])
        git(repo, "checkout", "--quiet", "--orphan", "other")
        unrelated = commit(["README.md"])

        cases = [
            ("docs only", start, docs, True),
            ("docs, then CI config and the Flux tag commit", start, meta, True),
            ("code", meta, code, False),
            ("docs push after a cancelled or failed code run", meta, docs_after_code, False),
            ("docs push after a successful code run", code, docs_after_code, True),
            ("a change and its revert", docs_after_code, reverted, False),
            ("the revert alone", revert, reverted, False),
            ("markdown under src/", reverted, src_md, False),
            ("file moved from src/ to docs/", src_md, moved, False),
            ("change made inside a merge commit", start, merge, False),
            ("build workflow", moved, build_yml, False),
            ("markdown in an unknown directory", build_yml, nested, False),
            ("quoted file name", nested, odd_name, False),
            ("empty commit", odd_name, empty, False),
            ("re-run of the same commit", docs, docs, False),
            ("baseline newer than HEAD", code, docs, False),
            ("unrelated history", unrelated, docs, False),
            ("unknown baseline", "0" * 40, docs, False),
            ("no baseline", "", docs, False),
            ("baseline that is not a SHA", "main", docs, False),
        ]
        failed = [
            f"{name}: skip={skip}, expected {expected} ({reason})"
            for name, base, head, expected in cases
            for skip, reason in [decide(repo, base, head)]
            if skip is not expected
        ]
    print("\n".join(failed) if failed else f"self-test passed ({len(cases)} cases)")
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["--self-test"]:
        sys.exit(self_test())
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    skip, reason = decide(Path.cwd(), sys.argv[1], sys.argv[2])
    print(f"skip={'true' if skip else 'false'}")
    print(f"reason={reason}")
