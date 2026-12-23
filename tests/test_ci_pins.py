"""Every GitHub Action a workflow uses is pinned to a full commit SHA: a tag can be moved to other code."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"
PINNED = re.compile(r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")


def _uses(node):
    if isinstance(node, dict):
        for key, value in node.items():
            if key == "uses" and isinstance(value, str):
                yield value
            else:
                yield from _uses(value)
    elif isinstance(node, list):
        for item in node:
            yield from _uses(item)


def test_every_action_is_pinned_to_a_commit_sha():
    files = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
    assert files
    unpinned = [
        f"{path.name}: {ref}"
        for path in files
        for ref in _uses(yaml.safe_load(path.read_text(encoding="utf-8")))
        if not ref.startswith("./") and not PINNED.match(ref)
    ]
    assert not unpinned, "pin these to a full commit SHA (with the version in a comment): " + ", ".join(unpinned)


def test_the_test_catches_a_tag():
    assert not PINNED.match("actions/checkout@v4")
    assert PINNED.match("github/codeql-action/init@819595899d1cfe1cc8699600736abce75d59edb3")
