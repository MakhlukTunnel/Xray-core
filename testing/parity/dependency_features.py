#!/usr/bin/env python3
"""Require explicit Cargo dependency features to disable default features."""

from __future__ import annotations

import sys
import tomllib
from pathlib import Path
from typing import Any, Iterator

ROOT = Path(__file__).resolve().parents[2]
SKIP_DIRS = {".git", "target"}
DEPENDENCY_TABLES = ("dependencies", "dev-dependencies", "build-dependencies")


def dependency_specs(table: dict[str, Any], context: str) -> Iterator[tuple[str, str, dict[str, Any]]]:
    for group in DEPENDENCY_TABLES:
        for name, spec in table.get(group, {}).items():
            if isinstance(spec, dict):
                yield name, f"{context}[{group}]", spec
    for platform, target in table.get("target", {}).items():
        if isinstance(target, dict):
            yield from dependency_specs(target, f"{context}[target.{platform}]")


def main() -> int:
    manifests = sorted(
        path
        for path in ROOT.rglob("Cargo.toml")
        if not SKIP_DIRS.intersection(path.relative_to(ROOT).parts)
    )
    violations: list[str] = []
    explicit_feature_dependencies = 0
    for manifest in manifests:
        try:
            package = tomllib.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as error:
            violations.append(f"{manifest.relative_to(ROOT)}: cannot parse manifest: {error}")
            continue
        for name, context, spec in dependency_specs(package, str(manifest.relative_to(ROOT))):
            if spec.get("features"):
                explicit_feature_dependencies += 1
                if spec.get("default-features", True) is not False:
                    violations.append(
                        f"{context} {name}: explicit features require default-features = false"
                    )
        for name, spec in package.get("workspace", {}).get("dependencies", {}).items():
            if isinstance(spec, dict) and spec.get("features"):
                explicit_feature_dependencies += 1
                if spec.get("default-features", True) is not False:
                    violations.append(
                        f"{manifest.relative_to(ROOT)}[workspace.dependencies] {name}: "
                        "explicit features require default-features = false"
                    )
    print(
        f"Scanned {len(manifests)} Cargo.toml files and "
        f"{explicit_feature_dependencies} explicit-feature dependencies."
    )
    if violations:
        print("Dependency feature policy violations:", file=sys.stderr)
        for violation in violations:
            print(f"- {violation}", file=sys.stderr)
        return 1
    print("All explicit-feature dependencies set default-features = false.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
