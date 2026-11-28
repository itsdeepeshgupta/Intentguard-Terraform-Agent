"""Tiny shared harness for the newer mutation scripts (run from the intentguard/ folder).

A mutation is (name, [(old, new), ...]): every old text must occur exactly once in the source file; the pairs are
applied together. The source is always restored. Prints CAUGHT / MISSED / N/A and returns an exit code (0 = all caught).
"""

from __future__ import annotations

import pathlib
import subprocess
import sys


def run(source: str, tests: list[str], mutations: list[tuple[str, list[tuple[str, str]]]]) -> int:
    src = pathlib.Path(source)
    orig = src.read_text(encoding="utf-8")
    missed = []
    try:
        for name, pairs in mutations:
            text, ok = orig, True
            for old, new in pairs:
                if text.count(old) != 1:
                    print(f"N/A     {name}  (text not found or ambiguous: {old[:60]!r})")
                    ok = False
                    break
                text = text.replace(old, new)
            if not ok:
                missed.append(name)
                continue
            src.write_text(text, encoding="utf-8")
            result = subprocess.run(
                [sys.executable, "-m", "pytest", "-q", "-x", "-p", "no:cacheprovider", *tests], capture_output=True, text=True
            )
            if result.returncode != 0:
                print(f"CAUGHT  {name}")
            else:
                print(f"MISSED  {name}")
                missed.append(name)
    finally:
        src.write_text(orig, encoding="utf-8")
    print(f"\n{len(mutations) - len(missed)} caught, {len(missed)} missed or N/A of {len(mutations)}")
    return 1 if missed else 0
