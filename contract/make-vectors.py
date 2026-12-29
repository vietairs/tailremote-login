#!/usr/bin/env python3
# Copyright (C) 2026 Viet D Nguyen. All rights reserved.
# This file is also available under AGPL-3.0-only. See contract/LICENSE.
"""Make the shared test files in contract/vectors/.

  make-vectors.py           write the files
  make-vectors.py --check   write nothing; fail and name each file that is missing, different or left over

Each module in contract/generators/ has a function build() that returns {file name: content}.
A dict or a list becomes JSON. A str is written as it is.
"""

import argparse
import importlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENERATORS = HERE / "generators"
VECTORS = HERE / "vectors"


def to_bytes(name, content):
    if isinstance(content, (dict, list)):
        content = json.dumps(content, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if not isinstance(content, str):
        raise SystemExit(f"{name}: build() must give a dict, a list or a str, not {type(content).__name__}")
    return content.encode("utf-8")


def build_all():
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(HERE))
    files, made_by = {}, {}
    for path in sorted(GENERATORS.glob("*.py")):
        if path.stem.startswith("_"):
            continue
        for name, content in importlib.import_module(f"{GENERATORS.name}.{path.stem}").build().items():
            if name != Path(name).name:
                raise SystemExit(f"{path.name}: {name!r} is not a plain file name")
            if name in files:
                raise SystemExit(f"{name} is made by both {made_by[name]} and {path.name}")
            files[name], made_by[name] = to_bytes(name, content), path.name
    if not files:
        raise SystemExit(f"no generators found in {GENERATORS}")
    return files


def problems(files):
    present = {path.name for path in VECTORS.iterdir()} if VECTORS.is_dir() else set()
    for name in sorted(files.keys() | present):
        if name not in present:
            yield "missing", name
        elif name not in files:
            yield "left over", name
        elif (VECTORS / name).is_dir() or (VECTORS / name).read_bytes() != files[name]:
            yield "different", name


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="write nothing, fail if a file is out of date")
    check = parser.parse_args().check
    files = build_all()
    if not check:
        VECTORS.mkdir(exist_ok=True)
        for kind, name in list(problems(files)):
            if kind != "left over":
                (VECTORS / name).write_bytes(files[name])
                print(f"wrote contract/vectors/{name}")
    found = list(problems(files))
    for kind, name in found:
        print(f"{kind}: contract/vectors/{name}", file=sys.stderr)
    if found:
        advice = "Run python3 contract/make-vectors.py." if check else "No generator makes these files. Delete them."
        print(advice, file=sys.stderr)
        return 1
    print(f"{len(files)} files in contract/vectors/ are up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
