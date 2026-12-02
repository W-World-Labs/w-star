#!/usr/bin/env python3
"""Keep application and telemetry function symbols in runtime binaries."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def retain(path: Path, crates: tuple[str, ...]) -> None:
    symbols: list[str] = []
    for line in subprocess.check_output(["nm", "--defined-only", str(path)], text=True).splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[-2] in {"t", "T"}:
            name = parts[-1]
            if any(f"N{len(crate)}{crate}" in name for crate in crates):
                symbols.append(name)

    if not symbols:
        raise SystemExit(f"{path}: no runtime function symbols found for {', '.join(crates)}")

    subprocess.run(
        ["objcopy", "--strip-all", *(f"--keep-symbol={name}" for name in symbols), str(path)],
        check=True,
    )
    table = subprocess.check_output(["readelf", "-S", str(path)], text=True)
    if ".symtab" not in table:
        raise SystemExit(f"{path}: symbol table was not retained")
    kept = subprocess.check_output(["nm", "--defined-only", str(path)], text=True)
    if not any(
        len(parts := line.split()) >= 3
        and parts[-2] in {"t", "T"}
        and any(f"N{len(crate)}{crate}" in parts[-1] for crate in crates)
        for line in kept.splitlines()
    ):
        raise SystemExit(f"{path}: no application function symbols remain")
    print(f"{path}: retained {len(symbols)} application/telemetry function symbols")


if len(sys.argv) != 2:
    raise SystemExit("usage: retain-runtime-symbols.py <star-control|star-agent>")

binary = Path(sys.argv[1])
name = binary.name
if name in {"star-control", "star-control-linux-amd64"}:
    crates = ("star_control", "star_telemetry")
elif name in {"star-agent", "star-agent-linux-amd64"}:
    crates = ("star_agent", "star_telemetry")
else:
    raise SystemExit(f"unsupported runtime binary: {name}")
retain(binary, crates)
