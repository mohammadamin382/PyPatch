#!/usr/bin/env python3
"""Build script for the native C++17 acceleration library (pypatch_core)."""

from __future__ import annotations

import platform
import shutil
import subprocess
import sys
from pathlib import Path

_FORBIDDEN_WINDOWS_DLLS = (
    "libwinpthread",
    "libstdc++",
    "libgcc_s",
    "msys-",
)


def target_lib_name() -> str:
    system = platform.system().lower()
    if system == "windows":
        return "pypatch_core.dll"
    if system == "darwin":
        return "libpypatch_core.dylib"
    return "libpypatch_core.so"


def _verify_windows_standalone(dll_path: Path, verbose: bool) -> None:
    objdump = shutil.which("objdump")
    if not objdump:
        return
    proc = subprocess.run([objdump, "-p", str(dll_path)], capture_output=True, text=True)
    if proc.returncode != 0:
        return
    imports: list[str] = []
    for line in proc.stdout.splitlines():
        if "DLL Name:" in line:
            imports.append(line.split("DLL Name:", 1)[1].strip())
    bad = [
        dll for dll in imports
        if any(f in dll.lower() for f in _FORBIDDEN_WINDOWS_DLLS)
    ]
    if bad:
        raise RuntimeError(
            f"Built DLL still has non-system runtime dependencies: {', '.join(bad)}. "
            "It would fail to load in standard Windows Python."
        )
    if verbose:
        print(f"Verified standalone DLL imports ({len(imports)} Windows system DLLs only).")


def build(verbose: bool = True) -> Path:
    native_dir = Path(__file__).resolve().parent
    src = native_dir / "core.cpp"
    out = native_dir / target_lib_name()

    if not src.exists():
        raise FileNotFoundError(f"Native source file not found: {src}")

    system = platform.system().lower()
    compiler = shutil.which("g++") or shutil.which("clang++")

    if compiler:
        cmd = [
            compiler,
            "-O3",
            "-std=c++17",
            "-fno-exceptions",
            "-fno-rtti",
            "-shared",
            "-Wall",
            "-Wextra",
        ]
        if system != "windows":
            cmd.append("-fPIC")
            cmd.extend(["-o", str(out), str(src)])
        else:
            # Force static linking of MinGW C++/GCC/winpthread so only Windows system DLLs are required.
            if "g++" in Path(compiler).name.lower():
                cmd.extend([
                    "-static-libgcc",
                    "-static-libstdc++",
                    "-o",
                    str(out),
                    str(src),
                    "-Wl,-Bstatic,--whole-archive",
                    "-lwinpthread",
                    "-Wl,--no-whole-archive,-Bdynamic",
                ])
            else:
                cmd.extend(["-o", str(out), str(src), "-static"])
    elif system == "windows" and shutil.which("cl"):
        cmd = [
            "cl",
            "/O2",
            "/std:c++17",
            "/EHsc",
            "/MT",
            "/LD",
            str(src),
            f"/Fe:{out}",
        ]
    else:
        raise RuntimeError(
            "No supported C++17 compiler found (checked g++, clang++, cl)."
        )

    if verbose:
        print(f"Building native core: {' '.join(cmd)}")

    proc = subprocess.run(cmd, capture_output=True, text=True)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Native build failed (exit {proc.returncode}):\n{detail}")

    if system == "windows":
        _verify_windows_standalone(out, verbose=verbose)

    if verbose:
        print(f"Built native core successfully: {out} ({out.stat().st_size} bytes)")
    return out


if __name__ == "__main__":
    try:
        build(verbose=True)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)
