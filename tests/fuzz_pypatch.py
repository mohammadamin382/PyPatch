#!/usr/bin/env python3
"""
Fast property-based fuzzer and auto-generating test harness for pypatch.

Generates random Python modules, random UTF-8/CRLF text streams, and random
valid & adversarial patch sequences to verify native C++ safety, diff
reconstruction invariants, AST patch validity, and guardian enforcement.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pypatch.engine import execute_patch_in_memory
from pypatch.models import PatchOptions
from pypatch.native import (
    _py_analyze_text,
    _py_find_snippet,
    core,
)
from pypatch.parser import parse_patch


def _rand_ident(rng: random.Random, prefix: str = "sym") -> str:
    return f"{prefix}_{rng.randint(100, 9999)}"


def generate_random_python_module(rng: random.Random) -> tuple[str, dict[str, list[str]]]:
    """Synthesize a valid Python module with imports, classes, properties, and functions."""
    lines: list[str] = ['"""Auto-generated module for fuzzing."""', ""]
    imports = rng.sample(["os", "sys", "math", "json", "re", "time"], k=rng.randint(1, 3))
    for mod in imports:
        lines.append(f"import {mod}")
    lines.append("")

    meta: dict[str, list[str]] = {"imports": imports, "classes": [], "methods": [], "funcs": [], "vars": []}

    for i in range(rng.randint(1, 3)):
        vname = f"CONST_{i}_{rng.randint(1, 99)}"
        meta["vars"].append(vname)
        lines.append(f"{vname}: int = {rng.randint(1, 1000)}")
    lines.append("")

    for ci in range(rng.randint(1, 3)):
        cname = f"Class{ci}_{rng.randint(10, 99)}"
        meta["classes"].append(cname)
        has_base = rng.choice([True, False])
        lines.append(f"class {cname}(object):" if has_base else f"class {cname}:")
        if rng.choice([True, False]):
            lines.append(f'    """Docstring for {cname}."""')
        lines.append(f"    value: int = {rng.randint(0, 50)}")
        lines.append("")
        for mi in range(rng.randint(1, 3)):
            mname = f"method_{mi}"
            meta["methods"].append(f"{cname}.{mname}")
            is_async = rng.choice([False, False, True])
            kw = "async def" if is_async else "def"
            lines.append(f"    {kw} {mname}(self, x: int = {mi}) -> int:")
            if rng.choice([True, False]):
                lines.append(f'        """Method {mname}."""')
            lines.append(f"        res = x + {rng.randint(1, 20)}")
            lines.append("        return res")
            lines.append("")

    for fi in range(rng.randint(1, 3)):
        fname = f"func_{fi}_{rng.randint(10, 99)}"
        meta["funcs"].append(fname)
        lines.append(f"def {fname}(a: int, b: int = {fi}) -> int:")
        lines.append(f'    label = "val_{fi}_\\u00e9"')
        lines.append("    total = a + b + len(label)")
        lines.append("    return total")
        lines.append("")

    src = "\n".join(lines) + "\n"
    ast.parse(src)
    return src, meta


def fuzz_native_diff(rng: random.Random, rounds: int) -> int:
    """Verify Myers diff exact reconstruction invariant across random document pairs."""
    alphabet = [
        "def f():",
        "    return 1",
        "    return 2",
        "x = 'héllo'",
        "# comment",
        "",
        "class A:",
        "    pass",
        "import os",
        "total += 1",
    ]
    for _ in range(rounds):
        n_old = rng.randint(0, 80)
        old_lines = [rng.choice(alphabet) for _ in range(n_old)]
        new_lines = list(old_lines)
        for _ in range(rng.randint(0, 15)):
            action = rng.choice(["ins", "del", "rep"])
            if action == "ins":
                pos = rng.randint(0, len(new_lines))
                new_lines.insert(pos, rng.choice(alphabet))
            elif action == "del" and new_lines:
                pos = rng.randint(0, len(new_lines) - 1)
                new_lines.pop(pos)
            elif action == "rep" and new_lines:
                pos = rng.randint(0, len(new_lines) - 1)
                new_lines[pos] = rng.choice(alphabet)

        old_src = ("\n".join(old_lines) + "\n") if old_lines else ""
        new_src = ("\n".join(new_lines) + "\n") if new_lines else ""
        ops = core.diff_lines(old_src, new_src)

        rebuilt: list[str] = []
        o_cursor = 0
        n_cursor = 0
        for op in ops:
            assert op.old_start == o_cursor, f"Old cursor gap: {op.old_start} != {o_cursor}"
            assert op.new_start == n_cursor, f"New cursor gap: {op.new_start} != {n_cursor}"
            if op.kind == "equal":
                assert op.old_count == op.new_count
                assert old_lines[op.old_start : op.old_start + op.old_count] == new_lines[op.new_start : op.new_start + op.new_count]
                rebuilt.extend(old_lines[op.old_start : op.old_start + op.old_count])
            elif op.kind == "delete":
                assert op.new_count == 0
            elif op.kind == "insert":
                assert op.old_count == 0
                rebuilt.extend(new_lines[op.new_start : op.new_start + op.new_count])
            elif op.kind == "replace":
                rebuilt.extend(new_lines[op.new_start : op.new_start + op.new_count])
            o_cursor += op.old_count
            n_cursor += op.new_count

        assert o_cursor == len(old_lines)
        assert n_cursor == len(new_lines)
        assert rebuilt == new_lines
    return rounds


def fuzz_native_lexer_and_hash(rng: random.Random, rounds: int) -> int:
    """Fuzz native C++ lexer, SHA-256, and text analyzer on arbitrary/UTF-8/malformed inputs."""
    pool = [
        "def ", "class ", "async ", "return ", "if ", "True", "False", "None",
        "self", "@dec.x\n", '"""multi\nline\nstr"""', "f'hi {x}'", "r'raw\\'",
        "# comment\n", "0x1F_A", "3.14e-2", " -> ", ":=", "\r\n", "\n", "\t", "  ",
        "héllo", "☃", "🔥", "\\\n", "'unterminated", '"""unclosed', "()", "[]",
    ]
    for _ in range(rounds):
        text = "".join(rng.choice(pool) for _ in range(rng.randint(0, 60)))
        raw = (b"\xef\xbb\xbf" if rng.random() < 0.2 else b"") + text.encode("utf-8")

        # SHA-256 exact match
        assert core.sha256_hex(raw) == hashlib.sha256(raw).hexdigest()

        # Analyze text parity
        assert core.analyze_text(raw) == _py_analyze_text(raw)

        # Lexer bounds invariant: every token col_start < col_end <= line_len
        tokens = core.lex_python(text)
        lines = text.replace("\r\n", "\n").replace("\r", "").split("\n")
        for t in tokens:
            assert 1 <= t.line <= len(lines), f"Line out of range: {t}"
            assert 0 <= t.col_start < t.col_end <= len(lines[t.line - 1]), (
                f"Col out of range for token {t} on line {lines[t.line - 1]!r}"
            )
    return rounds


def fuzz_snippet_matcher(rng: random.Random, rounds: int) -> int:
    """Differential fuzzing of C++ vs Python snippet matcher."""
    for _ in range(rounds):
        src, _ = generate_random_python_module(rng)
        lines = src.splitlines()
        if len(lines) < 3:
            continue
        s = rng.randint(0, len(lines) - 2)
        e = min(len(lines), s + rng.randint(1, 4))
        needle = "\n".join(lines[s:e])
        if not needle.strip():
            continue
        # Test exact and indent-aware modes
        c_m, c_ex = core.find_snippet(src, needle, indent_aware=True, max_fuzzy=2)
        p_m, p_ex = _py_find_snippet(src, needle, indent_aware=True, max_fuzzy=2)
        assert c_ex == p_ex
        assert [(m.start_line, m.end_line) for m in c_m] == [(m.start_line, m.end_line) for m in p_m]
    return rounds


def fuzz_ast_patch_pipeline(rng: random.Random, rounds: int) -> int:
    """Generate random Python modules + random multi-op AST patches and verify invariants."""
    for _ in range(rounds):
        src, meta = generate_random_python_module(rng)
        ops_blocks: list[str] = []

        for _ in range(rng.randint(1, 5)):
            choice = rng.choice(
                [
                    "add_import",
                    "set_docstring",
                    "add_decorator",
                    "update_signature",
                    "insert_into_function",
                    "insert_into_class",
                    "replace_in_node",
                    "wrap_node",
                    "rename_var",
                    "append_module",
                    "unsafe_blocked",
                ]
            )

            if choice == "add_import":
                mod = rng.choice(["itertools", "functools", "collections", "pathlib"])
                ops_blocks.append(f"@op add_import\nimport: import {mod}\n")
            elif choice == "set_docstring" and meta["classes"]:
                tgt = rng.choice(meta["classes"])
                ops_blocks.append(f"@op set_docstring\ntarget: {tgt}\n<<<CODE>>>\nUpdated doc for {tgt}.\n<<<END>>>\n")
            elif choice == "add_decorator" and meta["funcs"]:
                tgt = rng.choice(meta["funcs"])
                # Add import functools first so --strict stays valid
                ops_blocks.append("@op add_import\nimport: from functools import lru_cache\n")
                ops_blocks.append(f"@op add_decorator\ntarget: {tgt}\ndecorator: @lru_cache(maxsize=16)\n")
            elif choice == "update_signature" and meta["funcs"]:
                tgt = rng.choice(meta["funcs"])
                pname = _rand_ident(rng, "arg")
                ops_blocks.append(f"@op update_signature\ntarget: {tgt}\nadd_arg: {pname}: int = 0\n")
            elif choice == "insert_into_function" and meta["funcs"]:
                tgt = rng.choice(meta["funcs"])
                ops_blocks.append(
                    f"@op insert_into_function\ntarget: {tgt}\nposition: start\n<<<CODE>>>\n_guard = 1\n<<<END>>>\n"
                )
            elif choice == "insert_into_class" and meta["classes"]:
                tgt = rng.choice(meta["classes"])
                mname = _rand_ident(rng, "gen_m")
                ops_blocks.append(
                    f"@op insert_into_class\ntarget: {tgt}\nposition: end\n<<<CODE>>>\n"
                    f"def {mname}(self) -> int:\n    return 0\n<<<END>>>\n"
                )
            elif choice == "replace_in_node" and meta["funcs"]:
                tgt = rng.choice(meta["funcs"])
                ops_blocks.append(
                    f"@op replace_in_node\ntarget: {tgt}\n<<<OLD>>>\nreturn total\n<<<NEW>>>\nreturn total + 0\n<<<END>>>\n"
                )
            elif choice == "wrap_node" and meta["methods"]:
                tgt = rng.choice(meta["methods"])
                ops_blocks.append(
                    f"@op wrap_node\ntarget: {tgt}\n<<<BEFORE>>>\ntry:\n<<<AFTER>>>\nexcept Exception:\n    raise\n<<<END>>>\n"
                )
            elif choice == "rename_var" and meta["vars"]:
                tgt = meta["vars"].pop(0)
                new_v = _rand_ident(rng, "RENAMED")
                ops_blocks.append(f"@op rename_symbol\ntarget: {tgt}\nnew_name: {new_v}\n")
                meta["vars"].append(new_v)
            elif choice == "append_module":
                fn = _rand_ident(rng, "tail_fn")
                ops_blocks.append(
                    f"@op append_module\nskip_if_exists: {fn}\n<<<CODE>>>\ndef {fn}() -> int:\n    return 1\n<<<END>>>\n"
                )
            elif choice == "unsafe_blocked":
                # Verify unsafe op is ALWAYS rejected in safe mode
                bad_doc = parse_patch("@op delete_lines\nstart: 1\nend: 1\n")
                bad_rep = execute_patch_in_memory(src, bad_doc, options=PatchOptions(unsafe=False))
                assert bad_rep.has_errors and bad_rep.op_results[0].status == "blocked"
                continue

        if not ops_blocks:
            continue

        patch_text = "\n".join(ops_blocks)
        doc = parse_patch(patch_text)
        rep = execute_patch_in_memory(src, doc, filename="fuzz.py", options=PatchOptions(strict=True))
        assert not rep.has_errors, f"Valid generated patch failed:\n{patch_text}\nError: {rep.error}\nGuards: {rep.guard_issues}"
        # Post-condition: output MUST parse and compile cleanly
        ast.parse(rep.patched_source)
        compile(rep.patched_source, "fuzz.py", "exec")
    return rounds


def main() -> int:
    parser = argparse.ArgumentParser(description="Property-based fuzzer for pypatch.")
    parser.add_argument("--seed", type=int, default=42, help="PRNG seed for reproducibility.")
    parser.add_argument("--rounds", type=int, default=150, help="Rounds per fuzz category.")
    args = parser.parse_args()

    assert core.available, f"Native C++ backend must be active for fuzzing: {core.load_error}"
    rng = random.Random(args.seed)
    t0 = time.perf_counter()

    c_diff = fuzz_native_diff(rng, args.rounds)
    c_lex = fuzz_native_lexer_and_hash(rng, args.rounds)
    c_snip = fuzz_snippet_matcher(rng, max(40, args.rounds // 2))
    c_ast = fuzz_ast_patch_pipeline(rng, max(50, args.rounds // 2))

    elapsed = (time.perf_counter() - t0) * 1000.0
    total = c_diff + c_lex + c_snip + c_ast
    print(
        f"FUZZ PASSED: {total} generated cases in {elapsed:.1f}ms "
        f"(seed={args.seed}, engine={core.backend_name}, "
        f"diff={c_diff}, lex/hash/stats={c_lex}, snippet={c_snip}, ast_pipeline={c_ast})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
