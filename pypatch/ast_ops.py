"""AST-addressed and gated unsafe line-addressed patch operations."""

from __future__ import annotations

import ast
import io
import textwrap
import tokenize
from typing import Any, Optional

from .models import (
    OpResult,
    ParseError,
    PatchOp,
    PatchOptions,
    SnippetMatchError,
    TargetNotFoundError,
    UnsafeOperationBlockedError,
)
from .native import core
from .resolver import (
    node_end_line,
    node_start_line,
    resolve_target,
    symbol_exists,
)

UNSAFE_LINE_OPS = frozenset({"replace_lines", "insert_at_line", "delete_lines"})

OPERATION_SCHEMA: dict[str, dict[str, Any]] = {
    "add_import": {
        "unsafe": False,
        "summary": "Add a module-level import idempotently (supports merge into existing from-import).",
        "required_headers": ["import"],
        "optional_headers": ["after", "position", "merge"],
        "required_sections": [],
        "optional_sections": [],
    },
    "remove_import": {
        "unsafe": False,
        "summary": "Remove a module-level import or one symbol from a multi-name from-import.",
        "required_headers": ["import"],
        "optional_headers": [],
        "required_sections": [],
        "optional_sections": [],
    },
    "replace_node": {
        "unsafe": False,
        "summary": "Replace an entire AST target node (function, class, method, property, variable).",
        "required_headers": ["target"],
        "optional_headers": ["preserve_decorators", "preserve_docstring"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "replace_in_node": {
        "unsafe": False,
        "summary": "Replace a snippet scoped strictly within an AST target node.",
        "required_headers": ["target"],
        "optional_headers": ["match", "occurrence"],
        "required_sections": ["OLD", "NEW"],
        "optional_sections": [],
    },
    "insert_before": {
        "unsafe": False,
        "summary": "Insert a code block immediately before an AST target node.",
        "required_headers": ["target"],
        "optional_headers": ["skip_if_exists", "blank_lines"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "insert_after": {
        "unsafe": False,
        "summary": "Insert a code block immediately after an AST target node.",
        "required_headers": ["target"],
        "optional_headers": ["skip_if_exists", "blank_lines"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "insert_into_class": {
        "unsafe": False,
        "summary": "Insert method(s) or attribute(s) into a class body (replaces lone pass/...).",
        "required_headers": ["target"],
        "optional_headers": ["position", "skip_if_exists", "replace_pass"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "insert_into_function": {
        "unsafe": False,
        "summary": "Insert statements at start (after docstring), end, or before return of a function.",
        "required_headers": ["target"],
        "optional_headers": ["position", "skip_if_contains"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "delete_node": {
        "unsafe": False,
        "summary": "Delete an AST target node (inserts pass if parent body would become empty).",
        "required_headers": ["target"],
        "optional_headers": ["keep_pass", "ignore_missing"],
        "required_sections": [],
        "optional_sections": [],
    },
    "add_decorator": {
        "unsafe": False,
        "summary": "Add a decorator to a class, function, or method idempotently.",
        "required_headers": ["target", "decorator"],
        "optional_headers": [],
        "required_sections": [],
        "optional_sections": [],
    },
    "remove_decorator": {
        "unsafe": False,
        "summary": "Remove a decorator from a class, function, or method.",
        "required_headers": ["target", "decorator"],
        "optional_headers": [],
        "required_sections": [],
        "optional_sections": [],
    },
    "set_docstring": {
        "unsafe": False,
        "summary": "Set, update, or remove (empty CODE) a module/class/function docstring.",
        "required_headers": ["target"],
        "optional_headers": [],
        "required_sections": [],
        "optional_sections": ["CODE"],
    },
    "update_signature": {
        "unsafe": False,
        "summary": "Modify function/method parameters or return annotation while leaving body intact.",
        "required_headers": ["target"],
        "optional_headers": ["add_arg", "remove_arg", "modify_arg", "set_args", "set_return"],
        "required_sections": [],
        "optional_sections": [],
    },
    "rename_symbol": {
        "unsafe": False,
        "summary": "Scope-aware AST rename of a symbol and its unshadowed references.",
        "required_headers": ["target", "new_name"],
        "optional_headers": ["scope"],
        "required_sections": [],
        "optional_sections": [],
    },
    "wrap_node": {
        "unsafe": False,
        "summary": "Wrap a function body (after docstring) or target node in a compound block (with/try/if).",
        "required_headers": ["target"],
        "optional_headers": ["wrapper", "body_only"],
        "required_sections": [],
        "optional_sections": ["BEFORE", "AFTER"],
    },
    "move_node": {
        "unsafe": False,
        "summary": "Relocate an AST node before or after another AST target node.",
        "required_headers": ["target"],
        "optional_headers": ["before", "after", "blank_lines"],
        "required_sections": [],
        "optional_sections": [],
    },
    "append_module": {
        "unsafe": False,
        "summary": "Append a top-level code block to the end of the module.",
        "required_headers": [],
        "optional_headers": ["skip_if_exists"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "replace_lines": {
        "unsafe": True,
        "summary": "UNSAFE: Replace raw 1-based line range start..end (requires --unsafe).",
        "required_headers": ["start", "end"],
        "optional_headers": ["expect_line_start", "expect_line_end"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "insert_at_line": {
        "unsafe": True,
        "summary": "UNSAFE: Insert raw lines before 1-based line number or 'end' (requires --unsafe).",
        "required_headers": ["line"],
        "optional_headers": ["expect_line"],
        "required_sections": ["CODE"],
        "optional_sections": [],
    },
    "delete_lines": {
        "unsafe": True,
        "summary": "UNSAFE: Delete raw 1-based line range start..end (requires --unsafe).",
        "required_headers": ["start", "end"],
        "optional_headers": ["expect_line_start"],
        "required_sections": [],
        "optional_sections": [],
    },
}

ALL_SUPPORTED_OPS = frozenset(OPERATION_SCHEMA.keys())


def _as_bool(headers: dict[str, str], key: str, default: bool = False) -> bool:
    raw = headers.get(key)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _require_header(op: PatchOp, key: str, *aliases: str) -> str:
    for k in (key, *aliases):
        val = op.headers.get(k)
        if val is not None and val.strip() != "":
            return val.strip()
    raise ParseError(f"Operation '{op.op}' (line {op.source_line}) requires header '{key}'.")


def _require_section(op: PatchOp, key: str) -> str:
    if key not in op.sections:
        raise ParseError(f"Operation '{op.op}' (line {op.source_line}) requires section <<<{key}>>>.")
    return op.sections[key]


def _indent_block(raw_code: str, col_offset: int) -> list[str]:
    dedented = textwrap.dedent(raw_code).strip("\n")
    if not dedented:
        return []
    prefix = " " * col_offset
    return [f"{prefix}{ln}" if ln.strip() else "" for ln in dedented.splitlines()]


def _splice_lines(lines: list[str], start_1: int, end_1: int, replacement: list[str]) -> list[str]:
    return lines[: start_1 - 1] + replacement + lines[end_1:]


def _join_lines(lines: list[str]) -> str:
    if not lines:
        return ""
    return "\n".join(lines) + "\n"


def _detect_body_indent(container: ast.AST, fallback: int) -> int:
    body = getattr(container, "body", [])
    if body:
        return int(getattr(body[0], "col_offset", fallback))
    return fallback


def _is_docstring_stmt(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _is_placeholder_stmt(stmt: ast.stmt) -> bool:
    if isinstance(stmt, ast.Pass):
        return True
    if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant) and stmt.value.value is Ellipsis:
        return True
    return False


def _parse_single_import(spec: str) -> ast.Import | ast.ImportFrom:
    try:
        mod = ast.parse(spec.strip())
    except SyntaxError as exc:
        raise ParseError(f"Invalid Python import statement {spec!r}: {exc.msg}") from exc
    if len(mod.body) != 1 or not isinstance(mod.body[0], (ast.Import, ast.ImportFrom)):
        raise ParseError(f"Expected a single import statement, got: {spec!r}")
    return mod.body[0]


def _import_already_present(tree: ast.Module, req: ast.Import | ast.ImportFrom) -> bool:
    if isinstance(req, ast.Import):
        needed = {(a.name, a.asname) for a in req.names}
        existing: set[tuple[str, Optional[str]]] = set()
        for stmt in tree.body:
            if isinstance(stmt, ast.Import):
                for a in stmt.names:
                    existing.add((a.name, a.asname))
        return needed.issubset(existing)

    needed = {(a.name, a.asname) for a in req.names}
    existing_from: set[tuple[str, Optional[str]]] = set()
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module == req.module and stmt.level == req.level:
            for a in stmt.names:
                existing_from.add((a.name, a.asname))
    return needed.issubset(existing_from)


def _default_import_insert_line(tree: ast.Module, is_future: bool) -> int:
    doc_end = 0
    if tree.body and _is_docstring_stmt(tree.body[0]):
        doc_end = node_end_line(tree.body[0])

    last_future_end = doc_end
    last_import_end = doc_end

    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__" and stmt.level == 0:
            last_future_end = node_end_line(stmt)
            last_import_end = max(last_import_end, last_future_end)
        elif isinstance(stmt, (ast.Import, ast.ImportFrom)):
            last_import_end = node_end_line(stmt)
        elif _is_docstring_stmt(stmt):
            continue
        else:
            break

    return last_future_end if is_future else last_import_end


def _render_import_from(node: ast.ImportFrom, aliases: list[ast.alias]) -> str:
    prefix = "." * node.level + (node.module or "")
    items = ", ".join(f"{a.name} as {a.asname}" if a.asname else a.name for a in aliases)
    return f"from {prefix} import {items}"


def _render_import(aliases: list[ast.alias]) -> str:
    items = ", ".join(f"{a.name} as {a.asname}" if a.asname else a.name for a in aliases)
    return f"import {items}"


def _find_header_colon_end(
    source: str,
    header_start_line: int,
    require_paren: bool = False,
) -> tuple[int, int]:
    """
    Locate (1-based line, 0-based col_end) of the ':' closing a compound header
    (def, async def, or class — with or without base-class parentheses).
    """
    lines = source.splitlines(keepends=True)
    tail = "".join(lines[header_start_line - 1 :])
    depth = 0
    seen_paren = not require_paren
    for tok in tokenize.generate_tokens(io.StringIO(tail).readline):
        if tok.type == tokenize.OP:
            if tok.string in ("(", "[", "{"):
                depth += 1
                if tok.string == "(":
                    seen_paren = True
            elif tok.string in (")", "]", "}"):
                depth = max(0, depth - 1)
            elif tok.string == ":" and depth == 0 and seen_paren:
                abs_line = header_start_line - 1 + tok.end[0]
                return abs_line, tok.end[1]
    raise ParseError(f"Could not locate header closing ':' starting at line {header_start_line}.")


def _format_docstring_lines(text: str, indent: int) -> list[str]:
    clean = textwrap.dedent(text).strip("\n")
    prefix = " " * indent
    escaped = clean.replace('"""', '\\"\\"\\"')
    if "\n" not in escaped:
        return [f'{prefix}"""{escaped}"""']
    out = [f'{prefix}"""']
    for ln in escaped.splitlines():
        out.append(f"{prefix}{ln}" if ln.strip() else "")
    out.append(f'{prefix}"""')
    return out


def apply_single_op(
    source: str,
    op: PatchOp,
    op_index: int,
    options: PatchOptions,
) -> tuple[str, OpResult]:
    """Execute one patch operation against `source` and return (new_source, OpResult)."""
    if op.op not in ALL_SUPPORTED_OPS:
        raise ParseError(
            f"Unsupported operation '{op.op}' at patch line {op.source_line}. "
            f"Supported: {', '.join(sorted(ALL_SUPPORTED_OPS))}"
        )

    if op.op in UNSAFE_LINE_OPS:
        if not options.unsafe:
            raise UnsafeOperationBlockedError(
                f"BLOCKED: Operation #{op_index} '{op.op}' uses raw line numbers. "
                "Line-based operations are disabled by default because line coordinates drift and "
                "automated agents frequently miscalculate line indices, which can corrupt file contents. "
                "Use an AST-addressed operation instead, or pass --unsafe only when exact line bounds are verified."
            )
        return _apply_unsafe_line_op(source, op, op_index)

    tree = ast.parse(source)
    lines = source.splitlines()

    if op.op == "add_import":
        return _op_add_import(source, tree, lines, op, op_index)
    if op.op == "remove_import":
        return _op_remove_import(source, tree, lines, op, op_index)
    if op.op == "replace_node":
        return _op_replace_node(source, tree, lines, op, op_index)
    if op.op == "replace_in_node":
        return _op_replace_in_node(source, tree, lines, op, op_index)
    if op.op == "insert_before":
        return _op_insert_relative(source, tree, lines, op, op_index, before=True)
    if op.op == "insert_after":
        return _op_insert_relative(source, tree, lines, op, op_index, before=False)
    if op.op == "insert_into_class":
        return _op_insert_into_class(source, tree, lines, op, op_index)
    if op.op == "insert_into_function":
        return _op_insert_into_function(source, tree, lines, op, op_index)
    if op.op == "delete_node":
        return _op_delete_node(source, tree, lines, op, op_index)
    if op.op == "add_decorator":
        return _op_add_decorator(source, tree, lines, op, op_index)
    if op.op == "remove_decorator":
        return _op_remove_decorator(source, tree, lines, op, op_index)
    if op.op == "set_docstring":
        return _op_set_docstring(source, tree, lines, op, op_index)
    if op.op == "update_signature":
        return _op_update_signature(source, tree, lines, op, op_index)
    if op.op == "rename_symbol":
        return _op_rename_symbol(source, tree, lines, op, op_index)
    if op.op == "wrap_node":
        return _op_wrap_node(source, tree, lines, op, op_index)
    if op.op == "move_node":
        return _op_move_node(source, tree, lines, op, op_index)
    if op.op == "append_module":
        return _op_append_module(source, tree, lines, op, op_index)

    raise ParseError(f"Unhandled operation: {op.op}")


# --- AST-Safe Operation Implementations ---


def _op_add_import(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    spec = _require_header(op, "IMPORT")
    parsed_imp = _parse_single_import(spec)
    merge = _as_bool(op.headers, "MERGE", False)

    if _import_already_present(tree, parsed_imp):
        return source, OpResult(idx, op.op, spec, "skipped", f"Import already present: `{spec}`")

    # Optional merge into existing `from <mod> import ...` statement
    if merge and isinstance(parsed_imp, ast.ImportFrom):
        for stmt in tree.body:
            if (
                isinstance(stmt, ast.ImportFrom)
                and stmt.module == parsed_imp.module
                and stmt.level == parsed_imp.level
                and not any(a.name == "*" for a in stmt.names)
            ):
                existing_pairs = {(a.name, a.asname) for a in stmt.names}
                merged_aliases = list(stmt.names)
                for a in parsed_imp.names:
                    if (a.name, a.asname) not in existing_pairs:
                        merged_aliases.append(a)
                s, e = stmt.lineno, node_end_line(stmt)
                rendered = _render_import_from(stmt, merged_aliases)
                new_lines = _splice_lines(lines, s, e, [rendered])
                return _join_lines(new_lines), OpResult(
                    idx, op.op, spec, "applied", f"Merged `{spec}` into line {s}: `{rendered}`"
                )

    anchor = op.headers.get("AFTER")
    if anchor:
        anchor_clean = anchor.strip()
        if anchor_clean.startswith("import "):
            anchor_key = anchor_clean[len("import ") :].strip()
        elif anchor_clean.startswith("import:"):
            anchor_key = anchor_clean[len("import:") :].strip()
        else:
            anchor_key = anchor_clean

        resolved = resolve_target(tree, f"import:{anchor_key}")
        insert_idx = resolved.end_line
        new_lines = lines[:insert_idx] + [spec] + lines[insert_idx:]
        return _join_lines(new_lines), OpResult(
            idx, op.op, spec, "applied", f"Inserted `{spec}` after line {insert_idx}"
        )

    is_future = isinstance(parsed_imp, ast.ImportFrom) and parsed_imp.module == "__future__"
    pos = op.headers.get("POSITION", "after_imports").strip().lower()
    if pos == "top":
        insert_idx = 0
        if lines and lines[0].startswith("#!"):
            insert_idx = 1
        if insert_idx < len(lines) and "coding" in lines[insert_idx] and lines[insert_idx].startswith("#"):
            insert_idx += 1
        if tree.body and _is_docstring_stmt(tree.body[0]):
            insert_idx = max(insert_idx, node_end_line(tree.body[0]))
    else:
        insert_idx = _default_import_insert_line(tree, is_future=is_future)

    new_lines = lines[:insert_idx] + [spec] + lines[insert_idx:]
    return _join_lines(new_lines), OpResult(
        idx, op.op, spec, "applied", f"Inserted `{spec}` at line {insert_idx + 1}"
    )


def _op_remove_import(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    spec = _require_header(op, "IMPORT")
    req = _parse_single_import(spec)

    for stmt in tree.body:
        if isinstance(req, ast.Import) and isinstance(stmt, ast.Import):
            targets = {(a.name, a.asname) for a in req.names}
            kept = [
                a for a in stmt.names
                if (a.name, a.asname) not in targets and (a.name, None) not in targets
            ]
            if len(kept) != len(stmt.names):
                s, e = stmt.lineno, node_end_line(stmt)
                repl = [_render_import(kept)] if kept else []
                new_lines = _splice_lines(lines, s, e, repl)
                return _join_lines(new_lines), OpResult(
                    idx, op.op, spec, "applied", f"Removed `{spec}` (lines {s}-{e})"
                )

        if isinstance(req, ast.ImportFrom) and isinstance(stmt, ast.ImportFrom):
            if stmt.module == req.module and stmt.level == req.level:
                targets = {(a.name, a.asname) for a in req.names}
                kept = [
                    a for a in stmt.names
                    if (a.name, a.asname) not in targets and (a.name, None) not in targets
                ]
                if len(kept) != len(stmt.names):
                    s, e = stmt.lineno, node_end_line(stmt)
                    repl = [_render_import_from(stmt, kept)] if kept else []
                    new_lines = _splice_lines(lines, s, e, repl)
                    return _join_lines(new_lines), OpResult(
                        idx, op.op, spec, "applied", f"Removed `{spec}` (lines {s}-{e})"
                    )

    return source, OpResult(idx, op.op, spec, "skipped", f"Import not present: `{spec}`")


def _op_replace_node(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_code = _require_section(op, "CODE")
    preserve_dec = _as_bool(op.headers, "PRESERVE_DECORATORS", False)
    preserve_doc = _as_bool(op.headers, "PRESERVE_DOCSTRING", False)

    res = resolve_target(tree, target)
    start = res.core_start_line if preserve_dec else res.start_line
    end = res.end_line
    dedented_clean = textwrap.dedent(raw_code).strip("\n")
    block = _indent_block(dedented_clean, res.col_offset)

    if preserve_doc and isinstance(res.node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        old_doc = ast.get_docstring(res.node, clean=False)
        if old_doc is not None and res.node.body and _is_docstring_stmt(res.node.body[0]):
            try:
                parsed_new = ast.parse(dedented_clean)
                if parsed_new.body and isinstance(
                    parsed_new.body[0], (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
                ):
                    new_node = parsed_new.body[0]
                    if ast.get_docstring(new_node) is None and new_node.body:
                        # Compute exact line index of first body statement in `block`
                        body_first_idx = new_node.body[0].lineno - 1
                        body_indent = _detect_body_indent(new_node, 4) + res.col_offset
                        doc_lines = _format_docstring_lines(old_doc, body_indent)
                        block = block[:body_first_idx] + doc_lines + block[body_first_idx:]
            except SyntaxError:
                pass

    new_lines = _splice_lines(lines, start, end, block)
    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Replaced `{target}` (lines {start}-{end} -> {len(block)} lines)"
    )


def _op_replace_in_node(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    old_raw = _require_section(op, "OLD").strip("\n")
    new_raw = _require_section(op, "NEW").strip("\n")
    match_mode = op.headers.get("MATCH", "indent_aware").strip().lower()
    occurrence = op.headers.get("OCCURRENCE", "unique").strip().lower()
    indent_aware = match_mode != "exact"

    if not old_raw.strip():
        raise ParseError(f"Operation '{op.op}' (line {op.source_line}) has an empty <<<OLD>>> section.")

    res = resolve_target(tree, target)
    node_lines = lines[res.start_line - 1 : res.end_line]
    node_text = "\n".join(node_lines)

    matches, is_exact = core.find_snippet(
        node_text, old_raw, indent_aware=indent_aware, max_fuzzy=3
    )

    if not is_exact or not matches:
        if new_raw.strip():
            new_matches, new_exact = core.find_snippet(
                node_text, new_raw, indent_aware=indent_aware, max_fuzzy=0
            )
            if new_exact and new_matches:
                return source, OpResult(
                    idx, op.op, target, "skipped", f"Target `{target}` already contains replacement snippet"
                )

        hint_lines: list[str] = []
        if matches:
            hint_lines.append("Closest candidate locations inside target:")
            for cand in matches:
                abs_s = res.start_line + cand.start_line - 1
                abs_e = res.start_line + cand.end_line - 1
                pct = cand.score / 10.0
                preview = " | ".join(l.strip() for l in node_lines[cand.start_line - 1 : cand.end_line][:2])
                hint_lines.append(f"  - lines {abs_s}-{abs_e} ({pct:.1f}% similar): {preview}")
        hint = ("\n" + "\n".join(hint_lines)) if hint_lines else ""
        raise SnippetMatchError(
            f"OLD snippet not found inside `{target}` (lines {res.start_line}-{res.end_line}).{hint}"
        )

    if occurrence == "unique":
        if len(matches) > 1:
            locs = ", ".join(
                f"{res.start_line + m.start_line - 1}-{res.start_line + m.end_line - 1}"
                for m in matches
            )
            raise SnippetMatchError(
                f"Ambiguous OLD snippet ({len(matches)} matches at lines {locs}) inside `{target}`. "
                "Provide more surrounding context or specify `occurrence: 1|2|all`."
            )
        selected = [matches[0]]
    elif occurrence == "first":
        selected = [matches[0]]
    elif occurrence == "all":
        selected = list(matches)
    else:
        try:
            occ_num = int(occurrence)
        except ValueError as exc:
            raise ParseError(f"Invalid occurrence value {occurrence!r}; expected unique|first|all|<int>.") from exc
        if occ_num < 1 or occ_num > len(matches):
            raise SnippetMatchError(
                f"Occurrence {occ_num} out of range ({len(matches)} match(es) inside `{target}`)."
            )
        selected = [matches[occ_num - 1]]

    updated_node_lines = list(node_lines)
    if new_raw == "":
        new_dedented: list[str] = []
    else:
        new_dedented = textwrap.dedent(new_raw).splitlines() if indent_aware else new_raw.splitlines()

    for m in reversed(selected):
        if indent_aware and new_dedented:
            first_matched_line = updated_node_lines[m.start_line - 1]
            indent_prefix = first_matched_line[: m.indent]
            repl_lines = [
                f"{indent_prefix}{ln}" if ln.strip() else "" for ln in new_dedented
            ]
        else:
            repl_lines = list(new_dedented)
        updated_node_lines = _splice_lines(updated_node_lines, m.start_line, m.end_line, repl_lines)

    new_lines = _splice_lines(lines, res.start_line, res.end_line, updated_node_lines)
    return _join_lines(new_lines), OpResult(
        idx,
        op.op,
        target,
        "applied",
        f"Replaced {len(selected)} snippet occurrence(s) inside `{target}` (lines {res.start_line}-{res.end_line})",
    )


def _op_insert_relative(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
    before: bool,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_code = _require_section(op, "CODE")
    skip_sym = op.headers.get("SKIP_IF_EXISTS") or op.headers.get("SKIP_IF_DEFINED")

    if skip_sym and symbol_exists(tree, skip_sym.strip()):
        return source, OpResult(
            idx, op.op, target, "skipped", f"Symbol `{skip_sym.strip()}` already exists"
        )

    res = resolve_target(tree, target)
    block = _indent_block(raw_code, res.col_offset)

    if "BLANK_LINES" in op.headers:
        blank_count = max(0, int(op.headers["BLANK_LINES"]))
    elif isinstance(res.parent, ast.Module) and res.kind in ("class", "function", "async_function"):
        blank_count = 2
    elif isinstance(res.parent, ast.ClassDef):
        blank_count = 1
    else:
        blank_count = 0

    spacer = [""] * blank_count
    if before:
        pos = res.start_line - 1
        new_lines = lines[:pos] + block + spacer + lines[pos:]
        desc = f"Inserted {len(block)} line(s) before `{target}` (line {res.start_line})"
    else:
        pos = res.end_line
        new_lines = lines[:pos] + spacer + block + lines[pos:]
        desc = f"Inserted {len(block)} line(s) after `{target}` (line {res.end_line})"

    return _join_lines(new_lines), OpResult(idx, op.op, target, "applied", desc)


def _op_insert_into_class(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_code = _require_section(op, "CODE")
    position = op.headers.get("POSITION", "end").strip()
    skip_sym = op.headers.get("SKIP_IF_EXISTS") or op.headers.get("SKIP_IF_DEFINED")
    replace_pass = _as_bool(op.headers, "REPLACE_PASS", True)

    if skip_sym and symbol_exists(tree, skip_sym.strip()):
        return source, OpResult(
            idx, op.op, target, "skipped", f"Symbol `{skip_sym.strip()}` already exists"
        )

    res = resolve_target(tree, target)
    if not isinstance(res.node, ast.ClassDef):
        raise TargetNotFoundError(f"Target `{target}` is a {res.kind}, not a class.")

    cls_node = res.node
    body_indent = _detect_body_indent(cls_node, res.col_offset + 4)
    block = _indent_block(raw_code, body_indent)

    non_doc_body = [s for s in cls_node.body if not _is_docstring_stmt(s)]
    if replace_pass and len(non_doc_body) == 1 and _is_placeholder_stmt(non_doc_body[0]):
        ph = non_doc_body[0]
        new_lines = _splice_lines(lines, ph.lineno, node_end_line(ph), block)
        return _join_lines(new_lines), OpResult(
            idx, op.op, target, "applied", f"Inserted into class `{target}` (replaced placeholder at line {ph.lineno})"
        )

    pos_l = position.lower()
    if pos_l == "start":
        if cls_node.body and _is_docstring_stmt(cls_node.body[0]):
            insert_after = node_end_line(cls_node.body[0])
        else:
            insert_after, _ = _find_header_colon_end(source, res.core_start_line, require_paren=False)
        new_lines = lines[:insert_after] + [""] + block + [""] + lines[insert_after:]
    elif pos_l == "after_init":
        init_node = next(
            (s for s in cls_node.body if isinstance(s, (ast.FunctionDef, ast.AsyncFunctionDef)) and s.name == "__init__"),
            None,
        )
        insert_after = node_end_line(init_node) if init_node else node_end_line(cls_node)
        new_lines = lines[:insert_after] + [""] + block + lines[insert_after:]
    elif pos_l.startswith("before:"):
        member = position.split(":", 1)[1].strip()
        m_res = resolve_target(tree, f"{target}.{member}")
        pos = m_res.start_line - 1
        new_lines = lines[:pos] + block + [""] + lines[pos:]
    elif pos_l.startswith("after:"):
        member = position.split(":", 1)[1].strip()
        m_res = resolve_target(tree, f"{target}.{member}")
        pos = m_res.end_line
        new_lines = lines[:pos] + [""] + block + lines[pos:]
    else:
        insert_after = res.end_line
        new_lines = lines[:insert_after] + [""] + block + lines[insert_after:]

    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Inserted {len(block)} line(s) into class `{target}` ({position})"
    )


def _op_insert_into_function(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_code = _require_section(op, "CODE")
    position = op.headers.get("POSITION", "start").strip().lower()
    skip_contains = op.headers.get("SKIP_IF_CONTAINS")

    res = resolve_target(tree, target)
    if not isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TargetNotFoundError(f"Target `{target}` is a {res.kind}, not a function or method.")

    fn = res.node
    node_slice = "\n".join(lines[res.start_line - 1 : res.end_line])
    if skip_contains and skip_contains in node_slice:
        return source, OpResult(
            idx, op.op, target, "skipped", f"Function `{target}` already contains guard text"
        )

    body_indent = _detect_body_indent(fn, res.col_offset + 4)
    block = _indent_block(raw_code, body_indent)

    non_doc = [s for s in fn.body if not _is_docstring_stmt(s)]
    if len(non_doc) == 1 and _is_placeholder_stmt(non_doc[0]):
        ph = non_doc[0]
        new_lines = _splice_lines(lines, ph.lineno, node_end_line(ph), block)
        return _join_lines(new_lines), OpResult(
            idx, op.op, target, "applied", f"Inserted into `{target}` (replaced placeholder at line {ph.lineno})"
        )

    if position == "start":
        if fn.body and _is_docstring_stmt(fn.body[0]):
            insert_after = node_end_line(fn.body[0])
        else:
            sig_end_line, _ = _find_header_colon_end(source, res.core_start_line, require_paren=True)
            insert_after = sig_end_line
        new_lines = lines[:insert_after] + block + lines[insert_after:]
    elif position == "before_return":
        last_ret = next((s for s in reversed(fn.body) if isinstance(s, ast.Return)), None)
        if last_ret is None:
            insert_after = res.end_line
            new_lines = lines[:insert_after] + block + lines[insert_after:]
        else:
            pos = node_start_line(last_ret) - 1
            new_lines = lines[:pos] + block + lines[pos:]
    else:
        insert_after = res.end_line
        new_lines = lines[:insert_after] + block + lines[insert_after:]

    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Inserted {len(block)} line(s) into `{target}` ({position})"
    )


def _op_delete_node(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    ignore_missing = _as_bool(op.headers, "IGNORE_MISSING", False)
    keep_pass = _as_bool(op.headers, "KEEP_PASS", True)

    try:
        res = resolve_target(tree, target)
    except TargetNotFoundError:
        if ignore_missing:
            return source, OpResult(idx, op.op, target, "skipped", f"Target `{target}` already absent")
        raise

    if res.path == "__module__":
        raise ParseError("Refusing to delete entire `__module__` node.")

    parent_body = getattr(res.parent, "body", [])
    replacement: list[str] = []
    if keep_pass and not isinstance(res.parent, ast.Module) and len(parent_body) == 1:
        replacement = [" " * res.col_offset + "pass"]

    new_lines = _splice_lines(lines, res.start_line, res.end_line, replacement)
    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Deleted `{target}` (lines {res.start_line}-{res.end_line})"
    )


def _op_add_decorator(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_dec = _require_header(op, "DECORATOR")
    dec_line = raw_dec if raw_dec.startswith("@") else f"@{raw_dec}"

    res = resolve_target(tree, target)
    if not isinstance(res.node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TargetNotFoundError(f"Cannot decorate `{target}` (kind: {res.kind}).")

    if dec_line in res.decorators:
        return source, OpResult(
            idx, op.op, target, "skipped", f"Decorator `{dec_line}` already present on `{target}`"
        )

    pos = res.start_line - 1
    indented = " " * res.col_offset + dec_line
    new_lines = lines[:pos] + [indented] + lines[pos:]
    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Added decorator `{dec_line}` to `{target}` (line {res.start_line})"
    )


def _op_remove_decorator(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    raw_dec = _require_header(op, "DECORATOR")
    want = raw_dec.lstrip("@").strip()

    res = resolve_target(tree, target)
    if not isinstance(res.node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TargetNotFoundError(f"Target `{target}` cannot hold decorators (kind: {res.kind}).")

    for dec in res.node.decorator_list:
        rendered = ast.unparse(dec).strip()
        if rendered == want or rendered.split("(", 1)[0] == want:
            s, e = dec.lineno, node_end_line(dec)
            new_lines = _splice_lines(lines, s, e, [])
            return _join_lines(new_lines), OpResult(
                idx, op.op, target, "applied", f"Removed decorator `@{rendered}` from `{target}` (lines {s}-{e})"
            )

    return source, OpResult(
        idx, op.op, target, "skipped", f"Decorator `@{want}` not present on `{target}`"
    )


def _op_set_docstring(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    doc_raw = op.sections.get("CODE", "").strip("\n")

    res = resolve_target(tree, target)
    if not isinstance(res.node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TargetNotFoundError(f"Target `{target}` cannot hold a docstring (kind: {res.kind}).")

    body = res.node.body
    has_doc = bool(body and _is_docstring_stmt(body[0]))
    indent = 0 if isinstance(res.node, ast.Module) else _detect_body_indent(res.node, res.col_offset + 4)

    if not doc_raw.strip():
        if not has_doc:
            return source, OpResult(idx, op.op, target, "skipped", f"No docstring present on `{target}`")
        s, e = body[0].lineno, node_end_line(body[0])
        repl = [" " * indent + "pass"] if (not isinstance(res.node, ast.Module) and len(body) == 1) else []
        new_lines = _splice_lines(lines, s, e, repl)
        return _join_lines(new_lines), OpResult(
            idx, op.op, target, "applied", f"Removed docstring on `{target}` (lines {s}-{e})"
        )

    doc_lines = _format_docstring_lines(doc_raw, indent)
    if has_doc:
        s, e = body[0].lineno, node_end_line(body[0])
        new_lines = _splice_lines(lines, s, e, doc_lines)
        return _join_lines(new_lines), OpResult(
            idx, op.op, target, "applied", f"Updated docstring on `{target}` (lines {s}-{e})"
        )

    if isinstance(res.node, ast.Module):
        insert_at = 0
        if lines and lines[0].startswith("#!"):
            insert_at = 1
        if insert_at < len(lines) and "coding" in lines[insert_at] and lines[insert_at].startswith("#"):
            insert_at += 1
        new_lines = lines[:insert_at] + doc_lines + [""] + lines[insert_at:]
    else:
        need_paren = isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef))
        header_end_line, _ = _find_header_colon_end(source, res.core_start_line, require_paren=need_paren)
        new_lines = lines[:header_end_line] + doc_lines + lines[header_end_line:]

    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Inserted docstring on `{target}`"
    )


def _format_arg_item(arg: ast.arg, default: Optional[ast.expr]) -> str:
    text = f"{arg.arg}: {ast.unparse(arg.annotation)}" if arg.annotation is not None else arg.arg
    if default is not None:
        sep = " = " if arg.annotation is not None else "="
        text += f"{sep}{ast.unparse(default)}"
    return text


def _format_arguments_pep8(args: ast.arguments) -> str:
    parts: list[str] = []
    pos_all = list(args.posonlyargs) + list(args.args)
    n_posonly = len(args.posonlyargs)
    default_offset = len(pos_all) - len(args.defaults)

    for i, a in enumerate(pos_all):
        d = args.defaults[i - default_offset] if i >= default_offset else None
        parts.append(_format_arg_item(a, d))
        if n_posonly > 0 and i == n_posonly - 1:
            parts.append("/")

    if args.vararg is not None:
        v = args.vararg
        parts.append(f"*{v.arg}: {ast.unparse(v.annotation)}" if v.annotation is not None else f"*{v.arg}")
    elif args.kwonlyargs:
        parts.append("*")

    for a, d in zip(args.kwonlyargs, args.kw_defaults):
        parts.append(_format_arg_item(a, d))

    if args.kwarg is not None:
        k = args.kwarg
        parts.append(f"**{k.arg}: {ast.unparse(k.annotation)}" if k.annotation is not None else f"**{k.arg}")

    return ", ".join(parts)


def _op_update_signature(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    res = resolve_target(tree, target)
    if not isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        raise TargetNotFoundError(f"Target `{target}` is a {res.kind}, not a function or method.")

    fn = res.node
    sig_start = res.core_start_line
    sig_end, colon_col = _find_header_colon_end(source, sig_start, require_paren=True)

    end_line_text = lines[sig_end - 1]
    inline_tail = end_line_text[colon_col:]

    if "SET_ARGS" in op.headers:
        args_str = op.headers["SET_ARGS"].strip()
    else:
        new_args = ast.parse(f"def _f({ast.unparse(fn.args)}): pass").body[0].args  # type: ignore[attr-defined]
        if "REMOVE_ARG" in op.headers:
            _remove_arg_from_ast(new_args, op.headers["REMOVE_ARG"].strip())
        if "MODIFY_ARG" in op.headers or "REPLACE_ARG" in op.headers:
            spec = (op.headers.get("MODIFY_ARG") or op.headers.get("REPLACE_ARG") or "").strip()
            _modify_arg_in_ast(new_args, spec)
        if "ADD_ARG" in op.headers:
            _add_arg_to_ast(new_args, op.headers["ADD_ARG"].strip())
        args_str = _format_arguments_pep8(new_args)

    if "SET_RETURN" in op.headers:
        ret_raw = op.headers["SET_RETURN"].strip()
        ret_str = "" if ret_raw.lower() in ("", "none_remove", "-") else f" -> {ret_raw}"
    elif fn.returns is not None:
        ret_str = f" -> {ast.unparse(fn.returns)}"
    else:
        ret_str = ""

    prefix = " " * res.col_offset + ("async def " if isinstance(fn, ast.AsyncFunctionDef) else "def ")
    new_header = f"{prefix}{fn.name}({args_str}){ret_str}:{inline_tail}"
    new_lines = _splice_lines(lines, sig_start, sig_end, [new_header])

    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Updated signature of `{target}` (lines {sig_start}-{sig_end})"
    )


def _remove_arg_from_ast(args: ast.arguments, name: str) -> None:
    if args.vararg and args.vararg.arg == name:
        args.vararg = None
        return
    if args.kwarg and args.kwarg.arg == name:
        args.kwarg = None
        return

    for i, a in enumerate(args.kwonlyargs):
        if a.arg == name:
            args.kwonlyargs.pop(i)
            args.kw_defaults.pop(i)
            return

    combined = list(args.posonlyargs) + list(args.args)
    n_posonly = len(args.posonlyargs)
    default_offset = len(combined) - len(args.defaults)
    for i, a in enumerate(combined):
        if a.arg == name:
            if i < n_posonly:
                args.posonlyargs.pop(i)
            else:
                args.args.pop(i - n_posonly)
            if i >= default_offset:
                args.defaults.pop(i - default_offset)
            return
    raise TargetNotFoundError(f"Parameter '{name}' not found in function signature.")


def _modify_arg_in_ast(args: ast.arguments, spec: str) -> None:
    try:
        stub = ast.parse(f"def _f({spec}): pass").body[0]
        assert isinstance(stub, ast.FunctionDef)
    except SyntaxError as exc:
        raise ParseError(f"Invalid parameter specification {spec!r}: {exc.msg}") from exc

    parsed = stub.args
    if not parsed.args:
        raise ParseError(f"modify_arg expects a single parameter specification, got: {spec!r}")
    new_a = parsed.args[0]
    new_default = parsed.defaults[0] if parsed.defaults else None
    target_name = new_a.arg

    # Check kwonlyargs
    for i, a in enumerate(args.kwonlyargs):
        if a.arg == target_name:
            args.kwonlyargs[i] = new_a
            args.kw_defaults[i] = new_default
            return

    # Check posonlyargs + args
    combined = list(args.posonlyargs) + list(args.args)
    n_posonly = len(args.posonlyargs)
    default_offset = len(combined) - len(args.defaults)
    for i, a in enumerate(combined):
        if a.arg == target_name:
            if i < n_posonly:
                args.posonlyargs[i] = new_a
            else:
                args.args[i - n_posonly] = new_a
            if new_default is not None:
                if i >= default_offset:
                    args.defaults[i - default_offset] = new_default
                elif i == default_offset - 1:
                    args.defaults.insert(0, new_default)
                else:
                    raise ParseError(
                        f"Cannot add default to parameter '{target_name}' when subsequent parameters have no default."
                    )
            return

    raise TargetNotFoundError(f"Parameter '{target_name}' not found in function signature.")


def _add_arg_to_ast(args: ast.arguments, spec: str) -> None:
    try:
        stub = ast.parse(f"def _f({spec}): pass").body[0]
        assert isinstance(stub, ast.FunctionDef)
    except SyntaxError as exc:
        raise ParseError(f"Invalid parameter specification {spec!r}: {exc.msg}") from exc

    parsed = stub.args
    existing = {a.arg for a in args.posonlyargs + args.args + args.kwonlyargs}
    if args.vararg:
        existing.add(args.vararg.arg)
    if args.kwarg:
        existing.add(args.kwarg.arg)

    if parsed.vararg:
        if parsed.vararg.arg in existing:
            return
        args.vararg = parsed.vararg
        return
    if parsed.kwarg:
        if parsed.kwarg.arg in existing:
            return
        args.kwarg = parsed.kwarg
        return
    if parsed.args:
        new_a = parsed.args[0]
        if new_a.arg in existing:
            return
        if parsed.defaults:
            args.args.append(new_a)
            args.defaults.append(parsed.defaults[0])
        else:
            if args.defaults:
                insert_pos = len(args.args) - len(args.defaults)
                args.args.insert(max(0, insert_pos), new_a)
            else:
                args.args.append(new_a)
        return
    if parsed.kwonlyargs:
        new_k = parsed.kwonlyargs[0]
        if new_k.arg in existing:
            return
        args.kwonlyargs.append(new_k)
        args.kw_defaults.append(parsed.kw_defaults[0])


def _collect_local_bindings(func_node: ast.FunctionDef | ast.AsyncFunctionDef | ast.Lambda) -> set[str]:
    """Collect names bound locally inside a function/lambda (excluding global/nonlocal)."""
    bound: set[str] = set()
    declared_outer: set[str] = set()

    a = func_node.args
    for arg in list(a.posonlyargs) + list(a.args) + list(a.kwonlyargs):
        bound.add(arg.arg)
    if a.vararg:
        bound.add(a.vararg.arg)
    if a.kwarg:
        bound.add(a.kwarg.arg)

    if isinstance(func_node, ast.Lambda):
        return bound

    def scan_body(stmts: list[ast.stmt]) -> None:
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                bound.add(st.name)
                continue  # Do not descend into nested scopes
            if isinstance(st, (ast.Global, ast.Nonlocal)):
                declared_outer.update(st.names)
                continue
            for node in ast.walk(st):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
                    continue
                if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
                    bound.add(node.id)
                elif isinstance(node, ast.ExceptHandler) and node.name:
                    bound.add(node.name)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    for alias in node.names:
                        bound.add(alias.asname or alias.name.split(".", 1)[0])

    scan_body(func_node.body)
    return bound - declared_outer


def _op_rename_symbol(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    new_name = _require_header(op, "NEW_NAME")
    scope_mode = op.headers.get("SCOPE", "module").strip().lower()

    if not new_name.isidentifier():
        raise ParseError(f"Invalid Python identifier for new_name: {new_name!r}")

    res = resolve_target(tree, target)
    if isinstance(res.node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        old_name = res.node.name
    elif isinstance(res.node, ast.AnnAssign) and isinstance(res.node.target, ast.Name):
        old_name = res.node.target.id
    elif isinstance(res.node, ast.Assign) and res.node.targets and isinstance(res.node.targets[0], ast.Name):
        old_name = res.node.targets[0].id
    else:
        raise ParseError(f"Target `{target}` (kind: {res.kind}) cannot be renamed.")

    if old_name == new_name:
        return source, OpResult(idx, op.op, target, "skipped", f"`{target}` is already named `{new_name}`")

    is_class_member = isinstance(res.parent, ast.ClassDef)
    replace_coords: set[tuple[int, int]] = set()
    lines_src = source.splitlines()

    def _find_keyword_def_col(lineno: int, kw: str, name: str) -> Optional[int]:
        if 1 <= lineno <= len(lines_src):
            line_text = lines_src[lineno - 1]
            seen_kw = False
            for tok in tokenize.generate_tokens(io.StringIO(line_text).readline):
                if tok.type == tokenize.NAME and tok.string == kw and not seen_kw:
                    seen_kw = True
                elif seen_kw and tok.type == tokenize.NAME and tok.string == name:
                    return tok.start[1]
        return None

    # Record definition coordinate
    if isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        c = _find_keyword_def_col(res.node.lineno, "def", old_name)
        if c is not None:
            replace_coords.add((res.node.lineno, c))
    elif isinstance(res.node, ast.ClassDef):
        c = _find_keyword_def_col(res.node.lineno, "class", old_name)
        if c is not None:
            replace_coords.add((res.node.lineno, c))
    elif isinstance(res.node, ast.AnnAssign) and isinstance(res.node.target, ast.Name):
        replace_coords.add((res.node.target.lineno, res.node.target.col_offset))
    elif isinstance(res.node, ast.Assign):
        for t in res.node.targets:
            if isinstance(t, ast.Name) and t.id == old_name:
                replace_coords.add((t.lineno, t.col_offset))

    if is_class_member:
        # Restrict self.<old_name> / cls.<old_name> strictly to the owning class body
        for node in ast.walk(res.parent):
            if isinstance(node, ast.Attribute) and node.attr == old_name:
                if isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
                    end_ln = getattr(node, "end_lineno", node.lineno)
                    end_col = getattr(node, "end_col_offset", None)
                    if end_col is not None and end_ln == node.lineno:
                        replace_coords.add((end_ln, end_col - len(old_name)))
    else:
        # Lexical scope-aware visitor that stops descending into scopes that shadow `old_name`
        search_root: ast.AST = res.parent if scope_mode == "local" else tree

        def visit_scope(node: ast.AST, is_root: bool = False) -> None:
            if not is_root and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                # Visit decorators, defaults, and annotations in enclosing scope
                for d in node.decorator_list:
                    visit_scope(d)
                for expr in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                    visit_scope(expr)
                for a in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs):
                    if a.annotation:
                        visit_scope(a.annotation)
                if node.returns:
                    visit_scope(node.returns)
                # Stop descending into body if this inner function shadows `old_name`
                if old_name in _collect_local_bindings(node):
                    return
                for st in node.body:
                    visit_scope(st)
                return

            if not is_root and isinstance(node, ast.Lambda):
                for expr in list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]:
                    visit_scope(expr)
                if old_name in _collect_local_bindings(node):
                    return
                visit_scope(node.body)
                return

            if not is_root and isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                comp_targets: set[str] = set()
                for gen in node.generators:
                    visit_scope(gen.iter)
                    for tn in ast.walk(gen.target):
                        if isinstance(tn, ast.Name):
                            comp_targets.add(tn.id)
                if old_name in comp_targets:
                    return
                for child in ast.iter_child_nodes(node):
                    visit_scope(child)
                return

            if isinstance(node, ast.Name) and node.id == old_name:
                replace_coords.add((node.lineno, node.col_offset))
                return

            if isinstance(node, (ast.Global, ast.Nonlocal)) and old_name in node.names:
                ln_text = lines_src[node.lineno - 1]
                for tok in tokenize.generate_tokens(io.StringIO(ln_text).readline):
                    if tok.type == tokenize.NAME and tok.string == old_name:
                        replace_coords.add((node.lineno, tok.start[1]))
                return

            for child in ast.iter_child_nodes(node):
                visit_scope(child)

        visit_scope(search_root, is_root=True)

    by_line: dict[int, list[int]] = {}
    for ln, col in replace_coords:
        by_line.setdefault(ln, []).append(col)

    updated = list(lines_src)
    count = 0
    for ln, cols in by_line.items():
        text = updated[ln - 1]
        for col in sorted(set(cols), reverse=True):
            if text[col : col + len(old_name)] == old_name:
                text = text[:col] + new_name + text[col + len(old_name) :]
                count += 1
        updated[ln - 1] = text

    return _join_lines(updated), OpResult(
        idx,
        op.op,
        target,
        "applied",
        f"Renamed `{old_name}` -> `{new_name}` ({count} occurrence(s), scope={scope_mode})",
    )


def _op_wrap_node(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    res = resolve_target(tree, target)

    wrapper_header = op.headers.get("WRAPPER")
    before_raw = op.sections.get("BEFORE")
    after_raw = op.sections.get("AFTER")

    if not wrapper_header and not before_raw:
        raise ParseError(
            f"Operation 'wrap_node' (line {op.source_line}) requires 'wrapper:' header or <<<BEFORE>>> section."
        )

    before_code = before_raw if before_raw is not None else wrapper_header or ""
    body_only = _as_bool(
        op.headers,
        "BODY_ONLY",
        default=isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef)),
    )

    if body_only and isinstance(res.node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        fn = res.node
        body = fn.body
        if not body:
            raise ParseError(f"Function `{target}` has empty body.")
        start_stmt = body[1] if (_is_docstring_stmt(body[0]) and len(body) > 1) else body[0]
        if _is_docstring_stmt(body[0]) and len(body) == 1:
            raise ParseError(f"Function `{target}` contains only a docstring; nothing to wrap.")
        s = node_start_line(start_stmt)
        e = res.end_line
        base_indent = int(getattr(start_stmt, "col_offset", res.col_offset + 4))
    else:
        s = res.start_line
        e = res.end_line
        base_indent = res.col_offset

    before_lines = _indent_block(before_code, base_indent)
    after_lines = _indent_block(after_raw, base_indent) if after_raw and after_raw.strip() else []

    inner_lines = lines[s - 1 : e]
    reindented = [("    " + ln) if ln.strip() else "" for ln in inner_lines]
    replacement = before_lines + reindented + after_lines

    new_lines = _splice_lines(lines, s, e, replacement)
    return _join_lines(new_lines), OpResult(
        idx,
        op.op,
        target,
        "applied",
        f"Wrapped `{target}` (lines {s}-{e} -> {len(replacement)} lines)",
    )


def _op_move_node(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    target = _require_header(op, "TARGET")
    before_t = op.headers.get("BEFORE")
    after_t = op.headers.get("AFTER")
    if bool(before_t) == bool(after_t):
        raise ParseError(
            f"Operation 'move_node' (line {op.source_line}) requires exactly one of 'before:' or 'after:'."
        )

    anchor_name = (before_t or after_t or "").strip()
    if anchor_name == target:
        return source, OpResult(idx, op.op, target, "skipped", "Target and anchor are identical")

    src_res = resolve_target(tree, target)
    dst_res = resolve_target(tree, anchor_name)

    # Extract node text dedented to target indent
    node_block = lines[src_res.start_line - 1 : src_res.end_line]
    reindented_block = _indent_block("\n".join(node_block), dst_res.col_offset)

    if "BLANK_LINES" in op.headers:
        blank_count = max(0, int(op.headers["BLANK_LINES"]))
    elif isinstance(dst_res.parent, ast.Module) and src_res.kind in ("class", "function", "async_function"):
        blank_count = 2
    elif isinstance(dst_res.parent, ast.ClassDef):
        blank_count = 1
    else:
        blank_count = 0

    spacer = [""] * blank_count

    # Step 1: remove original node (and one adjacent blank line run if present)
    del_s, del_e = src_res.start_line, src_res.end_line
    work_lines = _splice_lines(lines, del_s, del_e, [])
    removed_count = del_e - del_s + 1

    # Step 2: adjust destination line index after removal
    if before_t:
        ins_pos = dst_res.start_line - 1
        if del_e < dst_res.start_line:
            ins_pos -= removed_count
        new_lines = work_lines[:ins_pos] + reindented_block + spacer + work_lines[ins_pos:]
        pos_desc = f"before `{anchor_name}`"
    else:
        ins_pos = dst_res.end_line
        if del_e < dst_res.end_line:
            ins_pos -= removed_count
        new_lines = work_lines[:ins_pos] + spacer + reindented_block + work_lines[ins_pos:]
        pos_desc = f"after `{anchor_name}`"

    return _join_lines(new_lines), OpResult(
        idx, op.op, target, "applied", f"Moved `{target}` {pos_desc}"
    )


def _op_append_module(
    source: str,
    tree: ast.Module,
    lines: list[str],
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    raw_code = _require_section(op, "CODE")
    skip_sym = op.headers.get("SKIP_IF_EXISTS") or op.headers.get("SKIP_IF_DEFINED")
    if skip_sym and symbol_exists(tree, skip_sym.strip()):
        return source, OpResult(
            idx, op.op, "__module__", "skipped", f"Symbol `{skip_sym.strip()}` already exists"
        )

    block = _indent_block(raw_code, 0)
    trimmed = list(lines)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()

    spacer = ["", ""] if trimmed else []
    new_lines = trimmed + spacer + block
    return _join_lines(new_lines), OpResult(
        idx, op.op, "__module__", "applied", f"Appended {len(block)} line(s) to module"
    )


# --- Gated --unsafe Line-Based Operations ---


def _apply_unsafe_line_op(
    source: str,
    op: PatchOp,
    idx: int,
) -> tuple[str, OpResult]:
    lines = source.splitlines()
    total = len(lines)
    warning = (
        f"UNSAFE MODE: Executing line-based op '{op.op}'. "
        "Incorrect line coordinates can silently corrupt or truncate source code."
    )

    if op.op == "replace_lines":
        start = int(_require_header(op, "START"))
        end = int(_require_header(op, "END"))
        raw_code = _require_section(op, "CODE")
        if start < 1 or end < start or end > total:
            raise ParseError(
                f"Invalid line range {start}-{end} for file with {total} line(s)."
            )
        exp_s = op.headers.get("EXPECT_LINE_START")
        if exp_s is not None and exp_s.strip() not in lines[start - 1]:
            raise SnippetMatchError(
                f"Line {start} anchor mismatch: expected substring {exp_s!r}, got {lines[start - 1]!r}"
            )
        exp_e = op.headers.get("EXPECT_LINE_END")
        if exp_e is not None and exp_e.strip() not in lines[end - 1]:
            raise SnippetMatchError(
                f"Line {end} anchor mismatch: expected substring {exp_e!r}, got {lines[end - 1]!r}"
            )
        repl = raw_code.splitlines()
        new_lines = _splice_lines(lines, start, end, repl)
        return _join_lines(new_lines), OpResult(
            idx,
            op.op,
            f"lines:{start}-{end}",
            "applied",
            f"Replaced raw lines {start}-{end} with {len(repl)} line(s)",
            unsafe=True,
            warnings=[warning],
        )

    if op.op == "insert_at_line":
        line_spec = _require_header(op, "LINE")
        raw_code = _require_section(op, "CODE")
        repl = raw_code.splitlines()
        if line_spec.lower() == "end":
            pos = total
            label = f"line:{total + 1}"
        else:
            line_num = int(line_spec)
            if line_num < 1 or line_num > total + 1:
                raise ParseError(f"Line {line_num} out of bounds (1..{total + 1}).")
            exp_l = op.headers.get("EXPECT_LINE")
            if exp_l is not None and line_num <= total and exp_l.strip() not in lines[line_num - 1]:
                raise SnippetMatchError(
                    f"Line {line_num} anchor mismatch: expected substring {exp_l!r}, got {lines[line_num - 1]!r}"
                )
            pos = line_num - 1
            label = f"line:{line_num}"
        new_lines = lines[:pos] + repl + lines[pos:]
        return _join_lines(new_lines), OpResult(
            idx,
            op.op,
            label,
            "applied",
            f"Inserted {len(repl)} raw line(s) at {label}",
            unsafe=True,
            warnings=[warning],
        )

    if op.op == "delete_lines":
        start = int(_require_header(op, "START"))
        end = int(_require_header(op, "END"))
        if start < 1 or end < start or end > total:
            raise ParseError(
                f"Invalid line range {start}-{end} for file with {total} line(s)."
            )
        exp_s = op.headers.get("EXPECT_LINE_START")
        if exp_s is not None and exp_s.strip() not in lines[start - 1]:
            raise SnippetMatchError(
                f"Line {start} anchor mismatch: expected substring {exp_s!r}, got {lines[start - 1]!r}"
            )
        new_lines = _splice_lines(lines, start, end, [])
        return _join_lines(new_lines), OpResult(
            idx,
            op.op,
            f"lines:{start}-{end}",
            "applied",
            f"Deleted raw lines {start}-{end}",
            unsafe=True,
            warnings=[warning],
        )

    raise ParseError(f"Unknown unsafe line operation: {op.op}")
