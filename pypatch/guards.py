"""Multi-layer integrity guardians preventing syntax, scope, and structural corruption."""

from __future__ import annotations

import ast
import builtins
import io
import symtable
import tokenize
import warnings
from typing import Iterable

from .models import GuardIssue, PatchOp, PatchOptions
from .native import core

_BUILTIN_NAMES = frozenset(dir(builtins)) | frozenset(
    {
        "__name__",
        "__file__",
        "__doc__",
        "__package__",
        "__spec__",
        "__loader__",
        "__cached__",
        "__builtins__",
        "__annotations__",
        "__all__",
        "__class__",
        "__debug__",
    }
)


def _decorator_short_names(node: ast.AST) -> set[str]:
    names: set[str] = set()
    for dec in getattr(node, "decorator_list", []):
        try:
            rendered = ast.unparse(dec)
        except Exception:
            continue
        base = rendered.split("(", 1)[0].strip()
        names.add(base)
        if "." in base:
            names.add(base.rsplit(".", 1)[-1])
    return names


def _is_legit_redefinition(node: ast.AST) -> bool:
    decs = _decorator_short_names(node)
    return bool(decs & {"overload", "setter", "deleter", "getter", "register"})


def _collect_scope_duplicates(tree: ast.Module) -> dict[tuple[str, str], int]:
    """Return mapping of (scope_path, symbol_name) -> count for duplicate defs."""
    dups: dict[tuple[str, str], int] = {}

    def walk_container(container: ast.AST, scope_path: str) -> None:
        counts: dict[str, list[ast.AST]] = {}
        for stmt in getattr(container, "body", []):
            if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                counts.setdefault(stmt.name, []).append(stmt)
                if isinstance(stmt, ast.ClassDef):
                    child_scope = f"{scope_path}.{stmt.name}" if scope_path else stmt.name
                    walk_container(stmt, child_scope)
        for name, nodes in counts.items():
            if len(nodes) > 1:
                non_legit = [n for n in nodes if not _is_legit_redefinition(n)]
                if len(non_legit) > 1:
                    dups[(scope_path or "<module>", name)] = len(non_legit)

    walk_container(tree, "")
    return dups


def _top_level_def_names(tree: ast.Module) -> set[str]:
    return {
        stmt.name
        for stmt in tree.body
        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    }


def _has_future_annotations(tree: ast.Module) -> bool:
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and stmt.module == "__future__" and stmt.level == 0:
            if any(a.name == "annotations" for a in stmt.names):
                return True
    return False


def _collect_annotation_only_names(tree: ast.Module) -> set[str]:
    """Collect identifiers that appear inside type annotations when future annotations is active."""
    ann_names: set[str] = set()
    for node in ast.walk(tree):
        ann_exprs: list[ast.AST] = []
        if isinstance(node, ast.AnnAssign) and node.annotation is not None:
            ann_exprs.append(node.annotation)
        elif isinstance(node, ast.arg) and node.annotation is not None:
            ann_exprs.append(node.annotation)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.returns is not None:
            ann_exprs.append(node.returns)
        for expr in ann_exprs:
            for sub in ast.walk(expr):
                if isinstance(sub, ast.Name):
                    ann_names.add(sub.id)
    return ann_names


def _collect_undefined_globals(source: str, filename: str, tree: ast.Module) -> set[str]:
    """Use symtable to locate referenced globals that are never bound in module scope."""
    # Star imports make static global checking undecidable
    for stmt in tree.body:
        if isinstance(stmt, ast.ImportFrom) and any(a.name == "*" for a in stmt.names):
            return set()

    try:
        st = symtable.symtable(source, filename, "exec")
    except SyntaxError:
        return set()

    bound_global: set[str] = set(_BUILTIN_NAMES)
    for sym in st.get_symbols():
        if sym.is_assigned() or sym.is_imported() or sym.is_namespace():
            bound_global.add(sym.get_name())

    # If `from __future__ import annotations` is enabled, annotations are deferred strings
    deferred_ann = _collect_annotation_only_names(tree) if _has_future_annotations(tree) else set()

    undefined: set[str] = set()

    def inspect_table(table: symtable.SymbolTable) -> None:
        for sym in table.get_symbols():
            name = sym.get_name()
            if (
                sym.is_referenced()
                and not sym.is_local()
                and not sym.is_parameter()
                and not sym.is_free()
                and sym.is_global()
                and name not in bound_global
                and name not in deferred_ann
            ):
                undefined.add(name)
        for child in table.get_children():
            inspect_table(child)

    inspect_table(st)
    return undefined


def _check_mixed_indentation(source: str) -> list[GuardIssue]:
    stats = core.analyze_text(source)
    if stats.mixed_indent_lines == 0 and not (stats.tab_indent_lines > 0 and stats.space_indent_lines > 0):
        return []

    issues: list[GuardIssue] = []
    seen_space_indent = False
    seen_tab_indent = False
    first_mixed_line: int | None = None
    try:
        for tok in tokenize.generate_tokens(io.StringIO(source).readline):
            if tok.type == tokenize.INDENT:
                s = tok.string
                if " " in s and "\t" in s:
                    issues.append(
                        GuardIssue(
                            guard="indentation",
                            severity="error",
                            message="Mixed tabs and spaces on the same indentation line.",
                            line=tok.start[0],
                        )
                    )
                    return issues
                if "\t" in s:
                    seen_tab_indent = True
                    if seen_space_indent and first_mixed_line is None:
                        first_mixed_line = tok.start[0]
                elif " " in s:
                    seen_space_indent = True
                    if seen_tab_indent and first_mixed_line is None:
                        first_mixed_line = tok.start[0]
    except (tokenize.TokenError, IndentationError):
        return issues

    if seen_space_indent and seen_tab_indent:
        issues.append(
            GuardIssue(
                guard="indentation",
                severity="warning",
                message="File mixes tab-indented and space-indented blocks.",
                line=first_mixed_line,
            )
        )
    return issues


def run_guardians(
    original_source: str,
    patched_source: str,
    filename: str,
    ops: Iterable[PatchOp],
    options: PatchOptions,
) -> list[GuardIssue]:
    """Run all post-patch integrity guardians and return diagnostic issues."""
    issues: list[GuardIssue] = []
    op_list = list(ops)

    # 1. Syntax & bytecode compilation guardian (also captures SyntaxWarning)
    try:
        patched_tree = ast.parse(patched_source, filename=filename)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", SyntaxWarning)
            compile(patched_source, filename, "exec")
        for w in caught:
            if issubclass(w.category, SyntaxWarning):
                issues.append(
                    GuardIssue(
                        guard="syntax_compile",
                        severity="warning",
                        message=f"SyntaxWarning: {w.message}",
                        line=w.lineno,
                    )
                )
    except SyntaxError as exc:
        issues.append(
            GuardIssue(
                guard="syntax_compile",
                severity="error",
                message=f"{type(exc).__name__}: {exc.msg}",
                line=exc.lineno,
            )
        )
        return issues
    except Exception as exc:
        issues.append(
            GuardIssue(
                guard="syntax_compile",
                severity="error",
                message=f"Compilation failed: {exc}",
            )
        )
        return issues

    try:
        orig_tree = ast.parse(original_source, filename=filename)
    except SyntaxError:
        orig_tree = None

    # 2. Indentation consistency guardian
    issues.extend(_check_mixed_indentation(patched_source))

    # 3. Duplicate definition guardian
    if orig_tree is not None:
        old_dups = _collect_scope_duplicates(orig_tree)
        new_dups = _collect_scope_duplicates(patched_tree)
        for (scope_name, sym_name), cnt in new_dups.items():
            if cnt > old_dups.get((scope_name, sym_name), 1):
                issues.append(
                    GuardIssue(
                        guard="duplicate_def",
                        severity="error" if not options.force else "warning",
                        message=(
                            f"Patch introduced duplicate definition '{sym_name}' "
                            f"({cnt} definitions) in scope '{scope_name}'."
                        ),
                        symbol=f"{scope_name}.{sym_name}" if scope_name != "<module>" else sym_name,
                    )
                )

    # 4. Structural integrity & catastrophic truncation guardian
    if orig_tree is not None:
        orig_defs = _top_level_def_names(orig_tree)
        new_defs = _top_level_def_names(patched_tree)
        lost_defs = orig_defs - new_defs

        explicitly_removed_or_changed = set()
        has_explicit_delete = False
        for o in op_list:
            if o.op in ("delete_node", "delete_lines"):
                has_explicit_delete = True
            if o.op in ("delete_node", "rename_symbol", "replace_node", "move_node"):
                t = o.headers.get("TARGET", "").strip()
                if t:
                    explicitly_removed_or_changed.add(t.split(".", 1)[0].split("[", 1)[0])

        unexpected_lost = sorted(lost_defs - explicitly_removed_or_changed)
        if unexpected_lost:
            sev = "warning" if options.force else "error"
            issues.append(
                GuardIssue(
                    guard="structural_integrity",
                    severity=sev,
                    message=(
                        f"Unexpected loss of top-level symbol(s): {', '.join(unexpected_lost)}. "
                        "Use `delete_node` to remove symbols intentionally or pass --force."
                    ),
                    symbol=unexpected_lost[0],
                )
            )

        orig_line_count = len(original_source.splitlines())
        new_line_count = len(patched_source.splitlines())
        if orig_line_count >= 20 and new_line_count < int(orig_line_count * 0.4) and not has_explicit_delete:
            sev = "warning" if options.force else "error"
            issues.append(
                GuardIssue(
                    guard="truncation_guard",
                    severity=sev,
                    message=(
                        f"File shrank from {orig_line_count} to {new_line_count} lines "
                        f"({100 - (new_line_count * 100 // orig_line_count)}% reduction) "
                        "without an explicit delete operation. Pass --force if intentional."
                    ),
                )
            )

    # 5. Scope & newly undefined global reference guardian
    if orig_tree is not None:
        old_undef = _collect_undefined_globals(original_source, filename, orig_tree)
        new_undef = _collect_undefined_globals(patched_source, filename, patched_tree)
        newly_undef = sorted(new_undef - old_undef)
        for name in newly_undef:
            issues.append(
                GuardIssue(
                    guard="scope_reference",
                    severity="error" if (options.strict and not options.force) else "warning",
                    message=f"Newly introduced unresolved name reference: '{name}'.",
                    symbol=name,
                )
            )

    return issues
