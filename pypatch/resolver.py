"""Deep Python AST symbol resolver and module structure inspector."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Optional

from .models import AmbiguousTargetError, SymbolInfo, TargetNotFoundError

_INDEX_RE = re.compile(r"^(?P<name>[^\[]+)\[(?P<qual>[^\]]+)\]$")


@dataclass
class ResolvedNode:
    node: ast.AST
    parent: ast.AST
    path: str
    kind: str
    start_line: int       # 1-based inclusive, includes decorators
    core_start_line: int  # 1-based inclusive, def/class/stmt line
    end_line: int         # 1-based inclusive
    col_offset: int
    decorators: list[str]


def node_start_line(node: ast.AST) -> int:
    """Return 1-based start line including any leading decorators."""
    lines = [getattr(node, "lineno", 1)]
    for dec in getattr(node, "decorator_list", []):
        lines.append(dec.lineno)
    return min(lines)


def node_core_start_line(node: ast.AST) -> int:
    """Return 1-based start line of the statement itself (excluding decorators)."""
    return int(getattr(node, "lineno", 1))


def node_end_line(node: ast.AST) -> int:
    end = getattr(node, "end_lineno", None)
    if end is None:
        raise RuntimeError(f"AST node {type(node).__name__} is missing end_lineno.")
    return int(end)


def format_decorator(dec: ast.expr) -> str:
    try:
        return "@" + ast.unparse(dec)
    except Exception:
        return "@<decorator>"


def format_signature(node: ast.AST) -> str:
    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        prefix = "async def " if isinstance(node, ast.AsyncFunctionDef) else "def "
        args_str = ast.unparse(node.args)
        ret = f" -> {ast.unparse(node.returns)}" if node.returns is not None else ""
        return f"{prefix}{node.name}({args_str}){ret}"
    if isinstance(node, ast.ClassDef):
        bases = [ast.unparse(b) for b in node.bases]
        kws = [f"{kw.arg}={ast.unparse(kw.value)}" if kw.arg else f"**{ast.unparse(kw.value)}" for kw in node.keywords]
        parts = bases + kws
        base_str = f"({', '.join(parts)})" if parts else ""
        return f"class {node.name}{base_str}"
    if isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
        ann = ast.unparse(node.annotation)
        return f"{node.target.id}: {ann}"
    if isinstance(node, ast.Assign):
        names = [ast.unparse(t) for t in node.targets]
        return " = ".join(names)
    return ""


def _property_role(node: ast.AST) -> Optional[str]:
    """Return 'getter', 'setter', or 'deleter' if function has a property decorator."""
    if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return None
    for dec in node.decorator_list:
        if isinstance(dec, ast.Name) and dec.id == "property":
            return "getter"
        if isinstance(dec, ast.Attribute):
            if dec.attr == "setter":
                return "setter"
            if dec.attr == "deleter":
                return "deleter"
            if dec.attr == "getter":
                return "getter"
    return None


def _is_type_checking_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if isinstance(test, ast.Name) and test.id == "TYPE_CHECKING":
        return True
    if isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING":
        return True
    return False


def _is_main_guard(node: ast.AST) -> bool:
    if not isinstance(node, ast.If):
        return False
    test = node.test
    if not isinstance(test, ast.Compare) or len(test.ops) != 1 or not isinstance(test.ops[0], ast.Eq):
        return False
    if len(test.comparators) != 1:
        return False
    left, right = test.left, test.comparators[0]
    pairs = [(left, right), (right, left)]
    for a, b in pairs:
        if isinstance(a, ast.Name) and a.id == "__name__":
            if isinstance(b, ast.Constant) and b.value == "__main__":
                return True
    return False


def _stmt_names(stmt: ast.stmt) -> list[str]:
    if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        return [stmt.name]
    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
        return [stmt.target.id]
    if isinstance(stmt, ast.Assign):
        names: list[str] = []
        for t in stmt.targets:
            if isinstance(t, ast.Name):
                names.append(t.id)
            elif isinstance(t, (ast.Tuple, ast.List)):
                for elt in t.elts:
                    if isinstance(elt, ast.Name):
                        names.append(elt.id)
        return names
    return []


def _node_kind(node: ast.AST, parent: ast.AST) -> str:
    if isinstance(node, ast.Module):
        return "module"
    if isinstance(node, ast.ClassDef):
        return "class"
    if isinstance(node, ast.AsyncFunctionDef):
        if _property_role(node):
            return "property"
        return "async_method" if isinstance(parent, ast.ClassDef) else "async_function"
    if isinstance(node, ast.FunctionDef):
        if _property_role(node):
            return "property"
        return "method" if isinstance(parent, ast.ClassDef) else "function"
    if isinstance(node, (ast.Assign, ast.AnnAssign)):
        return "variable"
    if isinstance(node, (ast.Import, ast.ImportFrom)):
        return "import"
    if _is_main_guard(node):
        return "main"
    return type(node).__name__.lower()


def _iter_body_candidates(container: ast.AST) -> list[ast.stmt]:
    body = getattr(container, "body", None)
    if not isinstance(body, list):
        return []
    return body


def _find_import_node(tree: ast.Module, spec: str) -> Optional[ast.stmt]:
    """Resolve import:<module> or import:<module>.<symbol>."""
    key = spec.strip()
    for stmt in tree.body:
        if isinstance(stmt, ast.Import):
            for alias in stmt.names:
                if alias.name == key or (alias.asname and alias.asname == key):
                    return stmt
        elif isinstance(stmt, ast.ImportFrom):
            mod = ("." * stmt.level) + (stmt.module or "")
            if mod == key:
                return stmt
            for alias in stmt.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if full == key or alias.name == key or (alias.asname and alias.asname == key):
                    return stmt
    return None


def resolve_target(tree: ast.Module, target: str) -> ResolvedNode:
    """
    Resolve a dotted AST target path to a ResolvedNode.

    Supported paths:
      - '__module__'
      - '__main__' (the `if __name__ == "__main__":` block)
      - 'import:os' or 'import:pathlib.Path'
      - 'ClassName', 'func_name', 'CONST_VAR'
      - 'Outer.Inner.method' (arbitrary nesting of classes and functions)
      - 'MyClass.prop[getter]', 'MyClass.prop[setter]', 'MyClass.prop[deleter]'
      - 'func[0]', 'MyClass.method[1]' (index disambiguation for overloads/duplicates)
    """
    raw = target.strip()
    if not raw:
        raise TargetNotFoundError("Empty AST target path.")

    if raw == "__module__":
        end = max((node_end_line(s) for s in tree.body), default=1)
        return ResolvedNode(
            node=tree,
            parent=tree,
            path="__module__",
            kind="module",
            start_line=1,
            core_start_line=1,
            end_line=end,
            col_offset=0,
            decorators=[],
        )

    if raw == "__main__":
        for stmt in tree.body:
            if _is_main_guard(stmt):
                return ResolvedNode(
                    node=stmt,
                    parent=tree,
                    path="__main__",
                    kind="main",
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    decorators=[],
                )
        raise TargetNotFoundError("No `if __name__ == '__main__':` block found in module.")

    if raw == "__type_checking__":
        for stmt in tree.body:
            if _is_type_checking_guard(stmt):
                return ResolvedNode(
                    node=stmt,
                    parent=tree,
                    path="__type_checking__",
                    kind="type_checking",
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    decorators=[],
                )
        raise TargetNotFoundError("No `if TYPE_CHECKING:` block found in module.")

    if raw.startswith("import:"):
        spec = raw[len("import:") :].strip()
        stmt = _find_import_node(tree, spec)
        if stmt is None:
            raise TargetNotFoundError(f"Import target '{raw}' not found at module level.")
        return ResolvedNode(
            node=stmt,
            parent=tree,
            path=raw,
            kind="import",
            start_line=node_start_line(stmt),
            core_start_line=node_core_start_line(stmt),
            end_line=node_end_line(stmt),
            col_offset=stmt.col_offset,
            decorators=[],
        )

    parts = raw.split(".")
    container: ast.AST = tree
    parent: ast.AST = tree
    matched_node: Optional[ast.AST] = None

    for part_idx, part in enumerate(parts):
        m = _INDEX_RE.match(part)
        if m:
            name = m.group("name")
            qual = m.group("qual").strip()
        else:
            name = part
            qual = None

        candidates = [
            stmt for stmt in _iter_body_candidates(container) if name in _stmt_names(stmt)
        ]

        if not candidates:
            prefix = ".".join(parts[:part_idx])
            scope_desc = f"'{prefix}'" if prefix else "module"
            available = _suggest_names(container)
            hint = f" Available symbols in {scope_desc}: {', '.join(available[:12])}" if available else ""
            raise TargetNotFoundError(f"AST symbol '{name}' not found in {scope_desc} (target '{raw}').{hint}")

        if qual is not None:
            if qual in ("getter", "setter", "deleter"):
                filtered = [c for c in candidates if _property_role(c) == qual]
                if not filtered:
                    raise TargetNotFoundError(
                        f"Property qualifier '[{qual}]' not found for '{name}' in target '{raw}'."
                    )
                if len(filtered) > 1:
                    raise AmbiguousTargetError(
                        f"Multiple '{qual}' definitions found for '{name}' in target '{raw}'."
                    )
                selected = filtered[0]
            else:
                try:
                    q_idx = int(qual)
                except ValueError as exc:
                    raise TargetNotFoundError(
                        f"Invalid qualifier '[{qual}]' in target '{raw}'. Expected integer index or getter/setter/deleter."
                    ) from exc
                if q_idx < 0 or q_idx >= len(candidates):
                    raise TargetNotFoundError(
                        f"Index [{q_idx}] out of range for '{name}' ({len(candidates)} definition(s))."
                    )
                selected = candidates[q_idx]
        else:
            if len(candidates) > 1:
                # If exactly one getter and setter/deleter exist, require explicit disambiguation
                roles = [_property_role(c) for c in candidates]
                if any(r is not None for r in roles):
                    role_hints = [
                        f"{name}[{r}]" if r else f"{name}[{i}]"
                        for i, r in enumerate(roles)
                    ]
                    raise AmbiguousTargetError(
                        f"Ambiguous property target '{raw}' ({len(candidates)} definitions). "
                        f"Disambiguate with one of: {', '.join(role_hints)}"
                    )
                idx_hints = ", ".join(f"{name}[{i}] (line {node_start_line(c)})" for i, c in enumerate(candidates))
                raise AmbiguousTargetError(
                    f"Ambiguous target '{raw}' ({len(candidates)} definitions). "
                    f"Disambiguate with: {idx_hints}"
                )
            selected = candidates[0]

        parent = container
        matched_node = selected
        container = selected

    assert matched_node is not None
    decs = [format_decorator(d) for d in getattr(matched_node, "decorator_list", [])]
    return ResolvedNode(
        node=matched_node,
        parent=parent,
        path=raw,
        kind=_node_kind(matched_node, parent),
        start_line=node_start_line(matched_node),
        core_start_line=node_core_start_line(matched_node),
        end_line=node_end_line(matched_node),
        col_offset=getattr(matched_node, "col_offset", 0),
        decorators=decs,
    )


def symbol_exists(tree: ast.Module, target: str) -> bool:
    try:
        resolve_target(tree, target)
        return True
    except (TargetNotFoundError, AmbiguousTargetError):
        return False


def _suggest_names(container: ast.AST) -> list[str]:
    seen: list[str] = []
    for stmt in _iter_body_candidates(container):
        for nm in _stmt_names(stmt):
            if nm not in seen:
                seen.append(nm)
    return seen


def _first_doc_line(node: ast.AST) -> str:
    if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
        doc = ast.get_docstring(node, clean=True)
        if doc:
            return doc.splitlines()[0].strip()
    return ""


def build_symbol_tree(tree: ast.Module, include_imports: bool = True) -> list[SymbolInfo]:
    """Extract hierarchical symbol table with exact line spans for CLI inspect and GUI outline."""
    return _collect_symbols(tree, prefix="", include_imports=include_imports)


def _collect_symbols(
    container: ast.AST,
    prefix: str,
    include_imports: bool,
) -> list[SymbolInfo]:
    body = _iter_body_candidates(container)
    # Count duplicate names within this container to generate disambiguated paths
    name_counts: dict[str, int] = {}
    for stmt in body:
        for nm in _stmt_names(stmt):
            name_counts[nm] = name_counts.get(nm, 0) + 1

    seen_counts: dict[str, int] = {}
    symbols: list[SymbolInfo] = []

    for stmt in body:
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            if not include_imports or not isinstance(container, ast.Module):
                continue
            if isinstance(stmt, ast.Import):
                names = ", ".join(
                    f"{a.name} as {a.asname}" if a.asname else a.name for a in stmt.names
                )
                first_mod = stmt.names[0].name
                sig = f"import {names}"
                path = f"import:{first_mod}"
            else:
                mod = ("." * stmt.level) + (stmt.module or "")
                names = ", ".join(
                    f"{a.name} as {a.asname}" if a.asname else a.name for a in stmt.names
                )
                sig = f"from {mod} import {names}"
                path = f"import:{mod}" if mod else f"import:{stmt.names[0].name}"
            symbols.append(
                SymbolInfo(
                    path=path,
                    name=sig,
                    kind="import",
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    signature=sig,
                )
            )
            continue

        if _is_main_guard(stmt) and isinstance(container, ast.Module):
            symbols.append(
                SymbolInfo(
                    path="__main__",
                    name="__main__",
                    kind="main",
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    signature='if __name__ == "__main__":',
                )
            )
            continue

        if isinstance(stmt, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            nm = stmt.name
            idx = seen_counts.get(nm, 0)
            seen_counts[nm] = idx + 1

            segment = nm
            if name_counts.get(nm, 0) > 1:
                role = _property_role(stmt)
                segment = f"{nm}[{role}]" if role else f"{nm}[{idx}]"

            full_path = f"{prefix}.{segment}" if prefix else segment
            decs = [format_decorator(d) for d in stmt.decorator_list]
            children = _collect_symbols(stmt, prefix=full_path, include_imports=False)
            symbols.append(
                SymbolInfo(
                    path=full_path,
                    name=segment,
                    kind=_node_kind(stmt, container),
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    signature=format_signature(stmt),
                    decorators=decs,
                    docstring_first_line=_first_doc_line(stmt),
                    children=children,
                )
            )
            continue

        if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and isinstance(container, (ast.Module, ast.ClassDef)):
            names = _stmt_names(stmt)
            if not names:
                continue
            primary = names[0]
            idx = seen_counts.get(primary, 0)
            seen_counts[primary] = idx + 1
            segment = f"{primary}[{idx}]" if name_counts.get(primary, 0) > 1 else primary
            full_path = f"{prefix}.{segment}" if prefix else segment
            symbols.append(
                SymbolInfo(
                    path=full_path,
                    name=segment,
                    kind="variable",
                    start_line=node_start_line(stmt),
                    core_start_line=node_core_start_line(stmt),
                    end_line=node_end_line(stmt),
                    col_offset=stmt.col_offset,
                    signature=format_signature(stmt),
                )
            )

    return symbols


def flatten_symbols(symbols: list[SymbolInfo]) -> list[SymbolInfo]:
    out: list[SymbolInfo] = []
    for s in symbols:
        out.append(s)
        if s.children:
            out.extend(flatten_symbols(s.children))
    return out
