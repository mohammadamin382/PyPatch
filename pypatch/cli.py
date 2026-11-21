"""Command-line interface for pypatch."""

from __future__ import annotations

import argparse
import ast
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from . import __version__
from .ast_ops import ALL_SUPPORTED_OPS, OPERATION_SCHEMA, UNSAFE_LINE_OPS
from .engine import (
    apply_patch_file,
    compute_diff_stats,
    execute_patch_in_memory,
    format_unified_diff,
)
from .highlight import (
    BOLD,
    RESET,
    fg_hex,
    render_source_ansi,
    render_unified_diff_ansi,
    supports_color,
)
from .io_utils import list_backups, read_python_file, restore_backup
from .models import PatchDocument, PatchOp, PatchOptions, PatchReport, SymbolInfo
from .native import core
from .parser import parse_patch
from .resolver import build_symbol_tree, resolve_target


def _c(text: str, hex_color: str, use_color: bool, bold: bool = False) -> str:
    if not use_color:
        return text
    prefix = (BOLD if bold else "") + fg_hex(hex_color)
    return f"{prefix}{text}{RESET}"


def _read_patch_text(patch_arg: str) -> tuple[str, Optional[Path]]:
    if patch_arg == "-":
        return sys.stdin.read(), None
    p = Path(patch_arg).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Patch file not found: {p}")
    return p.read_text(encoding="utf-8"), p


def _print_report(
    report: PatchReport,
    show_diff: bool,
    as_json: bool,
    use_color: bool,
    quiet: bool,
) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), indent=2))
        return

    if not quiet:
        hdr = f"pypatch {__version__} [{core.backend_name}]"
        print(_c(hdr, "#4fc1ff", use_color, bold=True))

        for r in report.op_results:
            color_map = {
                "applied": "#89d185",
                "skipped": "#9e9e9e",
                "failed": "#f48771",
                "blocked": "#f48771",
            }
            tag = _c(f"[{r.status.upper()}]", color_map.get(r.status, "#d4d4d4"), use_color, bold=True)
            print(f"  {tag} #{r.index} {r.op}: {r.message}")
            for w in r.warnings:
                print(f"    {_c('WARNING:', '#cca700', use_color, bold=True)} {w}")

        if report.guard_issues:
            print(_c("\nGuardians:", "#4fc1ff", use_color, bold=True))
            for g in report.guard_issues:
                col = "#f48771" if g.severity == "error" else "#cca700"
                loc = f" line {g.line}" if g.line else ""
                print(f"  {_c(f'[{g.severity.upper()}]', col, use_color, bold=True)} {g.guard}{loc}: {g.message}")

    if show_diff and report.diff_ops:
        name = Path(report.target_path).name if report.target_path else "file.py"
        uni = format_unified_diff(
            report.original_source,
            report.patched_source,
            report.diff_ops,
            f"a/{name}",
            f"b/{name}",
        )
        if uni:
            print()
            print(render_unified_diff_ansi(uni, use_color=use_color))

    if report.error:
        print(f"\n{_c('ERROR:', '#f48771', use_color, bold=True)} {report.error}", file=sys.stderr)
        return

    if not quiet:
        stats = f"+{report.lines_added} -{report.lines_removed}"
        timing = f"{report.elapsed_ms:.2f}ms (diff {report.diff_ms:.2f}ms)"
        if report.applied:
            bak = f", backup: {Path(report.backup_path).name}" if report.backup_path else ""
            print(
                f"\n{_c('APPLIED', '#89d185', use_color, bold=True)} {report.target_path} "
                f"({stats}, {timing}{bak})"
            )
            print("Verification: AST parse, bytecode compile, and integrity guardians PASSED.")
        elif report.changed:
            print(
                f"\n{_c('DRY-RUN PASSED', '#89d185', use_color, bold=True)} "
                f"({stats}, {timing}; file not modified)"
            )
        else:
            print(f"\n{_c('NO CHANGES', '#9e9e9e', use_color, bold=True)} ({timing})")


def _cmd_apply(args: argparse.Namespace, force_dry_run: bool = False) -> int:
    use_color = supports_color(args.no_color)
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: target file not found: {target}", file=sys.stderr)
        return 1

    try:
        patch_text, patch_path = _read_patch_text(args.patch)
        doc = parse_patch(patch_text)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    dry_run = force_dry_run or args.dry_run or args.gui
    opts = PatchOptions(
        dry_run=dry_run,
        unsafe=args.unsafe,
        strict=args.strict,
        force=args.force,
        backup=not args.no_backup,
        backup_dir=args.backup_dir,
    )

    if args.gui:
        source, _ = read_python_file(target)
        report = execute_patch_in_memory(source, doc, filename=str(target), options=opts)
        from .gui import launch_gui

        launch_gui(
            target_path=target,
            patch_path=patch_path,
            patch_text=patch_text,
            initial_report=report,
            initial_tab="diff",
            unsafe=args.unsafe,
            strict=args.strict,
            force=args.force,
        )
        return 0

    report = apply_patch_file(target, doc, options=opts)
    _print_report(
        report,
        show_diff=args.diff or force_dry_run,
        as_json=args.json,
        use_color=use_color,
        quiet=args.quiet,
    )
    return 1 if report.has_errors else 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    use_color = supports_color(args.no_color)
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: target file not found: {target}", file=sys.stderr)
        return 1

    if args.gui:
        from .gui import launch_gui

        launch_gui(target_path=target, initial_tab="explore")
        return 0

    source, meta = read_python_file(target)
    try:
        tree = ast.parse(source, filename=str(target))
    except SyntaxError as exc:
        print(f"SyntaxError in {target} at line {exc.lineno}: {exc.msg}", file=sys.stderr)
        return 1

    if args.symbol:
        try:
            res = resolve_target(tree, args.symbol)
        except Exception as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 1
        if args.json:
            print(
                json.dumps(
                    {
                        "path": res.path,
                        "kind": res.kind,
                        "start_line": res.start_line,
                        "core_start_line": res.core_start_line,
                        "end_line": res.end_line,
                        "col_offset": res.col_offset,
                        "decorators": res.decorators,
                    },
                    indent=2,
                )
            )
            return 0
        print(
            _c(
                f"{res.kind} {res.path} (lines {res.start_line}-{res.end_line})",
                "#4fc1ff",
                use_color,
                bold=True,
            )
        )
        print(render_source_ansi(source, res.start_line, res.end_line, use_color=use_color))
        return 0

    symbols = build_symbol_tree(tree, include_imports=not args.no_imports)
    if args.json:
        payload = {
            "file": str(target),
            "lines": len(source.splitlines()),
            "encoding": meta.encoding,
            "has_bom": meta.has_bom,
            "eol": "CRLF" if meta.newline == "\r\n" else "LF",
            "sha256": meta.sha256,
            "engine": core.backend_name,
            "symbols": [s.to_dict() for s in symbols],
        }
        print(json.dumps(payload, indent=2))
        return 0

    eol = "CRLF" if meta.newline == "\r\n" else "LF"
    print(
        _c(f"{target.name}", "#4fc1ff", use_color, bold=True)
        + f"  lines={len(source.splitlines())}  enc={meta.encoding}  eol={eol}  sha256={meta.sha256[:12]}"
    )

    def print_tree(items: list[SymbolInfo], depth: int = 0) -> None:
        pad = "  " * depth
        for s in items:
            kind_col = {
                "class": "#4ec9b0",
                "function": "#dcdcaa",
                "async_function": "#dcdcaa",
                "method": "#dcdcaa",
                "async_method": "#dcdcaa",
                "property": "#d7ba7d",
                "variable": "#9cdcfe",
                "import": "#c586c0",
                "main": "#569cd6",
            }.get(s.kind, "#d4d4d4")
            span = _c(f"L{s.start_line}-{s.end_line}", "#858585", use_color)
            k_lbl = _c(f"[{s.kind}]", kind_col, use_color)
            path_lbl = _c(s.path, "#d4d4d4", use_color, bold=(depth == 0))
            sig = f"  {_c(s.signature, '#9e9e9e', use_color)}" if s.signature and s.kind != "import" else ""
            print(f"{pad}{k_lbl} {path_lbl} {span}{sig}")
            if s.children:
                print_tree(s.children, depth + 1)

    print_tree(symbols)

    if args.show_code:
        print()
        print(render_source_ansi(source, use_color=use_color))
    return 0


def _cmd_edit(args: argparse.Namespace) -> int:
    use_color = supports_color(args.no_color)
    target = Path(args.target).resolve()
    if not target.exists():
        print(f"Error: target file not found: {target}", file=sys.stderr)
        return 1

    headers: dict[str, str] = {}
    sections: dict[str, str] = {}

    if args.target_symbol:
        headers["TARGET"] = args.target_symbol
    if args.import_spec:
        headers["IMPORT"] = args.import_spec
    if args.after:
        headers["AFTER"] = args.after
    if args.before:
        headers["BEFORE"] = args.before
    if args.position:
        headers["POSITION"] = args.position
    if args.decorator:
        headers["DECORATOR"] = args.decorator
    if args.new_name:
        headers["NEW_NAME"] = args.new_name
    if args.add_arg:
        headers["ADD_ARG"] = args.add_arg
    if args.remove_arg:
        headers["REMOVE_ARG"] = args.remove_arg
    if args.modify_arg:
        headers["MODIFY_ARG"] = args.modify_arg
    if args.set_return:
        headers["SET_RETURN"] = args.set_return
    if args.wrapper:
        headers["WRAPPER"] = args.wrapper
    if args.merge:
        headers["MERGE"] = "true"
    if args.start is not None:
        headers["START"] = str(args.start)
    if args.end is not None:
        headers["END"] = str(args.end)
    if args.line is not None:
        headers["LINE"] = str(args.line)
    for kv in args.header or []:
        if "=" not in kv:
            print(f"Error: --header must be KEY=VALUE, got {kv!r}", file=sys.stderr)
            return 2
        k, v = kv.split("=", 1)
        headers[k.strip().upper()] = v.strip()

    if args.code is not None:
        sections["CODE"] = args.code
    elif args.code_file:
        sections["CODE"] = Path(args.code_file).read_text(encoding="utf-8")
    if args.old is not None:
        sections["OLD"] = args.old
    if args.new is not None:
        sections["NEW"] = args.new

    op = PatchOp(op=args.op, headers=headers, sections=sections, source_line=1)
    doc = PatchDocument(ops=[op])

    opts = PatchOptions(
        dry_run=args.dry_run or args.gui,
        unsafe=args.unsafe,
        strict=args.strict,
        force=args.force,
        backup=not args.no_backup,
    )

    if args.gui:
        p_lines = [f"@op {op.op}"]
        for k, v in op.headers.items():
            p_lines.append(f"{k.lower()}: {v}")
        for sec in ("CODE", "OLD", "NEW", "BEFORE", "AFTER"):
            if sec in op.sections:
                p_lines.append(f"<<<{sec}>>>")
                p_lines.append(op.sections[sec])
        if op.sections:
            p_lines.append("<<<END>>>")
        synth_patch = "\n".join(p_lines) + "\n"

        source, _ = read_python_file(target)
        report = execute_patch_in_memory(source, doc, filename=str(target), options=opts)
        from .gui import launch_gui

        launch_gui(
            target_path=target,
            patch_text=synth_patch,
            initial_report=report,
            initial_tab="diff",
            unsafe=args.unsafe,
            strict=args.strict,
            force=args.force,
        )
        return 0

    report = apply_patch_file(target, doc, options=opts)
    _print_report(
        report,
        show_diff=args.diff or args.dry_run,
        as_json=args.json,
        use_color=use_color,
        quiet=args.quiet,
    )
    return 1 if report.has_errors else 0


def _cmd_diff(args: argparse.Namespace) -> int:
    use_color = supports_color(args.no_color)
    pa = Path(args.file_a).resolve()
    pb = Path(args.file_b).resolve()
    if not pa.exists() or not pb.exists():
        print("Error: both input files must exist.", file=sys.stderr)
        return 1

    if args.gui:
        from .gui import launch_gui

        launch_gui(diff_only_pair=(pa, pb), initial_tab="diff")
        return 0

    src_a, _ = read_python_file(pa)
    src_b, _ = read_python_file(pb)
    t0 = time.perf_counter()
    ops = core.diff_lines(src_a, src_b)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    added, removed = compute_diff_stats(ops)
    uni = format_unified_diff(src_a, src_b, ops, str(pa.name), str(pb.name))
    if uni:
        print(render_unified_diff_ansi(uni, use_color=use_color))
    else:
        print("Files are identical.")
    print(f"\n[{core.backend_name}] +{added} -{removed} ({elapsed_ms:.2f}ms)")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    target = Path(args.target).resolve()
    if args.list:
        entries = list_backups(target, backup_dir=args.backup_dir)
        if not entries:
            print(f"No backups found for {target.name}.")
            return 0
        for idx, e in enumerate(entries):
            ts = datetime.fromtimestamp(e.modified_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            print(f"  [{idx}] {e.path.name}  ({e.size} bytes, {ts})")
        return 0

    try:
        bak = restore_backup(target, backup_dir=args.backup_dir, index=args.index)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Restored {target.name} from {bak}")
    return 0


def _cmd_explain(args: argparse.Namespace) -> int:
    try:
        text, _ = _read_patch_text(args.patch)
        doc = parse_patch(text)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    payload = {
        "meta": {
            "target_file": doc.meta.target_file,
            "expect_sha256": doc.meta.expect_sha256,
            "description": doc.meta.description,
            "strict": doc.meta.strict,
        },
        "operation_count": len(doc.ops),
        "requires_unsafe": any(o.op in UNSAFE_LINE_OPS for o in doc.ops),
        "operations": [
            {
                "index": i,
                "op": o.op,
                "unsafe": o.op in UNSAFE_LINE_OPS,
                "headers": o.headers,
                "sections": {k: len(v.splitlines()) for k, v in o.sections.items()},
                "source_line": o.source_line,
            }
            for i, o in enumerate(doc.ops, start=1)
        ],
    }
    if args.json:
        print(json.dumps(payload, indent=2))
        return 0

    print(f"Operations: {payload['operation_count']}  (requires_unsafe={payload['requires_unsafe']})")
    for item in payload["operations"]:
        flag = " [UNSAFE]" if item["unsafe"] else ""
        hdrs = ", ".join(f"{k}={v}" for k, v in item["headers"].items())
        secs = ", ".join(f"{k}:{cnt}L" for k, cnt in item["sections"].items())
        parts = " | ".join(p for p in (hdrs, secs) if p)
        print(f"  #{item['index']} {item['op']}{flag}: {parts}")
    return 0


def _cmd_schema(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps({"version": __version__, "operations": OPERATION_SCHEMA}, indent=2))
        return 0
    for name in sorted(OPERATION_SCHEMA):
        spec = OPERATION_SCHEMA[name]
        tier = "UNSAFE" if spec["unsafe"] else "SAFE"
        req_h = ", ".join(spec["required_headers"]) or "-"
        opt_h = ", ".join(spec["optional_headers"]) or "-"
        secs = ", ".join(spec["required_sections"] + [f"[{s}]" for s in spec["optional_sections"]]) or "-"
        print(f"{name} [{tier}]")
        print(f"  summary:  {spec['summary']}")
        print(f"  headers:  required=({req_h}) optional=({opt_h})")
        print(f"  sections: {secs}")
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    from .gui import launch_gui

    target = Path(args.target).resolve() if args.target else None
    patch = Path(args.patch).resolve() if args.patch else None
    launch_gui(target_path=target, patch_path=patch, initial_tab="explore")
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    data = {
        "name": "pypatch",
        "version": __version__,
        "engine": core.backend_name,
        "native_available": core.available,
        "native_lib": str(core.lib_path) if core.lib_path else None,
        "native_load_error": core.load_error,
        "safe_operations": sorted(ALL_SUPPORTED_OPS - UNSAFE_LINE_OPS),
        "unsafe_operations": sorted(UNSAFE_LINE_OPS),
    }
    if args.json:
        print(json.dumps(data, indent=2))
        return 0

    print(f"pypatch {__version__}")
    print(f"Engine:           {data['engine']}")
    print(f"Native library:   {data['native_lib'] or 'not loaded (using pure-Python fallback)'}")
    if data["native_load_error"]:
        print(f"Native error:     {data['native_load_error']}")
    print(f"Safe AST ops:     {', '.join(data['safe_operations'])}")
    print(f"Unsafe line ops:  {', '.join(data['unsafe_operations'])} (requires --unsafe)")
    return 0


def _cmd_build_native() -> int:
    root = Path(__file__).resolve().parent.parent
    build_script = root / "native" / "build.py"
    if not build_script.exists():
        print(f"Error: build script not found: {build_script}", file=sys.stderr)
        return 1
    import importlib.util

    spec = importlib.util.spec_from_file_location("pypatch_native_build", build_script)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    try:
        mod.build(verbose=True)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pypatch",
        description="AST-based source patcher, validator, and inspector for Python.",
    )
    parser.add_argument("--version", action="version", version=f"pypatch {__version__}")
    sub = parser.add_subparsers(dest="command")

    # apply
    p_apply = sub.add_parser("apply", help="Apply a patch document to a Python file.")
    p_apply.add_argument("target", help="Target Python (.py) file.")
    p_apply.add_argument("patch", help="Patch file path, or '-' to read from stdin.")
    p_apply.add_argument("--dry-run", action="store_true", help="Validate and preview without modifying disk.")
    p_apply.add_argument("--diff", action="store_true", help="Print colored unified diff.")
    p_apply.add_argument("--gui", action="store_true", help="Open graphical review and apply window.")
    p_apply.add_argument(
        "--unsafe",
        action="store_true",
        help="Allow raw line-number operations (replace_lines, insert_at_line, delete_lines). Risk of file corruption if line bounds are inaccurate.",
    )
    p_apply.add_argument("--strict", action="store_true", help="Treat newly undefined global references as errors.")
    p_apply.add_argument("--force", action="store_true", help="Downgrade structural/truncation/duplicate guardian errors to warnings.")
    p_apply.add_argument("--no-backup", action="store_true", help="Skip creating a backup before writing.")
    p_apply.add_argument("--backup-dir", default=None, help="Directory for timestamped backups.")
    p_apply.add_argument("--json", action="store_true", help="Output structured JSON report.")
    p_apply.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p_apply.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error output.")

    # check
    p_check = sub.add_parser("check", help="Dry-run validate a patch and show diff + guardian diagnostics.")
    p_check.add_argument("target", help="Target Python (.py) file.")
    p_check.add_argument("patch", help="Patch file path, or '-' to read from stdin.")
    p_check.add_argument("--gui", action="store_true", help="Open graphical diff and guardian review window.")
    p_check.add_argument("--unsafe", action="store_true", help="Allow raw line-number operations during check.")
    p_check.add_argument("--strict", action="store_true", help="Treat newly undefined global references as errors.")
    p_check.add_argument("--force", action="store_true", help="Downgrade structural guardian errors to warnings.")
    p_check.add_argument("--json", action="store_true", help="Output structured JSON report.")
    p_check.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")
    p_check.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error output.")
    p_check.set_defaults(dry_run=True, diff=True, no_backup=True, backup_dir=None)

    # inspect
    p_insp = sub.add_parser("inspect", help="Inspect Python AST symbol addresses, line spans, and source.")
    p_insp.add_argument("target", help="Target Python (.py) file.")
    p_insp.add_argument("--symbol", default=None, help="Show syntax-highlighted source for one AST target path.")
    p_insp.add_argument("--show-code", action="store_true", help="Render syntax-highlighted file source.")
    p_insp.add_argument("--no-imports", action="store_true", help="Omit import statements from symbol outline.")
    p_insp.add_argument("--gui", action="store_true", help="Open target file in graphical workbench.")
    p_insp.add_argument("--json", action="store_true", help="Output machine-readable JSON symbol table.")
    p_insp.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # edit
    p_edit = sub.add_parser("edit", help="Run a single patch operation directly from CLI arguments.")
    p_edit.add_argument("target", help="Target Python (.py) file.")
    p_edit.add_argument("--op", required=True, help="Operation name.")
    p_edit.add_argument("--target", dest="target_symbol", default=None, help="AST target path.")
    p_edit.add_argument("--import", dest="import_spec", default=None, help="Import statement.")
    p_edit.add_argument("--after", default=None, help="Anchor symbol/import for placement.")
    p_edit.add_argument("--before", default=None, help="Anchor symbol for placement/move_node.")
    p_edit.add_argument("--position", default=None, help="Position for insert_into_class/function.")
    p_edit.add_argument("--decorator", default=None, help="Decorator string.")
    p_edit.add_argument("--new-name", default=None, help="Replacement identifier for rename_symbol.")
    p_edit.add_argument("--add-arg", default=None, help="Parameter spec to add.")
    p_edit.add_argument("--remove-arg", default=None, help="Parameter name to remove.")
    p_edit.add_argument("--modify-arg", default=None, help="Parameter spec to modify in place.")
    p_edit.add_argument("--set-return", default=None, help="Return type annotation.")
    p_edit.add_argument("--wrapper", default=None, help="Header line for wrap_node.")
    p_edit.add_argument("--merge", action="store_true", help="Merge into existing from-import in add_import.")
    p_edit.add_argument("--start", type=int, default=None, help="Start line (requires --unsafe).")
    p_edit.add_argument("--end", type=int, default=None, help="End line (requires --unsafe).")
    p_edit.add_argument("--line", default=None, help="Target line for insert_at_line (requires --unsafe).")
    p_edit.add_argument("--code", default=None, help="Inline CODE section.")
    p_edit.add_argument("--code-file", default=None, help="File supplying CODE section.")
    p_edit.add_argument("--old", default=None, help="Inline OLD snippet.")
    p_edit.add_argument("--new", default=None, help="Inline NEW snippet.")
    p_edit.add_argument("--header", action="append", help="Additional header as KEY=VALUE.")
    p_edit.add_argument("--dry-run", action="store_true", help="Validate without modifying disk.")
    p_edit.add_argument("--diff", action="store_true", help="Print colored unified diff.")
    p_edit.add_argument("--gui", action="store_true", help="Open graphical review and apply window.")
    p_edit.add_argument("--unsafe", action="store_true", help="Allow raw line-number operations.")
    p_edit.add_argument("--strict", action="store_true", help="Treat newly undefined globals as errors.")
    p_edit.add_argument("--force", action="store_true", help="Downgrade structural guardian errors to warnings.")
    p_edit.add_argument("--no-backup", action="store_true", help="Skip backup creation.")
    p_edit.add_argument("--json", action="store_true", help="Output JSON report.")
    p_edit.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    p_edit.add_argument("-q", "--quiet", action="store_true", help="Suppress non-error output.")

    # diff
    p_diff = sub.add_parser("diff", help="Compute fast line diff between two Python files.")
    p_diff.add_argument("file_a", help="Original file.")
    p_diff.add_argument("file_b", help="Modified file.")
    p_diff.add_argument("--gui", action="store_true", help="Open side-by-side graphical diff viewer.")
    p_diff.add_argument("--no-color", action="store_true", help="Disable ANSI color output.")

    # restore
    p_rest = sub.add_parser("restore", help="Restore a Python file from a backup snapshot.")
    p_rest.add_argument("target", help="Target Python (.py) file.")
    p_rest.add_argument("--list", action="store_true", help="List available backup snapshots.")
    p_rest.add_argument("--index", type=int, default=0, help="Backup index to restore (0 = newest).")
    p_rest.add_argument("--backup-dir", default=None, help="Custom backup directory.")

    # explain
    p_exp = sub.add_parser("explain", help="Parse and summarize a patch document without modifying files.")
    p_exp.add_argument("patch", help="Patch file path, or '-' to read from stdin.")
    p_exp.add_argument("--json", action="store_true", help="Output JSON.")

    # schema
    p_sch = sub.add_parser("schema", help="Print operation schema for tooling and AI agents.")
    p_sch.add_argument("--json", action="store_true", help="Output machine-readable JSON schema.")

    # gui
    p_gui = sub.add_parser("gui", help="Launch the standalone graphical workbench.")
    p_gui.add_argument("target", nargs="?", default=None, help="Optional Python file to open.")
    p_gui.add_argument("patch", nargs="?", default=None, help="Optional patch file to load.")

    # info
    p_info = sub.add_parser("info", help="Show pypatch runtime, native core, and operation info.")
    p_info.add_argument("--json", action="store_true", help="Output JSON.")

    # build-native
    sub.add_parser("build-native", help="Compile the C++17 native acceleration library.")

    return parser


def main(argv: Optional[list[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    known_cmds = {
        "apply",
        "check",
        "inspect",
        "edit",
        "diff",
        "restore",
        "explain",
        "schema",
        "gui",
        "info",
        "build-native",
        "-h",
        "--help",
        "--version",
    }
    if raw_argv and raw_argv[0] not in known_cmds and not raw_argv[0].startswith("-"):
        raw_argv = ["apply"] + raw_argv

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if not args.command:
        parser.print_help()
        return 0

    if args.command == "apply":
        return _cmd_apply(args, force_dry_run=False)
    if args.command == "check":
        return _cmd_apply(args, force_dry_run=True)
    if args.command == "inspect":
        return _cmd_inspect(args)
    if args.command == "edit":
        return _cmd_edit(args)
    if args.command == "diff":
        return _cmd_diff(args)
    if args.command == "restore":
        return _cmd_restore(args)
    if args.command == "explain":
        return _cmd_explain(args)
    if args.command == "schema":
        return _cmd_schema(args)
    if args.command == "gui":
        return _cmd_gui(args)
    if args.command == "info":
        return _cmd_info(args)
    if args.command == "build-native":
        return _cmd_build_native()

    parser.print_help()
    return 2
