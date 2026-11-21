"""Transactional patch execution engine and diff formatting utilities."""

from __future__ import annotations

import ast
import time
from pathlib import Path
from typing import Optional

from .ast_ops import apply_single_op
from .guards import run_guardians
from .io_utils import (
    SourceFileMeta,
    create_backup,
    read_python_file,
    sha256_text,
    write_python_file_atomic,
)
from .models import (
    DiffHunkOp,
    GuardViolationError,
    OpResult,
    PatchDocument,
    PatchError,
    PatchOptions,
    PatchReport,
)
from .native import core


def compute_diff_stats(diff_ops: list[DiffHunkOp]) -> tuple[int, int]:
    added = 0
    removed = 0
    for op in diff_ops:
        if op.kind == "insert":
            added += op.new_count
        elif op.kind == "delete":
            removed += op.old_count
        elif op.kind == "replace":
            removed += op.old_count
            added += op.new_count
    return added, removed


def format_unified_diff(
    old_src: str,
    new_src: str,
    diff_ops: list[DiffHunkOp],
    old_label: str = "original",
    new_label: str = "patched",
    context: int = 3,
) -> list[str]:
    """Render unified diff lines from native Myers DiffHunkOps."""
    old_lines = old_src.splitlines()
    new_lines = new_src.splitlines()

    if not any(op.kind != "equal" for op in diff_ops):
        return []

    # Group non-equal ops with surrounding context into hunks
    groups: list[list[DiffHunkOp]] = []
    cur_group: list[DiffHunkOp] = []

    for op in diff_ops:
        if op.kind == "equal":
            if not cur_group:
                # Keep trailing context before first change
                if op.old_count > context:
                    trimmed = DiffHunkOp(
                        "equal",
                        op.old_start + op.old_count - context,
                        context,
                        op.new_start + op.new_count - context,
                        context,
                    )
                    cur_group.append(trimmed)
                else:
                    cur_group.append(op)
            else:
                if op.old_count > context * 2:
                    # Close current group with leading context, start next with trailing context
                    cur_group.append(
                        DiffHunkOp("equal", op.old_start, context, op.new_start, context)
                    )
                    groups.append(cur_group)
                    cur_group = [
                        DiffHunkOp(
                            "equal",
                            op.old_start + op.old_count - context,
                            context,
                            op.new_start + op.new_count - context,
                            context,
                        )
                    ]
                else:
                    cur_group.append(op)
        else:
            cur_group.append(op)

    if cur_group and any(x.kind != "equal" for x in cur_group):
        # Trim trailing equal block to context length
        if cur_group[-1].kind == "equal" and cur_group[-1].old_count > context:
            last = cur_group[-1]
            cur_group[-1] = DiffHunkOp("equal", last.old_start, context, last.new_start, context)
        groups.append(cur_group)

    out = [f"--- {old_label}", f"+++ {new_label}"]
    for grp in groups:
        # Remove leading equal if group has no changes
        first = grp[0]
        o_start = first.old_start + 1
        n_start = first.new_start + 1
        o_len = sum(x.old_count for x in grp)
        n_len = sum(x.new_count for x in grp)
        out.append(f"@@ -{o_start},{o_len} +{n_start},{n_len} @@")
        for x in grp:
            if x.kind == "equal":
                for i in range(x.old_start, x.old_start + x.old_count):
                    out.append(f" {old_lines[i]}")
            elif x.kind == "delete":
                for i in range(x.old_start, x.old_start + x.old_count):
                    out.append(f"-{old_lines[i]}")
            elif x.kind == "insert":
                for j in range(x.new_start, x.new_start + x.new_count):
                    out.append(f"+{new_lines[j]}")
            elif x.kind == "replace":
                for i in range(x.old_start, x.old_start + x.old_count):
                    out.append(f"-{old_lines[i]}")
                for j in range(x.new_start, x.new_start + x.new_count):
                    out.append(f"+{new_lines[j]}")
    return out


def execute_patch_in_memory(
    original_source: str,
    doc: PatchDocument,
    filename: str = "<memory>",
    options: Optional[PatchOptions] = None,
) -> PatchReport:
    """Apply all operations transactionally in memory, run guardians, and compute diff."""
    t0 = time.perf_counter()
    opts = options or PatchOptions()

    if doc.meta.strict is True and not opts.strict:
        opts = PatchOptions(
            dry_run=opts.dry_run,
            unsafe=opts.unsafe,
            strict=True,
            force=opts.force,
            backup=opts.backup,
            backup_dir=opts.backup_dir,
        )

    orig_sha = sha256_text(original_source)
    report = PatchReport(
        target_path=filename,
        original_source=original_source,
        patched_source=original_source,
        changed=False,
        applied=False,
        native_backend=core.available,
        original_sha256=orig_sha,
        patched_sha256=orig_sha,
    )

    # Pre-flight SHA-256 verification if requested by @meta
    if doc.meta.expect_sha256:
        want = doc.meta.expect_sha256.strip().lower()
        if not orig_sha.lower().startswith(want):
            report.error = (
                f"Pre-flight SHA-256 mismatch: expected prefix '{want}', "
                f"actual '{orig_sha[:16]}...'."
            )
            report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return report

    # Pre-flight AST parse validation on original source
    try:
        ast.parse(original_source, filename=filename)
    except SyntaxError as exc:
        report.error = (
            f"Original file has syntax error at line {exc.lineno}: {exc.msg}. "
            "Refusing to patch syntactically invalid Python source."
        )
        report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return report

    current = original_source
    results: list[OpResult] = []

    for idx, op in enumerate(doc.ops, start=1):
        try:
            next_source, res = apply_single_op(current, op, idx, opts)
        except PatchError as exc:
            status = "blocked" if "BLOCKED:" in str(exc) else "failed"
            results.append(
                OpResult(
                    index=idx,
                    op=op.op,
                    target=op.headers.get("TARGET", op.headers.get("IMPORT", "")),
                    status=status,
                    message=str(exc),
                )
            )
            report.op_results = results
            report.error = f"Operation #{idx} ({op.op}) failed: {exc}"
            report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return report

        # Immediate per-step syntax check to isolate the exact breaking operation
        try:
            ast.parse(next_source, filename=filename)
        except SyntaxError as exc:
            res.status = "failed"
            res.message = (
                f"Operation produced invalid Python syntax at line {exc.lineno}: {exc.msg}"
            )
            results.append(res)
            report.op_results = results
            report.error = f"Operation #{idx} ({op.op}) broke Python syntax at line {exc.lineno}: {exc.msg}"
            report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
            return report

        current = next_source
        results.append(res)

    report.op_results = results
    report.patched_source = current
    report.patched_sha256 = sha256_text(current)
    report.changed = current != original_source

    # Compute fast native Myers diff
    t_diff = time.perf_counter()
    diff_ops = core.diff_lines(original_source, current)
    report.diff_ms = (time.perf_counter() - t_diff) * 1000.0
    report.diff_ops = diff_ops
    report.lines_added, report.lines_removed = compute_diff_stats(diff_ops)

    # Run full post-patch guardian pipeline
    issues = run_guardians(original_source, current, filename, doc.ops, opts)
    report.guard_issues = issues
    error_issues = [g for g in issues if g.severity == "error"]
    if error_issues:
        report.error = f"Rejected by {len(error_issues)} integrity guardian(s): {error_issues[0].message}"

    report.elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return report


def apply_patch_file(
    target_path: Path,
    doc: PatchDocument,
    options: Optional[PatchOptions] = None,
) -> PatchReport:
    """Read target file, execute transactional patch + guardians, and write atomically."""
    opts = options or PatchOptions()
    resolved = target_path.resolve()
    source, meta = read_python_file(resolved)
    report = execute_patch_in_memory(
        original_source=source,
        doc=doc,
        filename=str(resolved),
        options=opts,
    )

    if report.has_errors or opts.dry_run or not report.changed:
        return report

    if opts.backup:
        bak = create_backup(resolved, backup_dir=opts.backup_dir)
        report.backup_path = str(bak)

    write_python_file_atomic(resolved, report.patched_source, meta)
    report.applied = True
    return report


def write_patched_source_to_file(
    target_path: Path,
    patched_source: str,
    meta: SourceFileMeta,
    backup: bool = True,
    backup_dir: Optional[str] = None,
) -> Optional[Path]:
    """Helper used by GUI Apply button after user approves a dry-run report."""
    bak: Optional[Path] = None
    if backup:
        bak = create_backup(target_path, backup_dir=backup_dir)
    write_python_file_atomic(target_path, patched_source, meta)
    return bak
