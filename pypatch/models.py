"""Core data structures and exception types for pypatch."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional


class PatchError(Exception):
    """Base exception for all patcher failures."""


class ParseError(PatchError):
    """Raised when a patch document has invalid syntax or missing fields."""


class TargetNotFoundError(PatchError):
    """Raised when an AST target path cannot be resolved."""


class AmbiguousTargetError(PatchError):
    """Raised when an AST target path matches multiple nodes without disambiguation."""


class SnippetMatchError(PatchError):
    """Raised when a snippet replacement cannot uniquely locate OLD text."""


class UnsafeOperationBlockedError(PatchError):
    """Raised when a line-based operation is attempted without --unsafe."""


class GuardViolationError(PatchError):
    """Raised when one or more post-patch integrity guardians reject a change."""

    def __init__(self, message: str, issues: list["GuardIssue"]) -> None:
        super().__init__(message)
        self.issues = issues


@dataclass
class PatchMeta:
    target_file: Optional[str] = None
    expect_sha256: Optional[str] = None
    description: Optional[str] = None
    strict: Optional[bool] = None
    extra: dict[str, str] = field(default_factory=dict)


@dataclass
class PatchOp:
    op: str
    headers: dict[str, str] = field(default_factory=dict)
    sections: dict[str, str] = field(default_factory=dict)
    source_line: int = 1


@dataclass
class PatchDocument:
    meta: PatchMeta = field(default_factory=PatchMeta)
    ops: list[PatchOp] = field(default_factory=list)


@dataclass
class OpResult:
    index: int
    op: str
    target: str
    status: str  # "applied", "skipped", "failed", "blocked"
    message: str
    unsafe: bool = False
    warnings: list[str] = field(default_factory=list)


@dataclass
class GuardIssue:
    guard: str
    severity: str  # "error", "warning", "info"
    message: str
    line: Optional[int] = None
    symbol: Optional[str] = None


@dataclass
class DiffHunkOp:
    kind: str  # "equal", "delete", "insert", "replace"
    old_start: int
    old_count: int
    new_start: int
    new_count: int


@dataclass
class SymbolInfo:
    path: str
    name: str
    kind: str  # "module", "class", "function", "async_function", "method", "async_method", "property", "variable", "import", "main"
    start_line: int          # Includes decorators
    core_start_line: int     # Line of def/class/assign itself
    end_line: int
    col_offset: int
    signature: str = ""
    decorators: list[str] = field(default_factory=list)
    docstring_first_line: str = ""
    children: list["SymbolInfo"] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "name": self.name,
            "kind": self.kind,
            "start_line": self.start_line,
            "core_start_line": self.core_start_line,
            "end_line": self.end_line,
            "col_offset": self.col_offset,
            "signature": self.signature,
            "decorators": self.decorators,
            "docstring": self.docstring_first_line,
            "children": [c.to_dict() for c in self.children],
        }


@dataclass
class PatchOptions:
    dry_run: bool = False
    unsafe: bool = False
    strict: bool = False
    force: bool = False
    backup: bool = True
    backup_dir: Optional[str] = None


@dataclass
class PatchReport:
    target_path: Optional[str]
    original_source: str
    patched_source: str
    changed: bool
    applied: bool
    op_results: list[OpResult] = field(default_factory=list)
    guard_issues: list[GuardIssue] = field(default_factory=list)
    diff_ops: list[DiffHunkOp] = field(default_factory=list)
    lines_added: int = 0
    lines_removed: int = 0
    elapsed_ms: float = 0.0
    diff_ms: float = 0.0
    native_backend: bool = False
    backup_path: Optional[str] = None
    original_sha256: str = ""
    patched_sha256: str = ""
    error: Optional[str] = None

    @property
    def has_errors(self) -> bool:
        return bool(self.error) or any(i.severity == "error" for i in self.guard_issues)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_path": self.target_path,
            "changed": self.changed,
            "applied": self.applied,
            "lines_added": self.lines_added,
            "lines_removed": self.lines_removed,
            "elapsed_ms": round(self.elapsed_ms, 3),
            "diff_ms": round(self.diff_ms, 3),
            "native_backend": self.native_backend,
            "backup_path": self.backup_path,
            "original_sha256": self.original_sha256,
            "patched_sha256": self.patched_sha256,
            "error": self.error,
            "operations": [
                {
                    "index": r.index,
                    "op": r.op,
                    "target": r.target,
                    "status": r.status,
                    "message": r.message,
                    "unsafe": r.unsafe,
                    "warnings": r.warnings,
                }
                for r in self.op_results
            ],
            "guards": [
                {
                    "guard": g.guard,
                    "severity": g.severity,
                    "message": g.message,
                    "line": g.line,
                    "symbol": g.symbol,
                }
                for g in self.guard_issues
            ],
        }
