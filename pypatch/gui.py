"""Local desktop GUI server and native app-mode window launcher."""

from __future__ import annotations

import ast
import json
import os
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Optional

from . import __version__
from .ast_ops import OPERATION_SCHEMA
from .engine import (
    apply_patch_file,
    compute_diff_stats,
    execute_patch_in_memory,
    format_unified_diff,
)
from .io_utils import SourceFileMeta, list_backups, read_python_file, restore_backup
from .models import DiffHunkOp, PatchOptions, PatchReport
from .native import core
from .parser import parse_patch
from .resolver import build_symbol_tree

WEB_DIR = Path(__file__).resolve().parent / "web"


def _build_side_by_side_rows(
    old_src: str,
    new_src: str,
    diff_ops: list[DiffHunkOp],
) -> list[list[Any]]:
    old_lines = old_src.splitlines()
    new_lines = new_src.splitlines()
    rows: list[list[Any]] = []
    for op in diff_ops:
        if op.kind == "equal":
            for k in range(op.old_count):
                oi = op.old_start + k
                ni = op.new_start + k
                rows.append(["eq", oi + 1, old_lines[oi], ni + 1, new_lines[ni]])
        elif op.kind == "delete":
            for k in range(op.old_count):
                oi = op.old_start + k
                rows.append(["del", oi + 1, old_lines[oi], 0, ""])
        elif op.kind == "insert":
            for k in range(op.new_count):
                ni = op.new_start + k
                rows.append(["add", 0, "", ni + 1, new_lines[ni]])
        elif op.kind == "replace":
            span = max(op.old_count, op.new_count)
            for k in range(span):
                l_num = (op.old_start + k + 1) if k < op.old_count else 0
                l_txt = old_lines[op.old_start + k] if k < op.old_count else ""
                r_num = (op.new_start + k + 1) if k < op.new_count else 0
                r_txt = new_lines[op.new_start + k] if k < op.new_count else ""
                kind = "rep" if (l_num and r_num) else ("del" if l_num else "add")
                rows.append([kind, l_num, l_txt, r_num, r_txt])
    return rows


def _serialize_report(report: PatchReport) -> dict[str, Any]:
    base = report.to_dict()
    name = Path(report.target_path).name if report.target_path else "file.py"
    base["unified_diff"] = format_unified_diff(
        report.original_source,
        report.patched_source,
        report.diff_ops,
        f"a/{name}",
        f"b/{name}",
    )
    base["side_by_side"] = _build_side_by_side_rows(
        report.original_source,
        report.patched_source,
        report.diff_ops,
    )
    base["old_tokens"] = [
        [t.kind, t.line, t.col_start, t.col_end]
        for t in core.lex_python(report.original_source)
    ]
    base["new_tokens"] = [
        [t.kind, t.line, t.col_start, t.col_end]
        for t in core.lex_python(report.patched_source)
    ]
    return base


def _native_file_dialog(kind: str) -> Optional[str]:
    """Open native OS file picker dialog cleanly."""
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass
    try:
        if kind == "py":
            chosen = filedialog.askopenfilename(
                title="Open Python Source File",
                filetypes=[("Python files", "*.py"), ("All files", "*.*")],
            )
        elif kind == "patch_open":
            chosen = filedialog.askopenfilename(
                title="Open Patch File",
                filetypes=[("Patch files", "*.patch *.pyp *.astpatch *.json"), ("All files", "*.*")],
            )
        elif kind == "patch_save":
            chosen = filedialog.asksaveasfilename(
                title="Save Patch File",
                defaultextension=".patch",
                filetypes=[("Patch files", "*.patch"), ("JSON patch", "*.json"), ("All files", "*.*")],
            )
        else:
            chosen = ""
    finally:
        root.destroy()
    return chosen or None


class GuiSessionState:
    """Thread-safe server state backing the desktop web workbench."""

    def __init__(
        self,
        target_path: Optional[Path] = None,
        patch_path: Optional[Path] = None,
        patch_text: Optional[str] = None,
        initial_report: Optional[PatchReport] = None,
        diff_only_pair: Optional[tuple[Path, Path]] = None,
        initial_tab: str = "explore",
        unsafe: bool = False,
        strict: bool = False,
        force: bool = False,
    ) -> None:
        self.lock = threading.RLock()
        self.target_path: Optional[Path] = target_path.resolve() if target_path else None
        self.patch_path: Optional[Path] = patch_path.resolve() if patch_path else None
        self.patch_text: str = patch_text or ""
        if not self.patch_text and self.patch_path and self.patch_path.exists():
            self.patch_text = self.patch_path.read_text(encoding="utf-8")
        self.source: str = ""
        self.file_meta: Optional[SourceFileMeta] = None
        self.initial_report: Optional[PatchReport] = initial_report
        self.initial_view: str = {
            "code": "explore",
            "explore": "explore",
            "compose": "compose",
            "side_diff": "diff",
            "unified": "diff",
            "diff": "diff",
            "audit": "audit",
        }.get(initial_tab, "explore")
        self.options_defaults = {
            "unsafe": unsafe,
            "strict": strict,
            "force": force,
        }

        if diff_only_pair is not None:
            pa, pb = diff_only_pair[0].resolve(), diff_only_pair[1].resolve()
            src_a, meta_a = read_python_file(pa)
            src_b, _ = read_python_file(pb)
            self.target_path = pa
            self.source = src_a
            self.file_meta = meta_a
            t0 = time.perf_counter()
            ops = core.diff_lines(src_a, src_b)
            diff_ms = (time.perf_counter() - t0) * 1000.0
            added, removed = compute_diff_stats(ops)
            self.initial_report = PatchReport(
                target_path=str(pa),
                original_source=src_a,
                patched_source=src_b,
                changed=src_a != src_b,
                applied=False,
                diff_ops=ops,
                lines_added=added,
                lines_removed=removed,
                elapsed_ms=diff_ms,
                diff_ms=diff_ms,
                native_backend=core.available,
            )
            self.initial_view = "diff"
        elif self.target_path and self.target_path.exists():
            self.load_file(self.target_path)

    def load_file(self, path: Path) -> None:
        with self.lock:
            resolved = path.resolve()
            src, meta = read_python_file(resolved)
            self.target_path = resolved
            self.source = src
            self.file_meta = meta

    def snapshot_payload(self, include_schema: bool = True) -> dict[str, Any]:
        with self.lock:
            t0 = time.perf_counter()
            tokens = [
                [t.kind, t.line, t.col_start, t.col_end]
                for t in core.lex_python(self.source)
            ] if self.source else []
            lex_ms = (time.perf_counter() - t0) * 1000.0

            symbols = []
            if self.source:
                try:
                    tree = ast.parse(self.source)
                    symbols = [s.to_dict() for s in build_symbol_tree(tree, include_imports=True)]
                except SyntaxError:
                    symbols = []

            backups_out = []
            if self.target_path:
                for b in list_backups(self.target_path):
                    ts = datetime.fromtimestamp(b.modified_ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
                    backups_out.append({"name": b.path.name, "path": str(b.path), "modified": ts, "size": b.size})

            payload: dict[str, Any] = {
                "version": __version__,
                "engine": core.backend_name,
                "native_available": core.available,
                "target_path": str(self.target_path) if self.target_path else None,
                "file_meta": (
                    {
                        "encoding": self.file_meta.encoding,
                        "has_bom": self.file_meta.has_bom,
                        "eol": "CRLF" if self.file_meta.newline == "\r\n" else "LF",
                        "sha256": self.file_meta.sha256,
                    }
                    if self.file_meta
                    else None
                ),
                "source": self.source,
                "tokens": tokens,
                "lex_ms": round(lex_ms, 3),
                "symbols": symbols,
                "patch_text": self.patch_text,
                "backups": backups_out,
                "options": self.options_defaults,
                "initial_view": self.initial_view,
            }
            if include_schema:
                payload["schema"] = OPERATION_SCHEMA
            if self.initial_report is not None:
                payload["report"] = _serialize_report(self.initial_report)
                self.initial_report = None
            return payload


def _make_handler(state: GuiSessionState, token: str, shutdown_event: threading.Event):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_bytes(self, body: bytes, content_type: str, status: int = HTTPStatus.OK) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_json(self, obj: dict[str, Any], status: int = HTTPStatus.OK) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self._send_bytes(raw, "application/json; charset=utf-8", status=status)

        def _read_json(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length) if length > 0 else b"{}"
            return json.loads(raw.decode("utf-8"))

        def _check_auth(self, query: dict[str, list[str]]) -> bool:
            hdr_tok = self.headers.get("X-PyPatch-Token", "")
            q_tok = (query.get("token") or [""])[0]
            return secrets.compare_digest(hdr_tok, token) or secrets.compare_digest(q_tok, token)

        def do_GET(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            static_map = {
                "/": ("index.html", "text/html; charset=utf-8"),
                "/index.html": ("index.html", "text/html; charset=utf-8"),
                "/styles.css": ("styles.css", "text/css; charset=utf-8"),
                "/app.js": ("app.js", "application/javascript; charset=utf-8"),
            }
            if path in static_map:
                fname, ctype = static_map[path]
                file_path = WEB_DIR / fname
                if not file_path.exists():
                    self._send_json({"error": f"Missing asset: {fname}"}, HTTPStatus.NOT_FOUND)
                    return
                self._send_bytes(file_path.read_bytes(), ctype)
                return

            if path == "/api/state":
                if not self._check_auth(query):
                    self._send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                    return
                self._send_json(state.snapshot_payload(include_schema=True))
                return

            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

        def do_POST(self) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)

            if not self._check_auth(query):
                self._send_json({"error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return

            if path == "/api/shutdown":
                self._send_json({"ok": True})
                shutdown_event.set()
                return

            try:
                body = self._read_json()
            except Exception as exc:
                self._send_json({"error": f"Invalid request JSON: {exc}"}, HTTPStatus.BAD_REQUEST)
                return

            try:
                if path == "/api/open":
                    raw_path = str(body.get("path", "")).strip()
                    p = Path(raw_path).resolve()
                    if not p.exists() or not p.is_file():
                        self._send_json({"error": f"File not found: {p}"}, HTTPStatus.BAD_REQUEST)
                        return
                    state.load_file(p)
                    self._send_json(state.snapshot_payload(include_schema=False))
                    return

                if path == "/api/pick-file":
                    kind = str(body.get("kind", "py"))
                    chosen = _native_file_dialog(kind)
                    resp: dict[str, Any] = {"path": chosen}
                    if chosen and kind == "patch_open":
                        resp["content"] = Path(chosen).read_text(encoding="utf-8")
                    self._send_json(resp)
                    return

                if path == "/api/save-patch":
                    dest = Path(str(body.get("path", ""))).resolve()
                    content = str(body.get("content", ""))
                    dest.write_text(content, encoding="utf-8")
                    self._send_json({"ok": True, "path": str(dest)})
                    return

                if path in ("/api/validate", "/api/apply"):
                    if not state.target_path:
                        self._send_json({"error": "No target Python file is loaded."}, HTTPStatus.BAD_REQUEST)
                        return
                    patch_text = str(body.get("patch_text", ""))
                    raw_opts = body.get("options") or {}
                    opts = PatchOptions(
                        dry_run=(path == "/api/validate"),
                        unsafe=bool(raw_opts.get("unsafe", False)),
                        strict=bool(raw_opts.get("strict", False)),
                        force=bool(raw_opts.get("force", False)),
                        backup=bool(raw_opts.get("backup", True)),
                    )
                    doc = parse_patch(patch_text)
                    with state.lock:
                        state.patch_text = patch_text
                        if path == "/api/validate":
                            # Reload fresh from disk before dry-run to guarantee accuracy
                            state.load_file(state.target_path)
                            report = execute_patch_in_memory(
                                state.source,
                                doc,
                                filename=str(state.target_path),
                                options=opts,
                            )
                            self._send_json({"report": _serialize_report(report)})
                        else:
                            report = apply_patch_file(state.target_path, doc, options=opts)
                            state.load_file(state.target_path)
                            self._send_json(
                                {
                                    "report": _serialize_report(report),
                                    "state": state.snapshot_payload(include_schema=False),
                                }
                            )
                    return

                if path == "/api/restore":
                    if not state.target_path:
                        self._send_json({"error": "No target Python file is loaded."}, HTTPStatus.BAD_REQUEST)
                        return
                    idx = int(body.get("index", 0))
                    with state.lock:
                        bak = restore_backup(state.target_path, index=idx)
                        state.load_file(state.target_path)
                        self._send_json(
                            {
                                "restored_from": bak.name,
                                "state": state.snapshot_payload(include_schema=False),
                            }
                        )
                    return

                self._send_json({"error": f"Unknown endpoint: {path}"}, HTTPStatus.NOT_FOUND)
            except Exception as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)

    return Handler


def _find_chromium_binary() -> Optional[str]:
    candidates: list[str] = []
    if os.name == "nt":
        candidates.extend(
            [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
                os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
            ]
        )
    else:
        for name in ("microsoft-edge", "google-chrome", "chromium", "chromium-browser"):
            found = shutil.which(name)
            if found:
                candidates.append(found)

    for c in candidates:
        if c and Path(c).exists():
            return c
    return None


def start_gui_server(
    target_path: Optional[Path] = None,
    patch_path: Optional[Path] = None,
    patch_text: Optional[str] = None,
    initial_report: Optional[PatchReport] = None,
    diff_only_pair: Optional[tuple[Path, Path]] = None,
    initial_tab: str = "explore",
    unsafe: bool = False,
    strict: bool = False,
    force: bool = False,
) -> tuple[ThreadingHTTPServer, str, str, threading.Event]:
    """Start the local GUI server on 127.0.0.1:<ephemeral> and return (server, url, token, shutdown_event)."""
    token = secrets.token_urlsafe(18)
    shutdown_event = threading.Event()
    state = GuiSessionState(
        target_path=target_path,
        patch_path=patch_path,
        patch_text=patch_text,
        initial_report=initial_report,
        diff_only_pair=diff_only_pair,
        initial_tab=initial_tab,
        unsafe=unsafe,
        strict=strict,
        force=force,
    )
    handler_cls = _make_handler(state, token, shutdown_event)
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/?token={token}"
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, url, token, shutdown_event


def launch_gui(**kwargs: Any) -> None:
    """Start local workbench server and open it in a native app-mode Chromium window."""
    server, url, _token, shutdown_event = start_gui_server(**kwargs)
    browser_bin = _find_chromium_binary()
    profile_dir: Optional[str] = None
    proc: Optional[subprocess.Popen[bytes]] = None

    try:
        if browser_bin:
            profile_dir = tempfile.mkdtemp(prefix="pypatch_ui_")
            cmd = [
                browser_bin,
                f"--app={url}",
                "--window-size=1440,900",
                f"--user-data-dir={profile_dir}",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-features=TranslateUI",
            ]
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            while not shutdown_event.is_set():
                if proc.poll() is not None:
                    break
                shutdown_event.wait(0.25)
        else:
            webbrowser.open(url)
            print(f"pypatch GUI running at {url} (press Ctrl+C to stop)")
            while not shutdown_event.is_set():
                shutdown_event.wait(0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        if profile_dir:
            shutil.rmtree(profile_dir, ignore_errors=True)
