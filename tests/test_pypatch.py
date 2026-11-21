"""Comprehensive unit and integration test suite for pypatch."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from pypatch import __version__
from pypatch.engine import apply_patch_file, execute_patch_in_memory, format_unified_diff
from pypatch.gui import GuiSessionState, _make_handler, start_gui_server
from pypatch.io_utils import list_backups, read_python_file, restore_backup
from pypatch.models import PatchOptions
from pypatch.native import (
    TOK_CLASS_DEF,
    TOK_COMMENT,
    TOK_DECORATOR,
    TOK_FUNC_DEF,
    TOK_STRING,
    _py_analyze_text,
    _py_diff_lines,
    _py_find_snippet,
    _py_lex_python,
    core,
)
from pypatch.parser import parse_patch
from pypatch.resolver import build_symbol_tree, resolve_target

SAMPLE_PY = '''"""Sample module."""

from __future__ import annotations

import os
import sys
from typing import Optional

TIMEOUT: int = 30


class PlainBox:
    x: int = 1


class OtherService:
    def connect(self) -> str:
        return self.connect_impl()

    def connect_impl(self) -> str:
        return "other"


class Service:
    """Service container."""

    class Config:
        retries: int = 3

        def summary(self) -> str:
            return f"retries={self.retries}"

    def __init__(self, host: str) -> None:
        self.host = host
        self._port = 8080

    @property
    def port(self) -> int:
        return self._port

    @port.setter
    def port(self, value: int) -> None:
        self._port = value

    def connect(self) -> str:
        """Connect to remote host."""
        url = f"http://{self.host}:{self._port}"
        return url


def helper(x: int) -> int:
    def inner(y: int) -> int:
        return y + 1

    return inner(x) * 2


def shadowed_test(TIMEOUT: int) -> int:
    return TIMEOUT + 1


if __name__ == "__main__":
    print(helper(5))
'''


class TestNativeCore(unittest.TestCase):
    def test_native_dll_loaded(self) -> None:
        self.assertTrue(core.available, f"Native C++ library not loaded: {core.load_error}")
        self.assertEqual(core.backend_name, "native:c++")

    def test_native_dll_loads_without_msys_on_path(self) -> None:
        if os.name != "nt":
            self.skipTest("Windows standalone DLL test")
        env = dict(os.environ)
        env["PATH"] = r"C:\Windows\System32"
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                f"import sys; sys.path.insert(0, {str(ROOT)!r}); "
                "from pypatch.native import core; "
                "assert core.available, core.load_error; "
                "print(core.backend_name)",
            ],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertEqual(proc.stdout.strip(), "native:c++")

    def test_sha256_and_analyze_text_parity(self) -> None:
        samples = [
            b"",
            b"abc",
            b"\xef\xbb\xbfline1\r\n\tline2\r\n  line3\r\n \tmixed\n",
            ("unicode \u00e9 \u2603\n" * 40).encode("utf-8"),
        ]
        for raw in samples:
            self.assertEqual(core.sha256_hex(raw), hashlib.sha256(raw).hexdigest())
            self.assertEqual(core.analyze_text(raw), _py_analyze_text(raw))

    def test_lexer_tokens_and_utf8(self) -> None:
        src = '@dec\nclass Foo:\n    def bar(self):\n        s = "h\u00e9llo\\nworld"\n        # comment\n        return 42\n'
        tokens = core.lex_python(src)
        kinds = {t.kind for t in tokens}
        self.assertIn(TOK_DECORATOR, kinds)
        self.assertIn(TOK_CLASS_DEF, kinds)
        self.assertIn(TOK_FUNC_DEF, kinds)
        self.assertIn(TOK_STRING, kinds)
        self.assertIn(TOK_COMMENT, kinds)
        self.assertGreater(len(_py_lex_python(src)), 5)

    def test_myers_diff_exact_reconstruction(self) -> None:
        old = "\n".join(f"line {i}" for i in range(60)) + "\n"
        new_lines = [f"line {i}" for i in range(60)]
        new_lines[5] = "line 5 modified"
        del new_lines[20:24]
        new_lines.insert(35, "inserted A")
        new_lines.insert(36, "inserted B")
        new = "\n".join(new_lines) + "\n"

        ops = core.diff_lines(old, new)
        old_arr = old.splitlines()
        new_arr = new.splitlines()
        rebuilt: list[str] = []
        for op in ops:
            if op.kind == "equal":
                rebuilt.extend(old_arr[op.old_start : op.old_start + op.old_count])
            elif op.kind in ("insert", "replace"):
                rebuilt.extend(new_arr[op.new_start : op.new_start + op.new_count])
        self.assertEqual(rebuilt, new_arr)
        self.assertTrue(len(_py_diff_lines(old, new)) > 1)

    def test_snippet_matcher_indent_and_fuzzy(self) -> None:
        hay = "def f():\n    if x:\n        a = 1\n        b = 2\n    return a + b\n"
        matches, exact = core.find_snippet(hay, "a = 1\nb = 2", indent_aware=True)
        self.assertTrue(exact)
        self.assertEqual(len(matches), 1)
        self.assertEqual((matches[0].start_line, matches[0].end_line, matches[0].indent), (3, 4, 8))

        cands, exact2 = core.find_snippet(hay, "a = 1\nb = 999", indent_aware=True, max_fuzzy=2)
        self.assertFalse(exact2)
        self.assertGreaterEqual(len(cands), 1)
        self.assertEqual(cands[0].start_line, 3)

        p_matches, p_exact = _py_find_snippet(hay, "a = 1\nb = 2", indent_aware=True)
        self.assertTrue(p_exact)
        self.assertEqual(p_matches[0].start_line, 3)


class TestParserAndResolver(unittest.TestCase):
    def test_custom_fence_and_meta(self) -> None:
        patch_text = """
@meta
file: demo.py
description: test custom fence
strict: true
@end

@op replace_node
target: helper
fence: CUSTOM_EOF
<<<CODE:CUSTOM_EOF>>>
def helper(x: int) -> int:
    marker = "<<<END>>>"
    return x + len(marker)
<<<END:CUSTOM_EOF>>>
"""
        doc = parse_patch(patch_text)
        self.assertEqual(doc.meta.target_file, "demo.py")
        self.assertTrue(doc.meta.strict)
        self.assertIn("<<<END>>>", doc.ops[0].sections["CODE"])

    def test_legacy_and_json_formats(self) -> None:
        legacy = "=== OP: add_import_after ===\nAFTER: import os\nIMPORT: import json\n<<<END>>>\n"
        self.assertEqual(parse_patch(legacy).ops[0].op, "add_import")

        js = json.dumps({"ops": [{"op": "add_import", "import": "import math"}]})
        doc = parse_patch(js)
        self.assertEqual(doc.ops[0].op, "add_import")
        self.assertEqual(doc.ops[0].headers["IMPORT"], "import math")

    def test_deep_ast_resolution(self) -> None:
        tree = ast.parse(SAMPLE_PY)
        self.assertEqual(resolve_target(tree, "Service.Config.summary").kind, "method")
        self.assertEqual(resolve_target(tree, "helper.inner").kind, "function")
        self.assertEqual(resolve_target(tree, "Service.port[getter]").kind, "property")
        self.assertEqual(resolve_target(tree, "Service.port[setter]").kind, "property")
        self.assertEqual(resolve_target(tree, "Service.Config.retries").kind, "variable")
        self.assertEqual(resolve_target(tree, "__main__").kind, "main")
        self.assertEqual(resolve_target(tree, "import:os").kind, "import")
        symbols = build_symbol_tree(tree)
        self.assertIn("Service", [s.path for s in symbols])


class TestAstOperationsAndBugFixes(unittest.TestCase):
    def test_set_docstring_on_plain_class_without_parens(self) -> None:
        doc = parse_patch(
            "@op set_docstring\ntarget: PlainBox\n<<<CODE>>>\nPlain box without base classes.\n<<<END>>>\n"
        )
        rep = execute_patch_in_memory(SAMPLE_PY, doc)
        self.assertFalse(rep.has_errors, rep.error)
        self.assertIn('class PlainBox:\n    """Plain box without base classes."""', rep.patched_source)

    def test_replace_node_preserve_docstring_with_leading_blank_lines(self) -> None:
        patch = """
@op replace_node
target: Service.connect
preserve_docstring: true
<<<CODE>>>


def connect(self) -> str:
    return f"https://{self.host}:{self._port}"
<<<END>>>
"""
        rep = execute_patch_in_memory(SAMPLE_PY, parse_patch(patch))
        self.assertFalse(rep.has_errors, rep.error)
        tree = ast.parse(rep.patched_source)
        fn = resolve_target(tree, "Service.connect").node
        self.assertEqual(ast.get_docstring(fn), "Connect to remote host.")  # type: ignore[arg-type]

    def test_rename_symbol_respects_lexical_shadowing_and_class_scope(self) -> None:
        # 1. Renaming module global TIMEOUT must NOT touch shadowed parameter `def shadowed_test(TIMEOUT: int)`
        rep = execute_patch_in_memory(
            SAMPLE_PY,
            parse_patch("@op rename_symbol\ntarget: TIMEOUT\nnew_name: DEFAULT_TIMEOUT\n"),
        )
        self.assertFalse(rep.has_errors, rep.error)
        self.assertIn("DEFAULT_TIMEOUT: int = 30", rep.patched_source)
        self.assertIn("def shadowed_test(TIMEOUT: int) -> int:\n    return TIMEOUT + 1", rep.patched_source)

        # 2. Renaming Service.connect must NOT touch OtherService.connect
        rep2 = execute_patch_in_memory(
            SAMPLE_PY,
            parse_patch("@op rename_symbol\ntarget: Service.connect\nnew_name: open_connection\n"),
        )
        self.assertFalse(rep2.has_errors, rep2.error)
        self.assertIn("def open_connection(self) -> str:", rep2.patched_source)
        self.assertIn("class OtherService:\n    def connect(self) -> str:", rep2.patched_source)

    def test_add_import_merge_and_update_signature_modify_arg(self) -> None:
        patch = """
@op add_import
import: from typing import Any
merge: true

@op update_signature
target: Service.__init__
modify_arg: host: str = "localhost"
add_arg: timeout: float = 5.0
"""
        rep = execute_patch_in_memory(SAMPLE_PY, parse_patch(patch))
        self.assertFalse(rep.has_errors, rep.error)
        self.assertIn("from typing import Optional, Any", rep.patched_source)
        self.assertIn("def __init__(self, host: str = 'localhost', timeout: float = 5.0) -> None:", rep.patched_source)

    def test_wrap_node_and_move_node(self) -> None:
        patch = """
@op wrap_node
target: Service.connect
<<<BEFORE>>>
try:
<<<AFTER>>>
except OSError:
    return ""
<<<END>>>

@op move_node
target: PlainBox
after: helper
"""
        rep = execute_patch_in_memory(SAMPLE_PY, parse_patch(patch))
        self.assertFalse(rep.has_errors, rep.error)
        self.assertIn('"""Connect to remote host."""\n        try:\n            url =', rep.patched_source)
        self.assertIn("except OSError:\n            return \"\"", rep.patched_source)
        # PlainBox should now appear after helper
        self.assertGreater(rep.patched_source.index("class PlainBox:"), rep.patched_source.index("def helper("))

    def test_unsafe_line_ops_blocked_without_flag(self) -> None:
        doc = parse_patch("@op replace_lines\nstart: 9\nend: 9\n<<<CODE>>>\nTIMEOUT: int = 60\n<<<END>>>\n")
        rep_safe = execute_patch_in_memory(SAMPLE_PY, doc, options=PatchOptions(unsafe=False))
        self.assertTrue(rep_safe.has_errors)
        self.assertEqual(rep_safe.op_results[0].status, "blocked")

        rep_unsafe = execute_patch_in_memory(SAMPLE_PY, doc, options=PatchOptions(unsafe=True))
        self.assertFalse(rep_unsafe.has_errors, rep_unsafe.error)
        self.assertTrue(rep_unsafe.op_results[0].unsafe)
        self.assertIn("TIMEOUT: int = 60", rep_unsafe.patched_source)

    def test_guardians_and_future_annotations(self) -> None:
        # Forward reference inside type annotation under `from __future__ import annotations` must NOT warn
        patch_fwd = """
@op insert_after
target: PlainBox
<<<CODE>>>
def make_future(x: FutureType) -> FutureType:
    return x
<<<END>>>
"""
        rep_fwd = execute_patch_in_memory(SAMPLE_PY, parse_patch(patch_fwd), options=PatchOptions(strict=True))
        self.assertFalse(rep_fwd.has_errors, f"False positive on deferred annotation: {rep_fwd.guard_issues}")

        # Real undefined runtime reference MUST fail in --strict mode
        patch_undef = """
@op insert_into_function
target: helper
position: start
<<<CODE>>>
_ = truly_missing_runtime_var
<<<END>>>
"""
        rep_strict = execute_patch_in_memory(SAMPLE_PY, parse_patch(patch_undef), options=PatchOptions(strict=True))
        self.assertTrue(rep_strict.has_errors)
        self.assertTrue(any(g.guard == "scope_reference" and g.severity == "error" for g in rep_strict.guard_issues))

        # Structural guardian blocks accidental symbol deletion via --unsafe
        lines = SAMPLE_PY.splitlines()
        h_idx = next(i + 1 for i, l in enumerate(lines) if l.startswith("def helper"))
        rep_loss = execute_patch_in_memory(
            SAMPLE_PY,
            parse_patch(f"@op replace_lines\nstart: {h_idx}\nend: {h_idx + 4}\n<<<CODE>>>\n# wiped\n<<<END>>>\n"),
            options=PatchOptions(unsafe=True),
        )
        self.assertTrue(rep_loss.has_errors)
        self.assertTrue(any(g.guard == "structural_integrity" for g in rep_loss.guard_issues))

    def test_multi_snapshot_backup_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "mod.py"
            p.write_bytes(b"\xef\xbb\xbf" + SAMPLE_PY.replace("\n", "\r\n").encode("utf-8"))

            r1 = apply_patch_file(p, parse_patch("@op add_import\nimport: import math\n"))
            self.assertTrue(r1.applied)
            r2 = apply_patch_file(p, parse_patch("@op add_import\nimport: import json\n"))
            self.assertTrue(r2.applied)

            baks = list_backups(p)
            self.assertGreaterEqual(len(baks), 2)

            # Restore newest (reverts json, keeps math)
            restore_backup(p, index=0)
            src_mid, meta_mid = read_python_file(p)
            self.assertNotIn("import json", src_mid)
            self.assertIn("import math", src_mid)
            self.assertTrue(meta_mid.has_bom)
            self.assertEqual(meta_mid.newline, "\r\n")


class TestGuiServerApiAndCli(unittest.TestCase):
    def test_version_is_0_0_1(self) -> None:
        self.assertEqual(__version__, "0.0.1")

    def test_web_gui_api_end_to_end(self) -> None:
        import io
        import threading

        def dispatch(handler_cls, method: str, path: str, headers: dict[str, str] | None = None, body: bytes = b"") -> tuple[int, dict]:
            hdrs = dict(headers or {})
            if body:
                hdrs["Content-Length"] = str(len(body))
            req_lines = [f"{method} {path} HTTP/1.1", "Host: 127.0.0.1"]
            for k, v in hdrs.items():
                req_lines.append(f"{k}: {v}")
            raw_req = ("\r\n".join(req_lines) + "\r\n\r\n").encode("utf-8") + body

            class _FakeSocket:
                def __init__(self, data: bytes) -> None:
                    self._r = io.BytesIO(data)
                    self._w = io.BytesIO()

                def makefile(self, mode: str, *_args, **_kw):
                    return self._r if "r" in mode else self._w

                def sendall(self, data: bytes) -> None:
                    self._w.write(data)

            sock = _FakeSocket(raw_req)
            handler_cls(sock, ("127.0.0.1", 0), None)
            raw_resp = sock._w.getvalue()
            head, _, payload = raw_resp.partition(b"\r\n\r\n")
            status_code = int(head.splitlines()[0].split()[1])
            return status_code, json.loads(payload.decode("utf-8")) if payload.startswith(b"{") else {"raw": payload.decode("utf-8")}

        with tempfile.TemporaryDirectory() as td:
            target = Path(td) / "demo.py"
            target.write_text(SAMPLE_PY, encoding="utf-8")

            token = "test_session_tok"
            ev = threading.Event()
            state = GuiSessionState(target_path=target)
            handler_cls = _make_handler(state, token, ev)

            # Static HTML/CSS/JS assets served cleanly
            code_html, html_resp = dispatch(handler_cls, "GET", "/")
            self.assertEqual(code_html, 200)
            self.assertIn("pypatch", html_resp["raw"])
            self.assertEqual(dispatch(handler_cls, "GET", "/styles.css")[0], 200)
            self.assertEqual(dispatch(handler_cls, "GET", "/app.js")[0], 200)

            # Unauthorized API request must be rejected with 401
            code_unauth, _ = dispatch(handler_cls, "GET", "/api/state")
            self.assertEqual(code_unauth, 401)

            # Authorized GET /api/state
            code_st, st = dispatch(handler_cls, "GET", "/api/state", {"X-PyPatch-Token": token})
            self.assertEqual(code_st, 200)
            self.assertEqual(st["version"], "0.0.1")
            self.assertTrue(st["native_available"])
            self.assertGreater(len(st["tokens"]), 20)
            self.assertGreater(len(st["symbols"]), 3)
            self.assertIn("wrap_node", st["schema"])

            # POST /api/validate
            val_body = json.dumps({"patch_text": "@op add_import\nimport: import json\n"}).encode("utf-8")
            code_v, v_data = dispatch(
                handler_cls, "POST", "/api/validate",
                {"X-PyPatch-Token": token, "Content-Type": "application/json"},
                val_body,
            )
            self.assertEqual(code_v, 200)
            self.assertFalse(v_data["report"]["error"])
            self.assertEqual(v_data["report"]["lines_added"], 1)
            self.assertGreater(len(v_data["report"]["side_by_side"]), 10)

            # POST /api/apply
            code_a, a_data = dispatch(
                handler_cls, "POST", "/api/apply",
                {"X-PyPatch-Token": token, "Content-Type": "application/json"},
                val_body,
            )
            self.assertEqual(code_a, 200)
            self.assertTrue(a_data["report"]["applied"])
            self.assertIn("import json", target.read_text(encoding="utf-8"))

            # POST /api/restore
            code_r, r_data = dispatch(
                handler_cls, "POST", "/api/restore",
                {"X-PyPatch-Token": token, "Content-Type": "application/json"},
                b"{}",
            )
            self.assertEqual(code_r, 200)
            self.assertIn("restored_from", r_data)
            self.assertNotIn("import json", target.read_text(encoding="utf-8"))

            # POST /api/shutdown sets shutdown event
            code_sd, _ = dispatch(handler_cls, "POST", f"/api/shutdown?token={token}")
            self.assertEqual(code_sd, 200)
            self.assertTrue(ev.is_set())

    def test_cli_schema_explain_and_info(self) -> None:
        r_sch = subprocess.run(
            [sys.executable, str(ROOT / "pypatch.py"), "schema", "--json"],
            capture_output=True,
            text=True,
            check=True,
        )
        sch = json.loads(r_sch.stdout)
        self.assertEqual(sch["version"], "0.0.1")
        self.assertIn("wrap_node", sch["operations"])
        self.assertIn("move_node", sch["operations"])

        r_exp = subprocess.run(
            [sys.executable, str(ROOT / "pypatch.py"), "explain", "-", "--json"],
            input="@op delete_lines\nstart: 1\nend: 2\n",
            capture_output=True,
            text=True,
            check=True,
        )
        exp = json.loads(r_exp.stdout)
        self.assertTrue(exp["requires_unsafe"])
        self.assertEqual(exp["operation_count"], 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
