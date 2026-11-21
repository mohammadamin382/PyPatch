"""Native C++17 acceleration bridge with automatic pure-Python fallback."""

from __future__ import annotations

import ctypes
import difflib
import hashlib
import os
import platform
import re
import struct
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from .models import DiffHunkOp

# Token kind constants matching native/core.h
TOK_DEFAULT = 0
TOK_KEYWORD_CTRL = 1
TOK_KEYWORD_DECL = 2
TOK_LITERAL = 3
TOK_STRING = 4
TOK_COMMENT = 5
TOK_NUMBER = 6
TOK_DECORATOR = 7
TOK_FUNC_DEF = 8
TOK_CLASS_DEF = 9
TOK_BUILTIN = 10
TOK_SELF = 11
TOK_DUNDER = 12
TOK_CALL = 13
TOK_OPERATOR = 14
TOK_TYPE_HINT = 15

EXPECTED_ABI_VERSION = 1

DIFF_KIND_MAP = {
    0: "equal",
    1: "delete",
    2: "insert",
    3: "replace",
}


@dataclass(frozen=True)
class LexToken:
    kind: int
    line: int
    col_start: int
    col_end: int


@dataclass(frozen=True)
class SnippetMatch:
    start_line: int  # 1-based inclusive
    end_line: int    # 1-based inclusive
    indent: int      # Leading whitespace length
    score: int       # 1000 for exact/indent match, 0..999 for fuzzy candidate


@dataclass(frozen=True)
class TextStats:
    line_count: int
    crlf_count: int
    lf_count: int
    cr_count: int
    max_line_len: int
    has_utf8_bom: bool
    trailing_newline: bool
    tab_indent_lines: int
    space_indent_lines: int
    mixed_indent_lines: int


class _CToken(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_uint32),
        ("line", ctypes.c_uint32),
        ("col_start", ctypes.c_uint32),
        ("col_end", ctypes.c_uint32),
    ]


class _CDiffOp(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_uint32),
        ("old_start", ctypes.c_uint32),
        ("old_count", ctypes.c_uint32),
        ("new_start", ctypes.c_uint32),
        ("new_count", ctypes.c_uint32),
    ]


class _CMatch(ctypes.Structure):
    _fields_ = [
        ("start_line", ctypes.c_uint32),
        ("end_line", ctypes.c_uint32),
        ("indent", ctypes.c_uint32),
        ("score", ctypes.c_uint32),
    ]


class _CTextStats(ctypes.Structure):
    _fields_ = [
        ("line_count", ctypes.c_uint32),
        ("crlf_count", ctypes.c_uint32),
        ("lf_count", ctypes.c_uint32),
        ("cr_count", ctypes.c_uint32),
        ("max_line_len", ctypes.c_uint32),
        ("has_utf8_bom", ctypes.c_uint32),
        ("trailing_newline", ctypes.c_uint32),
        ("tab_indent_lines", ctypes.c_uint32),
        ("space_indent_lines", ctypes.c_uint32),
        ("mixed_indent_lines", ctypes.c_uint32),
    ]


def _default_lib_candidates() -> list[Path]:
    root = Path(__file__).resolve().parent.parent
    native_dir = root / "native"
    system = platform.system().lower()
    if system == "windows":
        names = ["pypatch_core.dll"]
    elif system == "darwin":
        names = ["libpypatch_core.dylib", "pypatch_core.dylib"]
    else:
        names = ["libpypatch_core.so", "pypatch_core.so"]
    return [native_dir / n for n in names] + [Path(__file__).resolve().parent / n for n in names]


class NativeCore:
    """ctypes wrapper around the compiled C++17 shared library."""

    def __init__(self) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        self.lib_path: Optional[Path] = None
        self.load_error: Optional[str] = None
        self._load()

    def _open_cdll(self, path: Path) -> ctypes.CDLL:
        if os.name == "nt":
            try:
                return ctypes.CDLL(str(path))
            except OSError:
                return ctypes.CDLL(str(path), winmode=0)
        return ctypes.CDLL(str(path))

    def _load(self) -> None:
        errors: list[str] = []
        for path in _default_lib_candidates():
            if not path.exists():
                continue
            try:
                lib = self._open_cdll(path)
                lib.pypatch_core_version.argtypes = []
                lib.pypatch_core_version.restype = ctypes.c_char_p

                lib.pypatch_core_abi_version.argtypes = []
                lib.pypatch_core_abi_version.restype = ctypes.c_uint32

                abi = int(lib.pypatch_core_abi_version())
                if abi != EXPECTED_ABI_VERSION:
                    errors.append(
                        f"{path.name}: ABI mismatch (got {abi}, expected {EXPECTED_ABI_VERSION})"
                    )
                    continue

                lib.pypatch_free.argtypes = [ctypes.c_void_p]
                lib.pypatch_free.restype = None

                lib.pypatch_fnv1a_64.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.pypatch_fnv1a_64.restype = ctypes.c_uint64

                lib.pypatch_sha256_hex.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                ]
                lib.pypatch_sha256_hex.restype = None

                lib.pypatch_analyze_text.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(_CTextStats),
                ]
                lib.pypatch_analyze_text.restype = None

                lib.pypatch_lex_python.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                ]
                lib.pypatch_lex_python.restype = ctypes.POINTER(_CToken)

                lib.pypatch_diff_lines.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                ]
                lib.pypatch_diff_lines.restype = ctypes.POINTER(_CDiffOp)

                lib.pypatch_find_snippet.argtypes = [
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_char_p,
                    ctypes.c_size_t,
                    ctypes.c_int,
                    ctypes.c_size_t,
                    ctypes.POINTER(ctypes.c_size_t),
                    ctypes.POINTER(ctypes.c_int),
                ]
                lib.pypatch_find_snippet.restype = ctypes.POINTER(_CMatch)

                self._lib = lib
                self.lib_path = path
                self.load_error = None
                return
            except (OSError, AttributeError) as exc:
                errors.append(f"{path}: {exc}")

        if errors:
            self.load_error = "; ".join(errors)

    @property
    def available(self) -> bool:
        return self._lib is not None

    @property
    def backend_name(self) -> str:
        return "native:c++" if self._lib is not None else "fallback:python"

    def fnv1a_64(self, text: str) -> int:
        data = text.encode("utf-8")
        if self._lib is not None:
            return int(self._lib.pypatch_fnv1a_64(data, len(data)))
        h = 14695981039346656037
        for b in data:
            h ^= b
            h = (h * 1099511628211) & 0xFFFFFFFFFFFFFFFF
        return h

    def sha256_hex(self, data: bytes | str) -> str:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        if self._lib is not None:
            buf = ctypes.create_string_buffer(65)
            self._lib.pypatch_sha256_hex(raw, len(raw), buf)
            return buf.value.decode("ascii")
        return hashlib.sha256(raw).hexdigest()

    def analyze_text(self, data: bytes | str) -> TextStats:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        if self._lib is not None:
            st = _CTextStats()
            self._lib.pypatch_analyze_text(raw, len(raw), ctypes.byref(st))
            return TextStats(
                line_count=st.line_count,
                crlf_count=st.crlf_count,
                lf_count=st.lf_count,
                cr_count=st.cr_count,
                max_line_len=st.max_line_len,
                has_utf8_bom=bool(st.has_utf8_bom),
                trailing_newline=bool(st.trailing_newline),
                tab_indent_lines=st.tab_indent_lines,
                space_indent_lines=st.space_indent_lines,
                mixed_indent_lines=st.mixed_indent_lines,
            )
        return _py_analyze_text(raw)

    def lex_python(self, source: str) -> list[LexToken]:
        if not source:
            return []
        if self._lib is not None:
            raw = source.encode("utf-8")
            count = ctypes.c_size_t(0)
            ptr = self._lib.pypatch_lex_python(raw, len(raw), ctypes.byref(count))
            if not ptr or count.value == 0:
                return []
            try:
                raw_buf = ctypes.string_at(ptr, count.value * 16)
                return [
                    LexToken(k, ln, cs, ce)
                    for k, ln, cs, ce in struct.iter_unpack("<IIII", raw_buf)
                ]
            finally:
                self._lib.pypatch_free(ptr)
        return _py_lex_python(source)

    def diff_lines(self, old_src: str, new_src: str) -> list[DiffHunkOp]:
        if self._lib is not None:
            old_b = old_src.encode("utf-8")
            new_b = new_src.encode("utf-8")
            count = ctypes.c_size_t(0)
            ptr = self._lib.pypatch_diff_lines(
                old_b, len(old_b), new_b, len(new_b), ctypes.byref(count)
            )
            if not ptr or count.value == 0:
                return []
            try:
                raw_buf = ctypes.string_at(ptr, count.value * 20)
                return [
                    DiffHunkOp(
                        kind=DIFF_KIND_MAP.get(k, "equal"),
                        old_start=os_,
                        old_count=oc,
                        new_start=ns,
                        new_count=nc,
                    )
                    for k, os_, oc, ns, nc in struct.iter_unpack("<IIIII", raw_buf)
                ]
            finally:
                self._lib.pypatch_free(ptr)
        return _py_diff_lines(old_src, new_src)

    def find_snippet(
        self,
        haystack: str,
        needle: str,
        indent_aware: bool = True,
        max_fuzzy: int = 3,
    ) -> tuple[list[SnippetMatch], bool]:
        if not haystack or not needle:
            return [], False
        if self._lib is not None:
            h_b = haystack.encode("utf-8")
            n_b = needle.encode("utf-8")
            count = ctypes.c_size_t(0)
            is_exact = ctypes.c_int(0)
            ptr = self._lib.pypatch_find_snippet(
                h_b,
                len(h_b),
                n_b,
                len(n_b),
                1 if indent_aware else 0,
                max_fuzzy,
                ctypes.byref(count),
                ctypes.byref(is_exact),
            )
            if not ptr or count.value == 0:
                return [], False
            try:
                raw_buf = ctypes.string_at(ptr, count.value * 16)
                out = [
                    SnippetMatch(s, e, ind, sc)
                    for s, e, ind, sc in struct.iter_unpack("<IIII", raw_buf)
                ]
                return out, bool(is_exact.value)
            finally:
                self._lib.pypatch_free(ptr)
        return _py_find_snippet(haystack, needle, indent_aware=indent_aware, max_fuzzy=max_fuzzy)


# --- Pure-Python Fallbacks ---

def _py_analyze_text(raw: bytes) -> TextStats:
    if not raw:
        return TextStats(0, 0, 0, 0, 0, False, False, 0, 0, 0)
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if has_bom else raw
    trailing = bool(body) and body[-1:] in (b"\n", b"\r")
    crlf = body.count(b"\r\n")
    lf = body.count(b"\n") - crlf
    cr = body.count(b"\r") - crlf
    text = body.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.splitlines()
    max_len = max((len(l) for l in lines), default=0)
    tab_l = space_l = mixed_l = 0
    for ln in lines:
        stripped = ln.lstrip(" \t")
        if not stripped:
            continue
        indent = ln[: len(ln) - len(stripped)]
        if "\t" in indent and " " in indent:
            mixed_l += 1
        elif "\t" in indent:
            tab_l += 1
        elif " " in indent:
            space_l += 1
    return TextStats(
        line_count=len(lines),
        crlf_count=crlf,
        lf_count=lf,
        cr_count=cr,
        max_line_len=max_len,
        has_utf8_bom=has_bom,
        trailing_newline=trailing,
        tab_indent_lines=tab_l,
        space_indent_lines=space_l,
        mixed_indent_lines=mixed_l,
    )


_CTRL_KW = {
    "if", "elif", "else", "for", "while", "break", "continue",
    "return", "yield", "try", "except", "finally", "raise",
    "with", "as", "import", "from", "pass", "assert", "del",
    "match", "case",
}
_DECL_KW = {
    "def", "class", "async", "await", "lambda",
    "global", "nonlocal", "in", "is", "not", "and", "or",
}
_LIT_KW = {"True", "False", "None"}
_BUILTINS = {
    "abs", "aiter", "all", "anext", "any", "ascii", "bin", "bool",
    "breakpoint", "bytearray", "bytes", "callable", "chr", "classmethod",
    "compile", "complex", "delattr", "dict", "dir", "divmod", "enumerate",
    "eval", "exec", "filter", "float", "format", "frozenset", "getattr",
    "globals", "hasattr", "hash", "help", "hex", "id", "input", "int",
    "isinstance", "issubclass", "iter", "len", "list", "locals", "map",
    "max", "memoryview", "min", "next", "object", "oct", "open", "ord",
    "pow", "print", "property", "range", "repr", "reversed", "round",
    "set", "setattr", "slice", "sorted", "staticmethod", "str", "sum",
    "super", "tuple", "type", "vars", "zip", "__import__",
    "BaseException", "Exception", "ArithmeticError", "AssertionError",
    "AttributeError", "EOFError", "FileExistsError", "FileNotFoundError",
    "ImportError", "IndexError", "KeyError", "KeyboardInterrupt",
    "LookupError", "MemoryError", "ModuleNotFoundError", "NameError",
    "NotImplementedError", "OSError", "OverflowError", "PermissionError",
    "RecursionError", "RuntimeError", "StopIteration", "SyntaxError",
    "SystemExit", "TimeoutError", "TypeError", "ValueError",
    "ZeroDivisionError", "NotImplemented", "Ellipsis",
}

_PY_TOKEN_RE = re.compile(
    r'(?P<comment>#[^\n]*)'
    r'|(?P<string>(?:[rRuUbBfF]{0,2})(?:"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'))'
    r'|(?P<decorator>@[A-Za-z_][A-Za-z0-9_.]*)'
    r'|(?P<number>\b(?:0[xXbBoO][0-9a-fA-F_]+|\d[\d_]*(?:\.[\d_]*)?(?:[eE][+-]?\d+)?j?)\b)'
    r'|(?P<ident>[A-Za-z_][A-Za-z0-9_]*)'
    r'|(?P<op>[+\-*/%=<>!&|^~:?]+)'
)


def _py_lex_python(source: str) -> list[LexToken]:
    tokens: list[LexToken] = []
    line_starts = [0]
    for idx, ch in enumerate(source):
        if ch == "\n":
            line_starts.append(idx + 1)

    def pos_to_line_col(pos: int) -> tuple[int, int]:
        lo, hi = 0, len(line_starts) - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            if line_starts[mid] <= pos:
                lo = mid + 1
            else:
                hi = mid - 1
        return hi + 1, pos - line_starts[hi]

    expect_kind = 0
    for m in _PY_TOKEN_RE.finditer(source):
        grp = m.lastgroup
        val = m.group()
        ln, col = pos_to_line_col(m.start())
        if grp == "comment":
            tokens.append(LexToken(TOK_COMMENT, ln, col, col + len(val)))
        elif grp == "string":
            parts = val.split("\n")
            cur_ln, cur_col = ln, col
            for part in parts:
                if part:
                    tokens.append(LexToken(TOK_STRING, cur_ln, cur_col, cur_col + len(part)))
                cur_ln += 1
                cur_col = 0
            expect_kind = 0
        elif grp == "decorator":
            tokens.append(LexToken(TOK_DECORATOR, ln, col, col + len(val)))
            expect_kind = 0
        elif grp == "number":
            tokens.append(LexToken(TOK_NUMBER, ln, col, col + len(val)))
            expect_kind = 0
        elif grp == "op":
            tokens.append(LexToken(TOK_OPERATOR, ln, col, col + len(val)))
            expect_kind = 0
        elif grp == "ident":
            kind = TOK_DEFAULT
            if expect_kind == 1:
                kind = TOK_FUNC_DEF
                expect_kind = 0
            elif expect_kind == 2:
                kind = TOK_CLASS_DEF
                expect_kind = 0
            elif val in _CTRL_KW:
                kind = TOK_KEYWORD_CTRL
            elif val in _DECL_KW:
                kind = TOK_KEYWORD_DECL
                if val == "def":
                    expect_kind = 1
                elif val == "class":
                    expect_kind = 2
            elif val in _LIT_KW:
                kind = TOK_LITERAL
            elif val in ("self", "cls"):
                kind = TOK_SELF
            elif val in _BUILTINS:
                kind = TOK_BUILTIN
            elif len(val) >= 4 and val.startswith("__") and val.endswith("__"):
                kind = TOK_DUNDER
            else:
                end_pos = m.end()
                while end_pos < len(source) and source[end_pos] in " \t":
                    end_pos += 1
                is_pascal = len(val) >= 2 and val[0].isupper() and any(c.islower() for c in val[1:])
                if is_pascal:
                    kind = TOK_TYPE_HINT
                elif end_pos < len(source) and source[end_pos] == "(":
                    kind = TOK_CALL
            if kind != TOK_DEFAULT:
                tokens.append(LexToken(kind, ln, col, col + len(val)))
    return tokens


def _py_diff_lines(old_src: str, new_src: str) -> list[DiffHunkOp]:
    old_lines = old_src.splitlines()
    new_lines = new_src.splitlines()
    sm = difflib.SequenceMatcher(None, old_lines, new_lines, autojunk=False)
    return [
        DiffHunkOp(tag, i1, i2 - i1, j1, j2 - j1)
        for tag, i1, i2, j1, j2 in sm.get_opcodes()
    ]


def _py_find_snippet(
    haystack: str,
    needle: str,
    indent_aware: bool = True,
    max_fuzzy: int = 3,
) -> tuple[list[SnippetMatch], bool]:
    hay = haystack.splitlines()
    ndl = needle.splitlines()
    if not hay or not ndl or len(ndl) > len(hay):
        return [], False

    matches: list[SnippetMatch] = []
    if not indent_aware:
        for i in range(len(hay) - len(ndl) + 1):
            if hay[i : i + len(ndl)] == ndl:
                ind = len(hay[i]) - len(hay[i].lstrip(" \t"))
                matches.append(SnippetMatch(i + 1, i + len(ndl), ind, 1000))
    else:
        dedented = textwrap.dedent(needle).splitlines()
        first_nb = next((idx for idx, l in enumerate(dedented) if l.strip()), None)
        ndl_anchor_rel = (
            len(dedented[first_nb]) - len(dedented[first_nb].lstrip(" \t"))
            if first_nb is not None
            else 0
        )
        for i in range(len(hay) - len(dedented) + 1):
            base_indent = 0
            if first_nb is not None:
                anchor = hay[i + first_nb]
                if not anchor.strip():
                    continue
                h_ws = len(anchor) - len(anchor.lstrip(" \t"))
                if h_ws < ndl_anchor_rel:
                    continue
                base_indent = h_ws - ndl_anchor_rel
                if anchor[base_indent:] != dedented[first_nb]:
                    continue
            ok = True
            for j, dline in enumerate(dedented):
                hline = hay[i + j]
                if not dline.strip():
                    if hline.strip():
                        ok = False
                        break
                else:
                    if not hline.strip() or len(hline) < base_indent:
                        ok = False
                        break
                    if hline[:base_indent].strip() != "" or hline[base_indent:] != dline:
                        ok = False
                        break
            if ok:
                matches.append(SnippetMatch(i + 1, i + len(dedented), base_indent, 1000))

    if matches:
        return matches, True

    if max_fuzzy <= 0:
        return [], False

    norm_ndl = "\n".join(l.strip() for l in ndl)
    candidates: list[SnippetMatch] = []
    for i in range(len(hay) - len(ndl) + 1):
        norm_win = "\n".join(l.strip() for l in hay[i : i + len(ndl)])
        ratio = int(difflib.SequenceMatcher(None, norm_win, norm_ndl).ratio() * 1000)
        if ratio >= 450:
            ind = len(hay[i]) - len(hay[i].lstrip(" \t"))
            candidates.append(SnippetMatch(i + 1, i + len(ndl), ind, ratio))
    candidates.sort(key=lambda m: (-m.score, m.start_line))
    filtered: list[SnippetMatch] = []
    for c in candidates:
        if all(c.end_line < k.start_line or c.start_line > k.end_line for k in filtered):
            filtered.append(c)
            if len(filtered) >= max_fuzzy:
                break
    return filtered, False


core = NativeCore()
