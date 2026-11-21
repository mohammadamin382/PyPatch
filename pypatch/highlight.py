"""VS Code Dark+ syntax highlighting palette and ANSI TrueColor terminal renderer."""

from __future__ import annotations

import os
import sys
from typing import Iterable

from .native import (
    TOK_BUILTIN,
    TOK_CALL,
    TOK_CLASS_DEF,
    TOK_COMMENT,
    TOK_DECORATOR,
    TOK_DEFAULT,
    TOK_DUNDER,
    TOK_FUNC_DEF,
    TOK_KEYWORD_CTRL,
    TOK_KEYWORD_DECL,
    TOK_LITERAL,
    TOK_NUMBER,
    TOK_OPERATOR,
    TOK_SELF,
    TOK_STRING,
    TOK_TYPE_HINT,
    LexToken,
    core,
)

# VS Code Dark+ hex colors keyed by native token kind
VSCODE_DARK_PALETTE: dict[int, str] = {
    TOK_DEFAULT: "#d4d4d4",
    TOK_KEYWORD_CTRL: "#c586c0",
    TOK_KEYWORD_DECL: "#569cd6",
    TOK_LITERAL: "#569cd6",
    TOK_STRING: "#ce9178",
    TOK_COMMENT: "#6a9955",
    TOK_NUMBER: "#b5cea8",
    TOK_DECORATOR: "#d7ba7d",
    TOK_FUNC_DEF: "#dcdcaa",
    TOK_CLASS_DEF: "#4ec9b0",
    TOK_BUILTIN: "#4ec9b0",
    TOK_SELF: "#9cdcfe",
    TOK_DUNDER: "#dcdcaa",
    TOK_CALL: "#dcdcaa",
    TOK_OPERATOR: "#d4d4d4",
    TOK_TYPE_HINT: "#4ec9b0",
}

TOKEN_TAG_NAMES: dict[int, str] = {
    TOK_DEFAULT: "tok_default",
    TOK_KEYWORD_CTRL: "tok_kw_ctrl",
    TOK_KEYWORD_DECL: "tok_kw_decl",
    TOK_LITERAL: "tok_literal",
    TOK_STRING: "tok_string",
    TOK_COMMENT: "tok_comment",
    TOK_NUMBER: "tok_number",
    TOK_DECORATOR: "tok_decorator",
    TOK_FUNC_DEF: "tok_func_def",
    TOK_CLASS_DEF: "tok_class_def",
    TOK_BUILTIN: "tok_builtin",
    TOK_SELF: "tok_self",
    TOK_DUNDER: "tok_dunder",
    TOK_CALL: "tok_call",
    TOK_OPERATOR: "tok_operator",
    TOK_TYPE_HINT: "tok_type_hint",
}

RESET = "\x1b[0m"
BOLD = "\x1b[1m"
DIM = "\x1b[2m"
ITALIC = "\x1b[3m"


def enable_windows_ansi() -> bool:
    """Enable VT100 ANSI escape processing on Windows consoles when possible."""
    if os.name != "nt":
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_uint32()
        if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
            kernel32.SetConsoleMode(handle, mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING)
            return True
    except Exception:
        pass
    return False


def supports_color(no_color_flag: bool = False) -> bool:
    if no_color_flag or os.environ.get("NO_COLOR"):
        return False
    if not sys.stdout.isatty():
        return False
    enable_windows_ansi()
    return True


def fg_hex(hex_color: str) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"\x1b[38;2;{r};{g};{b}m"


def bg_hex(hex_color: str) -> str:
    h = hex_color.lstrip("#")
    r, g, b = int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)
    return f"\x1b[48;2;{r};{g};{b}m"


def _group_tokens_by_line(tokens: list[LexToken]) -> dict[int, list[LexToken]]:
    by_line: dict[int, list[LexToken]] = {}
    for tok in tokens:
        by_line.setdefault(tok.line, []).append(tok)
    return by_line


def highlight_line_ansi(line_text: str, line_tokens: list[LexToken]) -> str:
    if not line_tokens:
        return line_text
    out: list[str] = []
    pos = 0
    for tok in line_tokens:
        if tok.col_start > pos:
            out.append(line_text[pos : tok.col_start])
        color = VSCODE_DARK_PALETTE.get(tok.kind, "#d4d4d4")
        style = ITALIC if tok.kind in (TOK_COMMENT, TOK_SELF) else ""
        seg = line_text[tok.col_start : tok.col_end]
        out.append(f"{style}{fg_hex(color)}{seg}{RESET}")
        pos = tok.col_end
    if pos < len(line_text):
        out.append(line_text[pos:])
    return "".join(out)


def render_source_ansi(
    source: str,
    start_line: int = 1,
    end_line: int | None = None,
    use_color: bool = True,
) -> str:
    """Render Python source with line numbers and VS Code Dark+ ANSI highlighting."""
    lines = source.splitlines()
    total = len(lines)
    s = max(1, start_line)
    e = min(total, end_line) if end_line is not None else total
    width = max(3, len(str(e)))

    by_line = _group_tokens_by_line(core.lex_python(source)) if use_color else {}
    rendered: list[str] = []
    gutter_fg = fg_hex("#858585") if use_color else ""
    sep_fg = fg_hex("#3c3c3c") if use_color else ""

    for ln in range(s, e + 1):
        text = lines[ln - 1]
        if use_color:
            hl = highlight_line_ansi(text, by_line.get(ln, []))
            rendered.append(f"{gutter_fg}{ln:>{width}}{RESET} {sep_fg}|{RESET} {hl}")
        else:
            rendered.append(f"{ln:>{width}} | {text}")
    return "\n".join(rendered)


def render_unified_diff_ansi(diff_lines: Iterable[str], use_color: bool = True) -> str:
    if not use_color:
        return "\n".join(diff_lines)

    out: list[str] = []
    for line in diff_lines:
        if line.startswith("+++") or line.startswith("---"):
            out.append(f"{BOLD}{fg_hex('#569cd6')}{line}{RESET}")
        elif line.startswith("@@"):
            out.append(f"{fg_hex('#c586c0')}{line}{RESET}")
        elif line.startswith("+"):
            out.append(f"{bg_hex('#1e3a29')}{fg_hex('#b5cea8')}{line}{RESET}")
        elif line.startswith("-"):
            out.append(f"{bg_hex('#4b1818')}{fg_hex('#f48771')}{line}{RESET}")
        else:
            out.append(f"{fg_hex('#9e9e9e')}{line}{RESET}")
    return "\n".join(out)
