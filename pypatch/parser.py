"""Patch document parser supporting @op format, legacy === OP: format, and JSON."""

from __future__ import annotations

import json
import re
from typing import Any, Optional

from .models import ParseError, PatchDocument, PatchMeta, PatchOp

_SECTION_NAMES = ("CODE", "OLD", "NEW", "BEFORE", "AFTER")

_OP_ALIASES = {
    "add_import_after": "add_import",
    "insert_before_node": "insert_before",
    "insert_after_node": "insert_after",
    "insert_method_before": "insert_before",
    "delete": "delete_node",
    "remove_node": "delete_node",
    "rename": "rename_symbol",
    "move": "move_node",
    "wrap": "wrap_node",
}


def _parse_bool_opt(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def _match_section_open(stripped: str, fence_tag: Optional[str]) -> Optional[str]:
    for name in _SECTION_NAMES:
        expected = f"<<<{name}:{fence_tag}>>>" if fence_tag else f"<<<{name}>>>"
        if stripped == expected:
            return name
    return None


def _is_section_end(stripped: str, fence_tag: Optional[str]) -> bool:
    expected = f"<<<END:{fence_tag}>>>" if fence_tag else "<<<END>>>"
    return stripped == expected


def _is_op_header(stripped: str) -> Optional[str]:
    if stripped.startswith("@op "):
        name = stripped[4:].strip()
        return name if name else None
    if stripped.startswith("=== OP:") and stripped.endswith("==="):
        name = stripped[len("=== OP:") : -len("===")].strip()
        return name if name else None
    return None


def parse_patch_json(text: str) -> PatchDocument:
    """Parse a JSON-encoded patch document (object with ops or list of ops)."""
    try:
        data: Any = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Invalid JSON patch document: {exc}") from exc

    meta = PatchMeta()
    raw_ops: Any
    if isinstance(data, list):
        raw_ops = data
    elif isinstance(data, dict):
        m = data.get("meta") or {}
        if isinstance(m, dict):
            meta.target_file = m.get("file") or m.get("target_file")
            meta.expect_sha256 = m.get("expect_sha256") or m.get("sha256")
            meta.description = m.get("description")
            if "strict" in m:
                meta.strict = bool(m["strict"])
        raw_ops = data.get("ops") or data.get("operations")
        if not isinstance(raw_ops, list):
            raise ParseError("JSON patch object must contain an 'ops' list.")
    else:
        raise ParseError("JSON patch root must be an object or array of operations.")

    ops: list[PatchOp] = []
    for idx, item in enumerate(raw_ops, start=1):
        if not isinstance(item, dict) or "op" not in item:
            raise ParseError(f"JSON operation #{idx} must be an object containing 'op'.")
        op_name = _OP_ALIASES.get(str(item["op"]).strip(), str(item["op"]).strip())
        headers: dict[str, str] = {}
        sections: dict[str, str] = {}
        for k, v in item.items():
            if k == "op":
                continue
            ku = k.strip().upper()
            if ku in _SECTION_NAMES:
                sections[ku] = str(v)
            elif v is not None:
                headers[ku] = str(v)
        ops.append(PatchOp(op=op_name, headers=headers, sections=sections, source_line=idx))
    return PatchDocument(meta=meta, ops=ops)


def parse_patch(text: str) -> PatchDocument:
    """Parse a text or JSON patch document into a PatchDocument."""
    stripped_doc = text.lstrip()
    if stripped_doc.startswith("{") or stripped_doc.startswith("["):
        return parse_patch_json(text)

    lines = text.splitlines()
    n = len(lines)
    idx = 0
    meta = PatchMeta()
    ops: list[PatchOp] = []

    while idx < n:
        stripped = lines[idx].strip()
        if not stripped or stripped.startswith("#"):
            idx += 1
            continue

        if stripped == "@meta":
            idx += 1
            while idx < n:
                cur = lines[idx].strip()
                if cur in ("@end", "<<<END>>>"):
                    idx += 1
                    break
                if _is_op_header(cur) is not None:
                    break
                if not cur or cur.startswith("#"):
                    idx += 1
                    continue
                if ":" not in lines[idx]:
                    raise ParseError(f"Invalid @meta header at line {idx + 1}: {lines[idx]!r}")
                k, v = lines[idx].split(":", 1)
                kl = k.strip().lower()
                val = v.strip()
                if kl in ("file", "target_file"):
                    meta.target_file = val
                elif kl in ("expect_sha256", "sha256"):
                    meta.expect_sha256 = val
                elif kl == "description":
                    meta.description = val
                elif kl == "strict":
                    meta.strict = _parse_bool_opt(val)
                else:
                    meta.extra[kl] = val
                idx += 1
            continue

        op_raw = _is_op_header(stripped)
        if op_raw is None:
            raise ParseError(
                f"Expected '@op <name>' or '=== OP: <name> ===' at line {idx + 1}, got: {stripped!r}"
            )

        op_line = idx + 1
        op_name = _OP_ALIASES.get(op_raw, op_raw)
        headers: dict[str, str] = {}
        sections: dict[str, str] = {}
        fence_tag: Optional[str] = None
        idx += 1

        # Parse operation key: value headers
        while idx < n:
            cur = lines[idx]
            s_cur = cur.strip()
            if _match_section_open(s_cur, fence_tag) is not None:
                break
            if _is_section_end(s_cur, fence_tag):
                idx += 1
                break
            if _is_op_header(s_cur) is not None or s_cur == "@meta":
                break
            if not s_cur or s_cur.startswith("#"):
                idx += 1
                continue
            if ":" not in cur:
                raise ParseError(f"Invalid header at line {idx + 1}: {cur!r}")
            k, v = cur.split(":", 1)
            ku = k.strip().upper()
            val = v.strip()
            if ku == "FENCE":
                if not re.fullmatch(r"[A-Za-z0-9_.-]+", val):
                    raise ParseError(f"Invalid fence tag at line {idx + 1}: {val!r}")
                fence_tag = val
            else:
                headers[ku] = val
            idx += 1

        # Parse fenced code sections until <<<END>>>
        while idx < n:
            s_cur = lines[idx].strip()
            if _is_section_end(s_cur, fence_tag):
                idx += 1
                break
            if _is_op_header(s_cur) is not None or s_cur == "@meta":
                break
            sec_name = _match_section_open(s_cur, fence_tag)
            if sec_name is not None:
                idx += 1
                buf: list[str] = []
                closed = False
                while idx < n:
                    inner = lines[idx].strip()
                    if _is_section_end(inner, fence_tag) or _match_section_open(inner, fence_tag) is not None:
                        closed = True
                        break
                    buf.append(lines[idx])
                    idx += 1
                if not closed:
                    marker = f"<<<END:{fence_tag}>>>" if fence_tag else "<<<END>>>"
                    raise ParseError(
                        f"Unterminated <<<{sec_name}>>> section for op '{op_name}' (line {op_line}); missing {marker}."
                    )
                sections[sec_name] = "\n".join(buf)
                continue
            if not s_cur or s_cur.startswith("#"):
                idx += 1
                continue
            raise ParseError(
                f"Unexpected content at line {idx + 1} inside op '{op_name}': {s_cur!r}"
            )

        ops.append(PatchOp(op=op_name, headers=headers, sections=sections, source_line=op_line))

    return PatchDocument(meta=meta, ops=ops)
