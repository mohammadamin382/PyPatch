# pypatch Technical Specification (0.0.1)

`pypatch` is an AST-addressed source patcher, validator, diff engine, and inspector for Python 3 source files. It is designed for deterministic edits by automated agents and human developers without relying on fragile line numbers.

---

## 1. Safety Model and Core Invariants

1. **AST-First Addressing**: Safe operations locate targets by Python AST symbol paths (`ClassName.method`, `Outer.Inner.fn`, `MyClass.prop[setter]`, `import:os`, `__main__`). Line numbers are computed dynamically at execution time from the live AST.
2. **Line-Based Operations Are Blocked by Default**: Operations using raw line numbers (`replace_lines`, `insert_at_line`, `delete_lines`) are hard-rejected unless `--unsafe` is explicitly passed. Automated agents frequently miscalculate line indices, which can corrupt or truncate files.
3. **Per-Operation Transactional Execution**: Every operation executes in memory and is validated immediately by `ast.parse()`. If any operation fails or introduces invalid Python syntax, the entire patch transaction is aborted and no bytes are written to disk.
4. **Post-Patch Integrity Guardians**: Before any file write, the patched output must pass syntax/bytecode compilation, indentation consistency, duplicate definition detection, structural symbol-loss detection, truncation protection, and symtable scope analysis.
5. **Atomic Write and Preservation**: Target encoding (including UTF-8 BOM and PEP 263 cookies), line endings (`LF` / `CRLF`), trailing newline, and file permissions are preserved. Writes use temporary file creation, `fsync`, and atomic `os.replace`, preceded by `.bak` and `.pypatch_backups/` timestamped snapshots.

---

## 2. Recommended Workflow for Automated Agents

1. **Inspect exact AST addresses and file SHA-256**:
   ```bash
   python pypatch.py inspect target.py --json
   ```
2. **Compose a patch document** using AST target paths from step 1 and optionally pin `expect_sha256` inside `@meta`.
3. **Dry-run and verify guardians**:
   ```bash
   python pypatch.py check target.py fix.patch --json
   ```
4. **Apply atomically**:
   ```bash
   python pypatch.py apply target.py fix.patch --json
   ```
5. **Query machine-readable operation schema at any time**:
   ```bash
   python pypatch.py schema --json
   ```

---

## 3. Patch Document Formats

`pypatch` accepts three input representations:
1. **Canonical text format** (`@meta` / `@op` blocks, documented below).
2. **JSON format** (auto-detected when document starts with `{` or `[`).
3. **Legacy header syntax** (`=== OP: <name> ===`, accepted for backward compatibility).

Patches may be supplied via a file path or standard input (`-`).

### 3.1 Canonical Text Format Grammar

```text
# Lines starting with '#' outside code sections are comments.

@meta
file: path/to/target.py
expect_sha256: a1b2c3d4
description: Short technical summary
strict: true
@end

@op <operation_name>
<header_key>: <header_value>
...
<<<SECTION_NAME>>>
<raw python lines>
<<<END>>>
```

#### Rules
- `@meta` is optional. Supported keys:
  - `file` (or `target_file`): informational target filename.
  - `expect_sha256` (or `sha256`): full hex SHA-256 or prefix of normalized LF source; mismatches abort before execution.
  - `description`: summary string.
  - `strict`: `true` or `false`; when `true`, enables strict scope guardian mode for this patch.
- Header keys are case-insensitive (`target:` and `TARGET:` are equivalent).
- Valid section names: `CODE`, `OLD`, `NEW`, `BEFORE`, `AFTER`.
- Multiple sections inside one operation (such as `<<<OLD>>>` followed by `<<<NEW>>>`, or `<<<BEFORE>>>` followed by `<<<AFTER>>>`) are terminated by a single `<<<END>>>`.
- Operations with no sections (such as `add_import`, `remove_import`, `delete_node`, `add_decorator`, `remove_decorator`, `update_signature`, `rename_symbol`, `move_node`, `delete_lines`) do not require `<<<END>>>`.

### 3.2 Custom Fence Delimiters

If embedded Python code contains literal marker text such as `<<<END>>>`, specify a `fence:` header containing alphanumeric characters, `_`, `.`, or `-`:

```text
@op replace_node
target: Parser.parse
fence: EOF_42
<<<CODE:EOF_42>>>
def parse(text: str) -> list[str]:
    sentinel = "<<<END>>>"
    return text.split(sentinel)
<<<END:EOF_42>>>
```

### 3.3 JSON Patch Format

A JSON patch is either an array of operation objects or an object with `meta` and `ops`:

```json
{
  "meta": {
    "file": "service.py",
    "expect_sha256": "a1b2c3d4",
    "strict": true
  },
  "ops": [
    {
      "op": "add_import",
      "import": "from typing import Any",
      "merge": "true"
    },
    {
      "op": "replace_in_node",
      "target": "Service.connect",
      "OLD": "url = f\"http://{self.host}\"",
      "NEW": "url = f\"https://{self.host}\""
    }
  ]
}
```

Keys matching `CODE`, `OLD`, `NEW`, `BEFORE`, `AFTER` (case-insensitive) populate sections; all other keys populate headers.

---

## 4. AST Target Path Grammar

| Pattern | Resolves To |
| --- | --- |
| `func_name` | Top-level `def` or `async def` |
| `ClassName` | Top-level `class` |
| `VAR_NAME` | Top-level assignment (`Assign` or `AnnAssign`) |
| `ClassName.method_name` | Method or class attribute inside `ClassName` |
| `Outer.Inner.method` | Arbitrarily nested class or method |
| `outer_fn.inner_fn` | Nested function inside another function |
| `ClassName.prop[getter]` | `@property` or `@prop.getter` method |
| `ClassName.prop[setter]` | `@prop.setter` method |
| `ClassName.prop[deleter]` | `@prop.deleter` method |
| `symbol[0]`, `symbol[1]` | 0-based index disambiguation for `@overload` or multiple definitions |
| `__module__` | Module root (for module-level `set_docstring`) |
| `__main__` | Top-level `if __name__ == "__main__":` block |
| `__type_checking__` | Top-level `if TYPE_CHECKING:` block |
| `import:os` | Top-level `import os` statement |
| `import:pathlib.Path` | Top-level `from pathlib import Path` statement |

If a target path matches multiple definitions without a qualifier, `pypatch` raises an ambiguity error listing exact disambiguated candidates.

---

## 5. Operation Reference

### 5.1 Safe AST Operations

#### `add_import`
Adds a module-level import statement idempotently.
- **Required headers**: `import` (valid Python import statement, e.g. `import json`, `from pathlib import Path as P`, `from .utils import helper`).
- **Optional headers**:
  - `after`: anchor module or import spec (e.g. `import os` or `os`).
  - `position`: `after_imports` (default) or `top`. `from __future__ import ...` is automatically placed after the module docstring and existing `__future__` imports.
  - `merge`: `true` | `false` (default `false`). When `true`, merges symbols from a `from mod import X` statement into an existing top-level `from mod import ...` for the same module and relative level.
- **Sections**: none.

```text
@op add_import
import: from typing import Any
merge: true
```

#### `remove_import`
Removes a module-level import or removes a single symbol from a multi-symbol import statement. Skips cleanly if absent.
- **Required headers**: `import`.
- **Sections**: none.

```text
@op remove_import
import: from typing import Optional
```

#### `replace_node`
Replaces an entire resolved AST node. Leading indentation is adjusted automatically to match the target node's column offset.
- **Required headers**: `target`.
- **Optional headers**:
  - `preserve_decorators`: `true` | `false` (default `false`). Keeps existing decorators above the target.
  - `preserve_docstring`: `true` | `false` (default `false`). Retains the original docstring if the replacement node omits one.
- **Required sections**: `CODE`.

```text
@op replace_node
target: Service.connect
preserve_decorators: true
preserve_docstring: true
<<<CODE>>>
def connect(self) -> str:
    return f"https://{self.host}:{self._port}"
<<<END>>>
```

#### `replace_in_node`
Replaces a snippet strictly within the line bounds of a resolved AST node. Uses native exact/indent-normalized matching; if `OLD` is not found, reports closest candidate lines and similarity scores inside the target node.
- **Required headers**: `target`.
- **Optional headers**:
  - `match`: `indent_aware` (default) or `exact`.
  - `occurrence`: `unique` (default, fails on multiple matches), `first`, `all`, or a 1-based integer index.
- **Required sections**: `OLD`, `NEW` (empty `NEW` deletes the matched snippet).
- **Idempotency**: If `OLD` is absent and non-empty `NEW` already exists in the target node, the operation is skipped.

```text
@op replace_in_node
target: Service.connect
match: indent_aware
occurrence: unique
<<<OLD>>>
url = f"http://{self.host}:{self._port}"
<<<NEW>>>
url = f"https://{self.host}:{self._port}"
<<<END>>>
```

#### `insert_before` / `insert_after`
Inserts code immediately before or after a resolved AST target at the same indentation level.
- **Aliases**: `insert_before_node`, `insert_method_before`, `insert_after_node`.
- **Required headers**: `target`.
- **Optional headers**:
  - `skip_if_exists` (alias `skip_if_defined`): AST target path; skips operation if already defined.
  - `blank_lines`: non-negative integer overriding automatic PEP-8 blank-line spacing (2 at module level for classes/functions, 1 inside classes, 0 elsewhere).
- **Required sections**: `CODE`.

```text
@op insert_after
target: Service
skip_if_exists: build_service
<<<CODE>>>
def build_service(host: str) -> Service:
    return Service(host)
<<<END>>>
```

#### `insert_into_class`
Inserts methods or class attributes into a `class` body. Automatically replaces a lone `pass` or `...` placeholder body unless `replace_pass: false`.
- **Required headers**: `target` (must resolve to a `ClassDef`).
- **Optional headers**:
  - `position`: `end` (default), `start`, `after_init`, `before:<member>`, `after:<member>`.
  - `skip_if_exists` (alias `skip_if_defined`): AST target path.
  - `replace_pass`: `true` (default) | `false`.
- **Required sections**: `CODE`.

```text
@op insert_into_class
target: Service
position: after_init
skip_if_exists: Service.close
<<<CODE>>>
def close(self) -> None:
    self._port = 0
<<<END>>>
```

#### `insert_into_function`
Inserts statements into a function or method body. `position: start` inserts after any existing docstring. Automatically replaces a lone `pass` or `...` body.
- **Required headers**: `target` (must resolve to `FunctionDef` or `AsyncFunctionDef`).
- **Optional headers**:
  - `position`: `start` (default), `end`, `before_return`.
  - `skip_if_contains`: literal substring; skips if already present in function source.
- **Required sections**: `CODE`.

```text
@op insert_into_function
target: helper
position: start
skip_if_contains: ValueError
<<<CODE>>>
if x < 0:
    raise ValueError("x must be non-negative")
<<<END>>>
```

#### `delete_node`
Deletes a resolved AST node (excluding `__module__`).
- **Aliases**: `delete`, `remove_node`.
- **Required headers**: `target`.
- **Optional headers**:
  - `keep_pass`: `true` (default) | `false`. Inserts `pass` if removing the only statement of a class or function.
  - `ignore_missing`: `true` | `false` (default `false`). Skips cleanly if target does not exist.
- **Sections**: none.

```text
@op delete_node
target: Service.legacy_method
ignore_missing: true
```

#### `add_decorator` / `remove_decorator`
Adds (idempotently) or removes a decorator on a class, function, or method.
- **Required headers**: `target`, `decorator` (leading `@` optional).
- **Sections**: none.

```text
@op add_decorator
target: Service.Config.summary
decorator: @property
```

#### `set_docstring`
Sets, updates, or removes a docstring on `__module__`, a class, a function, or a method.
- **Required headers**: `target`.
- **Optional sections**: `CODE` (omit or leave empty to remove an existing docstring).

```text
@op set_docstring
target: Service
<<<CODE>>>
Manages network service connections.
<<<END>>>
```

#### `update_signature`
Modifies function/method parameters or return annotation while leaving decorators, body, comments, and internal formatting untouched.
- **Required headers**: `target`.
- **Optional headers** (applied in order: `remove_arg`, `modify_arg`, `add_arg`; or `set_args` to replace the full parameter list):
  - `remove_arg`: parameter name.
  - `modify_arg` (alias `replace_arg`): full parameter spec replacing an existing parameter of the same name (e.g. `host: str = "localhost"`).
  - `add_arg`: parameter spec to add (e.g. `timeout: float = 10.0`, `*args`, `**kwargs`).
  - `set_args`: full replacement parameter list string.
  - `set_return`: new return annotation (use `-` to remove return annotation).
- **Sections**: none.

```text
@op update_signature
target: Service.__init__
modify_arg: host: str = "localhost"
add_arg: timeout: float = 5.0
set_return: None
```

#### `rename_symbol`
Performs lexical-scope-aware AST renaming of a symbol and its unshadowed references. Comments, string literals, shadowed inner parameters/locals, and identically named methods on unrelated classes are not modified.
- **Alias**: `rename`.
- **Required headers**: `target`, `new_name` (valid Python identifier).
- **Optional headers**: `scope` (`module` default, or `local`).
- **Sections**: none.

```text
@op rename_symbol
target: TIMEOUT
new_name: DEFAULT_TIMEOUT
scope: module
```

#### `wrap_node`
Wraps a function/method body (after its docstring) or any target statement node inside a compound statement block (`try:`, `with ...:`, `if ...:`), automatically re-indenting the wrapped lines by 4 spaces.
- **Alias**: `wrap`.
- **Required headers**: `target`.
- **Optional headers**:
  - `wrapper`: single-line opening header (alternative to `<<<BEFORE>>>`, e.g. `with self._lock:`).
  - `body_only`: `true` (default for functions/methods) | `false` (wraps the entire target node).
- **Optional sections**: `BEFORE` (opening lines), `AFTER` (closing lines such as `except ...:` or `finally:`).

```text
@op wrap_node
target: Service.connect
<<<BEFORE>>>
try:
<<<AFTER>>>
except OSError:
    return ""
<<<END>>>
```

#### `move_node`
Relocates a resolved AST node before or after another AST target node, preserving decorators and re-indenting to match the destination scope.
- **Alias**: `move`.
- **Required headers**: `target`, and exactly one of `before` or `after` (destination AST target path).
- **Optional headers**: `blank_lines`.
- **Sections**: none.

```text
@op move_node
target: PlainBox
after: helper
```

#### `append_module`
Appends top-level code to the end of the module with standard blank-line separation.
- **Optional headers**: `skip_if_exists` (alias `skip_if_defined`).
- **Required sections**: `CODE`.

```text
@op append_module
skip_if_exists: main
<<<CODE>>>
def main() -> None:
    pass
<<<END>>>
```

---

### 5.2 Unsafe Line-Based Operations (Requires `--unsafe`)

> **WARNING**: All operations in this section are **BLOCKED** unless `--unsafe` is explicitly passed. Line indices shift across edits and are error-prone for automated agents; inaccurate coordinates can corrupt or truncate files. Even with `--unsafe`, all post-patch integrity guardians remain active.

#### `replace_lines`
Replaces inclusive 1-based line range `start..end`.
- **Required headers**: `start`, `end`.
- **Optional headers**: `expect_line_start`, `expect_line_end` (substrings that must appear on lines `start` and `end`, otherwise execution aborts).
- **Required sections**: `CODE`.

#### `insert_at_line`
Inserts raw lines before 1-based `line` (or `line: end` to append).
- **Required headers**: `line`.
- **Optional headers**: `expect_line` (substring verification on target line).
- **Required sections**: `CODE`.

#### `delete_lines`
Deletes inclusive 1-based line range `start..end`.
- **Required headers**: `start`, `end`.
- **Optional headers**: `expect_line_start`.
- **Sections**: none.

---

## 6. Integrity Guardians

Every patch passes through six guardians after execution:

| Guardian | Trigger Condition | Default Severity | Flag Effect |
| --- | --- | --- | --- |
| `syntax_compile` | `ast.parse()` or `compile(..., "exec")` failure | `error` | Cannot be bypassed |
| `syntax_compile` | `SyntaxWarning` during `compile()` | `warning` | Informational |
| `indentation` | Mixed tabs and spaces on the same indent line | `error` | Cannot be bypassed |
| `indentation` | Mixed tab-indented and space-indented blocks | `warning` | Informational |
| `duplicate_def` | Newly introduced duplicate class/function/method in same scope (excludes `@overload`, `@property`/`setter`/`deleter`/`getter`, `*.register`) | `error` | `--force` downgrades to `warning` |
| `structural_integrity` | Top-level class or function disappeared without being targeted by `delete_node`, `rename_symbol`, `replace_node`, or `move_node` | `error` | `--force` downgrades to `warning` |
| `truncation_guard` | File (>= 20 lines) shrinks by >60% without an explicit delete operation | `error` | `--force` downgrades to `warning` |
| `scope_reference` | Newly introduced unresolved global name reference (respects `from __future__ import annotations` and star imports) | `warning` | `--strict` promotes to `error` |

---

## 7. CLI Reference

Entry point: `python pypatch.py <command> [args]` or `python -m pypatch <command> [args]`.
Shorthand: `python pypatch.py <target.py> <patch_file>` invokes `apply`.

| Command | Purpose |
| --- | --- |
| `apply <target.py> <patch\|->` | Apply patch atomically. Flags: `--dry-run`, `--diff`, `--gui`, `--unsafe`, `--strict`, `--force`, `--no-backup`, `--backup-dir`, `--json`, `--no-color`, `-q`. |
| `check <target.py> <patch\|->` | Dry-run validate patch and print diff + guardian report. Supports `--gui`, `--unsafe`, `--strict`, `--force`, `--json`. |
| `inspect <target.py>` | List AST symbol paths, kinds, signatures, and line spans. Flags: `--symbol <path>`, `--show-code`, `--no-imports`, `--gui`, `--json`, `--no-color`. |
| `edit <target.py> --op <name>` | Execute a single operation directly from CLI flags without a patch file. Supports `--target`, `--import`, `--after`, `--before`, `--position`, `--decorator`, `--new-name`, `--add-arg`, `--remove-arg`, `--modify-arg`, `--set-return`, `--wrapper`, `--merge`, `--code`, `--code-file`, `--old`, `--new`, `--header KEY=VAL`, `--dry-run`, `--diff`, `--gui`, `--unsafe`, `--strict`, `--force`, `--json`. |
| `diff <a.py> <b.py>` | Compute native Myers line diff in terminal or `--gui` side-by-side viewer. |
| `restore <target.py>` | Restore target file atomically from backups. Flags: `--list`, `--index <N>` (0 = newest), `--backup-dir <dir>`. |
| `explain <patch\|->` | Parse and summarize a patch document (operation count, headers, unsafe check). Supports `--json`. |
| `schema` | Print full operation schema. Supports `--json`. |
| `gui [target.py] [patch]` | Launch the standalone desktop graphical workbench. |
| `info` | Display version (`0.0.1`), native C++ core status, DLL path, and operation list. Supports `--json`. |
| `build-native` | Compile `native/core.cpp` into the standalone native shared library (`native/pypatch_core.dll` / `.so` / `.dylib`). |

### Exit Codes
- `0`: Command succeeded (or dry-run passed with zero guardian errors).
- `1`: Target missing, parse error, operation failure, unsafe block, or guardian rejection.
- `2`: Invalid CLI arguments.

---

## 8. Desktop GUI Workbench

Launch standalone via `python pypatch.py gui [target.py] [patch]` or from any CLI command via `--gui`.

### Workspaces
1. **Explore (`Ctrl+1`)**: Searchable AST symbol outline + syntax-highlighted source viewer with symbol focus, target path copy, and direct handoff to Compose.
2. **Compose (`Ctrl+2`)**: Switch between **Raw Patch** editor and **Visual Builder** (schema-driven form with AST target autocomplete), paired with live validation and per-operation trace cards.
3. **Diff (`Ctrl+3`)**: Side-by-Side and Unified diff views with syntax highlighting on changed lines, change hunk navigation (`Prev Change` / `Next Change`), and animated diff ratio bar.
4. **Audit (`Ctrl+4`)**: Native C++ engine telemetry (lex/diff latency), file metadata (`SHA-256`, encoding, BOM, EOL), 6-guardian status grid, and timestamped backup snapshot restoration.

### Keyboard Shortcuts
- `Ctrl+K`: Open Command Palette (jump to any symbol, view, or command).
- `Ctrl+Enter`: Validate / dry-run current patch.
- `Ctrl+O`: Open Python file.
- `Ctrl+1` .. `Ctrl+4`: Switch workspaces.
- `Esc`: Close open popovers and modals.
