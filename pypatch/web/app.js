(() => {
  "use strict";

  const params = new URLSearchParams(window.location.search);
  const TOKEN = params.get("token") || "";

  const state = {
    version: "0.0.1",
    engine: "loading",
    nativeAvailable: false,
    targetPath: null,
    fileMeta: null,
    sourceLines: [],
    tokensByLine: {},
    lexMs: 0,
    symbols: [],
    flatSymbols: [],
    selectedSymbol: null,
    schema: {},
    report: null,
    backups: [],
    diffMode: "sbs",
    composeMode: "raw",
    activeView: "explore",
    hunkRows: [],
    hunkCursor: -1,
  };

  const KIND_SHORT = {
    class: "C",
    function: "f",
    async_function: "af",
    method: "m",
    async_method: "am",
    property: "p",
    variable: "v",
    import: "i",
    main: "M",
  };

  const GUARD_CATALOG = [
    { id: "syntax_compile", title: "Syntax & Bytecode Compile", desc: "Validates ast.parse() and compile(..., 'exec') plus SyntaxWarning capture." },
    { id: "indentation", title: "Indentation Consistency", desc: "Detects mixed tabs and spaces via native analyzer and Python tokenizer." },
    { id: "duplicate_def", title: "Duplicate Definitions", desc: "Prevents newly introduced duplicate defs in module or class scopes." },
    { id: "structural_integrity", title: "Structural Integrity", desc: "Blocks unexpected deletion of unrelated top-level classes or functions." },
    { id: "truncation_guard", title: "Truncation Guard", desc: "Blocks >60% file shrinkage without an explicit delete operation." },
    { id: "scope_reference", title: "Scope & Name Binding", desc: "Symtable analysis flagging newly introduced unresolved global references." },
  ];

  const $ = (id) => document.getElementById(id);

  function escapeHtml(str) {
    return str
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function toast(message, kind = "info") {
    const host = $("toast-host");
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    host.appendChild(el);
    setTimeout(() => {
      el.style.transition = "opacity 0.25s ease, transform 0.25s ease";
      el.style.opacity = "0";
      el.style.transform = "translateX(14px)";
      setTimeout(() => el.remove(), 260);
    }, 3200);
  }

  async function api(path, payload = null) {
    const headers = { "X-PyPatch-Token": TOKEN };
    const opts = { method: payload !== null ? "POST" : "GET", headers };
    if (payload !== null) {
      headers["Content-Type"] = "application/json";
      opts.body = JSON.stringify(payload);
    }
    const resp = await fetch(path, opts);
    const data = await resp.json();
    if (!resp.ok && data.error) {
      throw new Error(data.error);
    }
    return data;
  }

  function getOptions() {
    return {
      strict: $("opt-strict").checked,
      backup: $("opt-backup").checked,
      force: $("opt-force").checked,
      unsafe: $("opt-unsafe").checked,
    };
  }

  function setStatus(rightText, mode = "ok") {
    const bar = $("statusbar");
    bar.className = "statusbar" + (mode !== "ok" ? ` ${mode}` : "");
    $("status-left").textContent =
      `pypatch ${state.version}  |  ${state.engine}  |  lex ${state.lexMs.toFixed(2)}ms` +
      (state.fileMeta ? `  |  ${state.fileMeta.encoding} ${state.fileMeta.eol}` : "");
    $("status-right").textContent = rightText;
  }

  function switchView(viewName) {
    state.activeView = viewName;
    document.querySelectorAll(".rail-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === `view-${viewName}`);
    });
  }

  function groupTokens(tokens) {
    const byLine = {};
    for (let i = 0; i < tokens.length; i++) {
      const t = tokens[i];
      const ln = t[1];
      if (!byLine[ln]) byLine[ln] = [];
      byLine[ln].push(t);
    }
    return byLine;
  }

  function renderHighlightedLine(text, toks) {
    if (!toks || toks.length === 0) return escapeHtml(text);
    const chars = Array.from(text);
    let out = "";
    let pos = 0;
    for (let i = 0; i < toks.length; i++) {
      const [kind, _ln, cs, ce] = toks[i];
      if (cs > pos) {
        out += escapeHtml(chars.slice(pos, cs).join(""));
      }
      const seg = chars.slice(cs, ce).join("");
      out += `<span class="t-${kind}">${escapeHtml(seg)}</span>`;
      pos = ce;
    }
    if (pos < chars.length) {
      out += escapeHtml(chars.slice(pos).join(""));
    }
    return out;
  }

  function flattenSymbols(list, depth = 0, out = []) {
    for (const sym of list) {
      out.push({ ...sym, depth });
      if (sym.children && sym.children.length) {
        flattenSymbols(sym.children, depth + 1, out);
      }
    }
    return out;
  }

  function hydrateState(data) {
    state.version = data.version || "0.0.1";
    state.engine = data.engine || "fallback:python";
    state.nativeAvailable = !!data.native_available;
    state.targetPath = data.target_path || null;
    state.fileMeta = data.file_meta || null;
    state.sourceLines = (data.source || "").split("\n");
    if (state.sourceLines.length && state.sourceLines[state.sourceLines.length - 1] === "") {
      state.sourceLines.pop();
    }
    state.tokensByLine = groupTokens(data.tokens || []);
    state.lexMs = data.lex_ms || 0;
    state.symbols = data.symbols || [];
    state.flatSymbols = flattenSymbols(state.symbols);
    state.backups = data.backups || [];
    if (data.schema) {
      state.schema = data.schema;
      populateBuilderOps();
    }
    if (typeof data.patch_text === "string" && data.patch_text.length > 0 && !$("patch-editor").value) {
      $("patch-editor").value = data.patch_text;
    }
    if (data.options) {
      $("opt-strict").checked = !!data.options.strict;
      $("opt-unsafe").checked = !!data.options.unsafe;
      $("opt-force").checked = !!data.options.force;
      updateUnsafeBanner();
    }

    $("hdr-ver").textContent = state.version;
    $("hdr-file").textContent = state.targetPath ? state.targetPath.split(/[\\/]/).pop() : "No file loaded";
    $("hdr-file").title = state.targetPath || "";
    const engEl = $("hdr-engine");
    engEl.className = `engine-badge ${state.nativeAvailable ? "native" : "fallback"}`;
    $("hdr-engine-text").textContent = state.nativeAvailable ? "C++ Native" : "Python Fallback";

    renderSymbolTree();
    renderCodeViewer();
    renderAuditView();

    if (data.report) {
      applyReportToUI(data.report);
    } else {
      setStatus(state.targetPath ? `Loaded ${state.sourceLines.length} lines` : "Ready", "ok");
    }

    if (data.initial_view) {
      switchView(data.initial_view);
    }
  }

  function renderSymbolTree() {
    const host = $("symbol-tree");
    const q = $("symbol-search").value.trim().toLowerCase();
    if (!state.flatSymbols.length) {
      host.innerHTML = `<div class="empty-state" style="padding:18px;font-size:12px;">No AST symbols available.</div>`;
      return;
    }
    const frag = document.createDocumentFragment();
    for (const sym of state.flatSymbols) {
      if (q && !sym.path.toLowerCase().includes(q) && !(sym.signature || "").toLowerCase().includes(q)) {
        continue;
      }
      const row = document.createElement("div");
      row.className = "sym-row" + (state.selectedSymbol && state.selectedSymbol.path === sym.path ? " selected" : "");
      row.style.paddingLeft = `${8 + sym.depth * 14}px`;
      row.innerHTML = `
        <span class="sym-kind ${sym.kind}">${KIND_SHORT[sym.kind] || "?"}</span>
        <span class="sym-name" title="${escapeHtml(sym.signature || sym.path)}">${escapeHtml(sym.name)}</span>
        <span class="sym-span">${sym.start_line}-${sym.end_line}</span>
      `;
      row.addEventListener("click", () => selectSymbol(sym));
      row.addEventListener("dblclick", () => {
        selectSymbol(sym);
        jumpToPatchSymbol(sym);
      });
      frag.appendChild(row);
    }
    host.innerHTML = "";
    host.appendChild(frag);
  }

  function renderCodeViewer() {
    const host = $("code-viewer");
    if (!state.targetPath && !state.sourceLines.length) {
      return;
    }
    const html = [];
    for (let i = 0; i < state.sourceLines.length; i++) {
      const ln = i + 1;
      const content = renderHighlightedLine(state.sourceLines[i], state.tokensByLine[ln]);
      html.push(
        `<div class="code-line" id="cl-${ln}"><span class="ln-gutter">${ln}</span><span class="ln-code">${content || " "}</span></div>`
      );
    }
    host.innerHTML = html.join("");
  }

  function selectSymbol(sym) {
    state.selectedSymbol = sym;
    renderSymbolTree();
    $("code-breadcrumb").textContent = `${sym.kind.toUpperCase()}  ${sym.path}  (L${sym.start_line}-${sym.end_line})`;
    $("btn-copy-target").disabled = false;
    $("btn-patch-symbol").disabled = false;

    document.querySelectorAll(".code-line.highlight-focus").forEach((el) => el.classList.remove("highlight-focus"));
    for (let ln = sym.start_line; ln <= Math.min(sym.end_line, sym.start_line + 120); ln++) {
      const el = $(`cl-${ln}`);
      if (el) el.classList.add("highlight-focus");
    }
    const targetEl = $(`cl-${sym.start_line}`);
    if (targetEl) {
      targetEl.scrollIntoView({ behavior: "smooth", block: "center" });
    }
  }

  function jumpToPatchSymbol(sym) {
    switchView("compose");
    setComposeMode("builder");
    const targetInput = document.querySelector('#builder-fields [data-field="target"]');
    if (targetInput) {
      targetInput.value = sym.path;
    }
    toast(`Target pre-filled: ${sym.path}`, "info");
  }

  /* --- Visual Builder --- */
  function populateBuilderOps() {
    const sel = $("builder-op");
    if (sel.options.length > 0) return;
    const keys = Object.keys(state.schema).sort((a, b) => {
      const ua = state.schema[a].unsafe ? 1 : 0;
      const ub = state.schema[b].unsafe ? 1 : 0;
      if (ua !== ub) return ua - ub;
      return a.localeCompare(b);
    });
    for (const opName of keys) {
      const info = state.schema[opName];
      const opt = document.createElement("option");
      opt.value = opName;
      opt.textContent = info.unsafe ? `${opName}  [UNSAFE]` : opName;
      sel.appendChild(opt);
    }
    sel.value = "replace_in_node";
    renderBuilderFields();
  }

  function renderBuilderFields() {
    const opName = $("builder-op").value;
    const spec = state.schema[opName];
    if (!spec) return;

    const desc = $("builder-op-desc");
    desc.textContent = spec.summary;
    desc.className = "op-desc-box" + (spec.unsafe ? " unsafe" : "");

    const host = $("builder-fields");
    host.innerHTML = "";

    const allHeaders = [
      ...spec.required_headers.map((h) => ({ name: h, req: true })),
      ...spec.optional_headers.map((h) => ({ name: h, req: false })),
    ];

    for (const h of allHeaders) {
      const grp = document.createElement("div");
      grp.className = "field-group";
      const lbl = document.createElement("label");
      lbl.className = "field-label";
      lbl.innerHTML = `<span>${h.name}</span><span style="font-weight:400;opacity:.7;">${h.req ? "required" : "optional"}</span>`;
      grp.appendChild(lbl);

      const inp = document.createElement("input");
      inp.className = "input";
      inp.dataset.field = h.name;
      inp.dataset.kind = "header";
      if (h.name === "target" || h.name === "before" || h.name === "after") {
        inp.setAttribute("list", "ast-targets-datalist");
        if (h.name === "target" && state.selectedSymbol) {
          inp.value = state.selectedSymbol.path;
        }
      }
      inp.placeholder = h.req ? `Enter ${h.name}...` : `Optional ${h.name}`;
      grp.appendChild(inp);
      host.appendChild(grp);
    }

    // Datalist for AST target autocomplete
    let dl = $("ast-targets-datalist");
    if (!dl) {
      dl = document.createElement("datalist");
      dl.id = "ast-targets-datalist";
      document.body.appendChild(dl);
    }
    dl.innerHTML = state.flatSymbols
      .map((s) => `<option value="${escapeHtml(s.path)}"></option>`)
      .join("");

    const allSections = [
      ...spec.required_sections.map((s) => ({ name: s, req: true })),
      ...spec.optional_sections.map((s) => ({ name: s, req: false })),
    ];
    for (const s of allSections) {
      const grp = document.createElement("div");
      grp.className = "field-group";
      const lbl = document.createElement("label");
      lbl.className = "field-label";
      lbl.innerHTML = `<span>&lt;&lt;&lt;${s.name}&gt;&gt;&gt;</span><span style="font-weight:400;opacity:.7;">${s.req ? "required" : "optional"}</span>`;
      grp.appendChild(lbl);

      const ta = document.createElement("textarea");
      ta.className = "textarea";
      ta.rows = s.name === "CODE" ? 6 : 4;
      ta.dataset.field = s.name;
      ta.dataset.kind = "section";
      ta.placeholder = `Python code for ${s.name}...`;
      grp.appendChild(ta);
      host.appendChild(grp);
    }
  }

  function buildOpTextFromForm() {
    const opName = $("builder-op").value;
    const lines = [`@op ${opName}`];
    const sections = [];

    document.querySelectorAll("#builder-fields [data-field]").forEach((el) => {
      const name = el.dataset.field;
      const val = el.value;
      if (el.dataset.kind === "header") {
        if (val.trim()) lines.push(`${name}: ${val.trim()}`);
      } else {
        if (val.length > 0) sections.push([name, val]);
      }
    });

    if (sections.length) {
      const needsCustomFence = sections.some(([, v]) => v.includes("<<<END>>>"));
      const tag = needsCustomFence ? "PATCH_EOF" : null;
      if (tag) lines.push(`fence: ${tag}`);
      for (const [secName, body] of sections) {
        lines.push(tag ? `<<<${secName}:${tag}>>>` : `<<<${secName}>>>`);
        lines.push(body);
      }
      lines.push(tag ? `<<<END:${tag}>>>` : "<<<END>>>");
    }
    return lines.join("\n") + "\n";
  }

  function setComposeMode(mode) {
    state.composeMode = mode;
    document.querySelectorAll("#compose-mode-seg .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.mode === mode);
    });
    $("compose-raw-pane").style.display = mode === "raw" ? "flex" : "none";
    $("compose-builder-pane").style.display = mode === "builder" ? "flex" : "none";
    if (mode === "builder") renderBuilderFields();
  }

  /* --- Validation, Diff & Audit Rendering --- */
  function applyReportToUI(rep) {
    state.report = rep;
    const hasErr = !!rep.error || (rep.guards || []).some((g) => g.severity === "error");
    const hasWarn = (rep.guards || []).some((g) => g.severity === "warning") ||
      (rep.operations || []).some((o) => o.warnings && o.warnings.length);

    // Update rail badges
    const bDiff = $("badge-diff");
    const totalDelta = (rep.lines_added || 0) + (rep.lines_removed || 0);
    if (totalDelta > 0) {
      bDiff.textContent = totalDelta > 99 ? "99+" : String(totalDelta);
      bDiff.className = "rail-badge show ok";
    } else {
      bDiff.className = "rail-badge";
    }

    const bAudit = $("badge-audit");
    const errCount = (rep.guards || []).filter((g) => g.severity === "error").length + (rep.error ? 1 : 0);
    const warnCount = (rep.guards || []).filter((g) => g.severity === "warning").length;
    if (errCount > 0) {
      bAudit.textContent = String(errCount);
      bAudit.className = "rail-badge show err";
    } else if (warnCount > 0) {
      bAudit.textContent = String(warnCount);
      bAudit.className = "rail-badge show warn";
    } else {
      bAudit.className = "rail-badge";
    }

    $("btn-jump-diff").disabled = !rep.changed;

    // Render Compose Trace cards
    const trace = $("compose-trace");
    const cards = [];
    if (rep.error) {
      cards.push(`
        <div class="card" style="border-color:rgba(248,81,73,0.45);">
          <div class="card-row">
            <strong style="color:var(--err);">Patch Rejected</strong>
            <span class="pill err">ERROR</span>
          </div>
          <div style="margin-top:6px;font-family:var(--font-mono);font-size:12px;white-space:pre-wrap;color:#ffb4ae;">${escapeHtml(rep.error)}</div>
        </div>
      `);
    } else {
      const label = rep.changed
        ? `Dry-Run Passed (+${rep.lines_added} -${rep.lines_removed})`
        : "Valid (No Changes)";
      cards.push(`
        <div class="card" style="border-color:rgba(63,185,80,0.4);">
          <div class="card-row">
            <strong style="color:var(--ok);">${label}</strong>
            <span class="pill ok">${rep.elapsed_ms.toFixed(2)} ms</span>
          </div>
          <div style="margin-top:4px;font-size:12px;color:var(--fg-muted);">
            Diff: ${rep.diff_ms.toFixed(2)} ms  |  Engine: ${state.engine}
          </div>
        </div>
      `);
    }

    for (const op of rep.operations || []) {
      const pCls = op.status === "applied" ? "ok" : op.status === "skipped" ? "muted" : "err";
      const warns = (op.warnings || [])
        .map((w) => `<div style="margin-top:5px;color:var(--warn);font-size:11.5px;">WARNING: ${escapeHtml(w)}</div>`)
        .join("");
      cards.push(`
        <div class="card">
          <div class="card-row">
            <span style="font-family:var(--font-mono);font-size:12px;color:var(--fg-bright);">#${op.index} ${escapeHtml(op.op)}</span>
            <span class="pill ${pCls}">${escapeHtml(op.status)}</span>
          </div>
          <div style="margin-top:5px;font-size:12px;color:var(--fg-muted);white-space:pre-wrap;">${escapeHtml(op.message)}</div>
          ${warns}
        </div>
      `);
    }
    trace.innerHTML = cards.join("");

    // Render Diff View
    renderDiffView(rep);
    renderAuditView();

    if (hasErr) {
      setStatus("Validation rejected - inspect diagnostics", "err");
    } else if (hasWarn) {
      setStatus(`Valid with warnings (+${rep.lines_added} -${rep.lines_removed})`, "warn");
    } else if (rep.changed) {
      setStatus(`Valid (+${rep.lines_added} -${rep.lines_removed}, ${rep.diff_ms.toFixed(2)}ms diff)`, "ok");
    } else {
      setStatus("No changes produced", "ok");
    }
  }

  function renderDiffView(rep) {
    const add = rep.lines_added || 0;
    const del = rep.lines_removed || 0;
    $("diff-stat-add").textContent = `+${add}`;
    $("diff-stat-del").textContent = `-${del}`;
    const tot = add + del;
    $("ratio-add").style.width = tot ? `${(add / tot) * 100}%` : "0%";
    $("ratio-del").style.width = tot ? `${(del / tot) * 100}%` : "0%";

    const container = $("diff-container");
    if (state.diffMode === "unified") {
      const lines = rep.unified_diff || [];
      if (!lines.length) {
        container.innerHTML = `<div class="empty-state"><p>No differences between original and patched source.</p></div>`;
        return;
      }
      container.innerHTML = lines
        .map((ln) => {
          let cls = "uni-ctx";
          if (ln.startsWith("+++") || ln.startsWith("---")) cls = "uni-hdr";
          else if (ln.startsWith("@@")) cls = "uni-hunk";
          else if (ln.startsWith("+")) cls = "uni-add";
          else if (ln.startsWith("-")) cls = "uni-del";
          return `<div class="uni-line ${cls}">${escapeHtml(ln)}</div>`;
        })
        .join("");
      return;
    }

    // Side-by-Side with C++ syntax highlighting
    const rows = rep.side_by_side || [];
    if (!rows.length) {
      container.innerHTML = `<div class="empty-state"><p>No diff data available.</p></div>`;
      return;
    }
    const oldTok = groupTokens(rep.old_tokens || []);
    const newTok = groupTokens(rep.new_tokens || []);
    state.hunkRows = [];
    state.hunkCursor = -1;

    let inChange = false;
    const html = ['<table class="diff-table"><tbody>'];
    for (let i = 0; i < rows.length; i++) {
      const [kind, lNum, lText, rNum, rText] = rows[i];
      const isChange = kind !== "eq";
      if (isChange && !inChange) {
        state.hunkRows.push(i);
      }
      inChange = isChange;

      const lCode = lNum ? renderHighlightedLine(lText, oldTok[lNum]) : "";
      const rCode = rNum ? renderHighlightedLine(rText, newTok[rNum]) : "";

      let rowCls = "";
      if (kind === "del") rowCls = "diff-row-del";
      else if (kind === "add") rowCls = "diff-row-add";
      else if (kind === "rep") rowCls = "diff-row-del diff-row-add";

      const lEmpty = !lNum ? " diff-empty" : "";
      const rEmpty = !rNum ? " diff-empty" : "";

      html.push(
        `<tr id="dr-${i}" class="${rowCls}">` +
          `<td class="diff-td-num diff-td-num-l${lEmpty}">${lNum || ""}</td>` +
          `<td class="diff-td-code diff-td-code-l${lEmpty}">${lCode || " "}</td>` +
          `<td class="diff-td-mid"></td>` +
          `<td class="diff-td-num diff-td-num-r${rEmpty}">${rNum || ""}</td>` +
          `<td class="diff-td-code diff-td-code-r${rEmpty}">${rCode || " "}</td>` +
        `</tr>`
      );
    }
    html.push("</tbody></table>");
    container.innerHTML = html.join("");
  }

  function jumpHunk(delta) {
    if (!state.hunkRows.length) return;
    if (state.hunkCursor < 0) state.hunkCursor = 0;
    else state.hunkCursor = (state.hunkCursor + delta + state.hunkRows.length) % state.hunkRows.length;
    const rowIdx = state.hunkRows[state.hunkCursor];
    const el = $(`dr-${rowIdx}`);
    if (el) el.scrollIntoView({ behavior: "smooth", block: "center" });
  }

  function renderAuditView() {
    const mHost = $("audit-metrics");
    const meta = state.fileMeta;
    const rep = state.report;
    const metrics = [
      ["Engine", state.engine],
      ["Lex Latency", `${state.lexMs.toFixed(2)} ms`],
      ["Diff Latency", rep ? `${rep.diff_ms.toFixed(2)} ms` : "-"],
      ["Lines", String(state.sourceLines.length)],
      ["Symbols", String(state.flatSymbols.length)],
      ["Encoding / EOL", meta ? `${meta.encoding}${meta.has_bom ? " BOM" : ""} / ${meta.eol}` : "-"],
      ["SHA-256", meta ? `${meta.sha256.slice(0, 14)}...` : "-"],
    ];
    mHost.innerHTML = metrics
      .map(
        ([k, v]) =>
          `<div class="metric-box"><div class="metric-label">${escapeHtml(k)}</div><div class="metric-val">${escapeHtml(v)}</div></div>`
      )
      .join("");

    // Guardians
    const gHost = $("audit-guardians");
    const issues = (rep && rep.guards) || [];
    gHost.innerHTML = GUARD_CATALOG.map((g) => {
      const matched = issues.filter((i) => i.guard === g.id);
      let pillCls = "ok";
      let pillTxt = rep ? "PASS" : "IDLE";
      if (!rep) pillCls = "muted";
      else if (matched.some((i) => i.severity === "error")) {
        pillCls = "err";
        pillTxt = "BLOCKED";
      } else if (matched.length) {
        pillCls = "warn";
        pillTxt = "WARNING";
      }
      const detailHtml = matched
        .map((m) => `<div style="margin-top:6px;font-size:11.5px;color:${m.severity === "error" ? "var(--err)" : "var(--warn)"};">${escapeHtml(m.message)}</div>`)
        .join("");
      return `
        <div class="card">
          <div class="card-row">
            <strong style="color:var(--fg-bright);">${escapeHtml(g.title)}</strong>
            <span class="pill ${pillCls}">${pillTxt}</span>
          </div>
          <div style="margin-top:4px;font-size:11.5px;color:var(--fg-muted);">${escapeHtml(g.desc)}</div>
          ${detailHtml}
        </div>
      `;
    }).join("");

    // Backups
    const bHost = $("audit-backups");
    if (!state.backups.length) {
      bHost.innerHTML = `<div class="card" style="color:var(--fg-muted);font-size:12px;">No backup snapshots recorded for the current file.</div>`;
    } else {
      bHost.innerHTML = state.backups
        .map(
          (b, idx) => `
          <div class="card">
            <div class="card-row">
              <div>
                <div style="font-family:var(--font-mono);font-size:12px;color:var(--fg-bright);">${escapeHtml(b.name)}</div>
                <div style="font-size:11px;color:var(--fg-muted);">${escapeHtml(b.modified)}  |  ${b.size} bytes</div>
              </div>
              <button class="btn btn-sm" data-restore-idx="${idx}">Restore</button>
            </div>
          </div>
        `
        )
        .join("");
      bHost.querySelectorAll("[data-restore-idx]").forEach((btn) => {
        btn.addEventListener("click", () => runRestore(Number(btn.dataset.restoreIdx)));
      });
    }
  }

  function updateUnsafeBanner() {
    $("unsafe-banner").classList.toggle("visible", $("opt-unsafe").checked);
  }

  /* --- Actions --- */
  async function runValidate(jumpToDiff = false) {
    if (!state.targetPath) {
      toast("Open a Python file first.", "warn");
      return;
    }
    const patchText = $("patch-editor").value;
    if (!patchText.trim()) {
      toast("Patch editor is empty.", "warn");
      switchView("compose");
      return;
    }
    try {
      const data = await api("/api/validate", {
        patch_text: patchText,
        options: getOptions(),
      });
      applyReportToUI(data.report);
      if (jumpToDiff && !data.report.error && data.report.changed) {
        switchView("diff");
      }
      if (data.report.error) {
        toast("Patch rejected by validator.", "err");
      } else {
        toast(`Dry-run passed (+${data.report.lines_added} -${data.report.lines_removed})`, "ok");
      }
    } catch (err) {
      toast(err.message, "err");
      setStatus(err.message, "err");
    }
  }

  async function runApply() {
    if (!state.targetPath) {
      toast("Open a Python file first.", "warn");
      return;
    }
    const patchText = $("patch-editor").value;
    if (!patchText.trim()) {
      toast("Patch editor is empty.", "warn");
      return;
    }
    try {
      const data = await api("/api/apply", {
        patch_text: patchText,
        options: getOptions(),
      });
      if (data.state) hydrateState(data.state);
      if (data.report) applyReportToUI(data.report);
      if (data.report && data.report.applied) {
        setStatus(`Applied atomically to ${state.targetPath.split(/[\\/]/).pop()}`, "applied");
        toast("Patch applied atomically with backup.", "ok");
      } else if (data.report && data.report.error) {
        toast(data.report.error, "err");
      } else {
        toast("No changes to write.", "info");
      }
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function runRestore(index = 0) {
    if (!state.targetPath) {
      toast("Open a Python file first.", "warn");
      return;
    }
    try {
      const data = await api("/api/restore", { index });
      hydrateState(data.state);
      toast(`Restored from ${data.restored_from}`, "ok");
      setStatus(`Restored from ${data.restored_from}`, "ok");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function openTargetPath(pathStr) {
    try {
      const data = await api("/api/open", { path: pathStr });
      hydrateState(data);
      $("open-modal").classList.remove("open");
      toast(`Opened ${pathStr.split(/[\\/]/).pop()}`, "ok");
    } catch (err) {
      toast(err.message, "err");
    }
  }

  async function pickFileNative(kind) {
    try {
      const data = await api("/api/pick-file", { kind });
      if (!data.path) return;
      if (kind === "py") {
        await openTargetPath(data.path);
      } else if (kind === "patch_open") {
        $("patch-editor").value = data.content || "";
        toast(`Loaded patch: ${data.path.split(/[\\/]/).pop()}`, "ok");
      } else if (kind === "patch_save") {
        await api("/api/save-patch", { path: data.path, content: $("patch-editor").value });
        toast(`Saved patch: ${data.path.split(/[\\/]/).pop()}`, "ok");
      }
    } catch (err) {
      if (kind === "py") {
        $("open-modal").classList.add("open");
        $("open-path-input").focus();
      } else {
        toast(err.message, "err");
      }
    }
  }

  /* --- Command Palette --- */
  function openPalette() {
    $("palette-modal").classList.add("open");
    const inp = $("palette-input");
    inp.value = "";
    renderPaletteItems("");
    inp.focus();
  }

  function renderPaletteItems(query) {
    const q = query.trim().toLowerCase();
    const items = [
      { label: "View: Explore AST & Source", kbd: "Ctrl+1", run: () => switchView("explore") },
      { label: "View: Compose Patch", kbd: "Ctrl+2", run: () => switchView("compose") },
      { label: "View: Diff Review", kbd: "Ctrl+3", run: () => switchView("diff") },
      { label: "View: Guardians & Audit", kbd: "Ctrl+4", run: () => switchView("audit") },
      { label: "Action: Validate / Dry-Run Patch", kbd: "Ctrl+Enter", run: () => runValidate(true) },
      { label: "Action: Apply Patch", kbd: "", run: () => runApply() },
      { label: "Action: Open Python File...", kbd: "Ctrl+O", run: () => pickFileNative("py") },
      { label: "Action: Restore Latest Backup", kbd: "", run: () => runRestore(0) },
      ...state.flatSymbols.map((s) => ({
        label: `Symbol: ${s.path} (L${s.start_line}-${s.end_line})`,
        kbd: s.kind,
        run: () => {
          switchView("explore");
          selectSymbol(s);
        },
      })),
    ].filter((x) => !q || x.label.toLowerCase().includes(q));

    const list = $("palette-list");
    list.innerHTML = "";
    items.slice(0, 40).forEach((it, idx) => {
      const div = document.createElement("div");
      div.className = "palette-item" + (idx === 0 ? " selected" : "");
      div.innerHTML = `<span>${escapeHtml(it.label)}</span><span class="kbd">${escapeHtml(it.kbd)}</span>`;
      div.addEventListener("click", () => {
        $("palette-modal").classList.remove("open");
        it.run();
      });
      list.appendChild(div);
    });
  }

  /* --- Event Wiring --- */
  function bindEvents() {
    document.querySelectorAll(".rail-btn").forEach((b) => {
      b.addEventListener("click", () => switchView(b.dataset.view));
    });

    $("btn-open-file").addEventListener("click", () => pickFileNative("py"));
    $("btn-empty-open").addEventListener("click", () => pickFileNative("py"));
    $("btn-reload-file").addEventListener("click", () => state.targetPath && openTargetPath(state.targetPath));
    $("btn-validate").addEventListener("click", () => runValidate(false));
    $("btn-apply").addEventListener("click", () => runApply());
    $("btn-restore").addEventListener("click", () => runRestore(0));
    $("btn-jump-diff").addEventListener("click", () => switchView("diff"));
    $("btn-palette").addEventListener("click", openPalette);

    $("btn-copy-target").addEventListener("click", () => {
      if (!state.selectedSymbol) return;
      navigator.clipboard.writeText(state.selectedSymbol.path).then(() => {
        toast(`Copied: ${state.selectedSymbol.path}`, "ok");
      });
    });

    $("btn-patch-symbol").addEventListener("click", () => {
      if (state.selectedSymbol) jumpToPatchSymbol(state.selectedSymbol);
    });

    $("symbol-search").addEventListener("input", renderSymbolTree);

    // Settings popover
    $("btn-settings").addEventListener("click", (e) => {
      e.stopPropagation();
      $("settings-menu").classList.toggle("open");
    });
    document.addEventListener("click", (e) => {
      const menu = $("settings-menu");
      if (menu.classList.contains("open") && !menu.contains(e.target) && e.target !== $("btn-settings")) {
        menu.classList.remove("open");
      }
    });
    $("opt-unsafe").addEventListener("change", updateUnsafeBanner);
    $("btn-disable-unsafe").addEventListener("click", () => {
      $("opt-unsafe").checked = false;
      updateUnsafeBanner();
    });

    // Compose mode switch
    document.querySelectorAll("#compose-mode-seg .seg-btn").forEach((b) => {
      b.addEventListener("click", () => setComposeMode(b.dataset.mode));
    });
    $("builder-op").addEventListener("change", renderBuilderFields);
    $("btn-builder-append").addEventListener("click", () => {
      const block = buildOpTextFromForm();
      const ed = $("patch-editor");
      ed.value = ed.value.trim() ? ed.value.trimEnd() + "\n\n" + block : block;
      setComposeMode("raw");
      toast("Operation appended to patch.", "ok");
    });
    $("btn-builder-replace").addEventListener("click", () => {
      $("patch-editor").value = buildOpTextFromForm();
      setComposeMode("raw");
      toast("Patch replaced with generated operation.", "ok");
    });
    $("btn-open-patch").addEventListener("click", () => pickFileNative("patch_open"));
    $("btn-save-patch").addEventListener("click", () => pickFileNative("patch_save"));
    $("btn-clear-patch").addEventListener("click", () => {
      $("patch-editor").value = "";
      toast("Patch editor cleared.", "info");
    });

    // Diff controls
    document.querySelectorAll("#diff-mode-seg .seg-btn").forEach((b) => {
      b.addEventListener("click", () => {
        state.diffMode = b.dataset.dmode;
        document.querySelectorAll("#diff-mode-seg .seg-btn").forEach((x) => {
          x.classList.toggle("active", x.dataset.dmode === state.diffMode);
        });
        if (state.report) renderDiffView(state.report);
      });
    });
    $("btn-prev-hunk").addEventListener("click", () => jumpHunk(-1));
    $("btn-next-hunk").addEventListener("click", () => jumpHunk(1));

    // Modals
    $("palette-modal").addEventListener("click", (e) => {
      if (e.target === $("palette-modal")) $("palette-modal").classList.remove("open");
    });
    $("palette-input").addEventListener("input", (e) => renderPaletteItems(e.target.value));
    $("palette-input").addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        const first = $("palette-list").querySelector(".palette-item");
        if (first) first.click();
      }
    });

    $("btn-close-open-modal").addEventListener("click", () => $("open-modal").classList.remove("open"));
    $("btn-open-path-confirm").addEventListener("click", () => {
      const val = $("open-path-input").value.trim();
      if (val) openTargetPath(val);
    });
    $("btn-native-browse").addEventListener("click", () => pickFileNative("py"));

    // Keyboard shortcuts
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") {
        $("palette-modal").classList.remove("open");
        $("open-modal").classList.remove("open");
        $("settings-menu").classList.remove("open");
      } else if (e.ctrlKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        openPalette();
      } else if (e.ctrlKey && e.key === "Enter") {
        e.preventDefault();
        runValidate(false);
      } else if (e.ctrlKey && e.key.toLowerCase() === "o") {
        e.preventDefault();
        pickFileNative("py");
      } else if (e.ctrlKey && ["1", "2", "3", "4"].includes(e.key)) {
        e.preventDefault();
        switchView(["explore", "compose", "diff", "audit"][Number(e.key) - 1]);
      }
    });

    // Clean server shutdown on window close
    window.addEventListener("beforeunload", () => {
      try {
        navigator.sendBeacon(`/api/shutdown?token=${encodeURIComponent(TOKEN)}`);
      } catch (_) {}
    });
  }

  async function init() {
    bindEvents();
    try {
      const data = await api("/api/state");
      hydrateState(data);
    } catch (err) {
      setStatus(`Connection failed: ${err.message}`, "err");
      toast(`Initialization failed: ${err.message}`, "err");
    }
  }

  init();
})();
