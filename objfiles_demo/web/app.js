import {
  inspect_binary,
  inspect_fat_slice,
  symbolize_pc,
} from "./objfiles_demo.js";

const MAX_FILE_BYTES = 64 * 1024 * 1024; // 64 MiB browser safety limit

const SAMPLES = [
  { file: "elf64_x86_64_d5.o", label: "ELF64 x86_64 (DWARF v5)", group: "elf" },
  { file: "elf64_x86_64_gz.o", label: "ELF64 zlib SHF_COMPRESSED", group: "elf" },
  { file: "elf64_arm64_d5.o", label: "ELF64 ARM64 (DWARF v5)", group: "elf" },
  { file: "macho_amd64_debug", label: "Mach-O x86_64 + DWARF", group: "macho" },
  { file: "macho_fat_compact.o", label: "Mach-O Universal Fat", group: "macho" },
  { file: "macho_amd64_rpath", label: "Mach-O @rpath + dylib", group: "macho" },
  { file: "pe_386_dwarf.o", label: "PE/COFF x86 + DWARF", group: "pe" },
  { file: "pe_386_imports.exe", label: "PE32 .exe (29 DLL imports)", group: "pe" },
];

const PALETTE = [
  "#38bdf8", "#818cf8", "#34d399", "#fbbf24",
  "#c084fc", "#fb7185", "#2dd4bf", "#f97316",
  "#60a5fa", "#a3e635",
];

const state = {
  fileName: "",
  bytes: null,
  report: null,
  parseMs: 0,
  activeTab: "overview",
  activeSample: "",
  secQuery: "",
  secSort: "order",
  symQuery: "",
  symSort: "order",
  impQuery: "",
  dieQuery: "",
  pcInput: "",
  symResults: null,
};

let loadSeq = 0;
let activeFetchCtrl = null;

function esc(s) {
  return String(s ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function parseHexBigInt(s) {
  if (typeof s !== "string" || !/^0[xX][0-9a-fA-F]+$/.test(s)) {
    return -1n;
  }
  try {
    return BigInt(s);
  } catch {
    return -1n;
  }
}

function fmtBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

function fmtClass(fmt) {
  if (fmt === "ELF") return "fmt-elf";
  if (fmt.startsWith("Mach-O")) return "fmt-macho";
  return "fmt-pe";
}

function sectionColor(name, idx) {
  if (name.includes("debug")) return "#c084fc";
  if (name.includes("text") || name === "__text") return "#38bdf8";
  if (name.includes("rodata") || name.includes("const") || name.includes("cstring")) return "#34d399";
  if (name.includes("data") || name.includes("bss")) return "#fbbf24";
  if (name.includes("sym") || name.includes("str")) return "#818cf8";
  return PALETTE[idx % PALETTE.length];
}

function setActiveTab(tab) {
  state.activeTab = tab;
  document.querySelectorAll(".tab").forEach((btn) => {
    const active = btn.dataset.tab === tab;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active ? "true" : "false");
  });
  document.querySelectorAll(".tab-panel").forEach((panel) => {
    panel.classList.toggle("active", panel.id === `panel-${tab}`);
  });
}

function showError(msg) {
  const el = document.getElementById("error-banner");
  el.textContent = msg;
  el.classList.remove("hidden");
  document.getElementById("workspace").classList.add("hidden");
}

function hideError() {
  document.getElementById("error-banner").classList.add("hidden");
}

function analyzeBytes(bytes, fileName, sliceIndex = -1) {
  hideError();
  let raw;
  let elapsed = 0;
  try {
    const t0 = performance.now();
    raw = sliceIndex >= 0
      ? inspect_fat_slice(bytes, sliceIndex)
      : inspect_binary(bytes);
    elapsed = performance.now() - t0;
  } catch (e) {
    showError(`Parser error (${fileName}): ${e?.message || String(e)}`);
    return;
  }
  let report;
  try {
    report = JSON.parse(raw);
  } catch (e) {
    showError(`Internal JSON error: ${e.message}`);
    return;
  }
  if (!report.ok) {
    showError(`Parse error (${fileName}): ${report.error}`);
    return;
  }
  // Precompute BigInt sort keys once per loaded report
  for (const s of report.sections || []) {
    s._addrKey = parseHexBigInt(s.addr);
  }
  for (const s of report.symbols || []) {
    s._addrKey = parseHexBigInt(s.addr);
  }

  state.bytes = bytes;
  state.fileName = fileName;
  state.report = report;
  state.parseMs = elapsed;
  state.secQuery = "";
  state.symQuery = "";
  state.impQuery = "";
  state.dieQuery = "";

  const pcs = report.dwarf?.sample_pcs || [];
  if (pcs.length > 0) {
    state.pcInput = pcs.slice(0, 4).join(" ");
    runSymbolize();
  } else {
    state.pcInput = "";
    state.symResults = null;
  }

  document.getElementById("workspace").classList.remove("hidden");
  renderAll();
}

function runSymbolize() {
  if (!state.bytes || !state.pcInput.trim()) {
    state.symResults = null;
    return;
  }
  const slice = state.report?.active_slice >= 0 ? state.report.active_slice : 0;
  try {
    const raw = symbolize_pc(state.bytes, state.pcInput, slice);
    state.symResults = JSON.parse(raw);
  } catch (e) {
    state.symResults = { ok: false, error: e?.message || String(e) };
  }
}

function jumpToAddr2Line(pcHex) {
  state.pcInput = pcHex;
  runSymbolize();
  setActiveTab("dwarf");
  const pcInput = document.getElementById("pc-input");
  if (pcInput) pcInput.value = pcHex;
  renderAddr2LineResults();
}

function renderSummary() {
  const r = state.report;
  const bar = document.getElementById("summary-bar");
  bar.innerHTML = `
    <div class="summary-title">
      <span class="fmt-tag ${fmtClass(r.format)}">${esc(r.format)}</span>
      <span class="filename">${esc(state.fileName)}</span>
      ${r.dwarf.available ? `<span class="pill pill-accent">DWARF (${r.dwarf.unit_count} CU)</span>` : ""}
    </div>
    <div class="meta-chips">
      <span class="chip"><strong>${esc(r.header.arch)}</strong></span>
      <span class="chip">${r.header.bits}-bit · ${esc(r.header.endian)}</span>
      <span class="chip">${esc(r.header.kind)}</span>
      <span class="chip"><strong>${fmtBytes(r.file_size)}</strong></span>
      <span class="chip">Parsed in <strong>${state.parseMs.toFixed(2)} ms</strong></span>
    </div>
  `;

  const fatBar = document.getElementById("fat-bar");
  if (r.fat_arches && r.fat_arches.length > 0) {
    fatBar.classList.remove("hidden");
    fatBar.innerHTML = `
      <span class="fat-bar-label">Universal Fat Slices (${r.fat_arches.length})</span>
      ${r.fat_arches.map((a) => `
        <button class="btn btn-sm ${a.index === r.active_slice ? "btn-primary" : ""}" data-slice="${a.index}">
          #${a.index}: ${esc(a.cpu)} (${fmtBytes(a.size)})
        </button>
      `).join("")}
    `;
    fatBar.querySelectorAll("[data-slice]").forEach((btn) => {
      btn.addEventListener("click", () => {
        analyzeBytes(state.bytes, state.fileName, Number(btn.dataset.slice));
      });
    });
  } else {
    fatBar.classList.add("hidden");
  }

  const secTotal = r.sections_total ?? r.sections.length;
  document.getElementById("badge-sections").textContent = String(secTotal);
  document.getElementById("badge-symbols").textContent = String(r.symbols_total);
  const depCount = r.imports.libraries.length + r.imports.rpaths.length;
  document.getElementById("badge-imports").textContent = String(
    depCount > 0 ? depCount : (r.imports.symbols_total || 0)
  );
  document.getElementById("badge-dwarf").textContent = r.dwarf.available
    ? `${r.dwarf.unit_count} CU`
    : "none";
}

function renderOverview() {
  const r = state.report;
  const nonZeroSecs = r.sections
    .filter((s) => s.size > 0)
    .slice()
    .sort((a, b) => b.size - a.size);
  const totalSecBytes = nonZeroSecs.reduce((acc, s) => acc + s.size, 0) || 1;
  const topSecs = nonZeroSecs.slice(0, 12);
  const otherSize = nonZeroSecs.slice(12).reduce((acc, s) => acc + s.size, 0);
  const mapItems = topSecs.map((s, i) => ({
    name: s.segment ? `${s.segment},${s.name}` : (s.name || "(unnamed)"),
    size: s.size,
    color: sectionColor(s.name, i),
  }));
  if (otherSize > 0) {
    mapItems.push({ name: `Other (${nonZeroSecs.length - 12} sections)`, size: otherSize, color: "#475569" });
  }

  const dwarfFilesCount = (r.dwarf.units || []).reduce((acc, u) => acc + (u.files_total ?? u.files?.length ?? 0), 0);
  const dwarfLinesCount = (r.dwarf.units || []).reduce((acc, u) => acc + (u.line_count || 0), 0);
  const compressedCount = r.sections.filter((s) => s.compressed).length;
  const secTotal = r.sections_total ?? r.sections.length;

  const panel = document.getElementById("panel-overview");
  panel.innerHTML = `
    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-label">File Size</div>
        <div class="stat-value">${fmtBytes(r.file_size)}</div>
        <div class="stat-sub">${r.file_size.toLocaleString()} bytes</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Sections</div>
        <div class="stat-value">${secTotal.toLocaleString()}</div>
        <div class="stat-sub">${compressedCount > 0 ? `${compressedCount} compressed` : `${fmtBytes(totalSecBytes)} mapped`}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Symbols</div>
        <div class="stat-value">${r.symbols_total.toLocaleString()}</div>
        <div class="stat-sub">${r.symbols_total > r.symbols.length ? `showing first ${r.symbols.length.toLocaleString()}` : "all loaded"}</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">Dynamic Imports</div>
        <div class="stat-value">${r.imports.libraries.length}</div>
        <div class="stat-sub">${r.imports.symbols_total} symbols · ${r.imports.rpaths.length} rpaths</div>
      </div>
      <div class="stat-card">
        <div class="stat-label">DWARF Debug Info</div>
        <div class="stat-value">${r.dwarf.available ? `${r.dwarf.unit_count} CU` : "None"}</div>
        <div class="stat-sub">${r.dwarf.available ? `${dwarfFilesCount} files · ${dwarfLinesCount} line rows` : "stripped / no debug"}</div>
      </div>
    </div>

    <div class="card">
      <h2>
        <span>Section Size Breakdown</span>
        <span class="muted" style="font-size:12px;font-weight:500;">${fmtBytes(totalSecBytes)} across ${nonZeroSecs.length} non-empty sections</span>
      </h2>
      ${mapItems.length > 0 ? `
        <div class="sizemap-bar">
          ${mapItems.map((it) => {
            const pct = (it.size / totalSecBytes) * 100;
            return `<div class="sizemap-seg" style="width:${Math.max(pct, 0.4)}%;background:${it.color}" title="${esc(it.name)}: ${fmtBytes(it.size)} (${pct.toFixed(1)}%)"></div>`;
          }).join("")}
        </div>
        <div class="sizemap-legend">
          ${mapItems.map((it) => {
            const pct = ((it.size / totalSecBytes) * 100).toFixed(1);
            return `
              <div class="legend-item">
                <span class="legend-left">
                  <span class="legend-swatch" style="background:${it.color}"></span>
                  <span class="legend-name">${esc(it.name)}</span>
                </span>
                <span class="legend-val">${fmtBytes(it.size)} (${pct}%)</span>
              </div>
            `;
          }).join("")}
        </div>
      ` : `<div class="empty-state">No non-empty sections found.</div>`}
    </div>

    <div class="card">
      <h2>Header Details</h2>
      <div class="kv-grid">
        <div class="kv"><div class="kv-k">Format</div><div class="kv-v">${esc(r.format)}</div></div>
        <div class="kv"><div class="kv-k">Architecture</div><div class="kv-v">${esc(r.header.arch)}</div></div>
        <div class="kv"><div class="kv-k">Word Size</div><div class="kv-v">${r.header.bits}-bit</div></div>
        <div class="kv"><div class="kv-k">Byte Order</div><div class="kv-v">${esc(r.header.endian)}</div></div>
        <div class="kv"><div class="kv-k">Object Kind</div><div class="kv-v">${esc(r.header.kind)}</div></div>
        <div class="kv"><div class="kv-k">Entry Point</div><div class="kv-v">${esc(r.header.entry)}</div></div>
        ${(r.header.extra || []).map(([k, v]) => `
          <div class="kv"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>
        `).join("")}
      </div>
    </div>
  `;
}

function renderSectionsShell() {
  const panel = document.getElementById("panel-sections");
  panel.innerHTML = `
    <div class="toolbar">
      <input class="search-input" id="sec-search" placeholder="Filter sections by name, segment, or flags..." value="${esc(state.secQuery)}">
      <div class="sort-group">
        <button class="btn btn-sm sort-btn ${state.secSort === "order" ? "active" : ""}" data-sec-sort="order">File Order</button>
        <button class="btn btn-sm sort-btn ${state.secSort === "size" ? "active" : ""}" data-sec-sort="size">Largest First</button>
        <button class="btn btn-sm sort-btn ${state.secSort === "addr" ? "active" : ""}" data-sec-sort="addr">By Address</button>
      </div>
    </div>
    <div id="sec-results"></div>
  `;
  const inp = document.getElementById("sec-search");
  inp.addEventListener("input", () => {
    state.secQuery = inp.value;
    renderSectionsResults();
  });
  panel.querySelectorAll("[data-sec-sort]").forEach((b) => {
    b.addEventListener("click", () => {
      state.secSort = b.dataset.secSort;
      panel.querySelectorAll("[data-sec-sort]").forEach((x) => {
        x.classList.toggle("active", x.dataset.secSort === state.secSort);
      });
      renderSectionsResults();
    });
  });
  renderSectionsResults();
}

function renderSectionsResults() {
  const r = state.report;
  const q = state.secQuery.toLowerCase();
  const maxSz = r.sections.reduce((m, s) => (s.size > m ? s.size : m), 1);
  let list = r.sections.filter((s) =>
    !q ||
    s.name.toLowerCase().includes(q) ||
    (s.segment || "").toLowerCase().includes(q) ||
    (s.flags || "").toLowerCase().includes(q)
  );
  if (state.secSort === "size") {
    list = list.slice().sort((a, b) => b.size - a.size);
  } else if (state.secSort === "addr") {
    list = list.slice().sort((a, b) => (a._addrKey < b._addrKey ? -1 : a._addrKey > b._addrKey ? 1 : 0));
  }

  const container = document.getElementById("sec-results");
  if (!container) return;
  const visible = list.slice(0, 500);
  const secTotal = r.sections_total ?? r.sections.length;
  container.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Section</th>
            <th>Virtual Addr</th>
            <th>File Offset</th>
            <th style="text-align:right">Size</th>
            <th>Flags</th>
          </tr>
        </thead>
        <tbody>
          ${visible.map((s) => {
            const pct = Math.min(100, (s.size / maxSz) * 100);
            const label = s.segment ? `<span class="muted">${esc(s.segment)},</span>${esc(s.name)}` : esc(s.name || "(unnamed)");
            return `
              <tr>
                <td class="mono">${label}${s.compressed ? `<span class="tag-pill tag-zlib">COMPRESSED</span>` : ""}</td>
                <td class="hex">${esc(s.addr)}</td>
                <td class="hex">${esc(s.offset)}</td>
                <td class="num">
                  <div class="bar-cell">
                    <span>${fmtBytes(s.size)}</span>
                    <div class="mini-bar"><div class="mini-bar-fill" style="width:${pct}%"></div></div>
                  </div>
                </td>
                <td>${s.flags ? `<span class="tag-pill">${esc(s.flags)}</span>` : `<span class="muted">—</span>`}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
    ${list.length > 500 || secTotal > r.sections.length ? `<p class="muted" style="margin-top:8px;font-size:12px;">Showing ${visible.length.toLocaleString()} of ${list.length.toLocaleString()} matching sections (${secTotal.toLocaleString()} total in binary).</p>` : ""}
  `;
}

function renderSymbolsShell() {
  const panel = document.getElementById("panel-symbols");
  panel.innerHTML = `
    <div class="toolbar">
      <input class="search-input" id="sym-search" placeholder="Filter symbols by name, address, or type..." value="${esc(state.symQuery)}">
      <div class="sort-group">
        <button class="btn btn-sm sort-btn ${state.symSort === "order" ? "active" : ""}" data-sym-sort="order">Table Order</button>
        <button class="btn btn-sm sort-btn ${state.symSort === "size" ? "active" : ""}" data-sym-sort="size">Largest First</button>
        <button class="btn btn-sm sort-btn ${state.symSort === "addr" ? "active" : ""}" data-sym-sort="addr">By Address</button>
      </div>
    </div>
    <div id="sym-results"></div>
  `;
  const inp = document.getElementById("sym-search");
  inp.addEventListener("input", () => {
    state.symQuery = inp.value;
    renderSymbolsResults();
  });
  panel.querySelectorAll("[data-sym-sort]").forEach((b) => {
    b.addEventListener("click", () => {
      state.symSort = b.dataset.symSort;
      panel.querySelectorAll("[data-sym-sort]").forEach((x) => {
        x.classList.toggle("active", x.dataset.symSort === state.symSort);
      });
      renderSymbolsResults();
    });
  });
  renderSymbolsResults();
}

function renderSymbolsResults() {
  const r = state.report;
  const q = state.symQuery.toLowerCase();
  let list = r.symbols.filter((s) =>
    !q ||
    s.name.toLowerCase().includes(q) ||
    s.addr.toLowerCase().includes(q) ||
    s.kind.toLowerCase().includes(q)
  );
  if (state.symSort === "size") {
    list = list.slice().sort((a, b) => b.size - a.size);
  } else if (state.symSort === "addr") {
    list = list.slice().sort((a, b) => (a._addrKey < b._addrKey ? -1 : a._addrKey > b._addrKey ? 1 : 0));
  }

  const container = document.getElementById("sym-results");
  if (!container) return;
  if (list.length === 0) {
    container.innerHTML = `<div class="empty-state">No symbols match (or binary is stripped).</div>`;
    return;
  }
  const visible = list.slice(0, 500);
  container.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Address (click for addr2line)</th>
            <th style="text-align:right">Size</th>
            <th>Kind</th>
            <th>Symbol Name</th>
          </tr>
        </thead>
        <tbody>
          ${visible.map((s) => `
            <tr>
              <td><button class="addr-link" data-jump-pc="${esc(s.addr)}" title="Symbolize ${esc(s.addr)} in addr2line">${esc(s.addr)}</button></td>
              <td class="num">${s.size > 0 ? fmtBytes(s.size) : "—"}</td>
              <td><span class="tag-pill">${esc(s.kind)}</span></td>
              <td class="mono" style="word-break:break-all">${esc(s.name)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    ${list.length > 500 || r.symbols_total > r.symbols.length ? `<p class="muted" style="margin-top:8px;font-size:12px;">Showing first ${visible.length.toLocaleString()} of ${list.length.toLocaleString()} matching symbols (${r.symbols_total.toLocaleString()} total). Use the filter box to narrow down.</p>` : ""}
  `;
  container.querySelectorAll("[data-jump-pc]").forEach((b) => {
    b.addEventListener("click", () => jumpToAddr2Line(b.dataset.jumpPc));
  });
}

function renderImportsShell() {
  const imp = state.report.imports;
  const panel = document.getElementById("panel-imports");
  panel.innerHTML = `
    <div class="card">
      <h2>Imported Libraries (${imp.libraries.length})</h2>
      ${imp.libraries.length > 0 ? `
        <div class="list-pills">
          ${imp.libraries.map((lib) => `<span class="lib-pill">${esc(lib)}</span>`).join("")}
        </div>
      ` : `<div class="empty-state">No dynamic library dependencies (static or relocatable object file).</div>`}
    </div>

    ${imp.rpaths.length > 0 ? `
      <div class="card">
        <h2>Runtime Search Paths / @rpath (${imp.rpaths.length})</h2>
        <div class="list-pills">
          ${imp.rpaths.map((rp) => `<span class="lib-pill" style="border-color:rgba(192,132,252,0.4);color:#d8b4fe;">${esc(rp)}</span>`).join("")}
        </div>
      </div>
    ` : ""}

    <div class="card">
      <h2>Imported Symbols (${imp.symbols_total.toLocaleString()})</h2>
      ${imp.symbols.length > 0 ? `
        <div class="toolbar">
          <input class="search-input" id="imp-search" placeholder="Filter imported symbols (e.g. printf, kernel32)..." value="${esc(state.impQuery)}">
        </div>
        <div id="imp-results"></div>
      ` : `<div class="empty-state">No dynamically imported symbols.</div>`}
    </div>
  `;
  const inp = document.getElementById("imp-search");
  if (inp) {
    inp.addEventListener("input", () => {
      state.impQuery = inp.value;
      renderImportsResults();
    });
    renderImportsResults();
  }
}

function renderImportsResults() {
  const imp = state.report.imports;
  const q = state.impQuery.toLowerCase();
  const syms = imp.symbols.filter((s) => !q || s.toLowerCase().includes(q));
  const container = document.getElementById("imp-results");
  if (!container) return;
  const visible = syms.slice(0, 400);
  container.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead><tr><th>#</th><th>Imported Symbol</th></tr></thead>
        <tbody>
          ${visible.map((s, i) => `
            <tr>
              <td class="muted mono" style="width:52px">${i + 1}</td>
              <td class="mono">${esc(s)}</td>
            </tr>
          `).join("")}
        </tbody>
      </table>
    </div>
    ${syms.length > 400 || imp.symbols_total > imp.symbols.length ? `<p class="muted" style="margin-top:8px;font-size:12px;">Showing ${visible.length.toLocaleString()} of ${syms.length.toLocaleString()} matching imported symbols (${imp.symbols_total.toLocaleString()} total).</p>` : ""}
  `;
}

function renderDwarfShell() {
  const dw = state.report.dwarf;
  const panel = document.getElementById("panel-dwarf");
  const samplePcs = dw.sample_pcs || [];

  panel.innerHTML = `
    <div class="card">
      <h2>
        <span>Live <code>addr2line</code> Stack Symbolizer</span>
        <span class="muted" style="font-size:12px;font-weight:500;">DWARF line table + DIE ranges + symbol fallback</span>
      </h2>
      <div class="addr2line-box">
        <input class="addr2line-input" id="pc-input" placeholder="Enter one or more hex PCs (e.g. 0x0 0xa 0x100000f6e)" value="${esc(state.pcInput)}">
        <button class="btn btn-primary" id="pc-go">Symbolize</button>
      </div>
      ${samplePcs.length > 0 ? `
        <div class="pc-chips">
          <span class="muted" style="font-size:12px;">Click a sample PC:</span>
          ${samplePcs.map((pc) => `<button class="pc-chip" data-sample-pc="${esc(pc)}">${esc(pc)}</button>`).join("")}
        </div>
      ` : ""}
      <div id="addr2line-results"></div>
    </div>

    ${!dw.available ? `
      <div class="card">
        <h2>DWARF Sections</h2>
        <div class="empty-state">No DWARF debug sections found in this binary (${esc(dw.error || "stripped")}). Try one of the DWARF samples above or drop an unstripped binary compiled with <code>-g</code>.</div>
      </div>
    ` : `
      ${dw.partial_error ? `<div class="error-banner" role="status">Partial DWARF decode warning: ${esc(dw.partial_error)}</div>` : ""}
      <div class="card">
        <h2>Compile Units (${dw.units.length}${dw.units_total > dw.units.length ? ` of ${dw.units_total}` : ""})</h2>
        ${dw.units.map((u) => {
          const filesShown = (u.files || []).slice(0, 24);
          const filesTotal = u.files_total ?? (u.files || []).length;
          return `
            <div class="kv" style="margin-bottom:10px;">
              <div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:6px;">
                <strong class="mono" style="color:var(--emerald)">${esc(u.name || "(anonymous CU)")}</strong>
                <span class="muted mono">offset ${esc(u.offset)} · ${u.line_count} line entries</span>
              </div>
              ${u.comp_dir ? `<div class="muted mono" style="font-size:12px;">comp_dir: ${esc(u.comp_dir)}</div>` : ""}
              ${u.producer ? `<div class="muted mono" style="font-size:12px;">producer: ${esc(u.producer)}</div>` : ""}
              ${u.ranges.length > 0 ? `
                <div class="muted mono" style="font-size:12px;margin-top:4px;">
                  PC ranges: ${u.ranges.map(([lo, hi]) => `[${esc(lo)}, ${esc(hi)})`).join(", ")}
                </div>
              ` : ""}
              ${filesTotal > 0 ? `
                <div style="margin-top:8px;">
                  <div class="kv-k" style="margin-bottom:4px;">Line-Table Source Files (${filesTotal})</div>
                  <div class="list-pills">
                    ${filesShown.map((f) => `<span class="tag-pill">${esc(f)}</span>`).join("")}
                    ${filesTotal > filesShown.length ? `<span class="tag-pill">+${filesTotal - filesShown.length} more</span>` : ""}
                  </div>
                </div>
              ` : ""}
            </div>
          `;
        }).join("")}
      </div>

      <div class="card">
        <h2>
          <span id="die-heading">DWARF DIE Tree (${(dw.dies || []).length}${dw.dies_truncated ? "+ truncated" : ""})</span>
        </h2>
        <div class="toolbar">
          <input class="search-input" id="die-search" placeholder="Filter DIEs by tag, name, or attribute (e.g. subprogram, int, low_pc)..." value="${esc(state.dieQuery)}">
        </div>
        <div id="die-results"></div>
      </div>
    `}
  `;

  const pcInput = document.getElementById("pc-input");
  const pcGo = document.getElementById("pc-go");
  const submitPc = () => {
    state.pcInput = pcInput.value;
    runSymbolize();
    renderAddr2LineResults();
  };
  pcInput.addEventListener("input", () => {
    state.pcInput = pcInput.value;
  });
  pcGo.addEventListener("click", submitPc);
  pcInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") submitPc();
  });
  panel.querySelectorAll("[data-sample-pc]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.pcInput = btn.dataset.samplePc;
      pcInput.value = state.pcInput;
      runSymbolize();
      renderAddr2LineResults();
    });
  });

  const dieSearch = document.getElementById("die-search");
  if (dieSearch) {
    dieSearch.addEventListener("input", () => {
      state.dieQuery = dieSearch.value;
      renderDieResults();
    });
    renderDieResults();
  }
  renderAddr2LineResults();
}

function renderAddr2LineResults() {
  const container = document.getElementById("addr2line-results");
  if (!container) return;
  if (state.symResults && !state.symResults.ok) {
    container.innerHTML = `<div class="error-banner" role="alert">${esc(state.symResults.error || "Symbolization failed")}</div>`;
    return;
  }
  const symRows = state.symResults?.ok ? state.symResults.results : [];
  if (symRows.length === 0) {
    container.innerHTML = `<div class="empty-state">Enter a hex address above (or click any symbol address in the Symbols tab) to symbolize it.</div>`;
    return;
  }
  container.innerHTML = `
    <div class="table-wrap">
      <table>
        <thead>
          <tr>
            <th>PC</th>
            <th>Function</th>
            <th>Source Location</th>
            <th>Nearest Symbol</th>
          </tr>
        </thead>
        <tbody>
          ${symRows.map((row) => {
            if (row.error) {
              return `<tr><td class="hex">${esc(row.input)}</td><td colspan="3" style="color:#fda4af">${esc(row.error)}</td></tr>`;
            }
            const loc = row.file
              ? `${esc(row.file)}:${row.line}${row.column > 0 ? `:${row.column}` : ""}`
              : `<span class="muted">no DWARF line match</span>`;
            const fn = row.function
              ? `<strong style="color:var(--emerald)">${esc(row.function)}</strong>`
              : `<span class="muted">—</span>`;
            const near = row.nearest_symbol
              ? `${esc(row.nearest_symbol)} <span class="muted">+${esc(row.symbol_offset)}</span>`
              : `<span class="muted">—</span>`;
            return `
              <tr>
                <td class="hex">${esc(row.pc)}</td>
                <td class="mono">${fn}</td>
                <td class="mono">${loc}</td>
                <td class="mono">${near}</td>
              </tr>
            `;
          }).join("")}
        </tbody>
      </table>
    </div>
    ${state.symResults?.tokens_truncated ? `<p class="muted" style="margin-top:8px;font-size:12px;">Input truncated to the first 64 addresses.</p>` : ""}
  `;
}

function renderDieResults() {
  const dw = state.report.dwarf;
  const container = document.getElementById("die-results");
  if (!container || !dw.available) return;
  const q = state.dieQuery.toLowerCase();
  const dies = (dw.dies || []).filter((d) => {
    if (!q) return true;
    if (d.tag.toLowerCase().includes(q) || d.name.toLowerCase().includes(q) || d.offset.toLowerCase().includes(q)) {
      return true;
    }
    return (d.attrs || []).some(([k, v]) => k.toLowerCase().includes(q) || v.toLowerCase().includes(q));
  });
  const heading = document.getElementById("die-heading");
  if (heading) {
    heading.textContent = `DWARF DIE Tree (${dies.length}${dw.dies_truncated ? "+ truncated" : ""})`;
  }
  container.innerHTML = `
    <div class="die-list">
      ${dies.map((d) => `
        <div class="die-row" style="padding-left:${6 + Math.min(d.depth, 10) * 18}px">
          <div>
            <span class="die-off">${esc(d.offset)}</span>
            <span class="die-tag">${esc(d.tag)}</span>
            ${d.name ? `<span class="die-name">${esc(d.name)}</span>` : ""}
            ${d.low_pc ? `<button class="addr-link" style="margin-left:8px;font-size:11.5px;" data-die-pc="${esc(d.low_pc)}">[${esc(d.low_pc)}..${esc(d.high_pc)})</button>` : ""}
          </div>
          ${d.attrs.length > 0 ? `
            <div class="die-attrs">
              ${d.attrs.map(([k, v]) => `<span><span class="die-attr-k">${esc(k)}</span>=<span class="die-attr-v">${esc(v)}</span></span>`).join("")}
            </div>
          ` : ""}
        </div>
      `).join("")}
    </div>
  `;
  container.querySelectorAll("[data-die-pc]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.pcInput = btn.dataset.diePc;
      const pcInput = document.getElementById("pc-input");
      if (pcInput) pcInput.value = state.pcInput;
      runSymbolize();
      renderAddr2LineResults();
    });
  });
}

function renderAll() {
  renderSummary();
  renderOverview();
  renderSectionsShell();
  renderSymbolsShell();
  renderImportsShell();
  renderDwarfShell();
}

async function loadSample(sampleFile) {
  const mySeq = ++loadSeq;
  if (activeFetchCtrl) {
    activeFetchCtrl.abort();
  }
  const ctrl = new AbortController();
  activeFetchCtrl = ctrl;

  state.activeSample = sampleFile;
  document.querySelectorAll(".sample-btn").forEach((b) => {
    b.classList.toggle("active", b.dataset.sample === sampleFile);
  });
  try {
    const resp = await fetch(`./samples/${sampleFile}`, { signal: ctrl.signal });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const buf = await resp.arrayBuffer();
    if (mySeq !== loadSeq) return;
    analyzeBytes(new Uint8Array(buf), sampleFile);
  } catch (err) {
    if (err?.name === "AbortError" || mySeq !== loadSeq) return;
    showError(`Failed to load sample ${sampleFile}: ${err.message}`);
  }
}

function initUI() {
  const pillsEl = document.getElementById("sample-pills");
  pillsEl.innerHTML = SAMPLES.map((s) => `
    <button class="sample-btn" data-sample="${esc(s.file)}">
      <span class="dot dot-${s.group}"></span>
      <span>${esc(s.label)}</span>
    </button>
  `).join("");
  pillsEl.querySelectorAll(".sample-btn").forEach((btn) => {
    btn.addEventListener("click", () => loadSample(btn.dataset.sample));
  });

  const tabs = Array.from(document.querySelectorAll(".tab"));
  tabs.forEach((btn, idx) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
        e.preventDefault();
        const next = tabs[(idx + (e.key === "ArrowRight" ? 1 : -1) + tabs.length) % tabs.length];
        next.focus();
        setActiveTab(next.dataset.tab);
      }
    });
  });

  const dropzone = document.getElementById("dropzone");
  const fileInput = document.getElementById("file-input");

  async function handleFile(file) {
    if (!file) return;
    const mySeq = ++loadSeq;
    if (activeFetchCtrl) {
      activeFetchCtrl.abort();
      activeFetchCtrl = null;
    }
    state.activeSample = "";
    document.querySelectorAll(".sample-btn").forEach((b) => b.classList.remove("active"));
    if (file.size > MAX_FILE_BYTES) {
      showError(`File "${file.name}" (${fmtBytes(file.size)}) exceeds the ${fmtBytes(MAX_FILE_BYTES)} browser demo limit.`);
      return;
    }
    try {
      const buf = await file.arrayBuffer();
      if (mySeq !== loadSeq) return;
      analyzeBytes(new Uint8Array(buf), file.name);
    } catch (err) {
      if (mySeq !== loadSeq) return;
      showError(`Failed to read file "${file.name}": ${err?.message || String(err)}`);
    }
  }

  fileInput.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    fileInput.value = "";
    handleFile(file);
  });
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", (e) => {
    if (!dropzone.contains(e.relatedTarget)) {
      dropzone.classList.remove("dragover");
    }
  });
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    handleFile(e.dataTransfer?.files?.[0]);
  });

  // Auto-load the first sample (ELF64 DWARF v5) on startup
  loadSample(SAMPLES[0].file);
}

initUI();
