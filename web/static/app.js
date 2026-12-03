(() => {
    "use strict";

    let selectedFile = null;
    let lastResult = null;
    let activeTab = "overview";

    const dropzone = document.getElementById("dropzone");
    const fileInput = document.getElementById("file-input");
    const dropzoneTitle = document.getElementById("dropzone-title");
    const dropzoneSub = document.getElementById("dropzone-sub");
    const analyzeBtn = document.getElementById("analyze-btn");
    const analyzeSpinner = document.getElementById("analyze-spinner");
    const analyzeBtnText = document.getElementById("analyze-btn-text");
    const statusText = document.getElementById("status-text");
    const errorBanner = document.getElementById("error-banner");
    const warningsBanner = document.getElementById("warnings-banner");
    const resultsSection = document.getElementById("results-section");
    const resFilename = document.getElementById("res-filename");
    const resMeta = document.getElementById("res-meta");
    const kpiGrid = document.getElementById("kpi-grid");
    const exportJsonBtn = document.getElementById("export-json-btn");
    const exportHtmlBtn = document.getElementById("export-html-btn");

    const pillVt = document.getElementById("pill-vt");
    const pillAi = document.getElementById("pill-ai");

    function el(tag, className, text) {
        const node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function clearNode(node) {
        while (node.firstChild) node.removeChild(node.firstChild);
    }

    function formatBytes(bytes) {
        if (bytes === null || bytes === undefined) return "N/A";
        if (bytes < 1024) return `${bytes} B`;
        if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(2)} KB`;
        if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
        return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
    }

    function formatUtcTimestamp(ts) {
        if (!ts) return "N/A";
        try {
            return new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
        } catch {
            return String(ts);
        }
    }

    function severityBadgeClass(level) {
        const l = String(level || "").toLowerCase();
        if (l === "critical" || l === "high" || l === "malicious") return "badge-high";
        if (l === "medium" || l === "suspicious") return "badge-medium";
        if (l === "low" || l === "undetected" || l === "no_significant_indicators") return "badge-low";
        return "badge-info";
    }

    function makeCopyButton(value, label = "Copy") {
        const btn = el("button", "btn btn-secondary btn-xs", label);
        btn.type = "button";
        btn.addEventListener("click", async () => {
            try {
                await navigator.clipboard.writeText(String(value));
                btn.textContent = "Copied";
                setTimeout(() => { btn.textContent = label; }, 1400);
            } catch {
                btn.textContent = "Copy failed";
            }
        });
        return btn;
    }

    function showError(msg) {
        if (!msg) {
            errorBanner.classList.add("hidden");
            errorBanner.textContent = "";
            return;
        }
        errorBanner.textContent = msg;
        errorBanner.classList.remove("hidden");
    }

    function setLoading(loading) {
        analyzeBtn.disabled = loading || !selectedFile;
        analyzeSpinner.classList.toggle("hidden", !loading);
        analyzeBtnText.textContent = loading ? "Analyzing…" : "Analyze Sample";
        statusText.textContent = loading
            ? `Running static analysis on ${selectedFile ? selectedFile.name : "sample"}…`
            : selectedFile
                ? `Ready to analyze ${selectedFile.name} (${formatBytes(selectedFile.size)})`
                : "Select a file to begin static triage.";
    }

    function selectFile(file) {
        if (!file) return;
        selectedFile = file;
        dropzoneTitle.textContent = file.name;
        dropzoneSub.textContent = `${formatBytes(file.size)} — Click or drop another file to replace`;
        showError("");
        setLoading(false);
    }

    dropzone.addEventListener("click", () => fileInput.click());
    dropzone.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
            e.preventDefault();
            fileInput.click();
        }
    });
    fileInput.addEventListener("change", () => {
        if (fileInput.files && fileInput.files[0]) selectFile(fileInput.files[0]);
    });
    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0]) {
            selectFile(e.dataTransfer.files[0]);
        }
    });

    document.querySelectorAll(".tab-btn").forEach((btn) => {
        btn.addEventListener("click", () => {
            activeTab = btn.dataset.tab;
            document.querySelectorAll(".tab-btn").forEach((b) => {
                const isActive = b.dataset.tab === activeTab;
                b.classList.toggle("active", isActive);
                b.setAttribute("aria-selected", String(isActive));
            });
            document.querySelectorAll(".tab-panel").forEach((panel) => {
                panel.classList.toggle("active", panel.id === `panel-${activeTab}`);
            });
        });
    });

    async function loadConfig() {
        try {
            const resp = await fetch("/api/config");
            if (!resp.ok) return;
            const cfg = await resp.json();
            if (cfg.vt_configured) {
                pillVt.textContent = "VT: .env Ready";
                pillVt.className = "pill pill-ready";
            } else {
                pillVt.textContent = "VT: Key Optional";
                pillVt.className = "pill pill-muted";
            }
            if (cfg.gemini_configured) {
                pillAi.textContent = "Gemini: .env Ready";
                pillAi.className = "pill pill-ready";
            } else {
                pillAi.textContent = "Gemini: Key Optional";
                pillAi.className = "pill pill-muted";
            }
            if (cfg.default_gemini_model) {
                document.getElementById("input-gemini-model").placeholder = cfg.default_gemini_model;
            }
            if (Array.isArray(cfg.fallback_gemini_models)) {
                document.getElementById("input-gemini-fallbacks").placeholder = cfg.fallback_gemini_models.join(", ");
            }
        } catch {
            // Keep default badges if config probe fails.
        }
    }

    async function runAnalysis() {
        if (!selectedFile) return;
        showError("");
        setLoading(true);

        const params = new URLSearchParams({
            type: document.getElementById("opt-type").checked ? "1" : "0",
            size: document.getElementById("opt-size").checked ? "1" : "0",
            hashes: document.getElementById("opt-hashes").checked ? "1" : "0",
            pe: document.getElementById("opt-pe").checked ? "1" : "0",
            ioc: document.getElementById("opt-ioc").checked ? "1" : "0",
            yara: document.getElementById("opt-yara").checked ? "1" : "0",
            packing: document.getElementById("opt-packing").checked ? "1" : "0",
            strings: document.getElementById("opt-strings").checked ? "1" : "0",
            vt: document.getElementById("opt-vt").checked ? "1" : "0",
            ai: document.getElementById("opt-ai").checked ? "1" : "0",
        });

        const geminiModel = document.getElementById("input-gemini-model").value.trim();
        const geminiFallbacks = document.getElementById("input-gemini-fallbacks").value.trim();
        const yaraDir = document.getElementById("input-yara-dir").value.trim();
        if (geminiModel) params.set("gemini_model", geminiModel);
        if (geminiFallbacks) params.set("gemini_fallback_models", geminiFallbacks);
        if (yaraDir) params.set("yara_rules_dir", yaraDir);

        const headers = {
            "X-Filename": encodeURIComponent(selectedFile.name),
            "Content-Type": "application/octet-stream",
        };
        const vtKey = document.getElementById("input-vt-key").value.trim();
        const geminiKey = document.getElementById("input-gemini-key").value.trim();
        if (vtKey) headers["X-VT-Key"] = vtKey;
        if (geminiKey) headers["X-Gemini-Key"] = geminiKey;

        try {
            const resp = await fetch(`/api/analyze?${params.toString()}`, {
                method: "POST",
                headers,
                body: selectedFile,
            });
            const data = await resp.json();
            if (!resp.ok) {
                throw new Error(data.error || `Server error (${resp.status})`);
            }
            lastResult = data;
            renderResults(data);
        } catch (err) {
            showError(err.message || "Failed to analyze file.");
        } finally {
            setLoading(false);
        }
    }

    analyzeBtn.addEventListener("click", runAnalysis);

    exportJsonBtn.addEventListener("click", () => {
        if (!lastResult) return;
        const blob = new Blob([JSON.stringify(lastResult, null, 2)], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `${lastResult.file || "sample"}-analysis.json`;
        a.click();
        URL.revokeObjectURL(url);
    });

    exportHtmlBtn.addEventListener("click", async () => {
        if (!lastResult || !lastResult.ai) return;
        try {
            const resp = await fetch("/api/report/html", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ ai: lastResult.ai, filename: lastResult.file || "sample.bin" }),
            });
            if (!resp.ok) {
                const err = await resp.json().catch(() => ({}));
                throw new Error(err.error || "Failed to generate HTML report");
            }
            const blob = await resp.blob();
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = `${lastResult.file || "sample"}-ai-report.html`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (err) {
            showError(err.message);
        }
    });

    function renderResults(data) {
        resultsSection.classList.remove("hidden");
        resFilename.textContent = data.file || "sample";
        const metaParts = [];
        if (data.type) metaParts.push(data.type);
        if (data.size !== undefined) metaParts.push(formatBytes(data.size));
        resMeta.textContent = metaParts.join(" · ") || "Static analysis complete";

        exportHtmlBtn.classList.toggle("hidden", !data.ai);

        if (Array.isArray(data.warnings) && data.warnings.length > 0) {
            warningsBanner.textContent = data.warnings.join(" ");
            warningsBanner.classList.remove("hidden");
        } else {
            warningsBanner.classList.add("hidden");
        }

        renderKpis(data);
        renderOverview(data);
        renderPe(data);
        renderIocs(data);
        renderYaraAndPacking(data);
        renderStrings(data);
        renderIntelAndAi(data);
    }

    function renderKpis(data) {
        clearNode(kpiGrid);

        // Packing KPI
        const packing = data.packing;
        const packingCard = el("div", "kpi-card");
        packingCard.appendChild(el("div", "kpi-label", "Packing Risk"));
        if (!packing) {
            packingCard.appendChild(el("div", "kpi-value muted", "Skipped"));
        } else if (!packing.is_pe) {
            packingCard.appendChild(el("div", "kpi-value muted", "Not PE"));
            packingCard.appendChild(el("div", "kpi-sub", "Entropy/packing checks apply to PE files"));
        } else {
            const val = el("div", "kpi-value");
            val.appendChild(el("span", `badge ${severityBadgeClass(packing.level)}`, `${packing.level} · ${Number(packing.score || 0).toFixed(0)}/100`));
            packingCard.appendChild(val);
            const meter = el("div", "meter");
            const fill = el("div", "meter-fill");
            const score = Math.min(100, Math.max(0, Number(packing.score || 0)));
            fill.style.width = `${score}%`;
            fill.style.background = score >= 70 ? "var(--red)" : score >= 40 ? "var(--amber)" : "var(--green)";
            meter.appendChild(fill);
            packingCard.appendChild(meter);
        }
        kpiGrid.appendChild(packingCard);

        // YARA KPI
        const yara = data.yara;
        const yaraCard = el("div", "kpi-card");
        yaraCard.appendChild(el("div", "kpi-label", "YARA Matches"));
        if (!yara) {
            yaraCard.appendChild(el("div", "kpi-value muted", "Skipped"));
        } else {
            const count = Number(yara.count || 0);
            yaraCard.appendChild(el("div", "kpi-value", String(count)));
            yaraCard.appendChild(el("div", "kpi-sub", count > 0 ? "Rule matches found" : "No YARA rules matched"));
        }
        kpiGrid.appendChild(yaraCard);

        // IOCs KPI
        const iocs = data.indicators;
        const iocCard = el("div", "kpi-card");
        iocCard.appendChild(el("div", "kpi-label", "IOCs Extracted"));
        if (!iocs) {
            iocCard.appendChild(el("div", "kpi-value muted", "Skipped"));
        } else {
            const totalIocs = Object.values(iocs).reduce((acc, arr) => acc + (Array.isArray(arr) ? arr.length : 0), 0);
            iocCard.appendChild(el("div", "kpi-value", String(totalIocs)));
            iocCard.appendChild(el("div", "kpi-sub", `${Object.keys(iocs).length} active categories`));
        }
        kpiGrid.appendChild(iocCard);

        // VirusTotal KPI
        const vt = data.vt;
        const vtCard = el("div", "kpi-card");
        vtCard.appendChild(el("div", "kpi-label", "VirusTotal"));
        if (!vt) {
            vtCard.appendChild(el("div", "kpi-value muted", "Not Queried"));
        } else if (vt.status === "found") {
            const mal = vt.malicious || 0;
            const tot = vt.total_engines || 0;
            const badgeClass = mal > 0 ? "badge-high" : (vt.suspicious || 0) > 0 ? "badge-medium" : "badge-low";
            const val = el("div", "kpi-value");
            val.appendChild(el("span", `badge ${badgeClass}`, `${mal}/${tot} Detections`));
            vtCard.appendChild(val);
            vtCard.appendChild(el("div", "kpi-sub", `${vt.suspicious || 0} suspicious · ${vt.undetected || 0} undetected`));
        } else if (vt.status === "not_found") {
            vtCard.appendChild(el("div", "kpi-value", "Not Found"));
            vtCard.appendChild(el("div", "kpi-sub", "Hash unknown to VirusTotal"));
        } else {
            vtCard.appendChild(el("div", "kpi-value", "Error"));
            vtCard.appendChild(el("div", "kpi-sub", vt.error || "Lookup failed"));
        }
        kpiGrid.appendChild(vtCard);

        // AI KPI
        const aiCard = el("div", "kpi-card");
        aiCard.appendChild(el("div", "kpi-label", "Gemini AI Verdict"));
        if (data.ai && data.ai.assessment && data.ai.assessment.ai_analysis) {
            const analysis = data.ai.assessment.ai_analysis;
            const val = el("div", "kpi-value");
            val.appendChild(el("span", `badge ${severityBadgeClass(analysis.verdict)}`, analysis.verdict || "inconclusive"));
            aiCard.appendChild(val);
            aiCard.appendChild(el("div", "kpi-sub", `Confidence: ${analysis.confidence || "N/A"} (${data.ai.model || ""})`));
        } else if (data.ai_error) {
            aiCard.appendChild(el("div", "kpi-value", "Unavailable"));
            aiCard.appendChild(el("div", "kpi-sub", data.ai_error));
        } else {
            aiCard.appendChild(el("div", "kpi-value muted", "Not Run"));
        }
        kpiGrid.appendChild(aiCard);
    }

    function renderOverview(data) {
        const panel = document.getElementById("panel-overview");
        clearNode(panel);

        const metaCard = el("div", "card");
        metaCard.appendChild(el("h3", "section-title", "File Summary"));
        const dl = el("dl", "kv-grid");
        const items = [
            ["File Name", data.file || "N/A"],
            ["File Type", data.type || "Not checked"],
            ["File Size", data.size !== undefined ? `${formatBytes(data.size)} (${data.size} bytes)` : "Not checked"],
            ["YARA Rules Dir", data.yara_rules_dir || "Default"],
        ];
        items.forEach(([k, v]) => {
            const box = el("div", "kv-item");
            box.appendChild(el("dt", null, k));
            box.appendChild(el("dd", null, v));
            dl.appendChild(box);
        });
        metaCard.appendChild(dl);
        panel.appendChild(metaCard);

        if (data.hashes) {
            const hashCard = el("div", "card");
            hashCard.appendChild(el("h3", "section-title", "Cryptographic Hashes"));
            ["md5", "sha1", "sha256"].forEach((algo) => {
                if (!data.hashes[algo]) return;
                const row = el("div", "hash-row");
                row.appendChild(el("span", "hash-label", algo.toUpperCase()));
                row.appendChild(el("span", "hash-val", data.hashes[algo]));
                row.appendChild(makeCopyButton(data.hashes[algo]));
                hashCard.appendChild(row);
            });
            panel.appendChild(hashCard);
        }
    }

    function renderPe(data) {
        const panel = document.getElementById("panel-pe");
        clearNode(panel);
        const pe = data.pe;
        if (!pe) {
            panel.appendChild(el("div", "card muted", "PE analysis was not enabled for this run."));
            return;
        }
        if (pe.error) {
            panel.appendChild(el("div", "card", `PE Inspection: ${pe.error}`));
            return;
        }

        const hdrCard = el("div", "card");
        hdrCard.appendChild(el("h3", "section-title", "PE Headers"));
        const dl = el("dl", "kv-grid");
        [
            ["Entry Point", pe.entry_point || "N/A"],
            ["Image Base", pe.image_base || "N/A"],
            ["Machine", pe.machine || "N/A"],
            ["Sections", String(pe.number_of_sections ?? "N/A")],
            ["Timestamp", formatUtcTimestamp(pe.timestamp)],
            ["Overlay Size", `${pe.overlay_size ?? 0} bytes`],
        ].forEach(([k, v]) => {
            const box = el("div", "kv-item");
            box.appendChild(el("dt", null, k));
            box.appendChild(el("dd", null, v));
            dl.appendChild(box);
        });
        hdrCard.appendChild(dl);
        panel.appendChild(hdrCard);

        // Sections table
        const secCard = el("div", "card");
        secCard.appendChild(el("h3", "section-title", `PE Sections (${(pe.sections || []).length})`));
        if (!pe.sections || pe.sections.length === 0) {
            secCard.appendChild(el("p", "muted", "No sections present."));
        } else {
            const wrap = el("div", "table-wrap");
            const table = el("table", "data-table");
            const thead = el("thead");
            const headRow = el("tr");
            ["Name", "Virtual Addr", "Virtual Size", "Raw Size", "Entropy"].forEach((h) => headRow.appendChild(el("th", null, h)));
            thead.appendChild(headRow);
            table.appendChild(thead);
            const tbody = el("tbody");
            pe.sections.forEach((sec) => {
                const tr = el("tr");
                tr.appendChild(el("td", "mono", sec.name || "(unnamed)"));
                tr.appendChild(el("td", "mono", sec.virtual_address));
                tr.appendChild(el("td", "mono", sec.virtual_size));
                tr.appendChild(el("td", "mono", sec.raw_size));

                const entTd = el("td");
                const entBox = el("div", "entropy-cell");
                const entVal = Number(sec.entropy || 0);
                const bar = el("div", "entropy-bar");
                const barFill = el("span");
                barFill.style.width = `${Math.min(100, (entVal / 8) * 100)}%`;
                barFill.style.background = entVal > 7.5 ? "var(--red)" : entVal > 7.0 ? "var(--amber)" : "var(--green)";
                bar.appendChild(barFill);
                entBox.appendChild(bar);
                entBox.appendChild(el("span", "mono", entVal.toFixed(2)));
                if (entVal > 7.0) {
                    entBox.appendChild(el("span", "badge badge-medium", "High"));
                }
                entTd.appendChild(entBox);
                tr.appendChild(entTd);
                tbody.appendChild(tr);
            });
            table.appendChild(tbody);
            wrap.appendChild(table);
            secCard.appendChild(wrap);
        }
        panel.appendChild(secCard);

        // Imports
        const impCard = el("div", "card");
        impCard.appendChild(el("h3", "section-title", `PE Imports (${(pe.imports || []).length} DLLs)`));
        if (!pe.imports || pe.imports.length === 0) {
            impCard.appendChild(el("p", "muted", "No import directory entries found."));
        } else {
            const search = el("input", "search-input");
            search.placeholder = "Filter DLLs or imported APIs…";
            search.style.marginBottom = "12px";
            impCard.appendChild(search);

            const listWrap = el("div");
            const renderImportList = (query) => {
                clearNode(listWrap);
                const q = query.trim().toLowerCase();
                pe.imports.forEach((entry) => {
                    const dll = entry.dll || "(unknown DLL)";
                    const funcs = entry.functions || [];
                    const filteredFuncs = q
                        ? (dll.toLowerCase().includes(q) ? funcs : funcs.filter((f) => f.toLowerCase().includes(q)))
                        : funcs;
                    if (q && !dll.toLowerCase().includes(q) && filteredFuncs.length === 0) return;

                    const det = el("details", "dll-item");
                    if (q) det.open = true;
                    det.appendChild(el("summary", null, `${dll} (${filteredFuncs.length} functions)`));
                    const pills = el("div", "fn-pills");
                    filteredFuncs.forEach((fn) => pills.appendChild(el("span", "fn-pill", fn)));
                    det.appendChild(pills);
                    listWrap.appendChild(det);
                });
                if (!listWrap.firstChild) {
                    listWrap.appendChild(el("p", "muted", "No matching imports."));
                }
            };
            search.addEventListener("input", () => renderImportList(search.value));
            renderImportList("");
            impCard.appendChild(listWrap);
        }
        panel.appendChild(impCard);

        // Exports & Resources
        if ((pe.exports && pe.exports.length) || (pe.resources && pe.resources.length)) {
            const extraCard = el("div", "card");
            if (pe.exports && pe.exports.length) {
                extraCard.appendChild(el("h3", "section-title", `PE Exports (${pe.exports.length})`));
                const pills = el("div", "fn-pills");
                pe.exports.forEach((exp) => pills.appendChild(el("span", "fn-pill", exp)));
                extraCard.appendChild(pills);
            }
            if (pe.resources && pe.resources.length) {
                const resTitle = el("h3", "section-title", `PE Resources (${pe.resources.length})`);
                if (pe.exports && pe.exports.length) resTitle.style.marginTop = "16px";
                extraCard.appendChild(resTitle);
                const wrap = el("div", "table-wrap");
                const table = el("table", "data-table");
                const thead = el("thead");
                const hr = el("tr");
                ["Type", "ID", "Language", "Size"].forEach((h) => hr.appendChild(el("th", null, h)));
                thead.appendChild(hr);
                table.appendChild(thead);
                const tbody = el("tbody");
                pe.resources.forEach((r) => {
                    const tr = el("tr");
                    tr.appendChild(el("td", null, r.type));
                    tr.appendChild(el("td", "mono", r.id));
                    tr.appendChild(el("td", "mono", r.language));
                    tr.appendChild(el("td", "mono", `${r.size} B`));
                    tbody.appendChild(tr);
                });
                table.appendChild(tbody);
                wrap.appendChild(table);
                extraCard.appendChild(wrap);
            }
            panel.appendChild(extraCard);
        }
    }

    function renderIocs(data) {
        const panel = document.getElementById("panel-iocs");
        clearNode(panel);
        const iocs = data.indicators;
        if (!iocs) {
            panel.appendChild(el("div", "card muted", "IOC extraction was not enabled for this run."));
            return;
        }
        const entries = Object.entries(iocs).filter(([, list]) => Array.isArray(list) && list.length > 0);
        if (entries.length === 0) {
            panel.appendChild(el("div", "card muted", "No indicators of compromise discovered in extracted strings."));
            return;
        }

        const card = el("div", "card");
        card.appendChild(el("h3", "section-title", "Extracted Indicators of Compromise"));

        const labels = {
            ips: "IPs",
            urls: "URLs",
            registry_keys: "Registry Keys",
            file_paths: "File Paths",
            powershell_commands: "PowerShell",
            emails: "Emails",
        };

        let selectedCategory = "all";
        const toolbar = el("div", "toolbar");
        const pillsWrap = el("div", "filter-pills");
        const search = el("input", "search-input");
        search.placeholder = "Filter indicators…";
        search.style.maxWidth = "260px";

        const list = el("ul", "ioc-list");

        const renderList = () => {
            clearNode(list);
            const q = search.value.trim().toLowerCase();
            entries.forEach(([cat, values]) => {
                if (selectedCategory !== "all" && selectedCategory !== cat) return;
                values.forEach((val) => {
                    if (q && !String(val).toLowerCase().includes(q)) return;
                    const li = el("li", "ioc-item");
                    const left = el("div");
                    left.appendChild(el("span", "badge badge-info", labels[cat] || cat));
                    const spanVal = el("span", "mono", ` ${val}`);
                    spanVal.style.marginLeft = "8px";
                    left.appendChild(spanVal);
                    li.appendChild(left);
                    li.appendChild(makeCopyButton(val));
                    list.appendChild(li);
                });
            });
            if (!list.firstChild) {
                list.appendChild(el("li", "muted", "No indicators match the current filter."));
            }
        };

        const makeFilterPill = (cat, text) => {
            const btn = el("button", `filter-pill${selectedCategory === cat ? " active" : ""}`, text);
            btn.type = "button";
            btn.addEventListener("click", () => {
                selectedCategory = cat;
                pillsWrap.querySelectorAll(".filter-pill").forEach((p) => p.classList.remove("active"));
                btn.classList.add("active");
                renderList();
            });
            return btn;
        };

        const total = entries.reduce((sum, [, arr]) => sum + arr.length, 0);
        pillsWrap.appendChild(makeFilterPill("all", `All (${total})`));
        entries.forEach(([cat, arr]) => {
            pillsWrap.appendChild(makeFilterPill(cat, `${labels[cat] || cat} (${arr.length})`));
        });

        search.addEventListener("input", renderList);
        toolbar.appendChild(pillsWrap);
        toolbar.appendChild(search);
        card.appendChild(toolbar);
        card.appendChild(list);
        renderList();
        panel.appendChild(card);
    }

    function renderYaraAndPacking(data) {
        const panel = document.getElementById("panel-yara");
        clearNode(panel);

        // YARA
        const yaraCard = el("div", "card");
        yaraCard.appendChild(el("h3", "section-title", "YARA Rule Matches"));
        const yara = data.yara;
        if (!yara) {
            yaraCard.appendChild(el("p", "muted", "YARA scanning was not enabled for this run."));
        } else {
            if (Array.isArray(yara.errors) && yara.errors.length > 0) {
                const errBox = el("div", "alert alert-error");
                errBox.style.marginTop = "0";
                errBox.style.marginBottom = "12px";
                errBox.textContent = yara.errors.join(" | ");
                yaraCard.appendChild(errBox);
            }
            const matches = yara.matched_rules || [];
            if (matches.length === 0) {
                yaraCard.appendChild(el("p", "muted", "No YARA rules matched."));
            } else {
                matches.forEach((m) => {
                    const box = el("div", "finding-card");
                    const head = el("div", "finding-head");
                    head.appendChild(el("span", "finding-title mono", m.rule || "Unknown Rule"));
                    const badges = el("div");
                    const sev = (m.meta && m.meta.severity) || "info";
                    badges.appendChild(el("span", `badge ${severityBadgeClass(sev)}`, sev));
                    box.appendChild(head);
                    head.appendChild(badges);

                    if (m.meta && m.meta.description) {
                        box.appendChild(el("p", "muted", m.meta.description));
                    }
                    if (Array.isArray(m.tags) && m.tags.length > 0) {
                        const tagsP = el("p", "muted", `Tags: ${m.tags.join(", ")} · Namespace: ${m.namespace || "default"}`);
                        box.appendChild(tagsP);
                    }
                    if (Array.isArray(m.matched_strings_summary) && m.matched_strings_summary.length > 0) {
                        const pills = el("div", "fn-pills");
                        m.matched_strings_summary.forEach((item) => {
                            const label = item.count > 1 ? `${item.string} (x${item.count})` : item.string;
                            pills.appendChild(el("span", "fn-pill", label));
                        });
                        box.appendChild(pills);
                    }
                    yaraCard.appendChild(box);
                });
            }
        }
        panel.appendChild(yaraCard);

        // Packing
        const packCard = el("div", "card");
        packCard.appendChild(el("h3", "section-title", "Packing Heuristics"));
        const packing = data.packing;
        if (!packing) {
            packCard.appendChild(el("p", "muted", "Packing detection was not enabled for this run."));
        } else if (!packing.is_pe) {
            packCard.appendChild(el("p", "muted", "Target file is not a valid PE binary."));
        } else {
            const dl = el("dl", "kv-grid");
            [
                ["Packing Score", `${Number(packing.score || 0).toFixed(2)} / 100`],
                ["Packing Level", packing.level || "Low"],
                ["Total Sections", String(packing.total_sections ?? 0)],
                ["YARA Packing Matches", String((packing.yara_matched || []).length)],
            ].forEach(([k, v]) => {
                const item = el("div", "kv-item");
                item.appendChild(el("dt", null, k));
                item.appendChild(el("dd", null, v));
                dl.appendChild(item);
            });
            packCard.appendChild(dl);

            if (Array.isArray(packing.high_entropy_sections) && packing.high_entropy_sections.length > 0) {
                const sub = el("h4", "section-title", "High-Entropy Sections (> 7.0)");
                sub.style.marginTop = "14px";
                packCard.appendChild(sub);
                const pills = el("div", "fn-pills");
                packing.high_entropy_sections.forEach((s) => {
                    pills.appendChild(el("span", "fn-pill", `${s.name}: ${Number(s.entropy).toFixed(2)}`));
                });
                packCard.appendChild(pills);
            }
        }
        panel.appendChild(packCard);
    }

    function renderStrings(data) {
        const panel = document.getElementById("panel-strings");
        clearNode(panel);
        const card = el("div", "card");
        card.appendChild(el("h3", "section-title", "Extracted Strings Preview"));
        if (!Array.isArray(data.strings)) {
            card.appendChild(el("p", "muted", "Enable 'Strings Preview' before analyzing to inspect ASCII and UTF-16LE strings."));
            panel.appendChild(card);
            return;
        }
        card.appendChild(
            el(
                "p",
                "muted",
                `Showing ${data.strings.length} of ${data.strings_total ?? data.strings.length} unique strings.`
            )
        );
        const search = el("input", "search-input");
        search.placeholder = "Filter strings…";
        search.style.marginBottom = "10px";
        card.appendChild(search);

        const box = el("div", "strings-box");
        const renderLines = (q) => {
            clearNode(box);
            const needle = q.trim().toLowerCase();
            let count = 0;
            data.strings.forEach((s) => {
                if (needle && !s.toLowerCase().includes(needle)) return;
                box.appendChild(el("div", "strings-line", s));
                count += 1;
            });
            if (count === 0) {
                box.appendChild(el("div", "muted", "No strings match your filter."));
            }
        };
        search.addEventListener("input", () => renderLines(search.value));
        renderLines("");
        card.appendChild(box);
        panel.appendChild(card);
    }

    function renderIntelAndAi(data) {
        const panel = document.getElementById("panel-intel");
        clearNode(panel);

        // VirusTotal
        const vtCard = el("div", "card");
        vtCard.appendChild(el("h3", "section-title", "VirusTotal Hash Reputation"));
        const vt = data.vt;
        if (!vt) {
            vtCard.appendChild(el("p", "muted", "VirusTotal lookup was not enabled for this run."));
        } else if (vt.status === "found") {
            const dl = el("dl", "kv-grid");
            [
                ["Malicious", String(vt.malicious ?? 0)],
                ["Suspicious", String(vt.suspicious ?? 0)],
                ["Undetected", String(vt.undetected ?? 0)],
                ["Harmless", String(vt.harmless ?? 0)],
                ["Total Engines", String(vt.total_engines ?? 0)],
            ].forEach(([k, v]) => {
                const item = el("div", "kv-item");
                item.appendChild(el("dt", null, k));
                item.appendChild(el("dd", null, v));
                dl.appendChild(item);
            });
            vtCard.appendChild(dl);
            if (vt.permalink) {
                const p = el("p");
                p.style.marginTop = "10px";
                const link = el("a", null, "Open VirusTotal Report ↗");
                link.href = vt.permalink;
                link.target = "_blank";
                link.rel = "noopener noreferrer";
                link.style.color = "var(--accent)";
                p.appendChild(link);
                vtCard.appendChild(p);
            }
        } else if (vt.status === "not_found") {
            vtCard.appendChild(el("p", "muted", "File hash not found in VirusTotal database."));
        } else {
            const err = el("div", "alert alert-error", vt.error || "VirusTotal lookup failed.");
            err.style.marginTop = "0";
            vtCard.appendChild(err);
        }
        panel.appendChild(vtCard);

        // Gemini AI
        const aiCard = el("div", "card");
        aiCard.appendChild(el("h3", "section-title", "Gemini AI Assessment"));
        if (data.ai_error) {
            const err = el("div", "alert alert-error", data.ai_error);
            err.style.marginTop = "0";
            aiCard.appendChild(err);
        } else if (!data.ai || !data.ai.assessment) {
            aiCard.appendChild(el("p", "muted", "Gemini AI assessment was not enabled for this run."));
        } else {
            const assessment = data.ai.assessment;
            const summaryObj = assessment.ai_analysis || {};

            const head = el("div", "finding-head");
            const badgeWrap = el("div");
            badgeWrap.appendChild(el("span", `badge ${severityBadgeClass(summaryObj.verdict)}`, summaryObj.verdict || "inconclusive"));
            const confBadge = el("span", "badge badge-info", `${summaryObj.confidence || "N/A"} confidence`);
            confBadge.style.marginLeft = "8px";
            badgeWrap.appendChild(confBadge);
            head.appendChild(badgeWrap);
            head.appendChild(el("span", "muted mono", data.ai.model || ""));
            aiCard.appendChild(head);

            aiCard.appendChild(el("p", null, summaryObj.summary || "No summary provided."));

            const findings = assessment.findings || summaryObj.findings || [];
            if (Array.isArray(findings) && findings.length > 0) {
                const fTitle = el("h4", "section-title", `Findings (${findings.length})`);
                fTitle.style.marginTop = "14px";
                aiCard.appendChild(fTitle);
                findings.forEach((f) => {
                    const fBox = el("div", "finding-card");
                    const fHead = el("div", "finding-head");
                    fHead.appendChild(el("span", "finding-title", f.title || "Finding"));
                    const fBadges = el("div");
                    fBadges.appendChild(el("span", `badge ${severityBadgeClass(f.severity)}`, f.severity || "low"));
                    fHead.appendChild(fBadges);
                    fBox.appendChild(fHead);
                    if (f.interpretation) fBox.appendChild(el("p", null, f.interpretation));
                    if (Array.isArray(f.evidence) && f.evidence.length > 0) {
                        const ul = el("ul");
                        f.evidence.forEach((ev) => {
                            ul.appendChild(el("li", "muted", `${String(ev.source || "").toUpperCase()}: ${ev.detail || ""}`));
                        });
                        fBox.appendChild(ul);
                    }
                    if (f.limitations) fBox.appendChild(el("p", "muted", `Limitation: ${f.limitations}`));
                    aiCard.appendChild(fBox);
                });
            }

            if (Array.isArray(assessment.recommendations) && assessment.recommendations.length > 0) {
                const rTitle = el("h4", "section-title", "Recommendations");
                rTitle.style.marginTop = "14px";
                aiCard.appendChild(rTitle);
                const ul = el("ul");
                assessment.recommendations.forEach((rec) => ul.appendChild(el("li", null, rec)));
                aiCard.appendChild(ul);
            }
        }
        panel.appendChild(aiCard);
    }

    loadConfig();
})();
