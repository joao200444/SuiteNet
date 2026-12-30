(function () {
  const h = SN.h;
  const MARK = "§";
  const TYPES = [
    ["sniper", "Sniper · um conjunto, uma posição por vez"],
    ["battering", "Battering ram · mesmo payload em todas as posições"],
    ["pitchfork", "Pitchfork · um conjunto por posição, em paralelo"],
    ["cluster", "Cluster bomb · todas as combinações"],
  ];
  const TEMPLATE = "GET /buscar?q=§teste§ HTTP/1.1\r\nHost: exemplo.com\r\nUser-Agent: SuiteNet\r\n\r\n";
  let editor, host, port, tls, attackType, setsHost, concurrency, delay, grepArea, summary, tabs;
  let resultTable, reqViewer, respViewer, progress, status, poll = null, currentAttack = null, cursor = 0, enc = "utf-8";
  let sets = [];

  function countPositions() {
    const marks = (editor.text.match(new RegExp(MARK, "g")) || []).length;
    return Math.floor(marks / 2);
  }

  function neededSets() {
    const kind = attackType.value;
    if (kind === "sniper" || kind === "battering") return 1;
    return Math.max(1, Math.min(countPositions(), 8));
  }

  function makeSet(index) {
    const kind = h("select", {}, h("option", { value: "list" }, "Lista"), h("option", { value: "numbers" }, "Números"));
    const text = h("textarea", { class: "code", rows: 7, spellcheck: "false", placeholder: "um payload por linha" });
    const from = h("input", { type: "number", value: 0, style: { width: "90px" } });
    const to = h("input", { type: "number", value: 100, style: { width: "90px" } });
    const step = h("input", { type: "number", value: 1, style: { width: "70px" } });
    const pad = h("input", { type: "number", value: 0, style: { width: "70px" } });
    const prefix = h("input", { type: "text", style: { width: "110px" } });
    const suffix = h("input", { type: "text", style: { width: "110px" } });
    const urlencode = h("input", { type: "checkbox" });
    const b64 = h("input", { type: "checkbox" });
    const picker = h("input", { type: "file", style: { display: "none" } });
    picker.addEventListener("change", async () => {
      if (picker.files[0]) text.value = await picker.files[0].text();
    });
    const listBox = h("div", { class: "pane" }, text, h("div", { class: "toolbar" }, h("button", { class: "btn small", onclick: () => picker.click() }, "Carregar arquivo..."), picker));
    const numBox = h("div", { class: "toolbar" }, "de", from, "até", to, "passo", step, "zeros", pad);
    numBox.hidden = true;
    kind.addEventListener("change", () => {
      listBox.hidden = kind.value !== "list";
      numBox.hidden = kind.value !== "numbers";
    });
    const el = h(
      "div",
      { class: "card" },
      h("h3", {}, `Conjunto ${index + 1}`),
      h("div", { class: "toolbar" }, kind),
      listBox,
      numBox,
      h(
        "div",
        { class: "toolbar", style: { marginTop: "8px" } },
        "prefixo", prefix, "sufixo", suffix,
        h("label", { class: "switch" }, urlencode, h("span", { class: "track" }), h("span", { class: "label" }, "URL-encode")),
        h("label", { class: "switch" }, b64, h("span", { class: "track" }), h("span", { class: "label" }, "Base64"))
      )
    );
    return {
      el,
      read() {
        const base = { type: kind.value, prefix: prefix.value, suffix: suffix.value, urlencode: urlencode.checked, base64: b64.checked };
        if (kind.value === "numbers") return { ...base, from: Number(from.value), to: Number(to.value), step: Number(step.value), pad: Number(pad.value) };
        return { ...base, text: text.value };
      },
    };
  }

  function syncSets() {
    const wanted = neededSets();
    while (sets.length < wanted) sets.push(makeSet(sets.length));
    sets = sets.slice(0, wanted);
    setsHost.replaceChildren(...sets.map((item) => item.el));
    summary.textContent = `${countPositions()} posição(ões) marcada(s) · ${wanted} conjunto(s) de payloads`;
  }

  function autoMark() {
    let text = editor.text.split(MARK).join("");
    const cut = text.search(/\r?\n\r?\n/);
    const head = cut >= 0 ? text.slice(0, cut) : text;
    const tail = cut >= 0 ? text.slice(cut) : "";
    const lines = head.split(/\r?\n/);
    lines[0] = lines[0].replace(/([?&][^=&\s#]+=)([^&\s#]*)/g, (all, key, value) => `${key}${MARK}${value}${MARK}`);
    const mark = (body) => body.replace(/(^|&)([^=&\r\n]+=)([^&\r\n]*)/g, (all, lead, key, value) => `${lead}${key}${MARK}${value}${MARK}`);
    const tailParts = tail.match(/^(\r?\n\r?\n)([\s\S]*)$/);
    const separator = head.includes("\r\n") || tail.startsWith("\r\n") ? "\r\n" : "\n";
    const rebuilt = lines.join(separator) + (tailParts ? tailParts[1] + mark(tailParts[2]) : "");
    editor.set(rebuilt, enc);
    syncSets();
  }

  function buildSetup() {
    editor = SN.editor();
    editor.set(TEMPLATE);
    host = h("input", { type: "text", placeholder: "host", style: { width: "220px" } });
    port = h("input", { type: "number", value: 80, style: { width: "84px" } });
    tls = h("input", { type: "checkbox" });
    attackType = h("select", {}, TYPES.map(([id, label]) => h("option", { value: id }, label)));
    summary = h("span", { class: "hint" }, "");
    editor.el.addEventListener("input", syncSets);
    attackType.addEventListener("change", syncSets);
    tls.addEventListener("change", () => {
      if (Number(port.value) === 80 && tls.checked) port.value = 443;
      else if (Number(port.value) === 443 && !tls.checked) port.value = 80;
    });
    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      h(
        "div",
        { class: "toolbar" },
        host, h("span", {}, ":"), port,
        h("label", { class: "switch" }, tls, h("span", { class: "track" }), h("span", { class: "label" }, "HTTPS")),
        h("span", { class: "sep" }),
        attackType
      ),
      h(
        "div",
        { class: "toolbar" },
        h("button", { class: "btn small", onclick: () => { editor.wrapSelection(MARK); syncSets(); } }, "Adicionar §"),
        h("button", { class: "btn small", onclick: () => { editor.set(editor.text.split(MARK).join(""), enc); syncSets(); } }, "Limpar §"),
        h("button", { class: "btn small", onclick: autoMark }, "Auto §"),
        summary,
        h("span", { class: "grow" }),
        SN.btn("Iniciar ataque", { cls: "primary", icon: "intruder", onclick: start })
      ),
      h("div", { class: "pane" }, editor.el)
    );
  }

  function buildPayloads() {
    setsHost = h("div", { class: "grid g2", style: { overflow: "auto", alignContent: "start", flex: 1 } });
    concurrency = h("input", { type: "number", value: 5, min: 1, max: 100, style: { width: "80px" } });
    delay = h("input", { type: "number", value: 0, min: 0, style: { width: "90px" } });
    grepArea = h("textarea", { class: "code", rows: 3, spellcheck: "false", placeholder: "texto a procurar nas respostas, um por linha" });
    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      setsHost,
      h(
        "div",
        { class: "card" },
        h("div", { class: "toolbar" }, "Concorrência", concurrency, "Atraso (ms)", delay),
        h("div", { class: "pane-title", style: { marginTop: "10px" } }, "Grep · marcar respostas que contêm"),
        grepArea
      )
    );
  }

  function buildResults() {
    progress = h("div", { class: "bar" }, h("i", { style: { width: "0%" } }));
    status = h("span", { class: "hint" }, "Nenhum ataque executado");
    reqViewer = SN.viewer({ title: "Requisição enviada" });
    respViewer = SN.viewer({ title: "Resposta", render: true });
    resultTable = SN.table({ key: "n", columns: [{ key: "n", label: "#" }] });
    const holder = h("div", { style: { flex: "1.1", minHeight: 0, display: "flex" } }, resultTable.el);
    holder.id = "intruder-results";
    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      h("div", { class: "toolbar" }, status, h("span", { class: "grow" }), SN.btn("Parar", { cls: "small danger", icon: "stop", onclick: stop })),
      progress,
      holder,
      h("div", { class: "split", style: { flex: "1" } }, reqViewer.el, respViewer.el)
    );
  }

  function resultColumns(grepTerms) {
    const columns = [
      { key: "n", label: "#", width: "60px" },
      { key: "payload", label: "Payload", mono: true },
      { key: "status", label: "Status", width: "88px", render: (row) => SN.statusPill(row.status, row.error) },
      { key: "length", label: "Tamanho", width: "96px", render: (row) => SN.fmt.size(row.length), cls: () => "dim mono" },
      { key: "ms", label: "Tempo", width: "90px", render: (row) => SN.fmt.ms(row.ms), cls: () => "dim mono" },
    ];
    grepTerms.forEach((term, index) =>
      columns.push({
        key: `g${index}`,
        label: term.slice(0, 14),
        width: "90px",
        sortable: false,
        render: (row) => (row.grep[index] ? "✓" : ""),
        title: () => term,
      })
    );
    columns.push({ key: "error", label: "Erro", cls: () => "s5" });
    return columns;
  }

  function newResultTable(grepTerms) {
    resultTable = SN.table({
      key: "n",
      columns: resultColumns(grepTerms),
      onSelect: showResult,
    });
    const holder = document.getElementById("intruder-results");
    holder.replaceChildren(resultTable.el);
  }

  async function showResult(row) {
    if (!row || currentAttack == null) return;
    const result = await SN.try("intruder_detail", currentAttack, row.n);
    if (!result) return;
    reqViewer.set(result.detail.req);
    respViewer.set(result.detail.resp);
  }

  async function start() {
    if (!host.value.trim()) { SN.toast("Informe o host", "bad"); return; }
    const config = {
      text: editor.text,
      enc,
      host: host.value.trim(),
      port: Number(port.value),
      tls: tls.checked,
      attack: attackType.value,
      sets: sets.map((item) => item.read()),
      concurrency: Number(concurrency.value),
      delay_ms: Number(delay.value),
      grep: grepArea.value.split("\n").map((line) => line.trim()).filter(Boolean),
    };
    const result = await SN.try("intruder_start", config);
    if (!result) return;
    currentAttack = result.id;
    cursor = 0;
    newResultTable(config.grep);
    reqViewer.clear();
    respViewer.clear();
    tabs.activate("results");
    schedule();
  }

  async function stop() {
    if (currentAttack != null) await SN.try("intruder_stop", currentAttack);
  }

  function schedule() {
    clearTimeout(poll);
    poll = setTimeout(tick, 400);
  }

  async function tick() {
    if (currentAttack == null) return;
    const result = await SN.try("intruder_status", currentAttack, cursor);
    if (!result) return;
    cursor = result.next;
    resultTable.append(result.rows);
    const percent = result.total ? Math.min(100, (result.done / result.total) * 100) : 0;
    progress.firstChild.style.width = `${percent}%`;
    status.textContent = `Ataque #${result.id} · ${result.state} · ${result.done}/${result.total} · ${result.errors} erro(s) · ${result.elapsed}s`;
    if (result.state === "executando" || result.state === "preparando") schedule();
  }

  SN.register("intruder", {
    label: "Intruder",
    icon: "⚡",
    title: "Intruder",
    fill: true,
    build(root) {
      tabs = SN.tabs([
        { id: "setup", label: "Alvo e posições", content: buildSetup() },
        { id: "payloads", label: "Payloads", content: buildPayloads() },
        { id: "results", label: "Resultados", content: buildResults() },
      ]);
      root.append(tabs.el);
      syncSets();
    },
    load(seed) {
      host.value = seed.host || "";
      port.value = seed.port || 80;
      tls.checked = !!seed.tls;
      enc = seed.enc || "utf-8";
      editor.set(seed.text, enc);
      syncSets();
      tabs.activate("setup");
    },
  });
})();
