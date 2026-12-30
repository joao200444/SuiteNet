(function () {
  const h = SN.h;
  const SEVERITIES = ["Alta", "Media", "Baixa", "Info"];
  let hostBox, checkBox, authorized, table, bar, statusLine, detailHost, startButton, stopButton;
  let jobId = null;
  let stopPolling = null;
  const pickedHosts = new Set();
  const pickedChecks = new Set();

  function checkRow(label, checked, onchange, hint) {
    const input = h("input", { type: "checkbox", checked, onchange: (event) => onchange(event.target.checked) });
    return h("label", { style: { display: "flex", gap: "9px", alignItems: "center", padding: "5px 2px", cursor: "pointer" } }, input, h("span", {}, label), hint ? h("span", { class: "hint" }, hint) : null);
  }

  async function loadHosts() {
    const result = await SN.try("history_hosts");
    if (!result) return;
    if (!result.items.length) {
      hostBox.replaceChildren(h("div", { class: "hint" }, "Navegue pelo proxy ou rode o Crawler para aparecerem hosts aqui."));
      return;
    }
    hostBox.replaceChildren(
      ...result.items.map((item) => checkRow(item.host, pickedHosts.has(item.host), (on) => { if (on) pickedHosts.add(item.host); else pickedHosts.delete(item.host); }, `${item.count} req`))
    );
  }

  async function loadChecks() {
    const result = await SN.try("active_checks");
    if (!result) return;
    for (const item of result.checks) if (item.default) pickedChecks.add(item.id);
    checkBox.replaceChildren(
      ...result.checks.map((item) =>
        checkRow(item.label, item.default, (on) => { if (on) pickedChecks.add(item.id); else pickedChecks.delete(item.id); }, item.id === "sqli_time" ? "lento" : item.id === "ssrf" ? "precisa do Collaborator" : "")
      )
    );
  }

  async function start() {
    const result = await SN.try("active_start", { hosts: [...pickedHosts], checks: [...pickedChecks], authorized: authorized.checked });
    if (!result) return;
    jobId = result.id;
    table.clear();
    detailHost.replaceChildren(SN.empty("active", "Selecione um achado"));
    startButton.disabled = true;
    stopButton.disabled = false;
    if (stopPolling) stopPolling();
    stopPolling = SN.pollJob(jobId, {
      onRows: (rows) => table.append(rows.map((row) => ({ ...row, id: row.n }))),
      onStatus: (status) => {
        const percent = status.total ? Math.round((status.done / status.total) * 100) : 0;
        bar.firstChild.style.width = `${status.state === "executando" ? percent : 100}%`;
        statusLine.textContent = `${status.state} · ${status.done}/${status.total} requisições-base · ${table.size} achado(s) · ${status.message}`;
        if (status.state !== "executando") {
          startButton.disabled = false;
          stopButton.disabled = true;
        }
      },
    });
  }

  async function stop() {
    if (jobId != null) await SN.try("job_stop", jobId);
  }

  async function showFinding(row) {
    if (!row) return;
    const reqViewer = SN.viewer({ title: "Requisição enviada", empty: "Sem requisição" });
    const respViewer = SN.viewer({ title: "Resposta", render: true, empty: "Sem resposta" });
    if (row.entry) {
      const info = await SN.try("history_detail", row.entry);
      if (info) {
        reqViewer.set(info.detail.req);
        respViewer.set(info.detail.resp);
      }
    }
    detailHost.replaceChildren(
      h(
        "div",
        { class: "card" },
        h("h3", {}, row.name),
        h(
          "div",
          { class: "kv" },
          h("span", {}, "Severidade"), h("span", {}, SN.severityPill(row.severity), ` · confiança ${row.confidence}`),
          h("span", {}, "URL"), h("span", { class: "h-dim" }, row.url),
          h("span", {}, "Parâmetro"), h("span", {}, row.param || "-"),
          h("span", {}, "Payload"), h("span", { class: "code", style: { padding: "2px 6px", border: 0, wordBreak: "break-all" } }, row.payload || "-"),
          h("span", {}, "Evidência"), h("span", {}, row.detail)
        ),
        h("div", { class: "toolbar", style: { marginTop: "10px" } }, SN.btn("Abrir no Repeater", { icon: "repeater", onclick: async () => { const info = await SN.try("history_detail", row.entry); if (info) SN.sendTo.repeater(info.detail); } }))
      ),
      h("div", { class: "split", style: { flex: 1, minHeight: 0 } }, reqViewer.el, respViewer.el)
    );
  }

  SN.register("active", {
    label: "Scan ativo",
    title: "Scanner ativo",
    subtitle: "Testes de injeção e configuração enviados aos hosts que você autorizar",
    fill: true,
    build(root) {
      hostBox = h("div", { style: { maxHeight: "150px", overflow: "auto" } });
      checkBox = h("div");
      authorized = h("input", { type: "checkbox" });
      bar = h("div", { class: "bar" }, h("i", { style: { width: "0%" } }));
      statusLine = h("span", { class: "hint" }, "Escolha os hosts e os testes");
      startButton = SN.btn("Iniciar scan", { cls: "primary", icon: "active", onclick: start });
      stopButton = SN.btn("Parar", { cls: "danger", icon: "stop", onclick: stop });
      stopButton.disabled = true;
      detailHost = h("div", { class: "pane", style: { flex: 1.2, gap: "10px" } }, SN.empty("active", "Selecione um achado"));
      table = SN.table({
        key: "id",
        columns: [
          { key: "severity", label: "Severidade", width: "110px", render: (row) => SN.severityPill(row.severity), sortValue: (row) => SEVERITIES.indexOf(row.severity) },
          { key: "name", label: "Achado" },
          { key: "host", label: "Host", width: "150px" },
          { key: "path", label: "Caminho", mono: true },
          { key: "param", label: "Parâmetro", width: "120px", cls: () => "dim mono" },
        ],
        onSelect: showFinding,
      });
      root.append(
        h(
          "div",
          { class: "grid", style: { gridTemplateColumns: "1fr 1fr 1.1fr", flex: "none" } },
          h("div", { class: "card" }, h("h3", {}, SN.icon("globe"), "Hosts do histórico"), hostBox),
          h("div", { class: "card" }, h("h3", {}, SN.icon("active"), "Testes"), checkBox),
          h(
            "div",
            { class: "card glow" },
            h("h3", {}, SN.icon("lock"), "Autorização"),
            h("p", { class: "hint", style: { marginTop: 0 } }, "O scan ativo envia payloads de ataque ao servidor. Use apenas em sistemas seus ou com autorização por escrito."),
            h("label", { style: { display: "flex", gap: "9px", alignItems: "center", marginBottom: "12px", cursor: "pointer" } }, authorized, h("b", {}, "Tenho autorização para testar os hosts marcados")),
            h("div", { class: "toolbar" }, startButton, stopButton)
          )
        ),
        h("div", { class: "toolbar", style: { flex: "none" } }, bar, statusLine),
        h("div", { class: "split", style: { flex: 1, minHeight: 0 } }, h("div", { style: { flex: 1, display: "flex", minWidth: 0 } }, table.el), detailHost)
      );
      loadChecks();
    },
    show: loadHosts,
  });
})();
