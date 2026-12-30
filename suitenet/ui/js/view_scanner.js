(function () {
  const h = SN.h;
  let table, count, detailHost;
  const SEVERITIES = ["Alta", "Media", "Baixa", "Info"];

  async function run() {
    const result = await SN.try("scanner_run");
    if (!result) return;
    const rows = result.issues.map((issue, index) => ({ ...issue, id: index + 1 }));
    table.setRows(rows);
    const totals = SEVERITIES.map((level) => `${level}: ${rows.filter((row) => row.severity === level).length}`);
    count.textContent = `${rows.length} achado(s) · ${totals.join(" · ")}`;
    detailHost.replaceChildren(h("div", { class: "empty" }, "Selecione um achado"));
  }

  async function show(row) {
    if (!row) return;
    const info = await SN.try("history_detail", row.entry);
    const viewer = SN.viewer({ title: "Resposta relacionada", render: true });
    if (info) viewer.set(info.detail.resp);
    detailHost.replaceChildren(
      h(
        "div",
        { class: "card" },
        h("h3", {}, row.name),
        h(
          "div",
          { class: "kv" },
          h("span", {}, "Severidade"), h("span", { class: `sev-${row.severity}` }, row.severity),
          h("span", {}, "Confiança"), h("span", {}, row.confidence),
          h("span", {}, "URL"), h("span", { class: "h-dim" }, row.url),
          h("span", {}, "Evidência"), h("span", { class: "code", style: { padding: "2px 6px", border: 0 } }, row.detail)
        )
      ),
      h("div", { style: { flex: 1, minHeight: 0, display: "flex" } }, viewer.el)
    );
  }

  SN.register("scanner", {
    label: "Scanner",
    icon: "✦",
    title: "Scanner passivo",
    fill: true,
    build(root) {
      count = h("span", { class: "hint" }, "Execute a análise sobre o histórico capturado");
      detailHost = h("div", { class: "pane", style: { flex: 1 } }, h("div", { class: "empty" }, "Selecione um achado"));
      table = SN.table({
        key: "id",
        columns: [
          { key: "severity", label: "Severidade", width: "110px", render: (row) => SN.severityPill(row.severity), sortValue: (row) => SEVERITIES.indexOf(row.severity) },
          { key: "name", label: "Achado" },
          { key: "host", label: "Host", width: "180px" },
          { key: "path", label: "Caminho", mono: true },
          { key: "confidence", label: "Confiança", width: "90px" },
        ],
        onSelect: show,
      });
      root.append(
        h("div", { class: "toolbar" }, SN.btn("Analisar histórico", { cls: "primary", icon: "scanner", onclick: run }), count, h("span", { class: "grow" }), h("span", { class: "hint" }, "Análise passiva: não envia nenhuma requisição")),
        h("div", { class: "split" }, h("div", { style: { flex: 1.2, display: "flex" } }, table.el), detailHost)
      );
    },
    show: run,
  });
})();
