(function () {
  const h = SN.h;

  function listTab(spec) {
    const table = SN.table({
      key: "n",
      columns: spec.columns,
      onDouble: async (row) => {
        if (!row.entry) return;
        const info = await SN.try("history_detail", row.entry);
        if (info) SN.sendTo.repeater(info.detail);
      },
    });
    const count = h("span", { class: "hint" }, spec.idle);
    async function run() {
      const result = await SN.try(spec.method, ...(spec.args ? [spec.args()] : []));
      if (!result) return;
      table.setRows(result.rows.map((row, index) => ({ ...row, n: index + 1 })));
      count.textContent = `${result.rows.length} resultado(s)${result.rows.length ? " · duplo clique abre no Repeater" : ""}`;
    }
    const toolbar = h("div", { class: "toolbar", style: { flex: "none" } }, ...(spec.controls || []), SN.btn(spec.button, { cls: "primary", icon: spec.icon || "search", onclick: run }), count);
    return h("div", { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } }, toolbar, h("div", { style: { flex: 1, minHeight: 0, display: "flex" } }, table.el));
  }

  function searchTab() {
    const query = h("input", { type: "text", placeholder: "texto ou expressão regular", style: { width: "300px" } });
    const regex = h("input", { type: "checkbox" });
    const nocase = h("input", { type: "checkbox" });
    const negate = h("input", { type: "checkbox" });
    const side = h("select", {}, h("option", { value: "both" }, "Requisição e resposta"), h("option", { value: "req" }, "Só requisição"), h("option", { value: "resp" }, "Só resposta"));
    const part = h("select", {}, h("option", { value: "all" }, "Tudo"), h("option", { value: "headers" }, "Só cabeçalhos"), h("option", { value: "body" }, "Só corpo"));
    const label = (text, node) => h("label", { style: { display: "flex", gap: "6px", alignItems: "center" } }, node, h("span", {}, text));
    query.addEventListener("keydown", (event) => { if (event.key === "Enter") event.target.closest(".toolbar").querySelector(".btn.primary").click(); });
    return listTab({
      method: "search_run",
      button: "Buscar",
      idle: "Procura em todo o histórico capturado",
      args: () => ({ query: query.value, regex: regex.checked, case: !nocase.checked, negate: negate.checked, part: part.value, sides: side.value === "both" ? ["req", "resp"] : [side.value] }),
      controls: [query, side, part, label("Regex", regex), label("Ignorar caixa", nocase), label("Inverter", negate)],
      columns: [
        { key: "status", label: "Status", width: "88px", render: (row) => SN.statusPill(row.status, "") },
        { key: "method", label: "Método", width: "90px", render: (row) => SN.methodBadge(row.method) },
        { key: "host", label: "Host", width: "170px" },
        { key: "path", label: "Caminho", mono: true, width: "230px" },
        { key: "hits", label: "Achados", width: "80px", cls: () => "dim" },
        { key: "snippet", label: "Trecho", mono: true, cls: () => "dim" },
      ],
    });
  }

  SN.register("engage", {
    label: "Ferramentas",
    title: "Ferramentas de engajamento",
    subtitle: "Busca, comentários, scripts, parâmetros e visão geral do alvo",
    fill: true,
    build(root) {
      const tabs = SN.tabs([
        { id: "search", label: "Busca", content: searchTab() },
        {
          id: "comments",
          label: "Comentários",
          content: listTab({
            method: "comments_run",
            button: "Procurar comentários",
            idle: "HTML, JavaScript e CSS. Os suspeitos (senha, token, TODO) vêm primeiro.",
            columns: [
              { key: "interesting", label: "Suspeito", width: "90px", render: (row) => (row.interesting ? SN.severityPill("Media") : "") },
              { key: "kind", label: "Tipo", width: "70px", cls: () => "dim" },
              { key: "host", label: "Host", width: "170px" },
              { key: "path", label: "Caminho", mono: true, width: "200px" },
              { key: "comment", label: "Comentário", mono: true },
            ],
          }),
        },
        {
          id: "scripts",
          label: "Scripts",
          content: listTab({
            method: "scripts_run",
            button: "Listar scripts",
            idle: "Scripts externos, locais e inline das páginas capturadas",
            columns: [
              { key: "kind", label: "Origem", width: "90px", render: (row) => h("span", { class: `chip ${row.kind === "externo" ? "on" : ""}` }, row.kind) },
              { key: "host", label: "Página (host)", width: "170px" },
              { key: "path", label: "Página", mono: true, width: "200px" },
              { key: "src", label: "Script", mono: true },
            ],
          }),
        },
        {
          id: "params",
          label: "Parâmetros",
          content: listTab({
            method: "params_run",
            button: "Mapear parâmetros",
            idle: "Todos os parâmetros vistos em query, formulário, JSON e cookies",
            columns: [
              { key: "name", label: "Nome", mono: true, width: "200px" },
              { key: "count", label: "Vezes", width: "80px", cls: () => "dim" },
              { key: "where", label: "Onde", width: "170px" },
              { key: "hosts", label: "Hosts", width: "200px", cls: () => "dim" },
              { key: "samples", label: "Exemplos", mono: true, cls: () => "dim" },
            ],
          }),
        },
        {
          id: "analyze",
          label: "Visão do alvo",
          content: listTab({
            method: "analyze_run",
            button: "Analisar alvos",
            icon: "target",
            idle: "Resumo por host: tráfego, caminhos, parâmetros e erros",
            columns: [
              { key: "host", label: "Host" },
              { key: "tls", label: "HTTPS", width: "80px", render: (row) => (row.tls ? "sim" : "não") },
              { key: "requests", label: "Requisições", width: "110px", cls: () => "dim" },
              { key: "paths", label: "Caminhos", width: "100px", cls: () => "dim" },
              { key: "params", label: "Parâmetros", width: "100px", cls: () => "dim" },
              { key: "errors", label: "Erros 4xx/5xx", width: "120px", cls: () => "dim" },
            ],
          }),
        },
      ], { initial: "search" });
      root.append(tabs.el);
    },
  });
})();
