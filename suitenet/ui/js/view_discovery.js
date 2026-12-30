(function () {
  const h = SN.h;

  function runner(spec) {
    const fields = {};
    let jobId = null;
    let stopPolling = null;
    const bar = h("div", { class: "bar" }, h("i", { style: { width: "0%" } }));
    const statusLine = h("span", { class: "hint" }, spec.idle);
    const startButton = SN.btn(spec.startLabel, { cls: "primary", icon: spec.icon });
    const stopButton = SN.btn("Parar", { cls: "danger", icon: "stop" });
    stopButton.disabled = true;
    const table = SN.table({
      key: "n",
      columns: spec.columns,
      onDouble: async (row) => {
        if (!row.entry) return;
        const info = await SN.try("history_detail", row.entry);
        if (info) SN.sendTo.repeater(info.detail);
      },
    });

    const form = h(
      "div",
      { class: "card" },
      h("h3", {}, SN.icon(spec.icon), spec.title),
      h("div", { class: "form" }, ...spec.fields.flatMap(([key, label, element]) => {
        fields[key] = element;
        return [h("label", { class: "k" }, label), element];
      })),
      h("div", { class: "toolbar", style: { marginTop: "12px" } }, startButton, stopButton)
    );

    async function start() {
      const config = {};
      for (const [key, element] of Object.entries(fields)) config[key] = element.type === "number" ? Number(element.value) : element.value.trim();
      const result = await SN.try(spec.method, config);
      if (!result) return;
      jobId = result.id;
      table.clear();
      startButton.disabled = true;
      stopButton.disabled = false;
      if (stopPolling) stopPolling();
      stopPolling = SN.pollJob(jobId, {
        onRows: (rows) => table.append(rows),
        onStatus: (status) => {
          const percent = status.total ? Math.round((status.done / status.total) * 100) : 0;
          bar.firstChild.style.width = `${status.state === "executando" ? percent : 100}%`;
          statusLine.textContent = `${status.state} · ${status.done}/${status.total} · ${table.size} resultado(s) ${status.message ? "· " + status.message : ""}`;
          if (status.state !== "executando") {
            startButton.disabled = false;
            stopButton.disabled = true;
          }
        },
      });
    }

    startButton.addEventListener("click", start);
    stopButton.addEventListener("click", () => jobId != null && SN.try("job_stop", jobId));

    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      form,
      h("div", { class: "toolbar", style: { flex: "none" } }, bar, statusLine),
      h("div", { style: { flex: 1, minHeight: 0, display: "flex" } }, table.el)
    );
  }

  function input(type, value, width, placeholder) {
    return h("input", { type, value, placeholder: placeholder || "", style: { width: width || "320px" } });
  }

  SN.register("discovery", {
    label: "Crawler",
    title: "Crawler e descoberta de conteúdo",
    subtitle: "Mapeie links e formulários e procure caminhos escondidos",
    fill: true,
    build(root) {
      const crawler = runner({
        title: "Crawler",
        icon: "discovery",
        method: "crawl_start",
        startLabel: "Iniciar crawler",
        idle: "Informe a URL inicial. Só o mesmo host é percorrido.",
        fields: [
          ["url", "URL inicial", input("text", "", "340px", "https://seu-site.com/")],
          ["depth", "Profundidade", input("number", "3", "90px")],
          ["max_pages", "Máximo de páginas", input("number", "150", "90px")],
          ["cookie", "Cookie (opcional)", input("text", "", "340px", "sessao=...")],
        ],
        columns: [
          { key: "status", label: "Status", width: "88px", render: (row) => (row.status ? SN.statusPill(row.status, row.error) : h("span", { class: "chip" }, "form")) },
          { key: "url", label: "URL", mono: true },
          { key: "type", label: "Tipo", width: "170px", cls: () => "dim" },
          { key: "length", label: "Tamanho", width: "96px", render: (row) => (row.status ? SN.fmt.size(row.length) : ""), cls: () => "dim mono" },
          { key: "forms", label: "Forms/Campos", width: "110px", cls: () => "dim" },
          { key: "from", label: "Encontrado em", mono: true, cls: () => "dim" },
        ],
      });
      const discovery = runner({
        title: "Descoberta de conteúdo",
        icon: "discovery",
        method: "discover_start",
        startLabel: "Iniciar descoberta",
        idle: "Testa uma lista de caminhos comuns e ignora falsos positivos de página 404 disfarçada.",
        fields: [
          ["url", "URL base", input("text", "", "340px", "https://seu-site.com/")],
          ["extensions", "Extensões", input("text", "php,bak,txt", "220px")],
          ["concurrency", "Conexões", input("number", "10", "90px")],
          ["wordlist", "Lista própria", h("textarea", { class: "code", rows: 3, placeholder: "um caminho por linha (vazio usa a lista interna)", style: { width: "340px" } })],
        ],
        columns: [
          { key: "status", label: "Status", width: "88px", render: (row) => SN.statusPill(row.status, "") },
          { key: "path", label: "Caminho", mono: true },
          { key: "length", label: "Tamanho", width: "96px", render: (row) => SN.fmt.size(row.length), cls: () => "dim mono" },
          { key: "type", label: "Tipo", width: "170px", cls: () => "dim" },
          { key: "redirect", label: "Redireciona para", mono: true, cls: () => "dim" },
        ],
      });
      const tabs = SN.tabs([
        { id: "crawl", label: "Crawler", content: crawler },
        { id: "discover", label: "Descoberta", content: discovery },
      ], { initial: "crawl" });
      root.append(tabs.el);
    },
  });
})();
