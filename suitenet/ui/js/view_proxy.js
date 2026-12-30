(function () {
  const h = SN.h;
  const METHODS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"];
  const STATUS = ["2xx", "3xx", "4xx", "5xx"];
  const filters = { q: "", methods: [], status: [], hide_static: false, scope_only: false, only_errors: false };
  let queue, interceptEditor, interceptMeta, historyTable, reqViewer, respViewer, tabs, queueSelected = null, lastQueue = "";
  let shown = 0;

  function chipGroup(values, target) {
    return values.map((value) => {
      const chip = h("span", { class: "chip toggle" }, value);
      chip.addEventListener("click", () => {
        const at = target.indexOf(value);
        if (at >= 0) target.splice(at, 1);
        else target.push(value);
        chip.classList.toggle("on", at < 0);
        reload();
      });
      return chip;
    });
  }

  function toggle(label, key) {
    const input = h("input", { type: "checkbox", onchange: () => { filters[key] = input.checked; reload(); } });
    return h("label", { class: "switch" }, input, h("span", { class: "track" }), h("span", { class: "label" }, label));
  }

  async function reload() {
    const result = await SN.try("history_rows", 0, filters);
    if (!result) return;
    historyTable.setRows(result.rows);
    shown = result.rows.length ? result.rows[result.rows.length - 1].id : 0;
  }

  async function pull() {
    const result = await SN.try("history_rows", shown, filters);
    if (!result) return;
    const fresh = result.rows;
    if (fresh.length) {
      shown = Math.max(shown, fresh[fresh.length - 1].id);
      historyTable.append(fresh);
    }
  }

  async function showDetail(row) {
    if (!row) return;
    const result = await SN.try("history_detail", row.id);
    if (!result) return;
    const detail = result.detail;
    reqViewer.set(detail.req);
    respViewer.set(detail.resp);
    respViewer.setTitle(`Resposta · ${detail.status} · ${detail.resp_size} B · ${detail.ms} ms${detail.note ? " · " + detail.note : ""}`);
    reqViewer.setTitle(`Requisição · ${detail.req_size} B`);
  }

  function buildHistory() {
    historyTable = SN.table({
      key: "id",
      follow: true,
      columns: [
        { key: "id", label: "#", width: "60px", cls: () => "dim mono" },
        { key: "time", label: "Hora", width: "84px", cls: () => "dim mono" },
        { key: "method", label: "Método", width: "90px", render: (row) => SN.methodBadge(row.method) },
        { key: "host", label: "Host", width: "210px" },
        { key: "path", label: "Caminho", mono: true, title: (row) => row.url },
        { key: "status", label: "Status", width: "88px", render: (row) => SN.statusPill(row.status, row.error) },
        { key: "length", label: "Tamanho", width: "96px", render: (row) => SN.fmt.size(row.length), cls: () => "dim mono" },
        { key: "mime", label: "Tipo", width: "86px", cls: () => "dim" },
        { key: "ms", label: "Tempo", width: "90px", render: (row) => SN.fmt.ms(row.ms), cls: () => "dim mono" },
        { key: "comment", label: "Comentário", width: "170px", cls: () => "dim" },
      ],
      onSelect: showDetail,
      onMenu: (row, event) => SN.entryMenu(event, row, { refresh: reload }),
      onDouble: async (row) => {
        const result = await SN.try("history_detail", row.id);
        if (result) SN.sendTo.repeater(result.detail);
      },
    });
    const search = h("input", { type: "search", placeholder: "Filtrar por host, caminho, método, status...", style: { width: "300px" } });
    let timer;
    search.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => { filters.q = search.value; reload(); }, 220);
    });
    reqViewer = SN.viewer({ title: "Requisição", empty: "Selecione um item do histórico" });
    respViewer = SN.viewer({ title: "Resposta", render: true, empty: "Selecione um item do histórico" });
    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      h(
        "div",
        { class: "toolbar" },
        search,
        chipGroup(METHODS, filters.methods),
        h("span", { class: "sep" }),
        chipGroup(STATUS, filters.status),
        h("span", { class: "sep" }),
        toggle("Ocultar estáticos", "hide_static"),
        toggle("Só escopo", "scope_only"),
        toggle("Só erros", "only_errors"),
        h("span", { class: "grow" }),
        SN.btn("Limpar", { cls: "small danger", icon: "trash", onclick: async () => { await SN.try("history_clear"); reload(); } })
      ),
      h("div", { style: { flex: "1.1", minHeight: 0, display: "flex" } }, historyTable.el),
      h("div", { class: "split", style: { flex: "1.2" } }, reqViewer.el, respViewer.el)
    );
  }

  function buildIntercept() {
    queue = SN.table({
      key: "id",
      columns: [
        { key: "id", label: "#", width: "46px" },
        { key: "kind", label: "Tipo", width: "100px", render: (row) => (row.kind === "request" ? "Requisição" : "Resposta") },
        { key: "method", label: "Método", width: "90px", render: (row) => SN.methodBadge(row.method) },
        { key: "url", label: "URL" },
      ],
      onSelect: (row) => pick(row),
    });
    interceptEditor = SN.editor({ placeholder: "Nada retido. Ative o Intercept e navegue com o proxy configurado." });
    interceptMeta = h("div", { class: "pane-title" }, "Nenhum item selecionado");
    const decide = async (action) => {
      if (queueSelected == null) return;
      await SN.try("intercept_decide", queueSelected, action, interceptEditor.text, interceptEditor.enc);
      queueSelected = null;
      interceptEditor.set("", "utf-8");
      interceptMeta.textContent = "Nenhum item selecionado";
      lastQueue = "";
      await refreshQueue();
    };
    const releaseAll = async () => {
      await SN.try("intercept_release_all");
      queueSelected = null;
      interceptEditor.set("", "utf-8");
      interceptMeta.textContent = "Nenhum item selecionado";
      lastQueue = "";
      await refreshQueue();
    };
    return h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      h(
        "div",
        { class: "toolbar" },
        SN.btn("Forward", { cls: "primary", icon: "arrow", onclick: () => decide("forward") }),
        SN.btn("Drop", { cls: "danger", icon: "x", onclick: () => decide("drop") }),
        SN.btn("Forward todos", { onclick: releaseAll }),
        h("span", { class: "hint" }, "Edite o texto abaixo antes de encaminhar. O Content-Length é recalculado.")
      ),
      h("div", { style: { flex: "0 0 150px", display: "flex" } }, queue.el),
      h("div", { class: "pane" }, interceptMeta, interceptEditor.el)
    );
  }

  async function pick(row) {
    if (!row || row.id === queueSelected) return;
    queueSelected = row.id;
    interceptMeta.textContent = `${row.kind === "request" ? "Requisição" : "Resposta"} #${row.id} · ${row.url}`;
    const result = await SN.try("intercept_get", row.id);
    if (queueSelected !== row.id) return;
    if (result) interceptEditor.set(result.text, result.enc);
    else interceptEditor.set("", "utf-8");
  }

  async function refreshQueue() {
    const result = await SN.try("intercept_list");
    if (!result) return;
    const signature = result.items.map((item) => item.id).join(",");
    if (signature === lastQueue) return;
    lastQueue = signature;
    queue.setRows(result.items);
    if (queueSelected != null && result.items.some((item) => item.id === queueSelected)) {
      queue.select(queueSelected, false);
      return;
    }
    if (result.items.length) {
      queue.select(result.items[0].id, true);
    } else if (queueSelected != null) {
      queueSelected = null;
      interceptMeta.textContent = "Nenhum item selecionado";
      interceptEditor.set("", "utf-8");
    }
  }

  SN.register("proxy", {
    label: "Proxy",
    icon: "⇄",
    title: "Proxy",
    fill: true,
    build(root) {
      tabs = SN.tabs([
        { id: "intercept", label: "Intercept", content: buildIntercept() },
        { id: "history", label: "Histórico HTTP", content: buildHistory() },
      ], { initial: "history" });
      root.append(tabs.el);
    },
    show() { reload(); refreshQueue(); },
    tick(state) {
      if (document.getElementById("v-proxy").classList.contains("active")) {
        pull();
        refreshQueue();
      }
      this.badge = state.intercept.pending;
    },
    filterByHost(host) {
      filters.q = host;
      tabs.activate("history");
      reload();
    },
    openIntercept() { tabs.activate("intercept"); },
  });
})();
