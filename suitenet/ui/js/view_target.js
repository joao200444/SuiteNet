(function () {
  const h = SN.h;
  let treeHost, scopeOnly, includeArea, excludeArea;

  function statusText(statuses) {
    return Object.entries(statuses)
      .map(([code, count]) => `${code}×${count}`)
      .join("  ");
  }

  function renderNode(node, path, depth) {
    const children = h("div", { class: "children" }, node.children.map((child) => renderNode(child, `${path}/${child.name}`, depth + 1)));
    const marker = h("span", { class: "h-dim" }, node.children.length ? "▾" : "•");
    const line = h(
      "div",
      { class: "line", title: statusText(node.statuses) },
      marker,
      h("span", { class: depth === 0 ? "h-first" : "" }, node.name),
      h("span", { class: "h-dim" }, statusText(node.statuses)),
      h("span", { class: "count" }, node.count)
    );
    line.addEventListener("click", () => {
      if (node.children.length) {
        children.hidden = !children.hidden;
        marker.textContent = children.hidden ? "▸" : "▾";
      }
    });
    line.addEventListener("contextmenu", (event) => {
      const host = path.split("/")[0].replace(/^https?:\/\//, "").replace(/:\d+$/, "");
      SN.menu(event, [
        { label: "Filtrar histórico por este host", run: () => { SN.show("proxy"); SN.views.proxy.filterByHost(host); } },
        { label: "Adicionar ao escopo", run: () => SN.views.settings.addScope({ host }) },
        { label: "Copiar caminho", run: () => SN.copy(path) },
      ]);
    });
    return h("div", { class: "node" }, line, children);
  }

  async function load() {
    const result = await SN.try("sitemap", scopeOnly.checked);
    if (!result) return;
    if (!result.tree.length) {
      treeHost.replaceChildren(h("div", { class: "empty" }, "Sem tráfego ainda. Navegue pelo proxy para montar o mapa."));
      return;
    }
    treeHost.replaceChildren(...result.tree.map((root) => renderNode(root, root.name, 0)));
  }

  async function loadScope() {
    const result = await SN.try("settings_get");
    if (!result) return;
    includeArea.value = result.settings.scope_include.join("\n");
    excludeArea.value = result.settings.scope_exclude.join("\n");
  }

  async function saveScope() {
    const lines = (area) => area.value.split("\n").map((line) => line.trim()).filter(Boolean);
    const result = await SN.try("settings_set", { scope_include: lines(includeArea), scope_exclude: lines(excludeArea) });
    if (result) SN.toast("Escopo salvo", "ok");
  }

  SN.register("target", {
    label: "Target",
    icon: "◎",
    title: "Target · Sitemap e escopo",
    build(root) {
      scopeOnly = h("input", { type: "checkbox", onchange: load });
      treeHost = h("div", { class: "tree" });
      includeArea = h("textarea", { class: "code", rows: 6, spellcheck: "false", placeholder: "^https://exemplo\\.com/" });
      excludeArea = h("textarea", { class: "code", rows: 6, spellcheck: "false", placeholder: "logout|\\.png$" });
      root.append(
        h(
          "div",
          { class: "split" },
          h(
            "div",
            { class: "pane", style: { flex: 1.5 } },
            h(
              "div",
              { class: "toolbar" },
              h("button", { class: "btn small", onclick: load }, "Atualizar"),
              h("label", { class: "switch" }, scopeOnly, h("span", { class: "track" }), h("span", { class: "label" }, "Somente o escopo"))
            ),
            treeHost
          ),
          h(
            "div",
            { class: "pane", style: { flex: 1 } },
            h("div", { class: "card" },
              h("h3", {}, "Escopo"),
              h("p", { class: "hint" }, "Uma expressão regular por linha, comparada com a URL completa. Vazio em 'Incluir' significa tudo."),
              h("div", { class: "pane-title" }, "Incluir"),
              includeArea,
              h("div", { class: "pane-title", style: { marginTop: "10px" } }, "Excluir"),
              excludeArea,
              h("div", { class: "toolbar", style: { marginTop: "10px" } }, h("button", { class: "btn primary", onclick: saveScope }, "Salvar escopo"))
            )
          )
        )
      );
    },
    show() { load(); loadScope(); },
  });
})();
