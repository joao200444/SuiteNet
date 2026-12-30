(function () {
  const h = SN.h;
  let table, rawBox, statusLine, bindSelect, portInput, publicInput, toggleButton, payloadInput, last = 0, running = false;

  async function refresh() {
    const result = await SN.try("collab_state");
    if (!result) return;
    const state = result.state;
    running = state.running;
    toggleButton.replaceChildren(SN.icon(running ? "stop" : "play"), running ? "Parar Collaborator" : "Iniciar Collaborator");
    toggleButton.classList.toggle("danger", running);
    toggleButton.classList.toggle("primary", !running);
    statusLine.textContent = running ? `Ouvindo em ${state.bind}:${state.port} · URLs usam ${state.public}:${state.port}` : "Parado";
    bindSelect.disabled = running;
    portInput.disabled = running;
    publicInput.disabled = running;
  }

  async function toggle() {
    const result = running
      ? await SN.try("collab_stop")
      : await SN.try("collab_start", bindSelect.value, Number(portInput.value || 0), publicInput.value.trim());
    if (result) refresh();
  }

  async function generate() {
    const result = await SN.try("collab_payload");
    if (!result) return;
    payloadInput.value = result.url;
    SN.copy(result.url);
    SN.toast("URL copiada. Use como payload de SSRF, XXE ou injeção cega.", "ok");
  }

  async function pull() {
    if (!running) return;
    const result = await SN.try("collab_since", last);
    if (!result) return;
    last = result.last;
    if (result.items.length) table.append(result.items);
  }

  SN.register("collab", {
    label: "Collaborator",
    title: "Collaborator local",
    subtitle: "Receba chamadas de volta do alvo para provar falhas cegas (SSRF, XXE, injeções)",
    fill: true,
    build(root) {
      bindSelect = h("select", {}, h("option", { value: "127.0.0.1" }, "127.0.0.1 (só este PC)"), h("option", { value: "0.0.0.0" }, "0.0.0.0 (rede local)"));
      portInput = h("input", { type: "number", value: "8765", style: { width: "100px" } });
      publicInput = h("input", { type: "text", placeholder: "automático", style: { width: "200px" } });
      payloadInput = h("input", { type: "text", readonly: true, placeholder: "clique em Gerar URL", style: { flex: 1 } });
      statusLine = h("span", { class: "hint" }, "Parado");
      toggleButton = SN.btn("Iniciar Collaborator", { cls: "primary", icon: "play", onclick: toggle });
      rawBox = h("pre", { class: "code", style: { margin: 0, flex: 1, overflow: "auto" } }, "Selecione uma interação");
      table = SN.table({
        key: "id",
        follow: true,
        columns: [
          { key: "time", label: "Hora", width: "84px", cls: () => "dim mono" },
          { key: "ip", label: "Origem", width: "140px", mono: true },
          { key: "method", label: "Método", width: "90px", render: (row) => SN.methodBadge(row.method) },
          { key: "path", label: "Caminho", mono: true },
          { key: "token", label: "Token", width: "140px", cls: () => "dim mono" },
          { key: "agent", label: "User-Agent", cls: () => "dim" },
        ],
        onSelect: (row) => { rawBox.textContent = row ? row.raw : ""; },
      });
      root.append(
        h(
          "div",
          { class: "card glow", style: { flex: "none" } },
          h("h3", {}, SN.icon("collab"), "Servidor"),
          h("div", { class: "toolbar" }, h("span", { class: "hint" }, "Escuta"), bindSelect, h("span", { class: "hint" }, "Porta"), portInput, h("span", { class: "hint" }, "Endereço nas URLs"), publicInput, toggleButton, statusLine),
          h("div", { class: "toolbar", style: { marginTop: "10px" } }, SN.btn("Gerar URL", { icon: "plus", onclick: generate }), payloadInput, SN.btn("Limpar", { cls: "small danger", icon: "trash", onclick: async () => { await SN.try("collab_clear"); table.clear(); rawBox.textContent = ""; } })),
          h("p", { class: "hint", style: { marginBottom: 0 } }, "Este Collaborator responde por HTTP. Ele recebe chamadas de alvos que alcancem este PC (mesma rede ou VPN). Não há resolução DNS própria, então interações apenas por DNS não aparecem aqui.")
        ),
        h("div", { class: "split", style: { flex: 1, minHeight: 0 } }, h("div", { style: { flex: 1.3, display: "flex", minWidth: 0 } }, table.el), h("div", { class: "pane", style: { flex: 1 } }, h("div", { class: "pane-title" }, "Requisição recebida"), rawBox))
      );
    },
    show: refresh,
    tick() {
      if (document.getElementById("v-collab").classList.contains("active")) pull();
    },
  });
})();
