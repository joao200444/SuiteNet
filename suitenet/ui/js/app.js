(function () {
  const h = SN.h;
  const GROUPS = [
    ["Visão geral", ["dashboard"]],
    ["Interceptar", ["proxy", "target"]],
    ["Atacar", ["repeater", "intruder", "discovery", "collab"]],
    ["Analisar", ["siteinfo", "scanner", "active", "engage", "decoder", "comparer", "sequencer"]],
    ["Sistema", ["logs", "settings"]],
  ];
  const SUBTITLES = {
    proxy: "Intercepte, edite e revise cada requisição que passa pelo proxy",
    target: "Mapa do site e controle do que está no escopo",
    repeater: "Reenvie e modifique requisições manualmente",
    intruder: "Automatize ataques com posições e listas de payloads",
    decoder: "Codifique, decodifique e gere hashes em cadeia",
    comparer: "Compare duas respostas ou textos lado a lado",
    scanner: "Análise passiva do tráfego já capturado",
    sequencer: "Meça a aleatoriedade de tokens de sessão",
    siteinfo: "Cole um link e descubra servidor, linguagem, framework, CMS, CDN e mais",
    discovery: "Mapeie links e formulários e procure caminhos escondidos",
    collab: "Receba chamadas de volta do alvo para provar falhas cegas",
    active: "Testes de injeção e configuração nos hosts que você autorizar",
    engage: "Busca, comentários, scripts, parâmetros e visão do alvo",
    logs: "Eventos internos do proxy e das ferramentas",
    settings: "Proxy, escopo, TLS, regras e projetos",
  };
  const MARK = `<svg class="mark" viewBox="0 0 48 48" aria-hidden="true"><defs><linearGradient id="mk" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#c4b5fd"/><stop offset="1" stop-color="#6d28d9"/></linearGradient></defs><rect width="48" height="48" rx="13" fill="url(#mk)"/><path d="M14 31c3 3 9 4 13 2s5-6 1-8l-8-3c-4-2-3-6 1-8s9-1 12 2" fill="none" stroke="#fff" stroke-width="3.4" stroke-linecap="round"/><circle cx="14" cy="31" r="3" fill="#fff"/><circle cx="35" cy="14" r="3" fill="#fff"/></svg>`;
  const navButtons = {};
  const containers = {};
  let current = null;

  SN.show = function (id) {
    const view = SN.views[id];
    if (!view) return;
    if (current && SN.views[current].hide) SN.views[current].hide();
    current = id;
    for (const key of Object.keys(containers)) {
      containers[key].classList.toggle("active", key === id);
      navButtons[key].classList.toggle("active", key === id);
    }
    document.getElementById("view-title").textContent = view.title || view.label;
    document.getElementById("view-sub").textContent = view.subtitle || SUBTITLES[id] || "";
    if (view.show) view.show();
  };

  SN.refresh = async function () {
    let state;
    try {
      state = await SN.call("state");
    } catch (error) {
      return;
    }
    SN.state = state;
    const card = document.getElementById("nav-proxy");
    card.classList.toggle("on", state.proxy.running);
    document.getElementById("nav-proxy-title").textContent = state.proxy.running ? "Proxy ativo" : "Proxy parado";
    document.getElementById("nav-proxy-addr").textContent = `${state.proxy.host}:${state.proxy.port}`;
    document.getElementById("nav-proxy-meta").textContent = state.mitm ? "HTTPS interceptado pela CA local" : "HTTPS em túnel, sem leitura";
    const armed = state.intercept.requests || state.intercept.responses;
    document.getElementById("top-intercept").checked = state.intercept.requests;
    document.getElementById("top-intercept-resp").checked = state.intercept.responses;
    document.getElementById("arm").classList.toggle("hot", armed);
    const proxyButton = document.getElementById("top-proxy");
    proxyButton.replaceChildren(SN.icon(state.proxy.running ? "stop" : "play"), state.proxy.running ? "Parar proxy" : "Iniciar proxy");
    proxyButton.classList.toggle("primary", !state.proxy.running);
    const badge = navButtons.proxy.querySelector(".badge");
    badge.textContent = state.intercept.pending;
    badge.hidden = !state.intercept.pending;
    for (const view of Object.values(SN.views)) {
      if (view.tick) view.tick(state);
    }
  };

  async function pullEvents() {
    let result;
    try {
      result = await SN.call("events_since", SN.cursor.events);
    } catch (error) {
      return;
    }
    SN.cursor.events = result.last;
    if (result.items.length) SN.views.logs.push(result.items);
    for (const item of result.items) {
      if (item.kind === "error") SN.toast(item.message, "bad");
    }
  }

  SN.openBrowser = async function (url) {
    const result = await SN.try("browser_open", "", url || "");
    if (result) SN.toast(`${result.browser} aberto, já passando pelo proxy`, "ok");
    SN.refresh();
  };

  function actions() {
    const state = SN.state;
    const list = [];
    for (const id of GROUPS.flatMap((group) => group[1])) {
      const view = SN.views[id];
      list.push({ icon: id, label: `Ir para ${view.label}`, hint: SUBTITLES[id] || "Painel", run: () => SN.show(id) });
    }
    list.push(
      { icon: "globe", label: "Abrir navegador pelo proxy", hint: "Ação", run: () => SN.openBrowser() },
      { icon: "lock", label: state.intercept && state.intercept.requests ? "Desligar intercept de requisições" : "Ligar intercept de requisições", hint: "Ação", run: () => SN.try("intercept_set", !state.intercept.requests, null).then(SN.refresh) },
      { icon: "play", label: state.proxy && state.proxy.running ? "Parar o proxy" : "Iniciar o proxy", hint: "Ação", run: () => SN.try("proxy_toggle", !state.proxy.running).then(SN.refresh) },
      { icon: "trash", label: "Limpar histórico", hint: "Ação", run: () => SN.try("history_clear").then(() => SN.toast("Histórico limpo", "ok")) },
      { icon: "folder", label: "Abrir pasta do certificado da CA", hint: "Ação", run: () => SN.try("open_folder", "certs") }
    );
    return list;
  }

  function openPalette() {
    const palette = document.getElementById("palette");
    const input = h("input", { type: "text", placeholder: "Digite para ir a uma tela ou executar uma ação", spellcheck: "false" });
    const list = h("div", { class: "palette-list" });
    const all = actions();
    let shown = all;
    let index = 0;
    const close = () => { palette.hidden = true; palette.replaceChildren(); };
    const draw = () => {
      list.replaceChildren(
        ...(shown.length
          ? shown.map((item, position) => {
              const row = h("div", { class: `palette-item ${position === index ? "sel" : ""}` }, SN.icon(item.icon), h("span", {}, item.label), h("small", {}, item.hint));
              row.addEventListener("click", () => { close(); item.run(); });
              row.addEventListener("mousemove", () => { if (index !== position) { index = position; draw(); } });
              return row;
            })
          : [h("div", { class: "empty" }, "Nada encontrado")])
      );
      const selected = list.querySelector(".sel");
      if (selected) selected.scrollIntoView({ block: "nearest" });
    };
    input.addEventListener("input", () => {
      const query = input.value.trim().toLowerCase();
      shown = all.filter((item) => item.label.toLowerCase().includes(query) || item.hint.toLowerCase().includes(query));
      index = 0;
      draw();
    });
    input.addEventListener("keydown", (event) => {
      if (event.key === "ArrowDown") { index = Math.min(shown.length - 1, index + 1); draw(); event.preventDefault(); }
      else if (event.key === "ArrowUp") { index = Math.max(0, index - 1); draw(); event.preventDefault(); }
      else if (event.key === "Enter" && shown[index]) { const item = shown[index]; close(); item.run(); }
      else if (event.key === "Escape") close();
    });
    palette.addEventListener("mousedown", (event) => { if (event.target === palette) close(); });
    palette.replaceChildren(h("div", { class: "palette-box" }, h("div", { class: "field" }, SN.icon("search"), input, h("kbd", {}, "Esc")), list));
    palette.hidden = false;
    draw();
    input.focus();
  }

  async function boot() {
    document.getElementById("brand").innerHTML = `${MARK}<div><b>SuiteNet</b><small>PROXY E ANÁLISE WEB</small></div>`;
    document.getElementById("cmdk-icon").replaceChildren(SN.icon("search"));
    document.getElementById("cmdk").addEventListener("click", openPalette);
    document.addEventListener("keydown", (event) => {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") { event.preventDefault(); openPalette(); }
    });
    const nav = document.getElementById("nav-items");
    const views = document.getElementById("views");
    for (const [label, ids] of GROUPS) {
      nav.append(h("div", { class: "nav-label" }, label));
      for (const id of ids) {
        const view = SN.views[id];
        if (!view) continue;
        const badge = h("span", { class: "badge", hidden: true }, "0");
        navButtons[id] = h("button", { class: "nav-item", onclick: () => SN.show(id) }, SN.icon(id), h("span", {}, view.label), badge);
        nav.append(navButtons[id]);
        containers[id] = h("div", { class: `view ${view.fill ? "fill" : ""}`, id: `v-${id}` });
        views.append(containers[id]);
      }
    }
    await SN.ready;
    for (const id of Object.keys(containers)) {
      const view = SN.views[id];
      if (view && view.build) await view.build(containers[id]);
    }

    document.getElementById("top-intercept").addEventListener("change", async (event) => {
      await SN.try("intercept_set", event.target.checked, null);
      SN.refresh();
    });
    document.getElementById("top-intercept-resp").addEventListener("change", async (event) => {
      await SN.try("intercept_set", null, event.target.checked);
      SN.refresh();
    });
    const browserButton = document.getElementById("top-browser");
    browserButton.replaceChildren(SN.icon("globe"), "Abrir navegador");
    browserButton.addEventListener("click", () => SN.openBrowser());
    document.getElementById("top-proxy").addEventListener("click", async () => {
      await SN.try("proxy_toggle", !SN.state.proxy.running);
      SN.refresh();
    });

    await SN.refresh();
    SN.show("dashboard");
    setInterval(SN.refresh, 1000);
    setInterval(pullEvents, 1500);
    offerCertificate();
  }

  async function offerCertificate() {
    let asked = false;
    try {
      asked = localStorage.getItem("suitenet.ca.asked") === "1";
    } catch (error) {
      asked = false;
    }
    const info = await SN.ca.refresh();
    if (!info || info.trusted || asked) return;
    try {
      localStorage.setItem("suitenet.ca.asked", "1");
    } catch (error) {
      return;
    }
    if (await SN.ca.install()) SN.views.dashboard.show();
  }

  boot();
})();
