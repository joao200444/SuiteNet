(function () {
  const h = SN.h;
  const KINDS = [
    ["request_header", "Cabeçalho da requisição"],
    ["request_body", "Corpo da requisição"],
    ["response_header", "Cabeçalho da resposta"],
    ["response_body", "Corpo da resposta"],
  ];
  let fields = {};
  let rulesHost, rules = [], projectSelect, projectName, caBox, extBox;

  function boolField(key, label, hint) {
    const input = h("input", { type: "checkbox" });
    fields[key] = { read: () => input.checked, write: (value) => { input.checked = !!value; } };
    return [h("label", { class: "k" }, label), h("div", {}, h("label", { class: "switch" }, input, h("span", { class: "track" }), h("span", { class: "label" }, hint || "")))];
  }

  function textField(key, label, type, width) {
    const input = h("input", { type: type || "text", style: { width: width || "220px" } });
    fields[key] = { read: () => (type === "number" ? Number(input.value) : input.value.trim()), write: (value) => { input.value = value; } };
    return [h("label", { class: "k" }, label), input];
  }

  function listField(key, label, hint) {
    const area = h("textarea", { class: "code", rows: 4, spellcheck: "false", style: { width: "100%" } });
    fields[key] = { read: () => area.value.split("\n").map((line) => line.trim()).filter(Boolean), write: (value) => { area.value = value.join("\n"); } };
    return [h("label", { class: "k" }, label, h("div", { class: "hint" }, hint || "")), area];
  }

  function drawRules() {
    rulesHost.replaceChildren(
      ...rules.map((rule, index) => {
        const enabled = h("input", { type: "checkbox", checked: rule.enabled !== false, onchange: (event) => { rule.enabled = event.target.checked; } });
        const kind = h("select", { onchange: (event) => { rule.kind = event.target.value; } }, KINDS.map(([id, label]) => h("option", { value: id, selected: rule.kind === id }, label)));
        const match = h("input", { type: "text", placeholder: "regex", value: rule.match || "", style: { flex: 1 }, oninput: (event) => { rule.match = event.target.value; } });
        const replace = h("input", { type: "text", placeholder: "substituição", value: rule.replace || "", style: { flex: 1 }, oninput: (event) => { rule.replace = event.target.value; } });
        return h("div", { class: "toolbar" }, enabled, kind, match, replace, h("button", { class: "btn small danger", onclick: () => { rules.splice(index, 1); drawRules(); } }, "×"));
      })
    );
  }

  function drawCa() {
    const info = SN.ca.info;
    if (!info) return;
    caBox.replaceChildren(
      h(
        "div",
        { class: "kv" },
        h("span", {}, "Situação"),
        h("span", {}, info.trusted ? SN.severityPill("Info") : SN.severityPill("Media"), " ", info.trusted ? "Confiável para o seu usuário" : "Não instalada"),
        h("span", {}, "Assunto"), h("span", {}, info.subject),
        h("span", {}, "Impressão SHA-1"), h("span", { class: "h-dim", style: { fontFamily: "var(--font-mono)", fontSize: "11.5px" } }, info.thumbprint),
        h("span", {}, "Arquivo"), h("span", { class: "h-dim" }, info.cer)
      ),
      h(
        "div",
        { class: "toolbar", style: { marginTop: "14px" } },
        info.trusted
          ? SN.btn("Remover do Windows", { cls: "danger", icon: "trash", onclick: async () => { if (await SN.ca.remove()) drawCa(); } })
          : SN.btn("Instalar como confiável", { cls: "primary", icon: "lock", onclick: async () => { if (await SN.ca.install()) drawCa(); } }),
        SN.btn("Abrir pasta", { icon: "folder", onclick: () => SN.try("open_folder", "certs") })
      )
    );
  }

  function drawExtensions(items) {
    extBox.replaceChildren(
      ...(items.length
        ? items.map((item) =>
            h(
              "div",
              { class: "check done", style: { alignItems: "flex-start" } },
              h("span", { class: "tick" }, SN.icon(item.error ? "x" : "check")),
              h("div", {}, h("div", { style: { fontWeight: 700 } }, `${item.name} · ${item.file}`), h("div", { class: "hint" }, item.error || `${item.description || "Sem descrição"} · ganchos: ${item.hooks.join(", ") || "nenhum"}`))
            )
          )
        : [h("div", { class: "hint" }, "Nenhuma extensão ativa. Coloque arquivos .py na pasta e clique em Recarregar.")])
    );
  }

  async function loadExtensions(reload) {
    const result = await SN.try(reload ? "ext_reload" : "ext_list");
    if (result) drawExtensions(result.items);
  }

  async function load() {
    await SN.ca.refresh();
    drawCa();
    loadExtensions(false);
    const result = await SN.try("settings_get");
    if (!result) return;
    for (const [key, field] of Object.entries(fields)) field.write(result.settings[key]);
    rules = result.settings.rules.map((rule) => ({ ...rule }));
    drawRules();
    const list = await SN.try("project_list");
    if (list) projectSelect.replaceChildren(...list.items.map((name) => h("option", { value: name }, name)));
  }

  async function save() {
    const values = {};
    for (const [key, field] of Object.entries(fields)) values[key] = field.read();
    values.rules = rules.filter((rule) => rule.match);
    const result = await SN.try("settings_set", values);
    if (result) {
      SN.toast("Configurações salvas", "ok");
      SN.refresh();
    }
  }

  SN.register("settings", {
    label: "Configurações",
    icon: "⚙",
    title: "Configurações",
    build(root) {
      projectSelect = h("select", { style: { width: "200px" } });
      projectName = h("input", { type: "text", placeholder: "nome do projeto", style: { width: "200px" } });
      rulesHost = h("div", { style: { display: "flex", flexDirection: "column", gap: "6px" } });
      caBox = h("div");
      extBox = h("div");
      root.append(
        h("div", { class: "card glow" }, h("h3", {}, SN.icon("lock"), "Certificado da CA (HTTPS)"), caBox, h("p", { class: "hint", style: { marginBottom: 0 } }, "Instalar a CA permite ao SuiteNet ler HTTPS no Chrome, Edge e Brave. No Firefox, importe o arquivo .cer em Certificados.")),
        h(
          "div",
          { class: "grid g2", style: { alignItems: "start" } },
          h(
            "div",
            { class: "card" },
            h("h3", {}, "Proxy"),
            h(
              "div",
              { class: "form" },
              ...textField("listen_host", "Endereço de escuta"),
              ...textField("listen_port", "Porta", "number", "110px"),
              ...boolField("mitm", "Interceptar HTTPS", "Abrir TLS com a CA do SuiteNet"),
              ...boolField("upstream_verify", "Validar certificado do servidor", "Recusar certificados inválidos no destino"),
              ...boolField("strip_accept_encoding", "Remover Accept-Encoding", "Facilita ler respostas sem compressão"),
              ...boolField("intercept_only_scope", "Interceptar só o escopo", "Ignora hosts fora do escopo"),
              ...textField("upstream_timeout", "Tempo limite (s)", "number", "110px"),
              ...textField("history_limit", "Limite do histórico", "number", "110px")
            ),
            h("div", { class: "toolbar", style: { marginTop: "14px" } }, h("button", { class: "btn primary", onclick: save }, "Salvar tudo"))
          ),
          h(
            "div",
            { class: "card" },
            h("h3", {}, "Escopo e TLS"),
            h("div", { class: "form" }, ...listField("scope_include", "Escopo: incluir", "regex por linha"), ...listField("scope_exclude", "Escopo: excluir", "regex por linha"), ...listField("tls_passthrough", "TLS sem interceptação", "hosts que seguem direto, como bancos")),
          )
        ),
        h(
          "div",
          { class: "card" },
          h("h3", {}, "Regras de substituição (Match and Replace)"),
          rulesHost,
          h("div", { class: "toolbar", style: { marginTop: "8px" } }, h("button", { class: "btn small", onclick: () => { rules.push({ enabled: true, kind: "request_header", match: "", replace: "" }); drawRules(); } }, "+ Regra"), h("span", { class: "hint" }, "Aplicadas em toda requisição e resposta que passa pelo proxy"))
        ),
        h(
          "div",
          { class: "card" },
          h("h3", {}, SN.icon("plug"), "Extensões (Python)"),
          extBox,
          h(
            "div",
            { class: "toolbar", style: { marginTop: "10px" } },
            SN.btn("Recarregar", { icon: "repeater", onclick: () => loadExtensions(true) }),
            SN.btn("Abrir pasta", { icon: "folder", onclick: () => SN.try("open_folder", "extensions") }),
            h("span", { class: "hint" }, "Cada .py pode definir on_request(request), on_response(response) e scan(entry). Veja _exemplo.py.")
          )
        ),
        h(
          "div",
          { class: "card" },
          h("h3", {}, "Projetos"),
          h(
            "div",
            { class: "toolbar" },
            projectName,
            h("button", { class: "btn small primary", onclick: async () => { const result = await SN.try("project_save", projectName.value); if (result) { SN.toast(`Projeto salvo: ${result.name}`, "ok"); load(); } } }, "Salvar histórico"),
            h("span", { class: "sep" }),
            projectSelect,
            h("button", { class: "btn small", onclick: async () => { const result = await SN.try("project_load", projectSelect.value); if (result) SN.toast(`${result.loaded} requisições carregadas`, "ok"); } }, "Carregar"),
            h("button", { class: "btn small", onclick: () => SN.try("open_folder", "projects") }, "Abrir pasta")
          )
        )
      );
    },
    show: load,
    async addScope(row) {
      const result = await SN.try("settings_get");
      if (!result) return;
      const escaped = row.host.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      const include = Array.from(new Set([...result.settings.scope_include, `//${escaped}[:/]`]));
      const saved = await SN.try("settings_set", { scope_include: include });
      if (saved) SN.toast(`${row.host} adicionado ao escopo`, "ok");
    },
  });
})();
