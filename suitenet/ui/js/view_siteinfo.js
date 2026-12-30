(function () {
  const h = SN.h;
  const ALWAYS = ["Servidor web", "Linguagem do backend", "Framework do backend", "Banco de dados"];
  const ALL = ["Servidor web", "Linguagem do backend", "Framework do backend", "Banco de dados", "CMS e plataforma", "Framework do frontend", "Bibliotecas JavaScript", "CDN e proteção", "Hospedagem e nuvem", "Sistema operacional", "Analytics e marketing", "Serviços e pagamentos"];
  const ICON_OF = { "Servidor web": "proxy", "Linguagem do backend": "code", "Framework do backend": "engage", "Banco de dados": "save", "CMS e plataforma": "globe", "Framework do frontend": "decoder", "Bibliotecas JavaScript": "plug", "CDN e proteção": "lock", "Hospedagem e nuvem": "target", "Sistema operacional": "settings", "Analytics e marketing": "sequencer", "Serviços e pagamentos": "inbox" };
  const CONFIDENCE = {
    Certa: ["confirmado", "rgba(110,231,168,0.16)", "#6ee7a8"],
    Provavel: ["provável", "rgba(139,92,246,0.2)", "#c4b5fd"],
    Indireta: ["deduzido", "rgba(255,255,255,0.07)", "#a1a1b5"],
  };
  let input, button, result, advanced, everything;

  function underscoreCard(data) {
    if (!everything.checked) return null;
    const list = h("div", { style: { maxHeight: "420px", overflow: "auto" } });
    const filter = h("input", { type: "text", placeholder: "Filtrar por nome ou valor", style: { width: "100%" } });
    const draw = () => {
      const query = filter.value.trim().toLowerCase();
      const shown = data.underscore.filter((item) => !query || item.name.toLowerCase().includes(query) || item.value.toLowerCase().includes(query));
      list.replaceChildren(...(shown.length ? shown.map((item) => h("div", { style: { display: "flex", gap: "8px", alignItems: "center", padding: "4px 0", borderBottom: "1px solid var(--line)" } }, h("b", { class: "mono", style: { minWidth: "200px", wordBreak: "break-all" } }, item.name), h("span", { class: "mono h-dim", style: { flex: 1, wordBreak: "break-all" } }, item.value), h("span", { class: "hint" }, item.where), copyButton(item.value))) : [h("div", { class: "hint", style: { padding: "8px 0" } }, "Nada com esse filtro")]));
    };
    filter.addEventListener("input", draw);
    draw();
    return h("div", { class: "card" }, h("h3", {}, SN.icon("code"), `Todos os nomes com "_" (${data.underscore.length})`), h("p", { class: "hint", style: { marginTop: 0 } }, "Teste do modo completo: qualquer nome com sublinhado recebendo um texto, sem filtro de qualidade. Muito ruído é esperado."), filter, list);
  }

  function pill(confidence) {
    const [label, background, color] = CONFIDENCE[confidence] || CONFIDENCE.Indireta;
    return h("span", { class: "chip", style: { background, color, borderColor: "transparent", marginLeft: "6px" } }, label);
  }

  function item(entry) {
    return h(
      "div",
      { style: { padding: "8px 0", borderBottom: "1px solid var(--line)" }, title: entry.evidence },
      h("div", { style: { display: "flex", alignItems: "center", flexWrap: "wrap" } }, h("b", {}, entry.name), entry.version ? h("span", { class: "mono", style: { marginLeft: "8px", color: "var(--v4)" } }, entry.version) : null, pill(entry.confidence)),
      h("div", { class: "hint", style: { marginTop: "3px", wordBreak: "break-word" } }, entry.evidence)
    );
  }

  function categoryCard(category, entries) {
    const body = entries.length ? entries.map(item) : [h("div", { class: "hint", style: { padding: "8px 0" } }, category === "Banco de dados" ? "Não exposto. O banco fica atrás do servidor e quase nunca aparece para quem visita o site." : "Não identificado")];
    if (category === "Banco de dados" && entries.length) body.push(h("p", { class: "hint", style: { margin: "10px 0 0" } }, "Banco de dados só é visível por indícios: mensagens de erro, serviços embutidos (Firebase, Supabase) ou padrões do framework. Trate como hipótese."));
    return h("div", { class: "card" }, h("h3", {}, SN.icon(ICON_OF[category] || "check"), category), ...body);
  }

  function summary(data) {
    const cert = data.certificate;
    const chain = data.redirects.length > 1 ? data.redirects.map((step) => `${step.status} ${step.url}`).join("  →  ") : "nenhum";
    const rows = [
      ["Endereço final", data.final_url],
      ["Status", `${data.status} · ${SN.fmt.ms(data.ms)} · ${SN.fmt.size(data.size)}`],
      ["Título", data.title || "-"],
      ["IP", data.addresses.join(", ") || "não resolvido"],
      ["Cabeçalho Server", data.server_header || "oculto"],
      ["Redirecionamentos", chain],
      ["Cookies", data.cookies.length ? data.cookies.join(", ") : "nenhum"],
      ["Certificado", cert ? `${cert.subject || "?"} · emitido por ${cert.issuer || "?"} · válido de ${cert.valid_from} a ${cert.valid_to} · ${cert.tls}` : data.final_url.startsWith("https") ? "não foi possível ler" : "site sem HTTPS"],
    ];
    if (cert && cert.key) {
      rows.push(["Chave pública do certificado", `${cert.key} · SHA-256 do certificado ${cert.fingerprint.slice(0, 32)}…`]);
      rows.push(["Pin SPKI (SHA-256)", cert.spki_pin]);
    }
    return h("div", { class: "card glow" }, h("h3", {}, SN.icon("globe"), data.host), h("div", { class: "kv" }, ...rows.flatMap(([key, value]) => [h("span", {}, key), h("span", { class: "h-dim", style: { wordBreak: "break-all" } }, value)])));
  }

  function copyButton(text) {
    return SN.btn("", { cls: "small", icon: "copy", title: "Copiar", onclick: () => { SN.copy(text); SN.toast("Copiado", "ok"); } });
  }

  function keyItem(entry) {
    return h(
      "div",
      { style: { padding: "10px 0", borderBottom: "1px solid var(--line)" } },
      h("div", { style: { display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" } }, h("b", {}, entry.service), h("span", { class: "chip" }, entry.kind), h("span", { class: "hint" }, `em ${entry.where}`), h("span", { class: "grow" }), copyButton(entry.value)),
      h("div", { class: "code", style: { margin: "6px 0 4px", padding: "6px 8px", wordBreak: "break-all", maxHeight: "92px", overflow: "auto", fontSize: "12px" } }, entry.value),
      entry.meta ? h("div", { class: "hint", style: { wordBreak: "break-word" } }, entry.meta) : null,
      h("div", { class: "hint" }, entry.note)
    );
  }

  function keysCard(data) {
    const body = data.keys.length ? data.keys.map(keyItem) : [h("div", { class: "hint", style: { padding: "8px 0" } }, "Nenhuma chave encontrada no HTML, nos arquivos JS, nos source maps e nos arquivos de configuração. Para ver as que o site envia ao backend, abra o site pelo navegador do SuiteNet (botão Abrir navegador), navegue e analise de novo: o tráfego capturado é lido também.")];
    const traffic = data.traffic_requests ? `${data.traffic_requests} requisição(ões) do proxy deste site lidas` : "nenhuma requisição deste site no proxy ainda";
    return h("div", { class: "card" }, h("h3", {}, SN.icon("lock"), `Chaves do cliente (${data.keys.length})`), h("p", { class: "hint", style: { marginTop: 0 } }, `Fontes: HTML, arquivos JS (inclusive sob demanda), source maps, arquivos de configuração e ${traffic}.`), ...body, h("p", { class: "hint", style: { marginBottom: 0 } }, "Chaves públicas foram feitas para ficar no navegador. O SuiteNet apenas lê o que o site já entrega e não testa nenhuma delas. Tokens de sessão são pessoais: não compartilhe."));
  }

  function secretsCard(data) {
    if (!data.secrets.length) return null;
    return h(
      "div",
      { class: "card", style: { borderColor: "rgba(255,107,129,0.55)", boxShadow: "0 0 0 1px rgba(255,107,129,0.2), 0 12px 40px rgba(255,107,129,0.08)" } },
      h("h3", { style: { color: "#ff6b81" } }, SN.icon("x"), `Segredos expostos (${data.secrets.length})`),
      ...data.secrets.map((entry) =>
        h("div", { style: { padding: "8px 0", borderBottom: "1px solid var(--line)" } }, h("div", { style: { display: "flex", gap: "8px", alignItems: "center", flexWrap: "wrap" } }, h("b", {}, entry.service), h("span", { class: "chip" }, entry.kind), h("span", { class: "hint" }, `em ${entry.where}`), h("span", { class: "grow" }), copyButton(entry.value)), h("div", { class: "code", style: { margin: "6px 0 4px", padding: "6px 8px", wordBreak: "break-all", maxHeight: "92px", overflow: "auto", fontSize: "12px", color: "#ff6b81" } }, entry.value), h("div", { class: "hint" }, entry.note))
      ),
      h("p", { class: "hint", style: { marginBottom: 0 } }, "Se o site for seu, revogue e troque essas credenciais. Se for de outra pessoa, avise o responsável.")
    );
  }

  function endpointsCard(data) {
    const rows = data.endpoints.length ? data.endpoints.map((entry) => h("div", { style: { display: "flex", gap: "8px", alignItems: "center", padding: "5px 0", borderBottom: "1px solid var(--line)" } }, h("span", { class: "mono", style: { flex: 1, wordBreak: "break-all" } }, entry.url), h("span", { class: "hint" }, entry.where), copyButton(entry.url))) : [h("div", { class: "hint", style: { padding: "8px 0" } }, "Nenhum endpoint de API encontrado no código do frontend.")];
    return h("div", { class: "card" }, h("h3", {}, SN.icon("proxy"), `Endpoints que o frontend chama (${data.endpoints.length})`), ...rows);
  }

  function identityCard(data) {
    const identity = data.identity || {};
    if (!identity.openid && !identity.jwks) return null;
    const rows = [];
    if (identity.openid) for (const [key, value] of Object.entries(identity.openid)) if (value) rows.push([key, value]);
    if (identity.jwks) identity.jwks.forEach((key, index) => rows.push([`chave JWKS ${index + 1}`, `${key.kty} ${key.size} · alg ${key.alg || "?"} · uso ${key.use || "?"} · kid ${key.kid || "-"}`]));
    return h("div", { class: "card" }, h("h3", {}, SN.icon("lock"), "Provedor de identidade (OpenID e JWKS)"), h("div", { class: "kv" }, ...rows.flatMap(([key, value]) => [h("span", {}, key), h("span", { class: "h-dim", style: { wordBreak: "break-all" } }, value)])), h("p", { class: "hint", style: { marginBottom: 0 } }, "O JWKS publica as chaves públicas que o backend usa para assinar tokens. O cliente as usa para verificar a assinatura."));
  }

  function render(data) {
    const grouped = {};
    for (const entry of data.findings) (grouped[entry.category] = grouped[entry.category] || []).push(entry);
    const cards = ALL.filter((category) => grouped[category] || ALWAYS.includes(category)).map((category) => categoryCard(category, grouped[category] || []));
    const known = data.findings.filter((entry) => entry.confidence !== "Indireta").length;
    const notes = data.notes.map((note) => h("div", { class: "hint" }, `• ${note}`));
    result.replaceChildren(
      summary(data),
      secretsCard(data),
      keysCard(data),
      underscoreCard(data),
      identityCard(data),
      endpointsCard(data),
      ...notes,
      h("div", { class: "hint" }, `${known} tecnologia(s) detectada(s) com evidência direta e ${data.findings.length - known} deduzida(s). Passe o mouse sobre um item para ver a evidência.`),
      h("div", { class: "grid", style: { gridTemplateColumns: "repeat(auto-fill, minmax(300px, 1fr))" } }, ...cards)
    );
  }

  async function analyze() {
    const url = input.value.trim();
    if (!url) {
      SN.toast("Cole o link do site", "bad");
      return;
    }
    button.disabled = true;
    result.replaceChildren(h("div", { class: "card" }, SN.empty("siteinfo", "Analisando...", "Buscando a página, uma página 404 e o certificado")));
    const data = await SN.try("siteinfo_run", url, advanced.checked, everything.checked);
    button.disabled = false;
    if (!data) {
      result.replaceChildren(h("div", { class: "card" }, SN.empty("siteinfo", "Não foi possível analisar", "Confira o link e a conexão")));
      return;
    }
    render(data);
  }

  SN.register("siteinfo", {
    label: "SiteInfo",
    title: "SiteInfo",
    subtitle: "Cole um link e descubra servidor, linguagem, framework, CMS, CDN e mais",
    build(root) {
      input = h("input", { type: "text", placeholder: "https://exemplo.com", style: { flex: 1, minWidth: "260px" } });
      input.addEventListener("keydown", (event) => { if (event.key === "Enter") analyze(); });
      button = SN.btn("Analisar site", { cls: "primary", icon: "siteinfo", onclick: analyze });
      result = h("div", { style: { display: "flex", flexDirection: "column", gap: "14px" } }, h("div", { class: "card" }, SN.empty("siteinfo", "Nenhum site analisado", "Faz poucas requisições comuns, sem enviar ataques")));
      advanced = h("input", { type: "checkbox", checked: true });
      const advancedLabel = h("label", { style: { display: "flex", gap: "8px", alignItems: "center", whiteSpace: "nowrap", cursor: "pointer" }, title: "Cerca de 25 requisições comuns: páginas de erro, rotas típicas de frameworks, extensões, métodos HTTP, bundles JS e DNS. Nenhum ataque." }, advanced, h("span", {}, "Sondagem avançada"));
      everything = h("input", { type: "checkbox" });
      const everythingLabel = h("label", { style: { display: "flex", gap: "8px", alignItems: "center", whiteSpace: "nowrap", cursor: "pointer" }, title: "Lista todo nome com _ que recebe um texto, como API_KEY e app_id. Gera muito ruído." }, everything, h("span", {}, 'Mostrar tudo com "_"'));
      root.append(h("div", { class: "toolbar" }, input, advancedLabel, everythingLabel, button), result);
    },
  });
})();
