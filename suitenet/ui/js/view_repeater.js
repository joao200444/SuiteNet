(function () {
  const h = SN.h;
  const NEW_REQUEST = "GET / HTTP/1.1\r\nHost: exemplo.com\r\nUser-Agent: SuiteNet\r\nAccept: */*\r\n\r\n";
  let sessions = [];
  let active = null;
  let counter = 0;
  let tabBar, stage;

  function makeSession(seed) {
    counter += 1;
    const editor = SN.editor();
    const viewer = SN.viewer({ title: "Resposta", render: true, empty: "Envie a requisição para ver a resposta" });
    const host = h("input", { type: "text", placeholder: "host", style: { width: "220px" }, value: seed.host || "" });
    const port = h("input", { type: "number", style: { width: "84px" }, value: seed.port || 80 });
    const tls = h("input", { type: "checkbox", checked: !!seed.tls });
    const info = h("span", { class: "hint" }, "");
    const history = [];
    let cursor = -1;
    const send = SN.btn("Enviar", { cls: "primary", icon: "play" });
    editor.set(seed.text || NEW_REQUEST, seed.enc);

    tls.addEventListener("change", () => {
      if (Number(port.value) === 80 && tls.checked) port.value = 443;
      else if (Number(port.value) === 443 && !tls.checked) port.value = 80;
    });

    async function fire() {
      send.disabled = true;
      info.textContent = "enviando...";
      const result = await SN.try("repeater_send", editor.text, editor.enc, host.value.trim(), Number(port.value), tls.checked);
      send.disabled = false;
      if (!result) { info.textContent = "erro"; return; }
      if (result.error) { info.textContent = result.error; SN.toast(result.error, "bad"); return; }
      viewer.set(result.response);
      info.textContent = `${result.status} ${result.reason} · ${result.length} B · ${result.ms} ms`;
      history.push({ text: editor.text, enc: editor.enc });
      cursor = history.length - 1;
    }

    function step(direction) {
      const next = cursor + direction;
      if (next < 0 || next >= history.length) return;
      cursor = next;
      editor.set(history[cursor].text, history[cursor].enc);
    }

    send.addEventListener("click", fire);
    editor.el.addEventListener("keydown", (event) => {
      if (event.ctrlKey && event.key === "Enter") { event.preventDefault(); fire(); }
    });

    const el = h(
      "div",
      { style: { display: "flex", flexDirection: "column", gap: "10px", flex: 1, minHeight: 0 } },
      h(
        "div",
        { class: "toolbar" },
        send,
        h("button", { class: "btn small", onclick: () => step(-1), title: "Requisição anterior" }, "‹"),
        h("button", { class: "btn small", onclick: () => step(1), title: "Próxima requisição" }, "›"),
        host,
        h("span", {}, ":"),
        port,
        h("label", { class: "switch" }, tls, h("span", { class: "track" }), h("span", { class: "label" }, "HTTPS")),
        h("button", { class: "btn small", onclick: () => SN.views.intruder.load({ text: editor.text, enc: editor.enc, host: host.value, port: Number(port.value), tls: tls.checked }) || SN.show("intruder") }, "Para o Intruder"),
        h("span", { class: "grow" }),
        info
      ),
      h(
        "div",
        { class: "split" },
        h("div", { class: "pane" }, h("div", { class: "pane-title" }, "Requisição (Ctrl+Enter envia)"), editor.el),
        viewer.el
      )
    );
    return { id: counter, title: seed.label || `Aba ${counter}`, el };
  }

  function drawTabs() {
    tabBar.replaceChildren(
      ...sessions.map((session) =>
        h(
          "button",
          { class: `tab ${session === active ? "active" : ""}`, onclick: () => activate(session) },
          session.title,
          h("span", { class: "x", onclick: (event) => { event.stopPropagation(); close(session); } }, "×")
        )
      ),
      h("button", { class: "tab", title: "Nova aba", onclick: () => open({}) }, SN.icon("plus"))
    );
  }

  function activate(session) {
    active = session;
    stage.replaceChildren(session.el);
    drawTabs();
  }

  function close(session) {
    const index = sessions.indexOf(session);
    sessions = sessions.filter((item) => item !== session);
    if (!sessions.length) { open({}); return; }
    if (active === session) activate(sessions[Math.max(0, index - 1)]);
    else drawTabs();
  }

  function open(seed) {
    const session = makeSession(seed);
    sessions.push(session);
    activate(session);
  }

  SN.register("repeater", {
    label: "Repeater",
    icon: "↻",
    title: "Repeater",
    fill: true,
    build(root) {
      tabBar = h("div", { class: "tabs" });
      stage = h("div", { style: { display: "flex", flex: 1, minHeight: 0 } });
      root.append(tabBar, stage);
      open({});
    },
    open,
  });
})();
