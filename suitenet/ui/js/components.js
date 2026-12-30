(function () {
  const h = SN.h;

  SN.table = function (options) {
    const columns = options.columns;
    const keyName = options.key || "id";
    let rows = [];
    let sortKey = options.sort || null;
    let sortDir = options.sortDir || 1;
    let selected = null;
    const body = h("tbody");
    const head = h(
      "tr",
      {},
      columns.map((column) =>
        h("th", {
          style: column.width ? { width: column.width } : null,
          onclick: () => {
            if (column.sortable === false) return;
            sortDir = sortKey === column.key ? -sortDir : 1;
            sortKey = column.key;
            render();
          },
        }, column.label)
      )
    );
    const wrap = h("div", { class: "tablewrap" }, h("table", { class: "t" }, h("thead", {}, head), body));

    function cell(column, row) {
      const value = column.render ? column.render(row) : row[column.key];
      const td = h("td", { class: column.mono ? "mono" : "" });
      if (value instanceof Node) td.append(value);
      else td.textContent = value == null ? "" : value;
      if (column.cls) td.className += ` ${column.cls(row)}`;
      if (column.title) td.title = String(column.title(row));
      return td;
    }

    function makeRow(row) {
      const tr = h("tr", { "data-key": row[keyName] }, columns.map((column) => cell(column, row)));
      if (row[keyName] === selected) tr.classList.add("sel");
      tr.addEventListener("click", () => select(row[keyName], true));
      if (options.onMenu) tr.addEventListener("contextmenu", (event) => { select(row[keyName], false); options.onMenu(row, event); });
      if (options.onDouble) tr.addEventListener("dblclick", () => options.onDouble(row));
      return tr;
    }

    function ordered() {
      if (!sortKey) return rows;
      const column = columns.find((item) => item.key === sortKey);
      const pick = column && column.sortValue ? column.sortValue : (row) => row[sortKey];
      return [...rows].sort((a, b) => {
        const x = pick(a);
        const y = pick(b);
        return (x > y ? 1 : x < y ? -1 : 0) * sortDir;
      });
    }

    function render() {
      const stick = wrap.scrollTop + wrap.clientHeight >= wrap.scrollHeight - 30;
      body.replaceChildren(...ordered().map(makeRow));
      if (options.follow && stick) wrap.scrollTop = wrap.scrollHeight;
    }

    function select(key, notify) {
      selected = key;
      for (const tr of body.children) tr.classList.toggle("sel", tr.dataset.key === String(key));
      if (notify && options.onSelect) options.onSelect(rows.find((row) => row[keyName] === key));
    }

    return {
      el: wrap,
      setRows(next) { rows = next; render(); },
      append(extra) {
        if (!extra.length) return;
        rows = rows.concat(extra);
        if (sortKey) { render(); return; }
        const stick = wrap.scrollTop + wrap.clientHeight >= wrap.scrollHeight - 30;
        body.append(
          ...extra.map((row) => {
            const tr = makeRow(row);
            if (options.flash !== false) tr.classList.add("flash");
            return tr;
          })
        );
        if (options.follow && stick) wrap.scrollTop = wrap.scrollHeight;
      },
      replace(key, row) {
        const index = rows.findIndex((item) => item[keyName] === key);
        if (index >= 0) { rows[index] = row; render(); }
      },
      clear() { rows = []; selected = null; body.replaceChildren(); },
      select,
      get rows() { return rows; },
      get selected() { return rows.find((row) => row[keyName] === selected) || null; },
      get size() { return rows.length; },
    };
  };

  const JSON_TOKEN = /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false)\b|\bnull\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;

  function jsonHtml(text) {
    let out = "";
    let last = 0;
    for (const match of text.matchAll(JSON_TOKEN)) {
      out += SN.esc(text.slice(last, match.index));
      const token = match[0];
      let cls = "j-n";
      if (match[1] !== undefined) cls = match[2] ? "j-k" : "j-s";
      else if (match[3] !== undefined) cls = "j-b";
      else if (token === "null") cls = "j-null";
      if (match[2]) out += `<span class="j-k">${SN.esc(match[1])}</span>${SN.esc(match[2])}`;
      else out += `<span class="${cls}">${SN.esc(token)}</span>`;
      last = match.index + token.length;
    }
    return out + SN.esc(text.slice(last));
  }

  function bodyHtml(rest) {
    const trimmed = rest.trim();
    if (trimmed.length < 300000 && /^[\[{]/.test(trimmed)) return jsonHtml(rest);
    return SN.esc(rest);
  }

  function colorHttp(text) {
    const cut = text.search(/\r?\n\r?\n/);
    const head = cut >= 0 ? text.slice(0, cut) : text;
    const rest = cut >= 0 ? text.slice(cut) : "";
    const lines = head.split(/\r?\n/);
    const html = lines
      .map((line, index) => {
        if (index === 0) return `<span class="h-first">${SN.esc(line)}</span>`;
        const at = line.indexOf(":");
        if (at <= 0) return SN.esc(line);
        return `<span class="h-name">${SN.esc(line.slice(0, at))}</span><span class="h-dim">:</span>${SN.esc(line.slice(at + 1))}`;
      })
      .join("\n");
    return html + bodyHtml(rest);
  }

  function prettyBody(text) {
    const parsed = SN.parseRaw(text);
    const body = parsed.body.trim();
    if (!body) return text;
    let pretty = null;
    if (/^[\[{]/.test(body)) {
      try { pretty = JSON.stringify(JSON.parse(body), null, 2); } catch (error) { pretty = null; }
    }
    if (pretty === null && /^</.test(body)) {
      let depth = 0;
      pretty = body
        .replace(/>\s*</g, ">\n<")
        .split("\n")
        .map((line) => {
          if (/^<\//.test(line)) depth = Math.max(0, depth - 1);
          const out = "  ".repeat(depth) + line;
          if (/^<[^!?\/][^>]*[^\/]>$/.test(line) && !/^<(br|hr|img|input|meta|link)\b/i.test(line)) depth += 1;
          return out;
        })
        .join("\n");
    }
    return pretty === null ? text : `${parsed.head}\n\n${pretty}`;
  }

  function hexDump(bytes) {
    const lines = [];
    const limit = Math.min(bytes.length, 64 * 1024);
    for (let offset = 0; offset < limit; offset += 16) {
      const slice = bytes.slice(offset, offset + 16);
      const hex = Array.from(slice, (byte) => byte.toString(16).padStart(2, "0")).join(" ");
      const ascii = Array.from(slice, (byte) => (byte >= 32 && byte < 127 ? String.fromCharCode(byte) : ".")).join("");
      lines.push(`${offset.toString(16).padStart(8, "0")}  ${hex.padEnd(47)}  ${ascii}`);
    }
    if (bytes.length > limit) lines.push(`... ${bytes.length - limit} bytes omitidos`);
    return lines.join("\n");
  }

  SN.viewer = function (options) {
    options = options || {};
    let current = { text: "", enc: "utf-8" };
    let mode = "raw";
    const body = h("div", { class: "body" });
    const buttons = {};
    const modes = [["raw", "Raw"], ["pretty", "Pretty"], ["hex", "Hex"]];
    if (options.render) modes.push(["render", "Render"]);
    const mini = h(
      "div",
      { class: "mini" },
      modes.map(([id, label]) => (buttons[id] = h("button", { class: id === mode ? "active" : "", onclick: () => setMode(id) }, label))),
      h("button", { onclick: () => SN.copy(current.text), title: "Copiar tudo" }, SN.icon("copy"), "Copiar")
    );
    const title = h("div", { class: "pane-title" }, h("span", {}, options.title || ""), h("span", { class: "grow" }), mini);
    const el = h("div", { class: "viewer" }, title, body);

    function paint() {
      body.replaceChildren();
      if (!current.text) {
        body.append(SN.empty("inbox", options.empty || "Nada para mostrar"));
        return;
      }
      if (mode === "hex") body.append(h("pre", { class: "code hex" }, hexDump(SN.toBytes(current.text, current.enc))));
      else if (mode === "pretty") body.append(h("pre", { class: "code", html: colorHttp(prettyBody(current.text)) }));
      else if (mode === "render") {
        const parsed = SN.parseRaw(current.text);
        body.append(h("iframe", { sandbox: "", srcdoc: parsed.body }));
      } else body.append(h("pre", { class: "code", html: colorHttp(current.text) }));
    }

    function setMode(next) {
      mode = next;
      for (const [id, button] of Object.entries(buttons)) button.classList.toggle("active", id === next);
      paint();
    }

    paint();
    return {
      el,
      set(value) { current = value || { text: "", enc: "utf-8" }; paint(); },
      clear() { current = { text: "", enc: "utf-8" }; paint(); },
      setTitle(text) { title.firstChild.textContent = text; },
      get value() { return current; },
    };
  };

  SN.editor = function (options) {
    options = options || {};
    const area = h("textarea", { class: "code", spellcheck: "false", placeholder: options.placeholder || "" });
    let enc = "utf-8";
    return {
      el: area,
      set(text, encoding) { area.value = text; enc = encoding || "utf-8"; },
      get text() { return area.value; },
      get enc() { return enc; },
      focus() { area.focus(); },
      wrapSelection(mark) {
        const { selectionStart: start, selectionEnd: end, value } = area;
        area.value = value.slice(0, start) + mark + value.slice(start, end) + mark + value.slice(end);
        area.setSelectionRange(start + mark.length, end + mark.length);
        area.focus();
      },
    };
  };

  SN.splitter = function (children, direction) {
    return h("div", { class: `split ${direction === "col" ? "col" : ""}` }, children);
  };

  SN.tabs = function (items, options) {
    options = options || {};
    const buttons = {};
    const panes = {};
    const bar = h("div", { class: "tabs" });
    const holder = h("div", { style: { display: "flex", flexDirection: "column", flex: 1, minHeight: 0, gap: "10px" } });
    function activate(id) {
      for (const key of Object.keys(buttons)) {
        buttons[key].classList.toggle("active", key === id);
        panes[key].classList.toggle("active", key === id);
      }
      if (options.onChange) options.onChange(id);
    }
    for (const item of items) {
      buttons[item.id] = h("button", { class: "tab", onclick: () => activate(item.id) }, item.label);
      panes[item.id] = h("div", { class: "tabpane" }, item.content);
      bar.append(buttons[item.id]);
      holder.append(panes[item.id]);
    }
    activate(options.initial || items[0].id);
    const wrapper = h("div", { style: { display: "flex", flexDirection: "column", flex: 1, minHeight: 0, gap: "10px" } }, bar, holder);
    return { el: wrapper, activate, bar };
  };

  SN.sendTo = {
    repeater(detail) { SN.views.repeater.open(SN.fromEntry(detail)); SN.show("repeater"); },
    intruder(detail) { SN.views.intruder.load(SN.fromEntry(detail)); SN.show("intruder"); },
    comparer(detail, side) { SN.views.comparer.fill(side, detail.resp.text); SN.show("comparer"); },
    decoder(text) { SN.views.decoder.fill(text); SN.show("decoder"); },
  };

  SN.exportEntry = async function (id, kind) {
    const result = await SN.try("export_as", id, kind);
    if (!result) return;
    if (kind !== "csrf") {
      SN.copy(result.text);
      SN.toast("Copiado para a área de transferência", "ok");
      return;
    }
    const area = h("textarea", { class: "code", rows: 16, readonly: true, spellcheck: "false", style: { width: "620px", maxWidth: "100%" } });
    area.value = result.html;
    const body = h("div", {}, result.note ? h("p", { class: "hint", style: { marginTop: 0 } }, result.note) : null, area);
    const choice = await SN.dialog("PoC de CSRF", body, [{ label: "Fechar", value: false }, { label: "Copiar HTML", value: true, primary: true }]);
    if (choice) {
      SN.copy(result.html);
      SN.toast("PoC copiado", "ok");
    }
  };

  SN.entryMenu = function (event, row, hooks) {
    const fetchDetail = async () => {
      const result = await SN.try("history_detail", row.id);
      return result ? result.detail : null;
    };
    const wrap = (fn) => async () => { const detail = await fetchDetail(); if (detail) fn(detail); };
    SN.menu(event, [
      { label: "Enviar para o Repeater", run: wrap(SN.sendTo.repeater) },
      { label: "Enviar para o Intruder", run: wrap(SN.sendTo.intruder) },
      { label: "Resposta para o Comparer (A)", run: wrap((d) => SN.sendTo.comparer(d, "a")) },
      { label: "Resposta para o Comparer (B)", run: wrap((d) => SN.sendTo.comparer(d, "b")) },
      "-",
      { label: "Copiar URL", run: () => SN.copy(row.url) },
      { label: "Adicionar host ao escopo", run: () => SN.views.settings.addScope(row) },
      { label: "Comentar...", run: async () => {
          const text = await SN.prompt("Comentario", "Texto do comentario", row.comment);
          if (text !== null) { await SN.try("history_comment", row.id, text); if (hooks && hooks.refresh) hooks.refresh(); }
        } },
      "-",
      { label: "Copiar como cURL", run: () => SN.exportEntry(row.id, "curl") },
      { label: "Copiar como Python (requests)", run: () => SN.exportEntry(row.id, "python") },
      { label: "Gerar PoC de CSRF", run: () => SN.exportEntry(row.id, "csrf") },
      "-",
      { label: "Apagar item", run: async () => { await SN.try("history_delete", [row.id]); if (hooks && hooks.refresh) hooks.refresh(); } },
    ]);
  };

  SN.ca = {
    info: null,
    async refresh() {
      const result = await SN.try("ca_info");
      if (result) this.info = result.ca;
      return this.info;
    },
    async install() {
      const confirmed = await SN.dialog(
        "Instalar certificado da CA",
        h(
          "div",
          { style: { maxWidth: "460px", lineHeight: "1.6" } },
          h("p", { style: { margin: "0 0 10px" } }, "O SuiteNet vai adicionar a própria CA às autoridades raiz confiáveis do seu usuário no Windows, para conseguir ler o tráfego HTTPS."),
          h("p", { class: "hint", style: { margin: 0 } }, "O Windows pode pedir uma confirmação. Remova o certificado quando terminar de testar. O Firefox usa um repositório próprio e precisa importar o arquivo .cer à parte.")
        ),
        [{ label: "Cancelar", value: false }, { label: "Instalar", value: true, primary: true }]
      );
      if (!confirmed) return false;
      const result = await SN.try("ca_install");
      if (!result) return false;
      this.info = result.ca;
      SN.toast("Certificado instalado como confiável", "ok");
      return true;
    },
    async remove() {
      const result = await SN.try("ca_remove");
      if (!result) return false;
      this.info = result.ca;
      SN.toast("Certificado removido do Windows", "ok");
      return true;
    },
  };

  SN.statusClass = function (row) {
    return `s${Math.floor((row.status || 0) / 100)}`;
  };
})();
