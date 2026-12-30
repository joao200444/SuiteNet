(function () {
  const SN = (window.SN = {
    views: {},
    order: [],
    state: {},
    cursor: { events: 0, history: 0 },
    clipboard: null,
  });

  SN.h = function (tag, props, ...kids) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (value === false || value == null) continue;
      if (key === "class") el.className = value;
      else if (key === "style" && typeof value === "object") Object.assign(el.style, value);
      else if (key === "html") el.innerHTML = value;
      else if (key === "value" || key === "checked" || key === "disabled" || key === "selected") el[key] = value;
      else if (key.startsWith("on") && typeof value === "function") el.addEventListener(key.slice(2).toLowerCase(), value);
      else el.setAttribute(key, value === true ? "" : value);
    }
    for (const kid of kids.flat(Infinity)) {
      if (kid == null || kid === false) continue;
      el.append(kid.nodeType ? kid : document.createTextNode(String(kid)));
    }
    return el;
  };

  SN.ready = new Promise((resolve) => {
    if (window.pywebview && window.pywebview.api) resolve();
    else window.addEventListener("pywebviewready", () => resolve());
  });

  SN.call = async function (name, ...args) {
    await SN.ready;
    const result = await window.pywebview.api[name](...args);
    if (!result || result.ok === false) {
      throw new Error((result && result.error) || "falha desconhecida");
    }
    return result;
  };

  SN.try = async function (name, ...args) {
    try {
      return await SN.call(name, ...args);
    } catch (error) {
      SN.toast(error.message, "bad");
      return null;
    }
  };

  SN.esc = function (text) {
    return String(text).replace(/[&<>"']/g, (char) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[char]));
  };

  const TOAST_MS = 3000;

  const TOAST_MAX = 4;
  const toastLive = new Map();

  SN.toast = function (message, kind) {
    const box = document.getElementById("toasts");
    const existing = toastLive.get(message);
    if (existing && existing.node.isConnected) {
      existing.count += 1;
      existing.node.textContent = `${message} (x${existing.count})`;
      clearTimeout(existing.timer);
      existing.timer = setTimeout(existing.close, TOAST_MS);
      return;
    }
    const node = SN.h("div", { class: `toast ${kind || ""}` }, message);
    const entry = { node, count: 1, timer: 0 };
    entry.close = () => {
      clearTimeout(entry.timer);
      node.remove();
      if (toastLive.get(message) === entry) toastLive.delete(message);
    };
    toastLive.set(message, entry);
    box.append(node);
    while (box.children.length > TOAST_MAX) box.firstElementChild.remove();
    node.addEventListener("click", entry.close);
    entry.timer = setTimeout(entry.close, TOAST_MS);
  };

  SN.copy = async function (text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch (error) {
      const area = SN.h("textarea", { style: { position: "fixed", opacity: 0 } });
      area.value = text;
      document.body.append(area);
      area.select();
      document.execCommand("copy");
      area.remove();
    }
    SN.toast("Copiado", "ok");
  };

  SN.dialog = function (title, body, buttons) {
    return new Promise((resolve) => {
      const overlay = document.getElementById("overlay");
      const close = (value) => {
        overlay.hidden = true;
        overlay.replaceChildren();
        resolve(value);
      };
      const row = SN.h(
        "div",
        { class: "row" },
        buttons.map((button) =>
          SN.h("button", { class: `btn ${button.primary ? "primary" : ""}`, onclick: () => close(button.value) }, button.label)
        )
      );
      overlay.replaceChildren(SN.h("div", { class: "dialog" }, SN.h("h3", {}, title), body, row));
      overlay.hidden = false;
    });
  };

  SN.prompt = async function (title, label, initial) {
    const input = SN.h("input", { type: "text", value: initial || "", style: { width: "100%" } });
    const answer = await SN.dialog(title, SN.h("div", {}, SN.h("div", { class: "hint", style: { marginBottom: "6px" } }, label), input), [
      { label: "Cancelar", value: null },
      { label: "OK", value: true, primary: true },
    ]);
    return answer ? input.value.trim() : null;
  };

  SN.menu = function (event, items) {
    event.preventDefault();
    const menu = document.getElementById("menu");
    menu.replaceChildren(
      ...items.map((item) =>
        item === "-"
          ? SN.h("hr")
          : SN.h("button", { onclick: () => { menu.hidden = true; item.run(); } }, item.label)
      )
    );
    menu.hidden = false;
    const width = menu.offsetWidth;
    const height = menu.offsetHeight;
    menu.style.left = `${Math.min(event.clientX, window.innerWidth - width - 8)}px`;
    menu.style.top = `${Math.min(event.clientY, window.innerHeight - height - 8)}px`;
  };

  document.addEventListener("click", () => {
    document.getElementById("menu").hidden = true;
  });

  SN.register = function (id, config) {
    SN.views[id] = { id, ...config };
    SN.order.push(id);
  };

  SN.go = function (id) {
    SN.show(id);
  };

  SN.toBytes = function (text, enc) {
    if (enc === "latin-1") {
      const out = new Uint8Array(text.length);
      for (let index = 0; index < text.length; index++) out[index] = text.charCodeAt(index) & 255;
      return out;
    }
    return new TextEncoder().encode(text);
  };

  SN.parseRaw = function (text) {
    const crlf = text.indexOf("\r\n\r\n");
    const lf = text.indexOf("\n\n");
    let cut = -1;
    let skip = 0;
    if (crlf >= 0 && (lf < 0 || crlf <= lf)) { cut = crlf; skip = 4; }
    else if (lf >= 0) { cut = lf; skip = 2; }
    const head = cut >= 0 ? text.slice(0, cut) : text;
    const body = cut >= 0 ? text.slice(cut + skip) : "";
    const lines = head.split(/\r?\n/);
    const headers = {};
    for (const line of lines.slice(1)) {
      const at = line.indexOf(":");
      if (at > 0) headers[line.slice(0, at).trim().toLowerCase()] = line.slice(at + 1).trim();
    }
    return { first: lines[0] || "", headers, body, head };
  };

  SN.fromEntry = function (detail) {
    const parsed = SN.parseRaw(detail.req.text);
    const host = detail.host;
    return {
      text: detail.req.text,
      enc: detail.req.enc,
      host,
      port: detail.port,
      tls: detail.scheme === "https",
      label: `${parsed.first.split(" ")[0]} ${host}`,
    };
  };

  const ICONS = {
    dashboard: '<rect x="3" y="3" width="7" height="9" rx="2"/><rect x="14" y="3" width="7" height="5" rx="2"/><rect x="14" y="12" width="7" height="9" rx="2"/><rect x="3" y="16" width="7" height="5" rx="2"/>',
    proxy: '<path d="M4 8h14l-3.5-3.5M20 16H6l3.5 3.5"/>',
    target: '<circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3"/>',
    repeater: '<path d="M20 11a8 8 0 0 0-14.3-4.6L4 8"/><path d="M4 4v4h4"/><path d="M4 13a8 8 0 0 0 14.3 4.6L20 16"/><path d="M20 20v-4h-4"/>',
    intruder: '<path d="M13 2 4 14h7l-1 8 9-12h-7z"/>',
    decoder: '<path d="m8 8-5 4 5 4M16 8l5 4-5 4M14 5l-4 14"/>',
    comparer: '<rect x="3" y="4" width="7" height="16" rx="2"/><rect x="14" y="4" width="7" height="16" rx="2"/><path d="M12 9v6"/>',
    scanner: '<circle cx="12" cy="12" r="9"/><path d="M12 12 18 6"/><circle cx="12" cy="12" r="1.5"/><path d="M12 3v2M3 12h2"/>',
    sequencer: '<path d="M3 12h4l3-8 4 16 3-8h4"/>',
    logs: '<path d="M4 6h16M4 12h16M4 18h10"/>',
    settings: '<path d="M4 7h10M18 7h2M4 17h2M10 17h10"/><circle cx="16" cy="7" r="2"/><circle cx="8" cy="17" r="2"/>',
    search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>',
    play: '<path d="m6 4 14 8-14 8z"/>',
    stop: '<rect x="6" y="6" width="12" height="12" rx="2"/>',
    trash: '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/>',
    copy: '<rect x="9" y="9" width="11" height="11" rx="2"/><path d="M5 15V6a2 2 0 0 1 2-2h8"/>',
    plus: '<path d="M12 5v14M5 12h14"/>',
    x: '<path d="m6 6 12 12M18 6 6 18"/>',
    lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    check: '<path d="m5 12 5 5 9-10"/>',
    download: '<path d="M12 4v11M7 11l5 5 5-5M5 20h14"/>',
    folder: '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/>',
    arrow: '<path d="M5 12h14M13 6l6 6-6 6"/>',
    inbox: '<path d="M3 13l3-8h12l3 8v6H3z"/><path d="M3 13h5l1 3h6l1-3h5"/>',
    save: '<path d="M5 3h11l4 4v14H5z"/><path d="M8 3v6h8M8 21v-7h8v7"/>',
    globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
    active: '<path d="M12 3 4 6v6c0 5 3.5 8 8 9 4.5-1 8-4 8-9V6z"/><path d="M12 8v5M12 16v.5"/>',
    discovery: '<circle cx="12" cy="12" r="9"/><path d="m15.5 8.5-2 5-5 2 2-5z"/>',
    engage: '<path d="M14.5 6.5a4 4 0 0 0-5 5L3 18l3 3 6.5-6.5a4 4 0 0 0 5-5l-2.5 2.5-2.5-.5-.5-2.5z"/>',
    collab: '<circle cx="12" cy="12" r="2"/><path d="M7.8 7.8a6 6 0 0 0 0 8.4M16.2 7.8a6 6 0 0 1 0 8.4M4.9 4.9a10 10 0 0 0 0 14.2M19.1 4.9a10 10 0 0 1 0 14.2"/>',
    siteinfo: '<path d="m12 3 9 5-9 5-9-5z"/><path d="m3 12 9 5 9-5M3 16l9 5 9-5"/>',
    plug: '<path d="M9 3v5M15 3v5M6 8h12v4a6 6 0 0 1-12 0zM12 18v3"/>',
    code: '<path d="m8 8-5 4 5 4M16 8l5 4-5 4"/>',
  };

  SN.pollJob = function (id, handlers) {
    let cursor = 0;
    let alive = true;
    const step = async () => {
      if (!alive) return;
      const status = await SN.try("job_status", id, cursor);
      if (!status) { alive = false; return; }
      cursor = status.next;
      if (handlers.onRows && status.rows.length) handlers.onRows(status.rows);
      if (handlers.onStatus) handlers.onStatus(status);
      if (status.state === "executando") setTimeout(step, 700);
      else alive = false;
    };
    step();
    return () => { alive = false; };
  };

  SN.icon = function (name, extra) {
    const holder = document.createElement("span");
    holder.innerHTML = `<svg class="i ${extra || ""}" viewBox="0 0 24 24" aria-hidden="true">${ICONS[name] || ""}</svg>`;
    return holder.firstChild;
  };

  SN.btn = function (label, options) {
    options = options || {};
    return SN.h(
      "button",
      { class: `btn ${options.cls || ""}`, onclick: options.onclick, title: options.title },
      options.icon ? SN.icon(options.icon) : null,
      label
    );
  };

  SN.empty = function (icon, title, text) {
    return SN.h("div", { class: "empty" }, SN.icon(icon), SN.h("b", {}, title), text ? SN.h("span", {}, text) : null);
  };

  SN.fmt = {
    size(bytes) {
      if (bytes == null) return "";
      if (bytes < 1024) return `${bytes} B`;
      if (bytes < 1048576) return `${(bytes / 1024).toFixed(1)} KB`;
      return `${(bytes / 1048576).toFixed(2)} MB`;
    },
    ms(value) {
      return value >= 1000 ? `${(value / 1000).toFixed(2)} s` : `${value} ms`;
    },
    num(value) {
      return Number(value).toLocaleString("pt-BR");
    },
  };

  SN.methodBadge = function (method) {
    return SN.h("span", { class: `mb mb-${method}` }, method);
  };

  SN.statusPill = function (status, error) {
    if (!status) return SN.h("span", { class: "sp s0", title: error || "" }, error ? "ERR" : "—");
    return SN.h("span", { class: `sp s${Math.floor(status / 100)}` }, status);
  };

  SN.severityPill = function (severity) {
    return SN.h("span", { class: `sv sv-${severity}` }, severity);
  };
})();
