(function () {
  const h = SN.h;
  const WINDOW = 90;
  const PALETTE = { 2: "#6ee7a8", 3: "#8ab4ff", 4: "#f5c26b", 5: "#ff6b81", 0: "#7d7d94" };
  const aggregate = { last: 0, status: {}, hosts: {}, methods: {}, bytes: 0, total: 0, https: 0, recent: [] };
  const series = new Array(WINDOW).fill(0);
  let pendingCount = 0;
  let nodes = {};
  let recent, chart, donut, checklist, hostsBox, methodsBox, stateCache = null, tickCount = 0;

  function reset() {
    Object.assign(aggregate, { last: 0, status: {}, hosts: {}, methods: {}, bytes: 0, total: 0, https: 0, recent: [] });
    series.fill(0);
  }

  function absorb(rows) {
    for (const row of rows) {
      const klass = Math.floor((row.status || 0) / 100);
      aggregate.status[klass] = (aggregate.status[klass] || 0) + 1;
      aggregate.hosts[row.host] = (aggregate.hosts[row.host] || 0) + 1;
      aggregate.methods[row.method] = (aggregate.methods[row.method] || 0) + 1;
      aggregate.bytes += row.length || 0;
      aggregate.total += 1;
      if (row.scheme === "https") aggregate.https += 1;
      aggregate.last = Math.max(aggregate.last, row.id);
    }
    aggregate.recent = aggregate.recent.concat(rows).slice(-14);
    pendingCount += rows.length;
  }

  function drawChart() {
    const canvas = chart;
    const ratio = window.devicePixelRatio || 1;
    const width = canvas.clientWidth;
    const height = canvas.clientHeight;
    if (!width) return;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    ctx.clearRect(0, 0, width, height);
    const pad = { l: 34, r: 10, t: 12, b: 20 };
    const w = width - pad.l - pad.r;
    const hh = height - pad.t - pad.b;
    const peak = Math.max(4, ...series);
    const top = Math.ceil(peak / 4) * 4;
    ctx.font = "10.5px 'JetBrains Mono', monospace";
    ctx.fillStyle = "#7d7d94";
    ctx.strokeStyle = "rgba(255,255,255,0.06)";
    ctx.lineWidth = 1;
    for (let line = 0; line <= 4; line++) {
      const y = pad.t + (hh / 4) * line;
      ctx.beginPath();
      ctx.moveTo(pad.l, y);
      ctx.lineTo(width - pad.r, y);
      ctx.stroke();
      ctx.textAlign = "right";
      ctx.fillText(String(Math.round(top - (top / 4) * line)), pad.l - 8, y + 3);
    }
    ctx.textAlign = "left";
    ctx.fillText(`-${WINDOW}s`, pad.l, height - 5);
    ctx.textAlign = "right";
    ctx.fillText("agora", width - pad.r, height - 5);
    const points = series.map((value, index) => [pad.l + (w / (WINDOW - 1)) * index, pad.t + hh - (value / top) * hh]);
    const fill = ctx.createLinearGradient(0, pad.t, 0, pad.t + hh);
    fill.addColorStop(0, "rgba(139,92,246,0.55)");
    fill.addColorStop(1, "rgba(139,92,246,0)");
    const path = new Path2D();
    points.forEach(([x, y], index) => {
      if (index === 0) path.moveTo(x, y);
      else {
        const [px, py] = points[index - 1];
        const mid = (px + x) / 2;
        path.bezierCurveTo(mid, py, mid, y, x, y);
      }
    });
    const area = new Path2D(path);
    area.lineTo(points[points.length - 1][0], pad.t + hh);
    area.lineTo(points[0][0], pad.t + hh);
    ctx.fillStyle = fill;
    ctx.fill(area);
    ctx.shadowColor = "rgba(139,92,246,0.9)";
    ctx.shadowBlur = 12;
    ctx.strokeStyle = "#c4b5fd";
    ctx.lineWidth = 2;
    ctx.stroke(path);
    ctx.shadowBlur = 0;
    const [ex, ey] = points[points.length - 1];
    ctx.fillStyle = "#fff";
    ctx.beginPath();
    ctx.arc(ex, ey, 4, 0, Math.PI * 2);
    ctx.fill();
    ctx.strokeStyle = "rgba(167,139,250,0.5)";
    ctx.lineWidth = 6;
    ctx.beginPath();
    ctx.arc(ex, ey, 6, 0, Math.PI * 2);
    ctx.stroke();
  }

  function drawDonut() {
    const canvas = donut;
    const ratio = window.devicePixelRatio || 1;
    const size = 150;
    canvas.width = size * ratio;
    canvas.height = size * ratio;
    canvas.style.width = `${size}px`;
    canvas.style.height = `${size}px`;
    const ctx = canvas.getContext("2d");
    ctx.scale(ratio, ratio);
    ctx.clearRect(0, 0, size, size);
    const center = size / 2;
    const radius = 58;
    const total = Object.values(aggregate.status).reduce((sum, value) => sum + value, 0);
    ctx.lineWidth = 16;
    ctx.lineCap = "butt";
    if (!total) {
      ctx.strokeStyle = "rgba(255,255,255,0.07)";
      ctx.beginPath();
      ctx.arc(center, center, radius, 0, Math.PI * 2);
      ctx.stroke();
    } else {
      let angle = -Math.PI / 2;
      for (const klass of [2, 3, 4, 5, 0]) {
        const value = aggregate.status[klass] || 0;
        if (!value) continue;
        const sweep = (value / total) * Math.PI * 2;
        ctx.strokeStyle = PALETTE[klass];
        ctx.beginPath();
        ctx.arc(center, center, radius, angle + 0.03, angle + sweep - 0.03);
        ctx.stroke();
        angle += sweep;
      }
    }
    ctx.fillStyle = "#fff";
    ctx.font = "600 24px Sora, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(SN.fmt.num(total), center, center + 6);
    ctx.fillStyle = "#7d7d94";
    ctx.font = "600 10px Manrope, sans-serif";
    ctx.fillText("RESPOSTAS", center, center + 24);
  }

  function ranking(box, data, limit, toneClass) {
    const entries = Object.entries(data).sort((a, b) => b[1] - a[1]).slice(0, limit);
    const peak = entries.length ? entries[0][1] : 1;
    if (!entries.length) {
      box.replaceChildren(h("div", { class: "hint" }, "Sem dados ainda"));
      return;
    }
    box.replaceChildren(
      ...entries.map(([name, value]) =>
        h("div", { class: "rank" }, h("span", { class: `name ${toneClass || ""}` }, name), h("span", { class: "val" }, SN.fmt.num(value)), h("div", { class: "bar" }, h("i", { style: { width: `${(value / peak) * 100}%` } })))
      )
    );
  }

  function drawChecklist() {
    const state = stateCache;
    if (!state) return;
    const steps = [
      [state.proxy.running, "Proxy escutando", `${state.proxy.host}:${state.proxy.port}`],
      [aggregate.total > 0, "Tráfego capturado", `${SN.fmt.num(aggregate.total)} requisições`],
      [aggregate.https > 0, "HTTPS interceptado", aggregate.https ? `${SN.fmt.num(aggregate.https)} via CA local` : "Instale o certificado da CA"],
      [state.intercept.requests || state.intercept.responses, "Intercept armado", state.intercept.pending ? `${state.intercept.pending} retida(s)` : "Desligado"],
      [Boolean(SN.ca.info && SN.ca.info.trusted), "CA confiável no Windows", SN.ca.info && SN.ca.info.trusted ? "Instalada para o seu usuário" : "Clique em Instalar certificado"],
    ];
    checklist.replaceChildren(
      ...steps.map(([done, title, detail]) =>
        h("div", { class: `check ${done ? "done" : ""}` }, h("span", { class: "tick" }, SN.icon("check")), h("div", {}, h("div", { style: { fontWeight: 700 } }, title), h("div", { class: "hint" }, detail)))
      )
    );
  }

  function paintCa() {
    const trusted = Boolean(SN.ca.info && SN.ca.info.trusted);
    nodes.caButton.replaceChildren(SN.icon(trusted ? "check" : "lock"), trusted ? "Certificado confiável" : "Instalar certificado");
    nodes.caButton.classList.toggle("primary", !trusted);
    nodes.caButton.disabled = trusted;
  }

  function paint() {
    paintCa();
    nodes.total.textContent = SN.fmt.num(aggregate.total);
    nodes.bytes.textContent = SN.fmt.size(aggregate.bytes);
    nodes.hosts.textContent = SN.fmt.num(Object.keys(aggregate.hosts).length);
    nodes.pending.textContent = SN.fmt.num(stateCache ? stateCache.intercept.pending : 0);
    drawChart();
    drawDonut();
    ranking(hostsBox, aggregate.hosts, 6);
    ranking(methodsBox, aggregate.methods, 5);
    drawChecklist();
    recent.setRows(aggregate.recent.slice().reverse());
  }

  async function sync() {
    const result = await SN.try("history_rows", aggregate.last, {});
    if (!result) return;
    if (result.total < aggregate.total) reset();
    absorb(result.rows);
  }

  function stat(label, node, sub) {
    return h("div", { class: "card stat" }, h("div", { class: "label" }, label), node, h("span", { class: "sub" }, sub));
  }

  SN.register("dashboard", {
    label: "Painel",
    title: "Painel",
    subtitle: "Visão geral do tráfego e do estado da sessão",
    build(root) {
      nodes.total = h("b", { class: "grad" }, "0");
      nodes.bytes = h("b", {}, "0 B");
      nodes.hosts = h("b", {}, "0");
      nodes.pending = h("b", {}, "0");
      nodes.caButton = SN.btn("Instalar certificado", { icon: "lock", onclick: async () => { if (await SN.ca.install()) paintCa(); } });
      chart = h("canvas", { class: "chart" });
      donut = h("canvas", {});
      checklist = h("div");
      hostsBox = h("div");
      methodsBox = h("div");
      recent = SN.table({
        flash: false,
        columns: [
          { key: "time", label: "Hora", width: "84px", cls: () => "dim" },
          { key: "method", label: "Método", width: "86px", render: (row) => SN.methodBadge(row.method) },
          { key: "host", label: "Host", width: "190px" },
          { key: "path", label: "Caminho", mono: true },
          { key: "status", label: "Status", width: "84px", sortable: false, render: (row) => SN.statusPill(row.status, row.error) },
        ],
      });
      const legend = h("div", { class: "legend" }, ...[[2, "2xx"], [3, "3xx"], [4, "4xx"], [5, "5xx"]].map(([klass, label]) => h("span", {}, h("i", { style: { background: PALETTE[klass] } }), label)));
      root.append(
        h(
          "div",
          { class: "card glow hero" },
          h("div", {}, h("h2", {}, "Tudo o que passa pelo proxy, num só lugar"), h("p", {}, "Capture, intercepte e reenvie requisições. Use o botão direito em qualquer linha do histórico para mandar ao Repeater, ao Intruder ou ao Comparer.")),
          h("div", { class: "toolbar", style: { position: "relative", zIndex: 1 } }, SN.btn("Abrir navegador", { cls: "primary", icon: "globe", onclick: () => SN.openBrowser() }), SN.btn("Abrir histórico", { icon: "proxy", onclick: () => SN.show("proxy") }), nodes.caButton)
        ),
        h("div", { class: "grid g4" }, stat("Requisições", nodes.total, "desde que o painel abriu"), stat("Dados recebidos", nodes.bytes, "corpo das respostas"), stat("Hosts distintos", nodes.hosts, "alvos contatados"), stat("Retidas no intercept", nodes.pending, "aguardando decisão")),
        h(
          "div",
          { class: "grid", style: { gridTemplateColumns: "minmax(0, 2fr) minmax(0, 1fr)" } },
          h("div", { class: "card" }, h("h3", {}, SN.icon("sequencer"), "Requisições por segundo"), chart),
          h("div", { class: "card" }, h("h3", {}, SN.icon("scanner"), "Status das respostas"), h("div", { style: { display: "flex", justifyContent: "center", padding: "6px 0" } }, donut), legend)
        ),
        h(
          "div",
          { class: "grid", style: { gridTemplateColumns: "minmax(0, 1.6fr) minmax(0, 1fr) minmax(0, 1fr)", flex: 1, minHeight: "260px" } },
          h("div", { class: "card", style: { display: "flex", flexDirection: "column", minHeight: 0 } }, h("h3", {}, SN.icon("logs"), "Atividade recente"), recent.el),
          h("div", { class: "card" }, h("h3", {}, SN.icon("globe"), "Hosts mais ativos"), hostsBox, h("h3", { style: { marginTop: "18px" } }, SN.icon("arrow"), "Métodos"), methodsBox),
          h("div", { class: "card" }, h("h3", {}, SN.icon("check"), "Estado da sessão"), checklist, h("p", { class: "hint", style: { marginTop: "12px" } }, "Para HTTPS, abra http://suitenet/cert pelo proxy e instale a CA como autoridade raiz."))
        )
      );
    },
    async show() {
      reset();
      await SN.ca.refresh();
      await sync();
      pendingCount = 0;
      paint();
    },
    tick(state) {
      stateCache = state;
      if (!document.getElementById("v-dashboard") || !document.getElementById("v-dashboard").classList.contains("active")) return;
      tickCount += 1;
      sync().then(() => {
        series.shift();
        series.push(pendingCount);
        pendingCount = 0;
        paint();
      });
    },
  });
})();
