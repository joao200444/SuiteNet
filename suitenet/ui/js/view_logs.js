(function () {
  const h = SN.h;
  let table;

  SN.register("logs", {
    label: "Logs",
    icon: "≡",
    title: "Registro de eventos",
    fill: true,
    build(root) {
      table = SN.table({
        key: "n",
        follow: true,
        columns: [
          { key: "time", label: "Hora", width: "80px" },
          { key: "kind", label: "Tipo", width: "100px", cls: (row) => (row.kind === "error" ? "s5" : "") },
          { key: "message", label: "Mensagem", mono: true },
        ],
      });
      root.append(
        h("div", { class: "toolbar" }, h("button", { class: "btn small danger", onclick: async () => { await SN.try("events_clear"); table.clear(); } }, "Limpar")),
        h("div", { style: { display: "flex", flex: 1, minHeight: 0 } }, table.el)
      );
    },
    push(items) {
      table.append(items);
    },
  });
})();
