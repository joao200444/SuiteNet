(function () {
  const h = SN.h;
  let left, right, mode, result, summary;

  async function compare() {
    const response = await SN.try("compare", left.value, right.value, mode.value);
    if (!response) return;
    const pieces = [];
    const sideA = [];
    const sideB = [];
    for (const op of response.ops) {
      if (op.tag === "equal") {
        sideA.push(h("span", {}, op.a));
        sideB.push(h("span", {}, op.b));
      } else {
        const kind = op.tag === "delete" ? "del" : op.tag === "insert" ? "ins" : "rep";
        if (op.a) sideA.push(h("span", { class: kind }, op.a));
        if (op.b) sideB.push(h("span", { class: kind === "del" ? "ins" : kind }, op.b));
      }
    }
    pieces.push(h("div", { class: "pane" }, h("div", { class: "pane-title" }, "A"), h("div", { class: "code diff" }, sideA)));
    pieces.push(h("div", { class: "pane" }, h("div", { class: "pane-title" }, "B"), h("div", { class: "code diff" }, sideB)));
    result.replaceChildren(...pieces);
    summary.textContent = `${response.changes} diferença(s) · ${response.similarity}% de similaridade`;
  }

  SN.register("comparer", {
    label: "Comparer",
    icon: "⇋",
    title: "Comparer",
    fill: true,
    build(root) {
      left = h("textarea", { class: "code", spellcheck: "false", placeholder: "Texto A" });
      right = h("textarea", { class: "code", spellcheck: "false", placeholder: "Texto B" });
      mode = h("select", {}, h("option", { value: "lines" }, "Por linhas"), h("option", { value: "words" }, "Por palavras"), h("option", { value: "bytes" }, "Por caracteres"));
      summary = h("span", { class: "hint" }, "");
      result = h("div", { class: "split", style: { flex: 1 } });
      root.append(
        h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: compare }, "Comparar"), mode, h("button", { class: "btn small", onclick: () => { left.value = ""; right.value = ""; result.replaceChildren(); summary.textContent = ""; } }, "Limpar"), summary),
        h("div", { class: "split", style: { flex: "0 0 38%" } }, h("div", { class: "pane" }, h("div", { class: "pane-title" }, "A"), left), h("div", { class: "pane" }, h("div", { class: "pane-title" }, "B"), right)),
        result
      );
    },
    fill(side, text) {
      (side === "a" ? left : right).value = text;
    },
  });
})();
