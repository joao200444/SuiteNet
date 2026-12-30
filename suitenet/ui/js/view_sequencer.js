(function () {
  const h = SN.h;
  let input, output;

  async function analyze() {
    const result = await SN.try("sequencer", input.value);
    if (!result) return;
    const widest = Math.max(1, ...result.positions.map((item) => item.entropy));
    output.replaceChildren(
      h(
        "div",
        { class: "grid g4" },
        stat(result.count, "Tokens"),
        stat(result.unique, "Únicos"),
        stat(`${result.effective_bits} bits`, "Entropia efetiva"),
        stat(`${result.min_length}–${result.max_length}`, "Comprimento")
      ),
      h("div", { class: "card" }, h("h3", {}, "Veredito"), h("b", { style: { color: "var(--white)" } }, result.verdict), h("div", { class: "hint", style: { marginTop: "6px" } }, `Alfabeto observado: ${result.alphabet_size} símbolos · entropia agregada ${result.pooled_entropy} bits/símbolo`)),
      h(
        "div",
        { class: "card", style: { overflow: "auto" } },
        h("h3", {}, "Entropia por posição"),
        ...result.positions.map((item) =>
          h("div", { style: { display: "grid", gridTemplateColumns: "60px 1fr 80px", gap: "10px", alignItems: "center", marginBottom: "5px" } }, h("span", { class: "hint" }, `#${item.position}`), h("div", { class: "bar" }, h("i", { style: { width: `${(item.entropy / widest) * 100}%` } })), h("span", { class: "hint" }, `${item.entropy} b · ${item.unique}`))
        )
      )
    );
  }

  function stat(value, label) {
    return h("div", { class: "card stat" }, h("b", {}, value), h("span", {}, label));
  }

  SN.register("sequencer", {
    label: "Sequencer",
    icon: "∿",
    title: "Sequencer · aleatoriedade de tokens",
    build(root) {
      input = h("textarea", { class: "code", rows: 8, spellcheck: "false", placeholder: "Cole tokens de sessão, um por linha (mínimo 2)" });
      output = h("div", { style: { display: "flex", flexDirection: "column", gap: "12px", flex: 1, minHeight: 0 } });
      root.append(
        h("div", { class: "pane", style: { flex: "0 0 auto" } }, input),
        h("div", { class: "toolbar" }, h("button", { class: "btn primary", onclick: analyze }, "Analisar")),
        output
      );
    },
  });
})();
