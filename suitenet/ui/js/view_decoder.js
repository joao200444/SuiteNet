(function () {
  const h = SN.h;
  let input, stepsHost, output, hexOut, sizeInfo, smartHost, jwtHost;
  let transforms = [];
  let hashes = [];
  let steps = [];

  function makeStep() {
    const mode = h("select", {}, h("option", { value: "encode" }, "Codificar"), h("option", { value: "decode" }, "Decodificar"), h("option", { value: "hash" }, "Hash"));
    const name = h("select", {});
    const fill = () => {
      const options = mode.value === "hash" ? hashes : transforms;
      name.replaceChildren(...options.map((item) => h("option", { value: item }, item)));
    };
    fill();
    mode.addEventListener("change", () => { fill(); run(); });
    name.addEventListener("change", run);
    const result = h("pre", { class: "code", style: { maxHeight: "110px", margin: 0 } }, "");
    const el = h(
      "div",
      { class: "step" },
      h("div", { class: "toolbar" }, mode, name, h("span", { class: "grow" }), h("button", { class: "btn small", onclick: () => remove(step) }, "Remover")),
      result
    );
    const step = { el, mode, name, result };
    return step;
  }

  function addStep(seed) {
    const step = makeStep();
    if (seed) {
      step.mode.value = seed.mode;
      step.mode.dispatchEvent(new Event("change"));
      step.name.value = seed.name;
    }
    steps.push(step);
    stepsHost.append(step.el);
    run();
  }

  function remove(step) {
    steps = steps.filter((item) => item !== step);
    step.el.remove();
    run();
  }

  async function run() {
    if (!steps.length) {
      output.textContent = input.value;
      hexOut.textContent = "";
      sizeInfo.textContent = "";
      return;
    }
    const payload = steps.map((step) => ({ mode: step.mode.value, name: step.name.value }));
    let result;
    try {
      result = await SN.call("decoder_run", input.value, payload);
    } catch (error) {
      output.textContent = `Erro: ${error.message}`;
      return;
    }
    result.trail.forEach((item, index) => { steps[index].result.textContent = item.output; });
    output.textContent = result.text;
    hexOut.textContent = result.hex.slice(0, 4000);
    sizeInfo.textContent = `${result.size} bytes`;
  }

  async function smart() {
    const result = await SN.try("decoder_smart", input.value);
    if (!result) return;
    smartHost.replaceChildren(
      ...(result.found.length
        ? result.found.map((item) => h("div", { class: "step" }, h("b", {}, item.name), h("pre", { class: "code", style: { margin: 0, maxHeight: "90px" } }, item.text)))
        : [h("div", { class: "hint" }, "Nada reconhecido.")])
    );
  }

  async function jwt() {
    const result = await SN.try("decoder_jwt", input.value);
    if (!result) return;
    jwtHost.replaceChildren(
      h("pre", { class: "code", style: { margin: 0 } }, JSON.stringify({ header: result.header, payload: result.payload }, null, 2)),
      h("div", { class: "hint" }, `Assinatura: ${result.signature || "(vazia)"}`)
    );
  }

  SN.register("decoder", {
    label: "Decoder",
    icon: "⌘",
    title: "Decoder",
    fill: true,
    async build(root) {
      input = h("textarea", { class: "code", rows: 6, spellcheck: "false", placeholder: "Cole o texto aqui" });
      input.addEventListener("input", run);
      stepsHost = h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } });
      output = h("pre", { class: "code", style: { margin: 0, minHeight: "90px", maxHeight: "190px" } }, "");
      hexOut = h("pre", { class: "code hex", style: { margin: 0, maxHeight: "70px" } }, "");
      sizeInfo = h("span", { class: "hint" }, "");
      smartHost = h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } });
      jwtHost = h("div", { style: { display: "flex", flexDirection: "column", gap: "8px" } });
      const catalog = await SN.call("decoder_catalog");
      transforms = catalog.transforms;
      hashes = catalog.hashes;
      root.append(
        h(
          "div",
          { class: "split" },
          h(
            "div",
            { class: "pane", style: { overflow: "auto" } },
            h("div", { class: "pane-title" }, "Entrada"),
            input,
            h(
              "div",
              { class: "toolbar" },
              h("button", { class: "btn small primary", onclick: () => addStep() }, "+ Etapa"),
              h("button", { class: "btn small", onclick: smart }, "Decodificação inteligente"),
              h("button", { class: "btn small", onclick: jwt }, "Ler como JWT"),
              h("button", { class: "btn small", onclick: () => { steps.slice().forEach(remove); } }, "Limpar etapas")
            ),
            stepsHost
          ),
          h(
            "div",
            { class: "pane", style: { overflow: "auto" } },
            h("div", { class: "pane-title" }, "Saída final", h("span", { class: "grow" }), sizeInfo, h("button", { class: "btn small", onclick: () => SN.copy(output.textContent) }, "Copiar"), h("button", { class: "btn small", onclick: () => { input.value = output.textContent; run(); } }, "Usar como entrada")),
            output,
            h("div", { class: "pane-title" }, "Hexadecimal"),
            hexOut,
            h("div", { class: "pane-title" }, "Decodificação inteligente"),
            smartHost,
            h("div", { class: "pane-title" }, "JWT"),
            jwtHost
          )
        )
      );
      addStep({ mode: "encode", name: "Base64" });
    },
    fill(text) {
      input.value = text;
      run();
    },
  });
})();
