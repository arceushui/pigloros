// What a test does in the page, as a person would: by the words on buttons and fields.
(() => {
  const clean = (text) => text.replace(/\s+/g, " ").trim();
  const shown = (element) => element.getClientRects().length > 0;
  const pause = () => new Promise((done) => setTimeout(done, 20));

  async function until(found, what) {
    for (let turn = 0; turn < 1500; turn += 1) {
      const value = found();
      if (value) {
        return value;
      }
      await pause();
    }
    throw new Error(`no ${what} in:\n${document.body.innerText}`);
  }

  // The form named `name`, or the whole page.
  const scope = (name) =>
    name ? [...document.querySelectorAll("form")].find((form) => form.getAttribute("aria-label") === name) : document;

  const button = (words, within) => () =>
    [...(scope(within)?.querySelectorAll("button") ?? [])].find(
      (each) =>
        shown(each) && each.getAttribute("aria-disabled") !== "true" && (clean(each.textContent) === words || each.getAttribute("aria-label") === words),
    );

  const control = (words, within) => () =>
    [...(scope(within)?.querySelectorAll("label") ?? [])]
      .filter((label) => clean(label.querySelector(".label, span")?.textContent ?? "") === words)
      .map((label) => label.querySelector("input, select, textarea"))
      .find((each) => each && shown(each));

  // What the page asked for, and how many of the answers it has read to their end.
  let asked = 0;
  let answered = 0;
  const send = window.fetch.bind(window);
  window.fetch = (...request) => {
    asked += 1;
    // A request that fails has no answer to read.
    return send(...request).catch((error) => {
      answered += 1;
      throw error;
    });
  };
  // The bytes of an export member are read without being read as text.
  // Local File uploads (File extends Blob) are not network responses and must not alter `answered`.
  const readBytes = Blob.prototype.arrayBuffer;
  Blob.prototype.arrayBuffer = function () {
    const promise = readBytes.call(this);
    if (this instanceof File) {
      return promise;
    }
    return promise.finally(() => {
      answered += 1;
    });
  };
  const readText = Blob.prototype.text;
  Blob.prototype.text = function () {
    const promise = readText.call(this);
    if (this instanceof File) {
      return promise;
    }
    return promise.finally(() => {
      answered += 1;
    });
  };

  function write(element, value) {
    element.value = value;
    element.dispatchEvent(new Event("input", { bubbles: true }));
    element.dispatchEvent(new Event("change", { bubbles: true }));
  }

  window.t = {
    until,
    idle: () => asked === answered,
    async click(words, within) {
      (await until(button(words, within), `button ${words}`)).click();
    },
    // As the keyboard does: the button has the focus when it acts.
    async press(words, within) {
      const element = await until(button(words, within), `button ${words}`);
      element.focus();
      element.click();
    },
    async fill(words, value, within) {
      write(await until(control(words, within), `field ${words}`), value);
    },
    // Picks the first choice after the empty one, or the one whose text holds `words`.
    async pick(label, words, within) {
      const element = await until(control(label, within), `choice ${label}`);
      const option = await until(
        () => [...element.options].find((each) => each.value !== "" && each.textContent.includes(words)),
        `option ${words} of ${label}`,
      );
      write(element, option.value);
    },
    async row(within, name, position, key, value) {
      const rows = () =>
        [...scope(within).querySelectorAll("fieldset.row")].filter(
          (row) => row.querySelector("legend").textContent === name,
        );
      const row = await until(() => rows()[position], `${name} row ${position}`);
      write(row.querySelector(`[data-key="${key}"]`), value);
    },
    async sees(words, within) {
      await until(
        () => clean((within ? scope(within) : document.body)?.innerText ?? "").includes(words),
        `words "${words}"`,
      );
      return true;
    },
    text: () => clean(document.body.innerText),
  };
})();
