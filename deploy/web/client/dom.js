// Builds page elements. Every string becomes a text node, never markup.

export function h(tag, props = {}, ...children) {
  const element = document.createElement(tag);
  for (const [name, value] of Object.entries(props)) {
    if (value === undefined || value === null || value === false) {
      continue;
    }
    if (name === "class") {
      element.className = value;
    } else if (name.startsWith("on")) {
      element.addEventListener(name.slice(2), value);
    } else if (name === "value") {
      element.value = value;
    } else if (name === "checked") {
      element.checked = true;
    } else {
      element.setAttribute(name, value === true ? "" : value);
    }
  }
  append(element, children);
  return element;
}

export function append(element, ...children) {
  for (const child of children.flat(Infinity)) {
    if (child !== null && child !== undefined && child !== false) {
      element.append(child instanceof Node ? child : String(child));
    }
  }
}

export function replace(element, ...children) {
  element.replaceChildren();
  append(element, children);
}

export function field(label, control, hint) {
  return h(
    "label",
    { class: "field" },
    h("span", { class: "label" }, label),
    control,
    hint && h("span", { class: "hint" }, hint),
  );
}

export function check(label, control) {
  return h("label", { class: "check" }, control, h("span", {}, label));
}

export function select(options, props = {}) {
  return h(
    "select",
    props,
    options.map(([value, label]) => h("option", { value }, label)),
  );
}

// A form that runs `action` once at a time. The button says it is off while it runs, but is not
// disabled: a disabled button loses the keyboard focus.
export function form(name, submit, action, ...children) {
  const button = h("button", { type: "submit" }, submit);
  const status = h("div", { class: "status", role: "status" });
  const element = h(
    "form",
    {
      "aria-label": name,
      novalidate: true,
      onsubmit: async (event) => {
        event.preventDefault();
        if (button.getAttribute("aria-disabled") === "true") {
          return;
        }
        button.setAttribute("aria-disabled", "true");
        try {
          await action(status);
        } catch (error) {
          replace(status, h("p", { role: "alert", class: "problem" }, error.message));
        } finally {
          button.removeAttribute("aria-disabled");
        }
      },
    },
    h("h3", {}, name),
    children,
    button,
    status,
  );
  return element;
}

// A list of rows the person can add to and remove from.
export function rows(name, columns, initial = [{}], most = 16) {
  const body = h("div", { class: "rows" });
  const add = (values = {}) => {
    if (body.children.length >= most) {
      return;
    }
    const row = h("fieldset", { class: "row" }, h("legend", {}, name));
    for (const [key, label] of columns) {
      append(row, field(label, h("input", { type: "text", "data-key": key, value: values[key] ?? "" })));
    }
    const remove = () => {
      row.remove();
      more.focus();
    };
    append(row, h("button", { type: "button", class: "quiet", onclick: remove }, `Remove ${name}`));
    append(body, row);
  };
  const more = h("button", { type: "button", class: "quiet", onclick: () => add() }, `Add ${name}`);
  initial.forEach(add);
  const element = h("div", {}, body, more);
  // A row the person left empty is not a row.
  const read = () =>
    [...body.children]
      .map((row) => [...row.querySelectorAll("input")].map((input) => [input.dataset.key, input.value.trim()]))
      .filter((entries) => entries.some(([, value]) => value !== ""))
      .map((entries) => Object.fromEntries(entries));
  const set = (values) => {
    body.replaceChildren();
    values.forEach(add);
  };
  return { element, read, set };
}
