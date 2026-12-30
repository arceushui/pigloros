// The flat stage: the three areas joined by arrows, each with its number and a bar.

const SVG = "http://www.w3.org/2000/svg";
const WIDTH = 140;
const GAP = 70;
const HALF_BAR = 60;
const BAR_MIDDLE = 150;

function node(tag, attributes = {}, text) {
  const element = document.createElementNS(SVG, tag);
  for (const [name, value] of Object.entries(attributes)) {
    element.setAttribute(name, value);
  }
  if (text !== undefined) {
    element.textContent = text;
  }
  return element;
}

export function valueText(value) {
  if (value === null) {
    return "no value";
  }
  return value > 0 ? `+${value.toFixed(2)}` : value.toFixed(2);
}

function area(position, { id, label, value }, onSelect) {
  const left = position * (WIDTH + GAP);
  const middle = left + WIDTH / 2;
  const group = node("g", {
    class: "area",
    tabindex: "0",
    role: "button",
    "data-area": id,
    "aria-label": `${label}, ${valueText(value)}, simulated`,
  });
  const height = value === null ? 0 : Math.round(Math.min(Math.abs(value), 1) * HALF_BAR);
  group.append(
    node("rect", { class: "box", x: left + 1, y: 1, width: WIDTH - 2, height: 238, rx: 8 }),
    node("text", { x: middle, y: 28, class: "name" }, label),
    node("text", { x: middle, y: 50, class: "tag" }, "simulated"),
    node("text", { x: middle, y: 76, class: "value" }, valueText(value)),
    node("rect", {
      class: value === null ? "track empty" : "track",
      x: middle - 14,
      y: BAR_MIDDLE - HALF_BAR,
      width: 28,
      height: 2 * HALF_BAR,
    }),
    node("rect", {
      class: "bar",
      x: middle - 14,
      y: value > 0 ? BAR_MIDDLE - height : BAR_MIDDLE,
      width: 28,
      height,
    }),
    node("line", { class: "zero", x1: middle - 22, y1: BAR_MIDDLE, x2: middle + 22, y2: BAR_MIDDLE }),
  );
  group.addEventListener("click", () => onSelect(id));
  group.addEventListener("keydown", (event) => {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      onSelect(id);
    }
  });
  return group;
}

function arrow(from, to) {
  const start = from * (WIDTH + GAP) + WIDTH;
  const end = to * (WIDTH + GAP);
  const group = node("g", { class: "link", "aria-hidden": "true" });
  group.append(
    node("line", { x1: start, y1: 120, x2: end - 10, y2: 120 }),
    node("polygon", { points: `${end},120 ${end - 12},113 ${end - 12},127` }),
  );
  return group;
}

export function createStage(element, { onSelectEntity, onProposeAction }) {
  const caption = document.createElement("p");
  const drawing = node("svg", {
    class: "stage",
    viewBox: `0 0 ${3 * WIDTH + 2 * GAP} 240`,
    role: "group",
    "aria-label": "Map of the three areas, joined by arrows",
  });
  element.replaceChildren(caption, drawing);
  if (onProposeAction) {
    const propose = document.createElement("button");
    propose.type = "button";
    propose.textContent = "Propose a simulated action";
    propose.addEventListener("click", () => onProposeAction());
    element.append(propose);
  }

  return {
    unmount() {
      element.replaceChildren();
    },
    show(frame) {
      const focused = drawing.querySelector(":focus")?.dataset.area;
      const at = new Map(frame.areas.map((each, position) => [each.id, position]));
      caption.textContent =
        frame.maxTick > 0
          ? `Simulated world at Tick ${frame.tick} of ${frame.maxTick}.`
          : "Simulated world. No Scenario Room is shown yet.";
      drawing.replaceChildren(
        ...frame.links.map(([from, to]) => arrow(at.get(from), at.get(to))),
        ...frame.areas.map((each, position) => area(position, each, onSelectEntity)),
      );
      if (focused !== undefined) {
        drawing.querySelector(`[data-area="${CSS.escape(focused)}"]`)?.focus();
      }
    },
  };
}
