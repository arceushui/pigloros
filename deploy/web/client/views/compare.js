// Comparing Forks is not part of this client yet.

import { h } from "../dom.js";

export function render(root) {
  root.append(
    h("h2", { tabindex: "-1" }, "Compare"),
    h(
      "p",
      { class: "unavailable" },
      "Not available yet. This view will put an ordinary Fork and an adversarial Fork of your ",
      "simulation side by side. Nothing is shown here until it can be real.",
    ),
  );
}
