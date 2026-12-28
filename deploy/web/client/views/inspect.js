// The evidence of a Decision Preview is not part of this client yet.

import { h } from "../dom.js";

export function render(root) {
  root.append(
    h("h2", { tabindex: "-1" }, "Inspect"),
    h(
      "p",
      { class: "unavailable" },
      "Not available yet. This view will show the causal trace of a Decision Preview and what ",
      "each inhabitant knew. That evidence is still a draft in the Gateway's contract.",
    ),
  );
}
