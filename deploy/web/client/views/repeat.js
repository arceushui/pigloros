// All that a host put back to an older copy still does: take the erasure request again and
// tell how far it is.

import { append, h } from "../dom.js";
import { stateLine } from "../states.js";
import { erasures } from "./finish.js";

export function render(root, ctx, { erasure } = {}) {
  const erased = erasures(ctx);
  append(
    root,
    h("h2", { tabindex: "-1" }, "An erasure has to be requested again"),
    h(
      "p",
      { class: "warning" },
      "This host was put back to an older copy, and an erasure made after that copy is missing from it. ",
      "Nothing else works until that erasure has been requested again and has run.",
    ),
    erased.element,
    h("p", {}, "When the erasure has run, sign in again."),
    h("button", { type: "button", onclick: ctx.signIn }, "Sign in again"),
  );
  if (erasure) {
    erased.chooser.value = `${erasure}:`;
    erased.show();
  }
}
