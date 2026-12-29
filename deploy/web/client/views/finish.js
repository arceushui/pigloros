// Export first, then taking back consent, then erasure.

import { append, check, field, form, h, replace, select } from "../dom.js";
import { requests } from "../gateway.js";
import {
  HOLDERS,
  MEMBER_KINDS,
  MEMBER_STATES,
  REPLAY_CLAIMS,
  RETAINED,
  problemNode,
  stateLine,
  withheldNode,
  words,
} from "../states.js";
import { change, chosenThing, done, readThing, thingKey, thingSelect, turns } from "./shared.js";

const claim = (value) => REPLAY_CLAIMS[value] ?? value;
const box = (props) => h("input", { type: "checkbox", ...props });

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  // The browser has read the address by now; the bytes are not kept.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exports(ctx) {
  const chooser = thingSelect(ctx, "export", "Choose an export");
  const shown = h("div", { class: "export" });
  const notice = h("div", { role: "status" });

  const save = (id, index) => async () => {
    const answer = await ctx.read(requests.exportMember(id, index));
    if (answer.ok) {
      download(answer.data, `export-${id}-member-${index}.cbor`);
      replace(notice, h("p", {}, `Member ${index} was saved to your downloads.`));
    } else {
      replace(notice, problemNode(answer));
    }
  };

  const turn = turns(ctx);

  // Returns whether what it showed is still the latest.
  async function show(cursor = null) {
    const current = turn();
    const thing = chosenThing(ctx, "export", chooser);
    replace(notice);
    replace(shown);
    if (!thing) {
      return current;
    }
    const read = await readThing(ctx, "export", thing, requests.export(thing.id, cursor), shown, current);
    if (!read || !current()) {
      return current;
    }
    replace(
      shown,
      stateLine(read.state),
      h("p", {}, `Replay claim: ${claim(read.replay_claim)}`),
      read.repro_manifest &&
        h(
          "p",
          {},
          read.repro_manifest.signature === "signed"
            ? "The export manifest is signed."
            : "The export manifest is unsigned: nothing proves who made it.",
        ),
      h("p", {}, "Copies you save outside PiglorOS cannot be recalled."),
      withheldNode(read.availability, read.members),
      h(
        "table",
        { tabindex: "-1" },
        h("caption", {}, `${read.member_count} members`),
        h("tr", {}, ["Member", "Kind", "Bytes", "State", "Replay claim", ""].map((name) => h("th", { scope: "col" }, name))),
        read.members.map((member) =>
          h(
            "tr",
            {},
            h("td", {}, member.index),
            h("td", {}, words(MEMBER_KINDS, member.class)),
            h("td", {}, member.byte_size ?? "—"),
            h("td", {}, words(MEMBER_STATES, member.state)),
            h("td", {}, claim(member.replay_claim)),
            h(
              "td",
              {},
              h(
                "button",
                { type: "button", class: "quiet", onclick: save(thing.id, member.index) },
                `Download member ${member.index}`,
              ),
            ),
          ),
        ),
      ),
      read.next_cursor &&
        h("button", { type: "button", class: "quiet", onclick: () => next(read.next_cursor) }, "Next members"),
    );
    return current;
  }
  // The button goes with the page it stood on, so the focus moves to the page it brought.
  async function next(cursor) {
    const current = await show(cursor);
    if (current()) {
      (shown.querySelector("table") ?? again).focus();
    }
  }
  const again = h("button", { type: "button", class: "quiet", onclick: () => show() }, "Read export again");
  chooser.addEventListener("change", () => show());

  const parts = [
    ["events", "Events of your Timelines", true],
    ["revisions", "Preference and OptionSpec revisions", true],
    ["ensemble", "Requests and results of your Forks", false],
  ].map(([value, label, on]) => [value, label, box({ checked: on })]);
  const acknowledged = box();
  return h(
    "section",
    {},
    form(
      "Export your data",
      "Make the export",
      async (status) => {
        if (!acknowledged.checked) {
          throw new Error("Tick the box about copies first.");
        }
        const include = parts.filter(([, , input]) => input.checked).map(([value]) => value);
        const receipt = await change(ctx, requests.createExport(include), "Make an export", status);
        if (receipt) {
          done(status, "admitted", `Export ${receipt.request_id} was accepted.`);
          chooser.value = thingKey({ id: receipt.request_id, revision: null });
          await show();
        }
      },
      parts.map(([, label, input]) => check(label, input)),
      check("I understand that copies I save cannot be recalled.", acknowledged),
    ),
    field("Show export", chooser),
    again,
    notice,
    shown,
  );
}

function consents(ctx) {
  const list = h("ul", { class: "consents" });
  const status = h("div", { role: "status", tabindex: "-1" });
  let asked = null;
  const fill = () => {
    replace(
      list,
      ctx.session().consents.map(({ consent_ref, state, export_permitted }) => {
        const granted = state === "granted";
        const understood = box();
        return h(
          "li",
          {},
          `Consent ${consent_ref}: `,
          granted ? "given" : "taken back",
          export_permitted ? ", allows export. " : ", does not allow export. ",
          granted &&
            asked !== consent_ref &&
            h(
              "button",
              {
                type: "button",
                class: "quiet",
                onclick: () => {
                  asked = consent_ref;
                  fill();
                  list.querySelector("form input").focus();
                },
              },
              `Take back consent ${consent_ref}`,
            ),
          granted &&
            asked === consent_ref &&
            form(
              "Take back this consent",
              "Take it back",
              async (place) => {
                if (!understood.checked) {
                  throw new Error("Tick the box first.");
                }
                const spec = requests.revokeConsent(consent_ref);
                if (await change(ctx, spec, "Take back a consent", place)) {
                  asked = null;
                  fill();
                  done(status, "complete", `Consent ${consent_ref} was taken back.`);
                  status.focus();
                }
              },
              check("I understand that this cannot be undone, and that export parts are refused afterwards.", understood),
            ),
        );
      }),
    );
  };
  fill();
  let before = JSON.stringify(ctx.session().consents);
  ctx.onChange(() => {
    const now = JSON.stringify(ctx.session().consents);
    if (now !== before) {
      before = now;
      fill();
    }
  });
  return h(
    "section",
    {},
    h("h3", {}, "Your consents"),
    h(
      "p",
      { class: "hint" },
      "The Gateway does not say what each consent covers. The setup document of this host does.",
    ),
    list,
    status,
  );
}

export function erasures(ctx) {
  const chooser = thingSelect(ctx, "erasure", "Choose an erasure request");
  const shown = h("div", { class: "erasure" });

  const turn = turns(ctx);

  async function show() {
    const current = turn();
    const thing = chosenThing(ctx, "erasure", chooser);
    replace(shown);
    if (!thing) {
      return;
    }
    const read = await readThing(ctx, "erasure", thing, requests.erasure(thing.id), shown, current);
    if (!read) {
      return;
    }
    // What a late read says of the erasure still counts, though it is not shown.
    if (current()) {
      showErasure(read);
    }
    ctx.erasureRead(thing.id, read);
  }
  function showErasure(read) {
    const { acknowledgements } = read;
    replace(
      shown,
      stateLine(read.state),
      h("p", {}, `Replay claim: ${claim(read.replay_claim)}`),
      h("p", {}, `Holders that confirmed: ${acknowledgements.positive} of ${acknowledgements.required}.`),
      h(
        "ul",
        {},
        acknowledgements.classes.map((each) =>
          h("li", {}, `${words(HOLDERS, each.class)}: ${each.positive} of ${each.required}`),
        ),
      ),
      h("p", {}, `Always kept: ${read.retained_classes.map((each) => words(RETAINED, each)).join(", ") || "nothing"}.`),
      h("p", {}, "Copies outside this host are not covered."),
      read.deletion_final !== undefined &&
        h("p", {}, read.deletion_final ? "The deletion is final." : "The deletion is not final yet."),
      withheldNode(read.availability),
    );
  }
  chooser.addEventListener("change", show);

  const scope = select([
    ["private-subject-data", "Your private data"],
    ["consented-shared-data", "Data you shared by consent"],
  ]);
  const acknowledged = box();
  const request = h(
    "section",
    {},
    form(
      "Erase your data",
      "Request erasure",
      async (status) => {
        if (!acknowledged.checked) {
          throw new Error("Tick the box first.");
        }
        const spec = requests.requestErasure(scope.value);
        const receipt = await change(ctx, spec, "Request an erasure", status);
        if (receipt) {
          done(status, "admitted", `Erasure ${receipt.request_id} was accepted.`);
          chooser.value = thingKey({ id: receipt.request_id, revision: null });
          await show();
        }
      },
      h(
        "p",
        { class: "warning" },
        "Export first. An erasure cannot be undone. Anything still waiting to be sent again is thrown away.",
      ),
      field("What to erase", scope),
      check("I understand what will be lost.", acknowledged),
    ),
    field("Show erasure", chooser),
    h("button", { type: "button", class: "quiet", onclick: show }, "Check erasure status"),
    shown,
  );
  return { element: request, chooser, show };
}

export function render(root, ctx, { erasure } = {}) {
  const erased = erasures(ctx);
  append(
    root,
    h("h2", { tabindex: "-1" }, "Finish"),
    h("p", {}, "Export first. Then take back consent. Then erase."),
    exports(ctx),
    consents(ctx),
    erased.element,
    h(
      "section",
      {},
      h("h3", {}, "Replay"),
      h("p", { class: "unavailable" }, "Not available yet. Replay is still a draft in the Gateway's contract."),
    ),
  );
  if (erasure) {
    erased.chooser.value = thingKey({ id: erasure, revision: null });
    erased.show();
  }
}
