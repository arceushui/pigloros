// Saving an export: the signature of its list of contents as `signature.json`, and the bytes of
// each member as `members/<index>.cbor`, in one archive. A large history is a series of volumes,
// each its own export and archive: one save goes on from the chosen volume to the last, making
// the volumes that do not exist yet.

import { h, replace } from "../dom.js";
import { requests } from "../gateway.js";
import { problemNode } from "../states.js";
import { blake3Hex } from "../starter-worlds/blake3.js";
import { zip } from "../zip.js";
import { change } from "./shared.js";

const MANIFEST_DOMAIN = new TextEncoder().encode("PiglorOS.GatewayExportManifest.v3\0");
// What the Gateway answers for one member that has lost its bytes.
const GONE = ["deleted", "not-found-or-unavailable"];
const TRIES = 3;
// The statuses that say the same request may succeed later.
const LATER = [429, 503, 504];

function download(blob, name) {
  const url = URL.createObjectURL(blob);
  const link = h("a", { href: url, download: name });
  document.body.append(link);
  link.click();
  link.remove();
  // The browser has read the address by now; the bytes are not kept.
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// Every page of the export; `{ answer }` that stopped the read; `{ changed }`; or `{ left }`,
// after which nothing more is asked for.
async function listing(ctx, id, left) {
  let first = null;
  const members = [];
  let cursor = null;
  do {
    const answer = await ctx.read(requests.export(id, cursor));
    if (left()) {
      return { left: true };
    }
    if (!answer.ok || answer.data === null) {
      return answer.problem?.code === "append-conflict" ? { changed: true } : { answer };
    }
    first ??= answer.data;
    if (answer.data.repro_manifest?.digest !== first.repro_manifest?.digest) {
      return { changed: true };
    }
    members.push(...answer.data.members);
    cursor = answer.data.next_cursor;
  } while (cursor);
  return { first, members };
}

const isManifest = (bytes, digest) => {
  const hashed = new Uint8Array(MANIFEST_DOMAIN.length + bytes.length);
  hashed.set(MANIFEST_DOMAIN);
  hashed.set(bytes, MANIFEST_DOMAIN.length);
  return blake3Hex(hashed) === digest;
};

// One try: the files to save with the members that are not among them; `{ answer }`;
// `{ empty }`; `{ contradicted }` when the page says other than it sends about its signature;
// `{ changed }` when member 0 is not the one the page names; or `{ left }`.
async function collect(ctx, id, left) {
  const read = await listing(ctx, id, left);
  if (!read.first) {
    return read;
  }
  const { repro_manifest: manifest, manifest_signature: signature } = read.first;
  const listed = read.members.filter((member) => member.digest !== null).map((member) => member.index);
  if (!manifest || !listed.includes(0)) {
    return { empty: true };
  }
  if (Boolean(signature) !== (manifest.signature === "signed")) {
    return { contradicted: true };
  }
  const files = [];
  const missing = [];
  // Member 0 is read last, so an erasure between any two reads shows in it.
  for (const index of [...listed.filter((each) => each !== 0), 0]) {
    const answer = await ctx.read(requests.exportMember(id, index));
    const bytes = answer.ok ? new Uint8Array(await answer.data.arrayBuffer()) : null;
    // The view may have gone while the answer or its bytes were read.
    if (left()) {
      return { left: true };
    }
    if (bytes) {
      files.push([`members/${index}.cbor`, bytes]);
    } else if (index !== 0 && GONE.includes(answer.problem?.code)) {
      missing.push(index);
    } else {
      return { answer };
    }
  }
  if (!isManifest(files.at(-1)[1], manifest.digest)) {
    return { changed: true };
  }
  if (signature) {
    files.push(["signature.json", new TextEncoder().encode(JSON.stringify(signature))]);
  }
  const without = read.members.filter((member) => member.digest === null).map((member) => member.index);
  const { series, include } = read.first;
  return { files, missing, without, signed: Boolean(signature), series, include };
}

function report(name, { missing, without, signed }) {
  return [
    h("p", {}, `${name} was saved to your downloads. Member 0 matches the export.`),
    h(
      "p",
      {},
      signed
        ? "It holds signature.json as the Gateway sent it. This page cannot check the signature."
        : "The export is unsigned: there is no signature.json, and nothing proves who made it.",
    ),
    without.length > 0 && h("p", {}, `Members with no bytes now: ${without.join(", ")}.`),
    missing.length > 0 &&
      h("p", { class: "problem" }, `Members not saved: ${missing.join(", ")}. The export is not completely checked.`),
  ];
}

// The volume `id`, read again while its list of contents keeps changing.
async function volume(ctx, id, left) {
  let found;
  for (let turn = 0; turn < TRIES; turn += 1) {
    found = await collect(ctx, id, left);
    // Also after the last bytes were read.
    if (left() || !found.changed) {
      break;
    }
  }
  return found;
}

// Why the volume read as `found` was not saved.
function failure(found, first) {
  if (found.answer) {
    return [problemNode(found.answer), LATER.includes(found.answer.status) && h("p", {}, "Try again later.")];
  }
  let why = "The export did not match its list of contents, or kept changing.";
  if (found.empty) {
    why = "This export has no list of contents any more.";
  } else if (found.contradicted) {
    why = "The Gateway's answer about the export's signature contradicts itself.";
  }
  const kept = first ? "Nothing was saved." : "This volume was not saved.";
  return h("p", { class: "problem", role: "alert" }, `${why} ${kept}`);
}

// Saves the export `id` and every later volume of its series, and says in `notice` what was
// saved. Nothing more is saved once `left` says that the view was left or drawn again.
export async function saveExport(ctx, id, notice, left) {
  const saved = h("div", {});
  const status = h("div", {}, h("p", {}, "Reading the export…"));
  replace(notice, saved, status);
  let current = id;
  for (let first = true; ; first = false) {
    const found = await volume(ctx, current, left);
    if (left()) {
      return;
    }
    if (!found.files) {
      replace(status, failure(found, first), !first && goOn(current));
      return;
    }
    const name = `export-${current}.zip`;
    download(zip(found.files), name);
    const { series, include } = found;
    const one = series.volume === 1 && !series.more;
    saved.append(h("div", {}, !one && h("p", {}, `Volume ${series.volume} of its series:`), report(name, found)));
    if (!series.more) {
      replace(status, !one && h("p", {}, "The series has no more volumes."));
      return;
    }
    if (series.next_export_id !== null) {
      current = series.next_export_id;
      replace(status, h("p", {}, "Reading the next volume…"));
      continue;
    }
    const made = h("div", {});
    replace(status, made);
    const receipt = await change(ctx, requests.createExport(include, current), "Make the next volume", made);
    if (left()) {
      return;
    }
    if (!receipt) {
      status.append(goOn(current));
      return;
    }
    current = receipt.request_id;
    replace(status, h("p", {}, "Reading the next volume…"));
  }
}

const goOn = (id) =>
  h("p", {}, `The series is not fully saved. To go on later, choose export ${id} and press Save export.`);
