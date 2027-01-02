// Preview-scoped SRB1 v1 Shareable Fork Comparison Report builder for the
// 2D Web Workbench: Client Cache rule 3 redaction_generation guard, strict
// allowlist privacy redaction, canonical RFC 8949 section 4.2 CBOR encoding,
// zero-CDN CSP3-locked static HTML viewer, and Stored-ZIP archive download.

import { blake3, blake3Hex } from "./starter-worlds/blake3.js";
import { eventPayloadHex } from "./events.js";
import { zip } from "./zip.js";
import { requests } from "./gateway.js";

export const EXTERNAL_COPY_DISCLOSURE = "copies-outside-pigloros-cannot-be-recalled";

const MAX_VIEWER_TICKS = 200;
const MAX_EVENT_PAGES = 256;
const ENC = new TextEncoder();
const DOMAIN_MEMBER = ENC.encode("PiglorOS.ShareableReportMember.v1\0");
const DOMAIN_VIEWER = ENC.encode("PiglorOS.ShareableReportViewer.v1\0");
const DOMAIN_EVIDENCE = ENC.encode("PiglorOS.ShareableReportEvidence.v1\0");
const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const FORBIDDEN_KEYS = new Set([
  "api_key",
  "authorization",
  "bearer_token",
  "blind",
  "chain_of_thought",
  "cookie",
  "credentials",
  "hidden_cot",
  "host_path",
  "private_key",
  "reasoning_trace",
  "secret",
  "token",
]);

function concatBytes(...chunks) {
  const total = chunks.reduce((sum, c) => sum + c.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const chunk of chunks) {
    out.set(chunk, off);
    off += chunk.length;
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "";
  for (const b of bytes) {
    out += b.toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    throw new Error("Invalid hex string.");
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function parseUlidBytes(text) {
  if (typeof text !== "string" || text.length !== 26) {
    throw new Error(`Invalid ULID: ${text}`);
  }
  const upper = text.toUpperCase();
  let acc = 0n;
  for (let i = 0; i < 26; i += 1) {
    const digit = CROCKFORD.indexOf(upper[i]);
    if (digit < 0 || (i === 0 && digit > 7)) {
      throw new Error(`Invalid ULID character in ${text}`);
    }
    acc = (acc << 5n) | BigInt(digit);
  }
  const out = new Uint8Array(16);
  for (let i = 15; i >= 0; i -= 1) {
    out[i] = Number(acc & 0xffn);
    acc >>= 8n;
  }
  return out;
}

function randomUlid() {
  const bytes = new Uint8Array(16);
  const now = BigInt(Date.now());
  for (let i = 5; i >= 0; i -= 1) {
    bytes[i] = Number((now >> BigInt((5 - i) * 8)) & 0xffn);
  }
  crypto.getRandomValues(bytes.subarray(6));
  let acc = 0n;
  for (const b of bytes) {
    acc = (acc << 8n) | BigInt(b);
  }
  const chars = new Array(26);
  for (let i = 25; i >= 0; i -= 1) {
    chars[i] = CROCKFORD[Number(acc & 31n)];
    acc >>= 5n;
  }
  return { text: chars.join(""), bytes };
}

function cborHead(major, value) {
  const n = typeof value === "bigint" ? value : BigInt(value);
  const prefix = major << 5;
  if (n < 24n) {
    return Uint8Array.of(prefix + Number(n));
  }
  if (n <= 0xffn) {
    return Uint8Array.of(prefix + 24, Number(n));
  }
  if (n <= 0xffffn) {
    return Uint8Array.of(prefix + 25, Number((n >> 8n) & 0xffn), Number(n & 0xffn));
  }
  if (n <= 0xffffffffn) {
    return Uint8Array.of(
      prefix + 26,
      Number((n >> 24n) & 0xffn),
      Number((n >> 16n) & 0xffn),
      Number((n >> 8n) & 0xffn),
      Number(n & 0xffn),
    );
  }
  const out = new Uint8Array(9);
  out[0] = prefix + 27;
  for (let i = 0; i < 8; i += 1) {
    out[8 - i] = Number((n >> BigInt(i * 8)) & 0xffn);
  }
  return out;
}

const cborUint = (n) => cborHead(0, n);
const cborBytes = (b) => concatBytes(cborHead(2, b.length), b);
const cborText = (s) => {
  const encoded = ENC.encode(s);
  return concatBytes(cborHead(3, encoded.length), encoded);
};
const cborArray = (items) => concatBytes(cborHead(4, items.length), ...items);

function compareBytes(a, b) {
  const len = Math.min(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    if (a[i] !== b[i]) {
      return a[i] - b[i];
    }
  }
  return a.length - b.length;
}

function encodeJsonCbor(val, depth) {
  if (depth > 32) {
    throw new Error("CBOR nesting depth exceeds 32.");
  }
  if (val === null || val === undefined) {
    return Uint8Array.of(0xf6);
  }
  if (typeof val === "boolean") {
    return Uint8Array.of(val ? 0xf5 : 0xf4);
  }
  if (typeof val === "number") {
    if (!Number.isSafeInteger(val)) {
      throw new Error("Non-safe-integer numbers are forbidden in canonical SRP1 CBOR.");
    }
    return val >= 0 ? cborHead(0, val) : cborHead(1, -1 - val);
  }
  if (typeof val === "string") {
    return cborText(val);
  }
  if (Array.isArray(val)) {
    return cborArray(val.map((item) => encodeJsonCbor(item, depth + 1)));
  }
  const entries = Object.keys(val)
    .map((k) => [cborText(k), encodeJsonCbor(val[k], depth + 1)])
    .sort(([a], [b]) => compareBytes(a, b));
  const parts = [cborHead(5, entries.length)];
  for (const [k, v] of entries) {
    parts.push(k, v);
  }
  return concatBytes(...parts);
}

function stripForbidden(val) {
  if (Array.isArray(val)) {
    return val.map(stripForbidden);
  }
  if (val && typeof val === "object") {
    const out = Object.create(null);
    for (const [k, v] of Object.entries(val)) {
      if (!FORBIDDEN_KEYS.has(k.toLowerCase())) {
        out[k] = stripForbidden(v);
      }
    }
    return out;
  }
  return val;
}

export function buildRedactionPreview(roomRevision, includeOptionKeys = false) {
  const persistentUlids = [];
  const desc = roomRevision?.descriptor;
  if (desc) {
    for (const field of ["governance_ref", "privacy_export_ref"]) {
      if (typeof desc[field] === "string") {
        persistentUlids.push(`descriptor.${field}:${desc[field]}`);
      }
    }
    if (Array.isArray(desc.participants)) {
      for (const part of desc.participants) {
        if (typeof part?.entity_id === "string") {
          persistentUlids.push(`participant:${part.entity_id}`);
        }
      }
    }
  }
  const omitted = [
    "unrelated-timelines",
    "private-preferences-and-blind-fields",
    "unblinded-preference-and-option-spec-digests",
    "credentials-host-paths-and-hidden-cot",
  ];
  if (!includeOptionKeys) {
    omitted.push("option-keys-and-option-spec-labels");
  }
  return {
    external_copy_disclosure: EXTERNAL_COPY_DISCLOSURE,
    persistent_ulids: persistentUlids,
    omitted_categories: omitted,
  };
}

function redactRecommendation(rec, includeOptionKeys) {
  if (!rec || typeof rec !== "object") {
    return null;
  }
  const out = Object.create(null);
  const keyMap = new Map();
  let scoreCount = 0;
  if (Array.isArray(rec.scores)) {
    scoreCount = rec.scores.length;
    out.scores = rec.scores.map((item, idx) => {
      const clean = stripForbidden(item);
      if (!includeOptionKeys && clean && typeof clean === "object") {
        const ordinal = `option-${idx}`;
        if (typeof clean.option_key === "string") {
          keyMap.set(clean.option_key, ordinal);
        }
        clean.option_key = ordinal;
        delete clean.label;
      }
      return clean;
    });
  }
  if ("option_key" in rec) {
    if (includeOptionKeys || rec.option_key === null) {
      out.option_key = rec.option_key;
    } else if (typeof rec.option_key === "string") {
      out.option_key = keyMap.get(rec.option_key) ?? `option-${scoreCount}`;
    }
  }
  for (const [k, v] of Object.entries(rec)) {
    if (k !== "scores" && k !== "option_key" && k !== "label" && k !== "blind") {
      out[k] = stripForbidden(v);
    }
  }
  return out;
}

export function redactSnapshot(preview, ensemble, evidence, roomRevision, includeOptionKeys = false) {
  const room = Object.create(null);
  for (const k of ["id", "revision", "mode_profile"]) {
    if (k in roomRevision) {
      room[k] = stripForbidden(roomRevision[k]);
    }
  }
  if (roomRevision?.descriptor) {
    const desc = Object.create(null);
    for (const k of [
      "room_id",
      "revision",
      "schema_version",
      "title",
      "summary",
      "tick_duration_ms",
      "max_ticks",
      "scheduler_seed",
      "scheduler_policy",
      "plugins",
      "participants",
      "interventions",
      "initial_conditions",
      "rules",
      "intervention_policy",
      "governance_ref",
      "privacy_export_ref",
    ]) {
      if (k in roomRevision.descriptor) {
        desc[k] = stripForbidden(roomRevision.descriptor[k]);
      }
    }
    room.descriptor = desc;
  }

  const dec = Object.create(null);
  for (const k of ["id", "state", "availability", "execution_profile", "mode_profile", "calibration", "replay_claim"]) {
    if (k in preview) {
      dec[k] = stripForbidden(preview[k]);
    }
  }
  if (preview?.inputs && typeof preview.inputs === "object") {
    const inputs = Object.create(null);
    for (const [k, v] of Object.entries(preview.inputs)) {
      if ((k === "preference" || k === "option_spec") && v && typeof v === "object") {
        const inner = Object.create(null);
        for (const [ik, iv] of Object.entries(v)) {
          if (ik !== "digest" && ik !== "blind" && ik !== "weights" && ik !== "options" && ik !== "label") {
            inner[ik] = stripForbidden(iv);
          }
        }
        inputs[k] = inner;
      } else {
        inputs[k] = stripForbidden(v);
      }
    }
    dec.inputs = inputs;
  }
  if ("recommendation" in preview) {
    dec.recommendation = redactRecommendation(preview.recommendation, includeOptionKeys);
  }

  const ens = Object.create(null);
  for (const k of [
    "id",
    "preview_id",
    "state",
    "parent_cut",
    "horizon_ticks",
    "forks",
    "replicates",
    "replay_claim",
    "execution_profile",
    "mode_profile",
    "world_body_measures",
  ]) {
    if (k in ensemble) {
      ens[k] = stripForbidden(ensemble[k]);
    }
  }

  const ev = Object.create(null);
  for (const k of [
    "forks",
    "reactions",
    "causal_trace",
    "knowledge",
    "uncertainty",
    "calibration",
    "claims",
    "speech_highlights",
    "availability",
  ]) {
    if (k in evidence) {
      ev[k] = stripForbidden(evidence[k]);
    }
  }

  const withheld = [];
  for (const src of [preview, evidence]) {
    if (Array.isArray(src?.availability?.withheld)) {
      for (const item of src.availability.withheld) {
        withheld.push(stripForbidden(item));
      }
    }
  }

  return {
    room_revision: room,
    preview_and_ensemble: {
      decision_preview: dec,
      ensemble: ens,
      preview_evidence: ev,
      withheld,
    },
  };
}

export function escapeRfc8259ForScript(value) {
  return JSON.stringify(value)
    .replace(/</g, "\\u003c")
    .replace(/>/g, "\\u003e")
    .replace(/\u2028/g, "\\u2028")
    .replace(/\u2029/g, "\\u2029");
}

async function sha256Base64(text) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", ENC.encode(text)));
  let bin = "";
  for (const b of digest) {
    bin += String.fromCharCode(b);
  }
  return btoa(bin);
}

function truncateTicks(events) {
  if (events.length <= MAX_VIEWER_TICKS) {
    return { events, truncated: false };
  }
  const head = 60;
  const mid = 80;
  const tail = MAX_VIEWER_TICKS - head - mid;
  const midStart = Math.floor((events.length - mid) / 2);
  return {
    events: [
      ...events.slice(0, head),
      ...events.slice(midStart, midStart + mid),
      ...events.slice(events.length - tail),
    ],
    truncated: true,
  };
}

const VIEWER_CSS =
  "body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#f8fafc;color:#0f172a}" +
  ".shell{max-width:1100px;margin:0 auto;padding:24px}" +
  ".notice{background:#fef3c7;border:1px solid #d97706;padding:10px 12px;border-radius:6px;font-size:14px}" +
  ".badges{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}" +
  ".badge{background:#e2e8f0;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600}" +
  ".panel{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:16px}" +
  ".cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}" +
  ".card{border:1px solid #e2e8f0;border-radius:6px;padding:12px}" +
  ".ev{font-size:13px;padding:4px 0;border-bottom:1px solid #f1f5f9}" +
  ".code{background:#f1f5f9;padding:12px;border-radius:6px;overflow-x:auto;font-size:12px}";

const VIEWER_JS =
  "(function(){'use strict';" +
  "var el=document.getElementById('piglor-report-data');if(!el){return;}" +
  "var r=JSON.parse(el.textContent||'{}');" +
  "var set=function(id,v){var n=document.getElementById(id);if(n){n.textContent=String(v==null?'':v);}};" +
  "set('report-title',r.room_title||'Fork Comparison Report');" +
  "set('report-summary',r.room_summary||'');" +
  "set('uncertainty-note','Uncertainty: '+(r.uncertainty_label||'not measured'));" +
  "var bh=document.getElementById('report-badges');" +
  "var bs=[r.mode_label,r.execution_profile_label,'Replay: '+r.replay_claim_label,'Calibration: '+r.calibration_status_label];" +
  "for(var i=0;i<bs.length;i++){var sp=document.createElement('span');sp.className='badge';sp.textContent=String(bs[i]||'');if(bh){bh.appendChild(sp);}}" +
  "var tls=Array.isArray(r.timelines)?r.timelines:[];" +
  "var host=document.getElementById('timeline-columns');" +
  "var maxSeq=0;var anyTrunc=false;" +
  "for(var t=0;t<tls.length;t++){if(tls[t].truncated){anyTrunc=true;}var evs=tls[t].events||[];" +
  "for(var e=0;e<evs.length;e++){if(Number.isFinite(evs[e].seq)&&evs[e].seq>maxSeq){maxSeq=evs[e].seq;}}}" +
  "var tb=document.getElementById('truncation-banner');" +
  "if(anyTrunc&&tb){tb.hidden=false;tb.textContent='Presentation truncated to 200 ticks per Timeline; full canonical Events remain in evidence/timelines/*.cbor.';}" +
  "var sc=document.getElementById('tick-scrubber');if(sc){sc.max=String(maxSeq);sc.value=String(maxSeq);}" +
  "var draw=function(cut){set('tick-label',String(cut));" +
  "if(host){while(host.firstChild){host.removeChild(host.firstChild);}}" +
  "for(var k=0;k<tls.length;k++){var tl=tls[k];var c=document.createElement('div');c.className='card';" +
  "var h3=document.createElement('h3');h3.textContent=String(tl.role||'')+' ('+String(tl.timeline_id||'')+')';c.appendChild(h3);" +
  "var rows=Array.isArray(tl.events)?tl.events:[];" +
  "for(var j=0;j<rows.length;j++){var row=rows[j];if(!Number.isFinite(row.seq)||row.seq>cut){continue;}" +
  "var d=document.createElement('div');d.className='ev';d.textContent='#'+row.seq+' '+String(row.event_type||'');c.appendChild(d);}" +
  "if(host){host.appendChild(c);}}};" +
  "if(sc){sc.addEventListener('input',function(){draw(Number(sc.value)||0);});}" +
  "draw(maxSeq);" +
  "set('trace-view',JSON.stringify({interventions:r.interventions,knowledge:r.knowledge_highlights,reactions:r.reactions},null,2));" +
  "})();";

export async function buildViewerHtml(viewerPayload) {
  const escaped = escapeRfc8259ForScript(viewerPayload);
  const styleHash = await sha256Base64(VIEWER_CSS);
  const scriptHash = await sha256Base64(VIEWER_JS);
  const csp =
    `default-src 'none'; script-src 'sha256-${scriptHash}'; style-src 'sha256-${styleHash}'; base-uri 'none'; form-action 'none'`;
  return (
    "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n" +
    `<meta http-equiv="Content-Security-Policy" content="${csp}">\n` +
    "<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n" +
    "<title>PiglorOS Fork Comparison Report</title>\n" +
    `<style>${VIEWER_CSS}</style>\n</head>\n<body>\n<main class="shell">\n` +
    "<h1 id=\"report-title\">Fork Comparison Report</h1>\n" +
    "<p class=\"notice\">Simulated / Inert — not predictive proof. Shared copies leave PiglorOS erasure control.</p>\n" +
    "<div id=\"report-badges\" class=\"badges\"></div>\n<p id=\"report-summary\"></p>\n" +
    "<section class=\"panel\"><h2>Timeline Comparison</h2>" +
    "<label for=\"tick-scrubber\">Tick cut: </label><input id=\"tick-scrubber\" type=\"range\" min=\"0\" max=\"0\" value=\"0\"><span id=\"tick-label\">0</span>" +
    "<div id=\"truncation-banner\" class=\"notice\" hidden></div><div id=\"timeline-columns\" class=\"cols\"></div></section>\n" +
    "<section class=\"panel\"><h2>Interventions, Knowledge &amp; Reactions</h2><p id=\"uncertainty-note\"></p><pre id=\"trace-view\" class=\"code\"></pre></section>\n" +
    `</main>\n<script type="application/json" id="piglor-report-data">${escaped}</script>\n` +
    `<script>${VIEWER_JS}</script>\n</body>\n</html>\n`
  );
}

const CLAIM_CODE = new Map([
  ["exact", 0],
  ["exact-authoritative-with-redacted-views", 1],
  ["structural-only", 2],
  ["unverifiable-artifacts-missing", 3],
  ["incompatible-profile", 4],
]);
const CLAIM_NAMES = [
  "exact",
  "exact-authoritative-with-redacted-views",
  "structural-only",
  "unverifiable-artifacts-missing",
  "incompatible-profile",
];
const CAL_CODE = new Map([
  ["unavailable", 0],
  ["insufficient-evidence", 1],
  ["reported", 2],
]);
const AVAIL_CODE = new Map([
  ["available", 0],
  ["partial", 1],
  ["unavailable", 2],
]);

export async function encodeSrb1Bundle({ preview, ensemble, evidence, roomRevision, timelines, includeOptionKeys }) {
  const bundle = randomUlid();
  const previewIdBytes = parseUlidBytes(preview.id);
  const mpMap = new Map();
  for (const res of [preview, evidence, roomRevision, ensemble]) {
    const mp = res?.mode_profile;
    if (mp) {
      const key = `${mp.binding_epoch}\0${mp.mode_profile_id}`;
      const existing = mpMap.get(key);
      if (existing && existing.mode_profile_digest !== mp.mode_profile_digest) {
        throw new Error(`Conflicting mode_profile_digest for ${mp.mode_profile_id}.`);
      }
      mpMap.set(key, mp);
    }
  }
  const modeProfiles = [...mpMap.values()].sort(
    (a, b) => a.binding_epoch - b.binding_epoch || compareBytes(ENC.encode(a.mode_profile_id), ENC.encode(b.mode_profile_id)),
  );
  if (modeProfiles.length < 1 || modeProfiles.length > 64) {
    throw new Error(`SRB1 mode_profiles count ${modeProfiles.length} out of bounds (1..=64).`);
  }
  const mpCbor = cborArray(
    modeProfiles.map((m) =>
      cborArray([cborText(m.mode_profile_id), cborBytes(hexToBytes(m.mode_profile_digest)), cborUint(m.binding_epoch)]),
    ),
  );
  const ep = preview.execution_profile;
  const epCbor =
    ep?.state === "installed"
      ? cborArray([cborUint(1), cborText(ep.profile_id), cborBytes(hexToBytes(ep.profile_digest))])
      : cborArray([cborUint(0), cborText(ep?.reason || "not-installed")]);
  const calCode = CAL_CODE.get(preview?.calibration?.status) ?? 0;
  const availCode = AVAIL_CODE.get(preview?.availability?.state) ?? 0;
  const previewDegraded = preview?.state === "degraded";
  const { room_revision, preview_and_ensemble } = redactSnapshot(
    preview,
    ensemble,
    evidence,
    roomRevision,
    includeOptionKeys,
  );
  const srp1Bytes = cborArray([
    cborText("SRP1"),
    cborUint(1),
    cborBytes(previewIdBytes),
    mpCbor,
    epCbor,
    cborUint(calCode),
    cborUint(availCode),
    Uint8Array.of(previewDegraded ? 0xf5 : 0xf4),
    encodeJsonCbor(room_revision, 2),
    encodeJsonCbor(preview_and_ensemble, 2),
    Uint8Array.of(0xf6),
  ]);

  const erasedSignal =
    previewDegraded ||
    preview_and_ensemble.withheld.some((w) => w?.reason === "deleted") ||
    preview?.calibration?.reason === "erased" ||
    evidence?.calibration?.reason === "erased";

  const files = [];
  const members = [];
  const cuts = [];
  const seenTimelineIds = new Set();
  const viewerTimelines = [];

  for (const tl of timelines) {
    const tidBytes = parseUlidBytes(tl.timeline_id);
    const upperId = tl.timeline_id.toUpperCase();
    if (seenTimelineIds.has(upperId)) {
      throw new Error(`Duplicate timeline_id in SRB1 cuts: ${upperId}.`);
    }
    seenTimelineIds.add(upperId);
    const relPath = `evidence/timelines/${upperId}.cbor`;
    cuts.push({ tidBytes, role: tl.role, at_seq: tl.at_seq });
    if (tl.events === null) {
      members.push({ relPath, state: 3, digest: null, len: null });
      viewerTimelines.push({ timeline_id: upperId, role: tl.roleLabel, at_seq: tl.at_seq, truncated: false, events: [] });
    } else {
      const srtEvents = tl.events.map((ev) =>
        cborArray([
          cborUint(ev.seq),
          cborBytes(parseUlidBytes(ev.id)),
          cborBytes(parseUlidBytes(ev.entity)),
          cborText(ev.event_type),
          cborBytes(hexToBytes(eventPayloadHex(ev))),
        ]),
      );
      const srtBytes = cborArray([cborText("SRT1"), cborUint(1), cborBytes(tidBytes), cborUint(tl.at_seq), cborArray(srtEvents)]);
      const digest = blake3(concatBytes(DOMAIN_MEMBER, ENC.encode(relPath), Uint8Array.of(0), srtBytes));
      members.push({ relPath, state: 0, digest, len: srtBytes.length });
      files.push([relPath, srtBytes]);
      const trunc = truncateTicks(tl.events.map((ev) => ({ seq: ev.seq, event_type: ev.event_type })));
      viewerTimelines.push({ timeline_id: upperId, role: tl.roleLabel, at_seq: tl.at_seq, ...trunc });
    }
  }
  if (cuts.length < 1 || cuts.length > 64) {
    throw new Error(`SRB1 timeline_cuts count ${cuts.length} out of bounds (1..=64).`);
  }
  cuts.sort((a, b) => a.role - b.role || compareBytes(a.tidBytes, b.tidBytes));

  const previewRel = "evidence/preview-closure.cbor";
  const previewState = erasedSignal ? 1 : 0;
  members.push({
    relPath: previewRel,
    state: previewState,
    digest: blake3(concatBytes(DOMAIN_MEMBER, ENC.encode(previewRel), Uint8Array.of(0), srp1Bytes)),
    len: srp1Bytes.length,
  });
  if (members.length < 1 || members.length > 1016) {
    throw new Error(`SRB1 members count ${members.length} out of bounds (1..=1016).`);
  }
  files.push([previewRel, srp1Bytes]);
  members.sort((a, b) => compareBytes(ENC.encode(a.relPath), ENC.encode(b.relPath)));

  let replayClaim = 0;
  for (const text of [
    preview?.replay_claim,
    ensemble?.replay_claim,
    preview?.calibration?.replay_claim,
    evidence?.calibration?.replay_claim,
    evidence?.claims?.replay_claim,
    ...(Array.isArray(evidence?.forks) ? evidence.forks.map((f) => f?.replay_claim) : []),
  ]) {
    replayClaim = Math.max(replayClaim, CLAIM_CODE.get(text) ?? 0);
  }
  if (erasedSignal || members.some((m) => m.state === 1)) {
    replayClaim = Math.max(replayClaim, 1);
  }
  if (members.some((m) => m.state === 3)) {
    replayClaim = Math.max(replayClaim, 3);
  }

  const unc = evidence?.uncertainty;
  const uncertaintyLabel =
    unc?.status === "reported"
      ? `${unc.method || "reported"} (n=${unc.ensemble_size ?? "?"}, spread=${unc.spread_micro ?? "?"})`
      : unc?.summary || "not measured";

  const viewerHtml = await buildViewerHtml({
    bundle_id: bundle.text,
    preview_id: preview.id,
    room_title: room_revision?.descriptor?.title || room_revision?.descriptor?.room_id || "Scenario Room",
    room_summary: room_revision?.descriptor?.summary || "",
    mode_label: modeProfiles[0]?.mode_profile_id || "unknown",
    execution_profile_label:
      ep?.state === "installed" ? `Profile: ${ep.profile_id}` : `Profile: unavailable (${ep?.reason || "not-installed"})`,
    replay_claim_label: CLAIM_NAMES[replayClaim] || "exact",
    calibration_status_label: preview?.calibration?.status || "unavailable",
    uncertainty_label: uncertaintyLabel,
    interventions: room_revision?.descriptor?.interventions || [],
    knowledge_highlights: evidence?.knowledge || [],
    reactions: evidence?.reactions || [],
    timelines: viewerTimelines,
  });
  const viewerBytes = ENC.encode(viewerHtml);
  const viewerDigestBytes = blake3(concatBytes(DOMAIN_VIEWER, viewerBytes));
  const viewerDigestHex = bytesToHex(viewerDigestBytes);
  files.push(["viewer/report.html", viewerBytes]);

  const fields0to9 = [
    cborText("SRB1"),
    cborUint(1),
    cborBytes(bundle.bytes),
    cborBytes(previewIdBytes),
    mpCbor,
    epCbor,
    cborUint(replayClaim),
    cborUint(calCode),
    cborArray(cuts.map((c) => cborArray([cborBytes(c.tidBytes), cborUint(c.role), cborUint(c.at_seq)]))),
    cborArray(
      members.map((m) =>
        cborArray([
          cborText(m.relPath),
          cborText("application/cbor"),
          cborUint(m.state),
          m.digest ? cborBytes(m.digest) : Uint8Array.of(0xf6),
          m.len !== null ? cborUint(m.len) : Uint8Array.of(0xf6),
        ]),
      ),
    ),
  ];
  const evDigestHex = blake3Hex(concatBytes(DOMAIN_EVIDENCE, cborArray(fields0to9)));
  const indexBytes = cborArray([
    ...fields0to9,
    cborArray([cborText("viewer/report.html"), cborBytes(viewerDigestBytes), cborUint(viewerBytes.length)]),
  ]);
  if (indexBytes.length > 262144) {
    throw new Error(`SRB1 bundle-index.cbor size ${indexBytes.length} exceeds 262144 bytes.`);
  }
  const verifyTxt = ENC.encode(
    `PiglorOS Shareable Fork Comparison Report (SRB1 v1)\n` +
      `bundle_id: ${bundle.text}\n` +
      `evidence_closure_digest: ${evDigestHex}\n` +
      `viewer_digest: ${viewerDigestHex}\n\n` +
      `External-copy notice: ${EXTERNAL_COPY_DISCLOSURE}\n` +
      `Verify offline:\n  verify-conformance-bundle --shareable-report piglor-report-${bundle.text}.zip \\\n` +
      `  --expected-evidence-digest ${evDigestHex} \\\n  --expected-viewer-digest ${viewerDigestHex}\n`,
  );
  files.push(["bundle-index.cbor", indexBytes], ["VERIFY.txt", verifyTxt]);
  files.sort(([a], [b]) => compareBytes(ENC.encode(a), ENC.encode(b)));

  const prefix = `piglor-report-${bundle.text}`;
  const blob = zip(files.map(([name, data]) => [`${prefix}/${name}`, data]));
  return {
    bundleId: bundle.text,
    fileName: `${prefix}.zip`,
    blob,
    evidenceClosureDigest: evDigestHex,
    viewerDigest: viewerDigestHex,
  };
}

function previewDrifted(before, after) {
  for (const key of ["state", "availability", "calibration"]) {
    if (JSON.stringify(before?.[key] ?? null) !== JSON.stringify(after?.[key] ?? null)) {
      return true;
    }
  }
  return (before?.provenance?.digest ?? null) !== (after?.provenance?.digest ?? null);
}

async function fetchPaginatedTimeline(ctx, timelineId, atSeqLimit, left) {
  const collected = [];
  let fromSeq = 1;
  for (let page = 0; page < MAX_EVENT_PAGES; page += 1) {
    const ans = await ctx.read(requests.events(timelineId, fromSeq));
    if (left()) {
      return { left: true };
    }
    if (!ans.ok) {
      if ((ans.status === 403 || ans.status === 410) && ans.problem?.code === "deleted") {
        return { events: null, atSeq: atSeqLimit ?? 0 };
      }
      throw new Error(`Timeline read failed (${ans.status}).`);
    }
    for (const ev of ans.data.events || []) {
      if (atSeqLimit === null || ev.seq <= atSeqLimit) {
        collected.push(ev);
      }
    }
    const next = ans.data.next_from_seq;
    if (next === null || next === undefined || (atSeqLimit !== null && next > atSeqLimit)) {
      const derivedSeq = atSeqLimit ?? (collected.length > 0 ? collected.at(-1).seq : 0);
      return { events: collected, atSeq: derivedSeq };
    }
    if (next <= fromSeq) {
      throw new Error("Timeline pagination stalled.");
    }
    fromSeq = next;
  }
  throw new Error("Timeline exceeded maximum event pages.");
}

export async function collectAndExportShareableReport(ctx, previewId, ensembleId, includeOptionKeys, left) {
  const openCtx = await ctx.read(requests.authoringContext());
  if (left()) {
    return null;
  }
  if (!openCtx.ok || typeof openCtx.data?.redaction_generation !== "number") {
    throw new Error("Could not pin redaction_generation from authoring context.");
  }
  const pinnedGen = openCtx.data.redaction_generation;

  const prevAns = await ctx.read(requests.preview(previewId));
  const evAns = await ctx.read(requests.evidence(previewId, ensembleId));
  const ensAns = await ctx.read(requests.ensemble(ensembleId));
  if (left()) {
    return null;
  }
  if (!prevAns.ok || !evAns.ok || !ensAns.ok) {
    throw new Error("Could not read Decision Preview, Evidence, or Ensemble.");
  }
  const roomRef = prevAns.data.inputs.scenario_room;
  const roomAns = await ctx.read(requests.room(roomRef.id, roomRef.revision));
  if (left()) {
    return null;
  }
  if (!roomAns.ok) {
    throw new Error("Could not read Scenario Room revision.");
  }

  const refs = [];
  if (ensAns.data?.parent_cut?.timeline_id) {
    refs.push({
      timeline_id: ensAns.data.parent_cut.timeline_id,
      role: 0,
      roleLabel: "factual",
      at_seq_limit: ensAns.data.parent_cut.seq ?? 0,
    });
  }
  for (const fork of ensAns.data?.forks || []) {
    if (!fork.timeline_id) {
      continue;
    }
    const isAdv = fork.condition === "adversarial";
    refs.push({
      timeline_id: fork.timeline_id,
      role: isAdv ? 2 : 1,
      roleLabel: isAdv ? "adversarial-fork" : "ordinary-fork",
      at_seq_limit: null,
    });
  }

  const timelines = [];
  for (const ref of refs) {
    const res = await fetchPaginatedTimeline(ctx, ref.timeline_id, ref.at_seq_limit, left);
    if (res.left) {
      return null;
    }
    timelines.push({
      timeline_id: ref.timeline_id,
      role: ref.role,
      roleLabel: ref.roleLabel,
      at_seq: res.atSeq,
      events: res.events,
    });
  }

  // Closing bracket: re-read authoring context + preview + evidence (Client Cache rule 3).
  const closeCtx = await ctx.read(requests.authoringContext());
  const closePrev = await ctx.read(requests.preview(previewId));
  const closeEv = await ctx.read(requests.evidence(previewId, ensembleId));
  if (left()) {
    return null;
  }
  if (!closeCtx.ok || closeCtx.data?.redaction_generation !== pinnedGen) {
    throw new Error("Export aborted: redaction_generation changed mid-export.");
  }
  if (!closePrev.ok || !closeEv.ok || previewDrifted(prevAns.data, closePrev.data) || previewDrifted(evAns.data, closeEv.data)) {
    throw new Error("Export aborted: preview state or evidence changed mid-export.");
  }

  return encodeSrb1Bundle({
    preview: prevAns.data,
    ensemble: ensAns.data,
    evidence: evAns.data,
    roomRevision: roomAns.data,
    timelines,
    includeOptionKeys,
  });
}
