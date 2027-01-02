//! Zero-CDN CSP3-locked static HTML viewer (`viewer/report.html`) builder with
//! valid RFC 8259 JSON embedding, `textContent`-only DOM rendering, and
//! deterministic 200-tick presentation truncation.

use serde_json::{json, Value as JsonValue};

/// Maximum ticks rendered per Timeline in the inline static HTML viewer.
pub(crate) const MAX_VIEWER_TICKS_PER_TIMELINE: usize = 200;

/// One timeline projection passed into the static HTML viewer.
#[derive(Debug, Clone)]
pub(crate) struct ViewerTimeline {
    pub(crate) timeline_id: String,
    pub(crate) role: &'static str,
    pub(crate) label: Option<String>,
    pub(crate) replicate_index: Option<u64>,
    pub(crate) at_seq: u64,
    pub(crate) state: u64,
    pub(crate) events: Vec<ViewerEvent>,
}

/// One event row shown in the static HTML viewer.
#[derive(Debug, Clone)]
pub(crate) struct ViewerEvent {
    pub(crate) seq: u64,
    pub(crate) event_type: String,
    pub(crate) summary: String,
    pub(crate) signal_value: Option<i64>,
    pub(crate) redacted: bool,
}

/// Complete viewer input payload (already allowlist-redacted).
#[derive(Debug, Clone)]
pub(crate) struct ViewerInput {
    pub(crate) bundle_id: String,
    pub(crate) preview_id: String,
    pub(crate) room_title: String,
    pub(crate) room_summary: String,
    pub(crate) mode_label: String,
    pub(crate) execution_profile_label: String,
    pub(crate) replay_claim_label: String,
    pub(crate) calibration_status_label: String,
    pub(crate) uncertainty_label: String,
    pub(crate) preview_degraded: bool,
    pub(crate) interventions: JsonValue,
    pub(crate) causal_trace: JsonValue,
    pub(crate) knowledge_highlights: JsonValue,
    pub(crate) speech_highlights: JsonValue,
    pub(crate) world_body_measures: JsonValue,
    pub(crate) timelines: Vec<ViewerTimeline>,
}

/// Build the complete self-contained `viewer/report.html` bytes.
#[must_use]
pub(crate) fn build_viewer_html(input: &ViewerInput) -> Vec<u8> {
    let payload = build_viewer_json(input);
    let escaped_json = escape_rfc8259_for_script(&payload);
    let style_hash = sha256_base64(VIEWER_CSS.as_bytes());
    let script_hash = sha256_base64(VIEWER_JS.as_bytes());
    let csp = format!(
        "default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'sha256-{style_hash}'; base-uri 'none'; form-action 'none'"
    );
    let html = format!(
        "<!DOCTYPE html>\n\
<html lang=\"en\">\n\
<head>\n\
<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>PiglorOS Fork Comparison Report</title>\n\
<style>{VIEWER_CSS}</style>\n\
</head>\n\
<body>\n\
<main class=\"report-shell\">\n\
<header class=\"report-header\">\n\
<h1 id=\"report-title\">Fork Comparison Report</h1>\n\
<p class=\"disclosure-banner\">Simulated / Inert — not predictive proof. Shared copies leave PiglorOS erasure control.</p>\n\
<div id=\"report-badges\" class=\"badge-row\"></div>\n\
<p id=\"report-summary\" class=\"summary\"></p>\n\
</header>\n\
<section class=\"panel\"><h2>Timeline Comparison</h2>\n\
<div class=\"scrubber-row\"><label for=\"tick-scrubber\">Tick cut:</label><input id=\"tick-scrubber\" type=\"range\" min=\"0\" max=\"0\" value=\"0\"><span id=\"tick-label\">0</span></div>\n\
<div id=\"truncation-banner\" class=\"notice\" hidden></div>\n\
<div id=\"timeline-columns\" class=\"columns\"></div>\n\
</section>\n\
<section class=\"panel\"><h2>Society Signal Chart</h2><svg id=\"signal-chart\" class=\"chart\" viewBox=\"0 0 640 200\" role=\"img\" aria-label=\"Society Signal chart\"></svg></section>\n\
<section class=\"panel\"><h2>Interventions &amp; Uncertainty</h2><p id=\"uncertainty-note\"></p><pre id=\"interventions-view\" class=\"code-block\"></pre></section>\n\
<section class=\"panel\"><h2>Causal Trace, Knowledge &amp; Reactions</h2><pre id=\"trace-view\" class=\"code-block\"></pre></section>\n\
</main>\n\
<script type=\"application/json\" id=\"piglor-report-data\">{escaped_json}</script>\n\
<script>{VIEWER_JS}</script>\n\
</body>\n\
</html>\n"
    );
    html.into_bytes()
}

fn build_viewer_json(input: &ViewerInput) -> JsonValue {
    let timelines: Vec<JsonValue> = input
        .timelines
        .iter()
        .map(|tl| {
            let total = tl.events.len();
            let (shown, truncated) = truncate_events(&tl.events);
            let rows: Vec<JsonValue> = shown
                .into_iter()
                .map(|ev| {
                    json!({
                        "seq": ev.seq,
                        "event_type": ev.event_type,
                        "summary": ev.summary,
                        "signal_value": ev.signal_value,
                        "redacted": ev.redacted,
                    })
                })
                .collect();
            json!({
                "timeline_id": tl.timeline_id,
                "role": tl.role,
                "label": tl.label,
                "replicate_index": tl.replicate_index,
                "at_seq": tl.at_seq,
                "state": tl.state,
                "total_events": total,
                "truncated": truncated,
                "events": rows,
            })
        })
        .collect();

    json!({
        "bundle_id": input.bundle_id,
        "preview_id": input.preview_id,
        "room_title": input.room_title,
        "room_summary": input.room_summary,
        "mode_label": input.mode_label,
        "execution_profile_label": input.execution_profile_label,
        "replay_claim_label": input.replay_claim_label,
        "calibration_status_label": input.calibration_status_label,
        "uncertainty_label": input.uncertainty_label,
        "preview_degraded": input.preview_degraded,
        "interventions": input.interventions,
        "causal_trace": input.causal_trace,
        "knowledge_highlights": input.knowledge_highlights,
        "speech_highlights": input.speech_highlights,
        "world_body_measures": input.world_body_measures,
        "timelines": timelines,
    })
}

/// Deterministically keep at most [`MAX_VIEWER_TICKS_PER_TIMELINE`] events
/// (head + middle divergence window + tail) and return whether truncation occurred.
fn truncate_events(events: &[ViewerEvent]) -> (Vec<&ViewerEvent>, bool) {
    if events.len() <= MAX_VIEWER_TICKS_PER_TIMELINE {
        return (events.iter().collect(), false);
    }
    let head = 60;
    let mid = 80;
    let tail = MAX_VIEWER_TICKS_PER_TIMELINE - head - mid;
    let mid_start = (events.len().saturating_sub(mid)) / 2;
    let mut out = Vec::with_capacity(MAX_VIEWER_TICKS_PER_TIMELINE);
    out.extend(events.iter().take(head));
    out.extend(events.iter().skip(mid_start).take(mid));
    out.extend(events.iter().skip(events.len() - tail));
    (out, true)
}

/// Serialize JSON with legal RFC 8259 section 7 escapes for `<`, `>`, `U+2028`,
/// and `U+2029` so embedding inside `<script type="application/json">` is safe.
#[must_use]
pub(crate) fn escape_rfc8259_for_script(value: &JsonValue) -> String {
    let raw = serde_json::to_string(value).unwrap_or_default();
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            other => out.push(other),
        }
    }
    out
}

/// Compute standard RFC 4648 base64 of the SHA-256 digest of `data` (RFC 6234).
#[must_use]
pub(crate) fn sha256_base64(data: &[u8]) -> String {
    let digest = sha256(data);
    base64_encode(&digest)
}

/// Pure-Rust RFC 6234 SHA-256 implementation (zero external crate dependency).
#[must_use]
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a_2f98,
        0x7137_4491,
        0xb5c0_fbcf,
        0xe9b5_dba5,
        0x3956_c25b,
        0x59f1_11f1,
        0x923f_82a4,
        0xab1c_5ed5,
        0xd807_aa98,
        0x1283_5b01,
        0x2431_85be,
        0x550c_7dc3,
        0x72be_5d74,
        0x80de_b1fe,
        0x9bdc_06a7,
        0xc19b_f174,
        0xe49b_69c1,
        0xefbe_4786,
        0x0fc1_9dc6,
        0x240c_a1cc,
        0x2de9_2c6f,
        0x4a74_84aa,
        0x5cb0_a9dc,
        0x76f9_88da,
        0x983e_5152,
        0xa831_c66d,
        0xb003_27c8,
        0xbf59_7fc7,
        0xc6e0_0bf3,
        0xd5a7_9147,
        0x06ca_6351,
        0x1429_2967,
        0x27b7_0a85,
        0x2e1b_2138,
        0x4d2c_6dfc,
        0x5338_0d13,
        0x650a_7354,
        0x766a_0abb,
        0x81c2_c92e,
        0x9272_2c85,
        0xa2bf_e8a1,
        0xa81a_664b,
        0xc24b_8b70,
        0xc76c_51a3,
        0xd192_e819,
        0xd699_0624,
        0xf40e_3585,
        0x106a_a070,
        0x19a4_c116,
        0x1e37_6c08,
        0x2748_774c,
        0x34b0_bcb5,
        0x391c_0cb3,
        0x4ed8_aa4a,
        0x5b9c_ca4f,
        0x682e_6ff3,
        0x748f_82ee,
        0x78a5_636f,
        0x84c8_7814,
        0x8cc7_0208,
        0x90be_fffa,
        0xa450_6ceb,
        0xbef9_a3f7,
        0xc671_78f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09_e667,
        0xbb67_ae85,
        0x3c6e_f372,
        0xa54f_f53a,
        0x510e_527f,
        0x9b05_688c,
        0x1f83_d9ab,
        0x5be0_cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.chunks_exact(64) {
        sha256_compress_block(&mut h, block, &K);
    }

    let mut out = [0_u8; 32];
    for (chunk, word) in out.chunks_exact_mut(4).zip(h) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn sha256_compress_block(state: &mut [u32; 8], block: &[u8], round_k: &[u32; 64]) {
    let mut schedule = [0_u32; 64];
    for (idx, chunk) in block.chunks_exact(4).enumerate() {
        schedule[idx] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for idx in 16..64 {
        let s0 = schedule[idx - 15].rotate_right(7)
            ^ schedule[idx - 15].rotate_right(18)
            ^ (schedule[idx - 15] >> 3);
        let s1 = schedule[idx - 2].rotate_right(17)
            ^ schedule[idx - 2].rotate_right(19)
            ^ (schedule[idx - 2] >> 10);
        schedule[idx] = schedule[idx - 16]
            .wrapping_add(s0)
            .wrapping_add(schedule[idx - 7])
            .wrapping_add(s1);
    }
    let [mut va, mut vb, mut vc, mut vd, mut ve, mut vf, mut vg, mut vh] = *state;
    for idx in 0..64 {
        let s1 = ve.rotate_right(6) ^ ve.rotate_right(11) ^ ve.rotate_right(25);
        let ch = (ve & vf) ^ ((!ve) & vg);
        let temp1 = vh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(round_k[idx])
            .wrapping_add(schedule[idx]);
        let s0 = va.rotate_right(2) ^ va.rotate_right(13) ^ va.rotate_right(22);
        let maj = (va & vb) ^ (va & vc) ^ (vb & vc);
        let temp2 = s0.wrapping_add(maj);
        vh = vg;
        vg = vf;
        vf = ve;
        ve = vd.wrapping_add(temp1);
        vd = vc;
        vc = vb;
        vb = va;
        va = temp1.wrapping_add(temp2);
    }
    for (slot, delta) in state.iter_mut().zip([va, vb, vc, vd, ve, vf, vg, vh]) {
        *slot = slot.wrapping_add(delta);
    }
}

/// Encode a fixed 32-byte SHA-256 digest as standard RFC 4648 base64 (44 chars).
fn base64_encode(digest: &[u8; 32]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(44);
    for chunk in digest.chunks_exact(3) {
        let triple = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(char::from(TABLE[((triple >> 18) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3f) as usize]));
        out.push(char::from(TABLE[((triple >> 6) & 0x3f) as usize]));
        out.push(char::from(TABLE[(triple & 0x3f) as usize]));
    }
    let rem = (u32::from(digest[30]) << 16) | (u32::from(digest[31]) << 8);
    out.push(char::from(TABLE[((rem >> 18) & 0x3f) as usize]));
    out.push(char::from(TABLE[((rem >> 12) & 0x3f) as usize]));
    out.push(char::from(TABLE[((rem >> 6) & 0x3f) as usize]));
    out.push('=');
    out
}

const VIEWER_CSS: &str = "body{font-family:system-ui,-apple-system,sans-serif;margin:0;background:#f8fafc;color:#0f172a}\
.report-shell{max-width:1100px;margin:0 auto;padding:24px}\
.report-header{margin-bottom:20px}\
.disclosure-banner{background:#fef3c7;border:1px solid #d97706;padding:10px 12px;border-radius:6px;font-size:14px}\
.badge-row{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0}\
.badge{background:#e2e8f0;padding:4px 10px;border-radius:999px;font-size:12px;font-weight:600}\
.panel{background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:16px;margin-bottom:16px}\
.columns{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}\
.tl-card{border:1px solid #e2e8f0;border-radius:6px;padding:12px}\
.event-row{font-size:13px;padding:4px 0;border-bottom:1px solid #f1f5f9}\
.redacted-tag{background:#fee2e2;color:#991b1b;padding:1px 6px;border-radius:4px;font-size:11px;margin-left:6px}\
.chart{width:100%;height:200px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:6px}\
.code-block{background:#f1f5f9;padding:12px;border-radius:6px;overflow-x:auto;font-size:12px}\
.scrubber-row{display:flex;align-items:center;gap:10px;margin-bottom:10px}\
.notice{background:#e0f2fe;border:1px solid #0284c7;padding:8px 10px;border-radius:6px;margin-bottom:10px;font-size:13px}";

const VIEWER_JS: &str = "(function(){\
'use strict';\
var dataEl=document.getElementById('piglor-report-data');\
if(!dataEl){return;}\
var report=JSON.parse(dataEl.textContent||'{}');\
var setText=function(id,val){var el=document.getElementById(id);if(el){el.textContent=String(val==null?'':val);}};\
setText('report-title',report.room_title||'Fork Comparison Report');\
setText('report-summary',report.room_summary||'');\
setText('uncertainty-note','Uncertainty: '+(report.uncertainty_label||'not measured'));\
var badgeHost=document.getElementById('report-badges');\
var badges=[report.mode_label,report.execution_profile_label,'Replay: '+report.replay_claim_label,'Calibration: '+report.calibration_status_label];\
if(report.preview_degraded){badges.push('Degraded Preview');}\
for(var i=0;i<badges.length;i++){var b=document.createElement('span');b.className='badge';b.textContent=String(badges[i]||'');if(badgeHost){badgeHost.appendChild(b);}}\
var tls=Array.isArray(report.timelines)?report.timelines:[];\
var maxSeq=0;var anyTrunc=false;\
for(var t=0;t<tls.length;t++){if(tls[t].truncated){anyTrunc=true;}var evs=tls[t].events||[];for(var e=0;e<evs.length;e++){if(Number.isFinite(evs[e].seq)&&evs[e].seq>maxSeq){maxSeq=evs[e].seq;}}}\
var truncBanner=document.getElementById('truncation-banner');\
if(anyTrunc&&truncBanner){truncBanner.hidden=false;truncBanner.textContent='Presentation truncated to 200 ticks per Timeline; full canonical Events remain in evidence/timelines/*.cbor.';}\
var scrubber=document.getElementById('tick-scrubber');\
if(scrubber){scrubber.max=String(maxSeq);scrubber.value=String(maxSeq);}\
var renderCut=function(cut){\
setText('tick-label',String(cut));\
var host=document.getElementById('timeline-columns');\
if(host){while(host.firstChild){host.removeChild(host.firstChild);}}\
var series=new Map();\
for(var idx=0;idx<tls.length;idx++){\
var tl=tls[idx];\
var card=document.createElement('div');card.className='tl-card';\
var h=document.createElement('h3');var hdr=String(tl.role||'');if(tl.label){hdr+=': '+String(tl.label);}if(tl.replicate_index!=null){hdr+=' [rep '+String(tl.replicate_index)+']';}h.textContent=hdr+' ('+String(tl.timeline_id||'')+')';card.appendChild(h);\
var pts=[];var rows=Array.isArray(tl.events)?tl.events:[];\
for(var j=0;j<rows.length;j++){var r=rows[j];if(!Number.isFinite(r.seq)||r.seq>cut){continue;}\
var rowEl=document.createElement('div');rowEl.className='event-row';\
rowEl.textContent='#'+r.seq+' '+String(r.event_type||'')+': '+String(r.summary||'');\
if(r.redacted){var tag=document.createElement('span');tag.className='redacted-tag';tag.textContent='redacted';rowEl.appendChild(tag);}\
card.appendChild(rowEl);\
if(Number.isFinite(r.signal_value)){pts.push({x:r.seq,y:r.signal_value});}}\
series.set(String(idx),pts);\
if(host){host.appendChild(card);}}\
var svg=document.getElementById('signal-chart');\
if(svg){while(svg.firstChild){svg.removeChild(svg.firstChild);}\
var ns='http://www.w3.org/2000/svg';var colors=['#2563eb','#16a34a','#dc2626','#7c3aed'];var cIdx=0;\
series.forEach(function(pts){\
if(pts.length>0){var poly=document.createElementNS(ns,'polyline');var coords=[];\
for(var p=0;p<pts.length;p++){var px=Number.isFinite(pts[p].x)?(20+(pts[p].x/(maxSeq||1))*600):20;var py=Number.isFinite(pts[p].y)?(180-Math.max(0,Math.min(160,pts[p].y))):100;coords.push(px.toFixed(1)+','+py.toFixed(1));}\
poly.setAttribute('fill','none');poly.setAttribute('stroke',colors[cIdx%colors.length]);poly.setAttribute('stroke-width','2');poly.setAttribute('points',coords.join(' '));svg.appendChild(poly);}\
cIdx++;});}};\
if(scrubber){scrubber.addEventListener('input',function(){renderCut(Number(scrubber.value)||0);});}\
renderCut(maxSeq);\
setText('interventions-view',JSON.stringify({interventions:report.interventions,world_body_measures:report.world_body_measures},null,2));\
setText('trace-view',JSON.stringify({causal_trace:report.causal_trace,knowledge_highlights:report.knowledge_highlights,speech_highlights:report.speech_highlights},null,2));\
})();";
