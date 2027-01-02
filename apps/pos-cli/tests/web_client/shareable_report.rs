//! Headless browser verification of the 2D Web Workbench `shareable-report.js`
//! `SRB1` exporter: allowlist redaction, RFC 8259 XSS/prototype-pollution
//! escaping, CSP3 `<meta>` first-child `<head>`, and Stored-ZIP output.

use super::{
    answers::{opened, Stub},
    TestResult,
};

const SHAREABLE_REPORT_JS_TEST: &str = r#"(async () => {
    const mod = await import('/shareable-report.js');
    if (mod.EXTERNAL_COPY_DISCLOSURE !== 'copies-outside-pigloros-cannot-be-recalled') {
      throw new Error('wrong disclosure constant');
    }
    const escaped = mod.escapeRfc8259ForScript({ x: '</script><img onerror=alert(1)>\u2028\u2029' });
    if (
      escaped.includes('</script>') ||
      !escaped.includes('\\u003c/script\\u003e') ||
      escaped.includes('\u2028') ||
      escaped.includes('\u2029') ||
      !escaped.includes('\\u2028') ||
      !escaped.includes('\\u2029')
    ) {
      throw new Error('RFC 8259 script escaping failed: ' + escaped);
    }
    let ulidRejected = false;
    try {
      mod.parseUlidBytes('80000000000000000000000000');
    } catch {
      ulidRejected = true;
    }
    if (!ulidRejected) {
      throw new Error('parseUlidBytes must reject ULID starting with 8');
    }
    const mp = {
      profile_kind: 'gateway-mode-v1',
      mode_profile_id: 'gateway-mode-local-v1',
      mode: 'local',
      mode_profile_digest: 'a'.repeat(64),
      binding_epoch: 1,
    };
    const previewId = '01JC0GATEWAYW9000000000001';
    const roomId = '01JC0GATEWAYW9000000000002';
    const ensembleId = '01JC0GATEWAYW9000000000003';
    const factualTl = '01JC0GATEWAYW9000000000004';
    const actorId = '01JC0GATEWAYW9000000000005';
    const govRef = '01JC0GATEWAYW9000000000006';
    const privRef = '01JC0GATEWAYW9000000000007';
    const eventId = '01JC0GATEWAYW9000000000008';
    const bundleId = '01JC0GATEWAYW9000000000009';
    const preview = {
      id: previewId,
      state: 'ready',
      mode_profile: mp,
      availability: { state: 'available', withheld: [] },
      execution_profile: { profile_kind: 'epf1', state: 'unavailable', reason: 'not-installed' },
      calibration: { status: 'unavailable' },
      replay_claim: 'exact',
      inputs: {
        scenario_room: { id: roomId, revision: 1 },
        preference: { id: 'p1', digest: 'secret-pref-digest', blind: 'secret-blind', weights: [9] },
        option_spec: { id: 'o1', digest: 'secret-opt-digest', label: 'Secret Label' },
        proto_probe: JSON.parse('{"__proto__":{"polluted":true},"safe":1}'),
      },
      recommendation: {
        option_key: 'secret-key',
        scores: [
          { option_key: 'base', score_micro: 10, label: 'Base' },
          { option_key: 'secret-key', score_micro: 20, label: 'Secret Label' },
        ],
      },
      api_key: 'sk-never-leak',
      chain_of_thought: 'cot-never-leak',
    };
    const ensemble = {
      id: ensembleId,
      preview_id: previewId,
      mode_profile: mp,
      parent_cut: { timeline_id: factualTl, seq: 1 },
      horizon_ticks: 1,
      forks: [],
      replay_claim: 'exact',
    };
    const evidence = {
      id: previewId,
      preview_id: previewId,
      ensemble_id: ensembleId,
      mode_profile: mp,
      forks: [],
      reactions: [],
      knowledge: [],
      uncertainty: { status: 'unavailable' },
      calibration: { status: 'unavailable' },
      availability: { state: 'available', withheld: [] },
    };
    const roomRevision = {
      id: roomId,
      revision: 1,
      mode_profile: mp,
      descriptor: {
        room_id: roomId,
        title: '</script><img onerror=alert(1)> __proto__',
        summary: 'Test room',
        plugins: [],
        participants: [{ entity_id: actorId, role: 'society' }],
        interventions: [],
        governance_ref: govRef,
        privacy_export_ref: privRef,
      },
    };
    const prevSummary = mod.buildRedactionPreview(roomRevision, false);
    if (!prevSummary.persistent_ulids.some((u) => u.includes(govRef))) {
      throw new Error('redaction preview missing governance_ref ULID');
    }
    const red = mod.redactSnapshot(preview, ensemble, evidence, roomRevision, false);
    const redJson = JSON.stringify(red);
    for (const secret of ['secret-pref-digest', 'secret-opt-digest', 'secret-blind', 'secret-key', 'Secret Label', 'sk-never-leak', 'cot-never-leak']) {
      if (redJson.includes(secret)) {
        throw new Error('redaction leaked: ' + secret);
      }
    }
    if (red.preview_and_ensemble.decision_preview.recommendation.option_key !== 'option-1') {
      throw new Error('expected option-1 ordinal');
    }
    const html = await mod.buildViewerHtml({
      bundle_id: bundleId,
      preview_id: previewId,
      room_title: roomRevision.descriptor.title,
      room_summary: 'Test',
      mode_label: 'gateway-mode-local-v1',
      execution_profile_label: 'Profile: unavailable (not-installed)',
      replay_claim_label: 'exact',
      calibration_status_label: 'unavailable',
      uncertainty_label: 'not measured',
      interventions: [],
      knowledge_highlights: [],
      reactions: [],
      timelines: [],
    });
    if (!html.includes('<head>\n<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'sha256-')) {
      throw new Error('CSP3 meta must be first child of <head>');
    }
    if (html.includes('type="module"') || html.includes('</script><img')) {
      throw new Error('unsafe script or unescaped XSS in viewer HTML');
    }
    const out = await mod.encodeSrb1Bundle({
      preview,
      ensemble,
      evidence,
      roomRevision,
      timelines: [{
        timeline_id: factualTl,
        role: 0,
        roleLabel: 'factual',
        at_seq: 1,
        events: [{
          id: eventId,
          entity: actorId,
          event_type: 'society.signal',
          seq: 1,
          payload_hex: 'a1617801',
        }],
      }],
      includeOptionKeys: false,
    });
    if (out.evidenceClosureDigest.length !== 64 || out.viewerDigest.length !== 64) {
      throw new Error('missing 64-hex BLAKE3 digests');
    }
    if (({}).polluted !== undefined || Object.prototype.polluted !== undefined) {
      throw new Error('prototype pollution detected');
    }
    const bytes = new Uint8Array(await out.blob.arrayBuffer());
    return bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04;
})()"#;

#[test]
fn workbench_shareable_report_redacts_escapes_and_builds_csp3_srb1_zip() -> TestResult {
    let stub = Stub::start()?;
    let mut page = opened(&stub)?;
    page.browser.holds(SHAREABLE_REPORT_JS_TEST)?;
    Ok(())
}
