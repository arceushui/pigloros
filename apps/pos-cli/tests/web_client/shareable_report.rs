//! Headless browser verification of the 2D Web Workbench `shareable-report.js`
//! `SRB1` exporter: allowlist redaction, RFC 8259 XSS/prototype-pollution
//! escaping, CSP3 `<meta>` first-child `<head>`, and Stored-ZIP output.

use super::{start_client, Browser, TestResult};

#[test]
#[ignore = "needs chromium on the runner"]
fn workbench_shareable_report_redacts_escapes_and_builds_csp3_srb1_zip() -> TestResult {
    let client = start_client(None)?;
    let mut browser = Browser::open(&client.url())?;
    browser.run(&[
        r#"
        const mod = await import('./shareable-report.js');
        if (mod.EXTERNAL_COPY_DISCLOSURE !== 'copies-outside-pigloros-cannot-be-recalled') {
          throw new Error('wrong disclosure constant');
        }
        const escaped = mod.escapeRfc8259ForScript({ x: '</script><img onerror=alert(1)>\u2028\u2029' });
        if (escaped.includes('</script>') || !escaped.includes('\\u003c/script\\u003e')) {
          throw new Error('RFC 8259 script escaping failed: ' + escaped);
        }
        const preview = {
          id: '01JC0GATEWAYW90PREVIEW001',
          state: 'ready',
          mode_profile: {
            profile_kind: 'gateway-mode-v1',
            mode_profile_id: 'gateway-mode-local-v1',
            mode: 'local',
            mode_profile_digest: 'a'.repeat(64),
            binding_epoch: 1,
          },
          availability: { state: 'available', withheld: [] },
          execution_profile: { profile_kind: 'epf1', state: 'unavailable', reason: 'not-installed' },
          calibration: { status: 'unavailable' },
          replay_claim: 'exact',
          inputs: {
            scenario_room: { id: '01JC0GATEWAYW90ROOM000001', revision: 1 },
            preference: { id: 'p1', digest: 'secret-pref-digest', blind: 'secret-blind', weights: [9] },
            option_spec: { id: 'o1', digest: 'secret-opt-digest', label: 'Secret Label' },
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
          id: '01JC0GATEWAYW90ENSEMBLE01',
          preview_id: preview.id,
          mode_profile: preview.mode_profile,
          parent_cut: { timeline_id: '01JC0GATEWAYW90TLFACTUAL1', seq: 1 },
          horizon_ticks: 1,
          forks: [],
          replay_claim: 'exact',
        };
        const evidence = {
          id: preview.id,
          preview_id: preview.id,
          ensemble_id: ensemble.id,
          mode_profile: preview.mode_profile,
          reactions: [],
          knowledge: [],
          uncertainty: { summary: 'not measured' },
          calibration: { status: 'unavailable' },
          availability: { state: 'available', withheld: [] },
        };
        const roomRevision = {
          id: '01JC0GATEWAYW90ROOM000001',
          revision: 1,
          mode_profile: preview.mode_profile,
          descriptor: {
            title: '</script><img onerror=alert(1)> __proto__',
            summary: 'Test room',
            plugins: [],
            participants: [{ entity_id: '01JC0GATEWAYW90ACTOR00001', role: 'society' }],
            interventions: [],
            governance_ref: '01JC0GATEWAYW90GOVREF0001',
            privacy_export_ref: '01JC0GATEWAYW90PRIVREF001',
          },
        };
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
          bundle_id: '01JC0GATEWAYW90BUNDLE0001',
          preview_id: preview.id,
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
        if (!html.includes("<head>\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; script-src 'sha256-")) {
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
            timeline_id: '01JC0GATEWAYW90TLFACTUAL1',
            role: 0,
            roleLabel: 'factual',
            at_seq: 1,
            events: [{
              id: '01JC0GATEWAYW90EVENT00001',
              entity: '01JC0GATEWAYW90ACTOR00001',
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
        const bytes = new Uint8Array(await out.blob.arrayBuffer());
        if (bytes[0] !== 0x50 || bytes[1] !== 0x4b || bytes[2] !== 0x03 || bytes[3] !== 0x04) {
          throw new Error('output is not a Stored-ZIP archive');
        }
        "#,
    ])?;
    Ok(())
}
