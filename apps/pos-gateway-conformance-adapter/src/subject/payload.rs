//! The case payload grammar of the requirements text (sections 1 and 2).
//!
//! The payload decodes into these exact records (no unknown member), then [`parse`] checks the
//! schema string, the family, the counts and texts, every route, that each slot follows its
//! capture and that only a `GET` waits. A payload outside the grammar is `None`, which is
//! `payload-invalid`.

use piglor_gateway::mode_profile::GatewayModeProfileIdV1;
use serde::Deserialize;
use serde_json::Value;

use super::SCHEMA_ID;

/// The literal a path names the captured Timeline by.
pub(super) const TIMELINE_SLOT: &str = "{timeline}";
/// The literal a request body names the captured consent by.
pub(super) const CONSENT_SLOT: &str = "{consent}";
/// The literal a path names the captured Scenario Room by.
pub(super) const ROOM_SLOT: &str = "{room}";
/// The literal a request names the digest of the captured Scenario Room revision by.
const ROOM_DIGEST_SLOT: &str = "{room_digest}";
/// The literal a request body names the digest of the captured Preference revision by.
const PREFERENCE_DIGEST_SLOT: &str = "{preference_digest}";
/// The literal a request body names the digest of the captured `OptionSpec` revision by.
const OPTION_SPEC_DIGEST_SLOT: &str = "{option_spec_digest}";
/// The literal a request body names the captured Factual Timeline by.
pub(super) const FACTUAL_SLOT: &str = "{factual}";
/// The literal a request body names the captured execution profile digest by.
const PROFILE_DIGEST_SLOT: &str = "{profile_digest}";
/// The literal a path names the captured Fork's Timeline by.
pub(super) const FORK_TIMELINE_SLOT: &str = "{fork_timeline}";
/// The literal a path names the Timeline of the captured Ensemble's first member by.
pub(super) const ORDINARY_TIMELINE_SLOT: &str = "{ordinary_timeline}";
/// The literal a path names the Timeline of the captured Ensemble's second member by.
pub(super) const ADVERSARIAL_TIMELINE_SLOT: &str = "{adversarial_timeline}";
/// The literal a path names the captured erasure by (#1449).
pub(super) const ERASURE_SLOT: &str = "{erasure}";
/// The route-table segment a path names a revision number by: a positive decimal integer
/// without a leading zero.
const REVISION_SEGMENT: &str = "{revision}";
/// The route-table segment a path names a Decision Preview by: any non-empty segment. A
/// `preview` capture fills the same literal.
const PREVIEW_SEGMENT: &str = "{preview}";
/// The route-table segment a path names a counterfactual Fork by: any non-empty segment. A
/// `fork` capture fills the same literal.
const FORK_SEGMENT: &str = "{fork}";
/// The route-table segment a path names an Ensemble by: any non-empty segment. An
/// `ensemble` capture fills the same literal.
const ENSEMBLE_SEGMENT: &str = "{ensemble}";
/// The route-table segment a path names a Preference by: any non-empty segment.
const PREFERENCE_SEGMENT: &str = "{preference}";
/// The route-table segment a path names an `OptionSpec` by: any non-empty segment.
const OPTION_SPEC_SEGMENT: &str = "{option_spec}";
/// The literal a path names the captured subject export by.
pub(super) const EXPORT_SLOT: &str = "{export}";
/// The literal a request names the manifest digest of the captured export by.
const MANIFEST_DIGEST_SLOT: &str = "{manifest_digest}";
/// The route-table segment a path names an export member by: any non-empty segment.
const MEMBER_SEGMENT: &str = "{member}";
/// The route-table segment a path names a Replay by: any non-empty segment. A `replay`
/// capture fills the same literal.
const REPLAY_SEGMENT: &str = "{replay}";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PayloadV2 {
    schema: String,
    family: String,
    subcases: Vec<SubCaseV2>,
}

/// One sub-case: its own Gateway composition and its ordered exchanges.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SubCaseV2 {
    pub(super) id: String,
    title: String,
    pub(super) composition: CompositionV2,
    pub(super) exchanges: Vec<ExchangeV2>,
    #[serde(default)]
    pub(super) canary: Option<String>,
}

/// The Gateway a sub-case runs on (requirements section 3).
#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum CompositionV2 {
    /// No host authorizer.
    Open,
    /// The production serve composition with a fixture Local Principal document, over a
    /// store bound to the Local execution mode.
    Authorized,
    /// The same composition over a store bound to the Air-Gapped execution mode.
    #[serde(rename = "authorized-air-gapped")]
    AuthorizedAirGapped,
    /// The Local composition with a fixture Local Principal document whose one consent
    /// governs Timeline creation (#309).
    #[serde(rename = "authorized-consented")]
    AuthorizedConsented,
    /// The Local composition with a fixture Local Principal document that may create, derive
    /// and read Scenario Rooms, records a governance record and binds one consent with export
    /// permitted (#303).
    #[serde(rename = "authorized-rooms")]
    AuthorizedRooms,
    /// The Local composition whose fixture Local Principal may request and read its own
    /// erasures, served by the Local erasure authority under a fixture bundle (#1449).
    #[serde(rename = "authorized-erasure")]
    AuthorizedErasure,
    /// `authorized-erasure` whose fixture actor already has one erasure in progress.
    #[serde(rename = "authorized-erasure-held")]
    AuthorizedErasureHeld,
    /// `authorized-erasure` under a fixture bundle that has expired.
    #[serde(rename = "authorized-erasure-expired")]
    AuthorizedErasureExpired,
    /// The `authorized-erasure` Principal on a Gateway without a Local erasure authority.
    #[serde(rename = "authorized-erasure-closed")]
    AuthorizedErasureClosed,
    /// The Local composition of a host with person keys and installed test execution
    /// profiles, whose Fork worker runs.
    #[serde(rename = "authorized-keyed")]
    AuthorizedKeyed,
}

impl CompositionV2 {
    /// The execution mode the store of an authorized composition is bound to; `None` for the
    /// open Gateway, which binds none.
    pub(super) const fn mode(self) -> Option<GatewayModeProfileIdV1> {
        match self {
            Self::Open => None,
            Self::Authorized
            | Self::AuthorizedConsented
            | Self::AuthorizedRooms
            | Self::AuthorizedErasure
            | Self::AuthorizedErasureHeld
            | Self::AuthorizedErasureExpired
            | Self::AuthorizedErasureClosed
            | Self::AuthorizedKeyed => Some(GatewayModeProfileIdV1::Local),
            Self::AuthorizedAirGapped => Some(GatewayModeProfileIdV1::AirGapped),
        }
    }

    /// The expiry of the fixture erasure bundle of a composition the Local erasure authority
    /// serves (0: none; 1: long past), `None` for one served by the closed authority.
    pub(super) const fn erasure_bundle_expiry(self) -> Option<u64> {
        match self {
            Self::AuthorizedErasure | Self::AuthorizedErasureHeld => Some(0),
            Self::AuthorizedErasureExpired => Some(1),
            _ => None,
        }
    }

    /// Whether the fixture actor's subject already holds an erasure in progress.
    pub(super) const fn holds_erasure(self) -> bool {
        matches!(self, Self::AuthorizedErasureHeld)
    }
}

/// The router of the same Gateway an exchange is sent through.
#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub(super) enum RouterV2 {
    /// The full local route table.
    Loopback,
    /// The public listener of a non-loopback bind.
    Spectator,
}

#[derive(Clone, Copy, Deserialize)]
pub(super) enum MethodV2 {
    #[serde(rename = "GET")]
    Get,
    #[serde(rename = "POST")]
    Post,
}

/// What the response of an exchange fills for the later ones.
#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum CaptureV2 {
    /// The `id` of the response fills [`TIMELINE_SLOT`].
    Timeline,
    /// The `consent_ref` of the response's first consent fills [`CONSENT_SLOT`].
    Consent,
    /// The `id` of the response fills [`ROOM_SLOT`].
    Room,
    /// [`Self::Room`], and the revision's digest fills [`ROOM_DIGEST_SLOT`].
    RoomRef,
    /// The `request_id` of the response fills [`ERASURE_SLOT`].
    Erasure,
    /// The `request_id` of the response fills [`EXPORT_SLOT`].
    Export,
    /// The manifest digest of the response's export fills [`MANIFEST_DIGEST_SLOT`].
    ExportManifest,
    /// The `request_id` of the response fills [`REPLAY_SEGMENT`].
    Replay,
    /// The `id` and `digest` of the response fill the Preference slots.
    Preference,
    /// The `id` and `digest` of the response fill the `OptionSpec` slots.
    OptionSpec,
    /// The `request_id` of the response fills [`PREVIEW_SEGMENT`], and the execution profile
    /// digest it binds fills [`PROFILE_DIGEST_SLOT`].
    Preview,
    /// The `timeline_id` of the response fills [`FACTUAL_SLOT`].
    Action,
    /// The `request_id` of the response fills [`FORK_SEGMENT`].
    Fork,
    /// The `timeline_id` of the response fills [`FORK_TIMELINE_SLOT`].
    ForkTimeline,
    /// The `request_id` of the response fills [`ENSEMBLE_SEGMENT`].
    Ensemble,
    /// The `timeline_id` of the response's two Forks fills [`ORDINARY_TIMELINE_SLOT`] and
    /// [`ADVERSARIAL_TIMELINE_SLOT`].
    EnsembleMembers,
}

/// A slot literal and the JSON pointer of the response value that fills it.
pub(super) type FillV2 = (&'static str, &'static str);

/// Every slot literal a capture can fill.
pub(super) const SLOTS: [&str; 20] = [
    TIMELINE_SLOT,
    CONSENT_SLOT,
    ROOM_SLOT,
    ROOM_DIGEST_SLOT,
    ERASURE_SLOT,
    EXPORT_SLOT,
    PREFERENCE_SEGMENT,
    PREFERENCE_DIGEST_SLOT,
    OPTION_SPEC_SEGMENT,
    OPTION_SPEC_DIGEST_SLOT,
    PREVIEW_SEGMENT,
    FACTUAL_SLOT,
    FORK_SEGMENT,
    ENSEMBLE_SEGMENT,
    PROFILE_DIGEST_SLOT,
    FORK_TIMELINE_SLOT,
    ORDINARY_TIMELINE_SLOT,
    ADVERSARIAL_TIMELINE_SLOT,
    MANIFEST_DIGEST_SLOT,
    REPLAY_SEGMENT,
];

impl CaptureV2 {
    /// The slots the capture fills.
    pub(super) const fn fills(self) -> &'static [FillV2] {
        match self {
            Self::Timeline => &[(TIMELINE_SLOT, "/id")],
            Self::Consent => &[(CONSENT_SLOT, "/consents/0/consent_ref")],
            Self::Room => &[(ROOM_SLOT, "/id")],
            Self::RoomRef => &[(ROOM_SLOT, "/id"), (ROOM_DIGEST_SLOT, "/provenance/digest")],
            Self::Erasure => &[(ERASURE_SLOT, "/request_id")],
            Self::Export | Self::ExportManifest | Self::Replay => self.export_fills(),
            Self::Preference => &[
                (PREFERENCE_SEGMENT, "/id"),
                (PREFERENCE_DIGEST_SLOT, "/digest"),
            ],
            Self::OptionSpec => &[
                (OPTION_SPEC_SEGMENT, "/id"),
                (OPTION_SPEC_DIGEST_SLOT, "/digest"),
            ],
            Self::Preview => &[
                (PREVIEW_SEGMENT, "/request_id"),
                (PROFILE_DIGEST_SLOT, "/bound_inputs/execution_profile"),
            ],
            Self::Action => &[(FACTUAL_SLOT, "/timeline_id")],
            Self::Fork => &[(FORK_SEGMENT, "/request_id")],
            Self::ForkTimeline => &[(FORK_TIMELINE_SLOT, "/timeline_id")],
            Self::Ensemble => &[(ENSEMBLE_SEGMENT, "/request_id")],
            Self::EnsembleMembers => &[
                (ORDINARY_TIMELINE_SLOT, "/forks/0/timeline_id"),
                (ADVERSARIAL_TIMELINE_SLOT, "/forks/1/timeline_id"),
            ],
        }
    }

    /// The slots that an export capture or a Replay capture fills.
    const fn export_fills(self) -> &'static [FillV2] {
        match self {
            Self::ExportManifest => &[(MANIFEST_DIGEST_SLOT, "/repro_manifest/digest")],
            Self::Replay => &[(REPLAY_SEGMENT, "/request_id")],
            _ => &[(EXPORT_SLOT, "/request_id")],
        }
    }
}

/// The condition a `GET` is sent again for until it holds.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UntilV2 {
    pub(super) pointer: String,
    pub(super) value: String,
}

/// One HTTP exchange and its expected observation.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExchangeV2 {
    pub(super) router: RouterV2,
    pub(super) method: MethodV2,
    pub(super) path: String,
    pub(super) expect: Value,
    #[serde(default)]
    actor: Option<bool>,
    #[serde(default)]
    pub(super) body: Option<Value>,
    #[serde(default)]
    capture: Option<CaptureV2>,
    #[serde(default)]
    pub(super) until: Option<UntilV2>,
    /// The `Idempotency-Key` the exchange sends instead of the sub-case ID.
    #[serde(default)]
    pub(super) key: Option<String>,
    /// The route [`parse`] matched the path to; never part of the payload.
    #[serde(skip)]
    route: Option<RouteV2>,
}

impl ExchangeV2 {
    /// Whether the exchange sends the fixture actor header.
    pub(super) const fn actor(&self) -> bool {
        self.actor.is_some()
    }

    /// The slot the exchange's response fills, if any.
    pub(super) const fn capture(&self) -> Option<CaptureV2> {
        self.capture
    }

    /// Whether the exchange names `slot` in its path or its request body.
    fn uses(&self, slot: &str) -> bool {
        let body = self.body.as_ref().map(Value::to_string).unwrap_or_default();
        self.path.contains(slot) || body.contains(slot)
    }

    /// Whether only a `GET` waits, and each key is printable.
    fn waits_and_keys_are_valid(&self) -> bool {
        (self.until.is_none() || matches!(self.method, MethodV2::Get))
            && self
                .key
                .as_deref()
                .is_none_or(|key| printable(key, 1, 64, false))
    }

    /// The route [`parse`] matched the path to; every parsed exchange has one.
    pub(super) const fn route(&self) -> Option<RouteV2> {
        self.route
    }
}

/// One route of the documented Gateway route table (requirements section 2).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct RouteV2 {
    /// The path without its query; [`TIMELINE_SLOT`], [`ROOM_SLOT`], [`ERASURE_SLOT`],
    /// [`EXPORT_SLOT`], `{preview}`, `{member}`, `{fork}` and `{ensemble}` stand for one
    /// non-empty segment and `{revision}` for a positive decimal segment.
    path: &'static str,
    /// The capability an attempt must hold for the route.
    capability: &'static str,
    /// The Events a `201` response of the route commits: a room create or derive appends its
    /// request claim and the revision.
    events: u64,
}

/// The route table of the requirements text, section 2, in its order.
const ROUTES: [RouteV2; 34] = [
    RouteV2 {
        path: "/health",
        capability: "gateway.health.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/ledger",
        capability: "gateway.ledger.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/timelines",
        capability: "timeline.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/timelines/{timeline}/events",
        capability: "timeline.events.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/timelines/{timeline}/projection",
        capability: "timeline.projection.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/timelines/{timeline}/signals",
        capability: "timeline.signals.append",
        events: 1,
    },
    RouteV2 {
        path: "/v1/timelines/{timeline}/actions",
        capability: "world.action.v1.submit",
        events: 1,
    },
    RouteV2 {
        path: "/v1/session",
        capability: "session.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/me/consent-revocations",
        capability: "consent.revoke",
        events: 1,
    },
    RouteV2 {
        path: "/v1/me/erasures",
        capability: "erasure.request",
        events: 0,
    },
    RouteV2 {
        path: "/v1/me/erasures/{erasure}",
        capability: "erasure.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/me/exports",
        capability: "export.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/me/exports/{export}",
        capability: "export.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/me/exports/{export}/members/{member}",
        capability: "export.member.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/scenario-rooms",
        capability: "scenario-room.create",
        events: 2,
    },
    RouteV2 {
        path: "/v1/scenario-rooms/{room}/revisions",
        capability: "scenario-room.derive",
        events: 2,
    },
    RouteV2 {
        path: "/v1/scenario-rooms/{room}/revisions/{revision}",
        capability: "scenario-room.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/decision-previews",
        capability: "decision-preview.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/decision-previews/{preview}",
        capability: "decision-preview.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/decision-previews/{preview}/actions",
        capability: "world.action.v1.submit",
        events: 1,
    },
    RouteV2 {
        path: "/v1/decision-previews/{preview}/forks",
        capability: "fork.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/forks/{fork}",
        capability: "fork.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/decision-previews/{preview}/ensembles",
        capability: "ensemble.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/ensembles/{ensemble}",
        capability: "ensemble.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/ensembles/{ensemble}/result",
        capability: "ensemble.result.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/authoring-context",
        capability: "session.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/preferences",
        capability: "preference.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/preferences/{preference}/revisions/{revision}",
        capability: "preference.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/option-specs",
        capability: "option-spec.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/option-specs/{option_spec}/revisions/{revision}",
        capability: "option-spec.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/decision-previews/{preview}/evidence",
        capability: "preview-evidence.read",
        events: 0,
    },
    RouteV2 {
        path: "/v1/replays",
        capability: "replay.create",
        events: 0,
    },
    RouteV2 {
        path: "/v1/replays/{replay}",
        capability: "replay.read",
        events: 0,
    },
    RouteV2 {
        path: "/v2/session",
        capability: "session.read",
        events: 0,
    },
];

impl RouteV2 {
    /// The capability an attempt must hold for the route.
    pub(super) const fn capability(self) -> &'static str {
        self.capability
    }

    /// The Events a `201` response of the route commits.
    pub(super) const fn events(self) -> u64 {
        self.events
    }

    /// Whether `base`, a path without its query, names this route: as many `/`-separated
    /// segments, each the route's literal segment, any non-empty segment for a Timeline, room,
    /// erasure or preview segment, or a positive decimal for the revision segment.
    fn matches(self, base: &str) -> bool {
        terminated_segments(self.path)
            .zip(terminated_segments(base))
            .all(segment_matches)
    }
}

/// The `/`-separated segments of `path` followed by one `None`, so two paths of different
/// segment counts pair a segment with `None`.
fn terminated_segments(path: &str) -> impl Iterator<Item = Option<&str>> {
    path.split('/').map(Some).chain(std::iter::once(None))
}

/// Whether a path segment names the route-table segment it pairs with.
///
/// A Timeline, room, erasure, preview, Fork, Ensemble, Preference, `OptionSpec` or Replay segment
/// takes any non-empty segment and the revision segment a positive decimal; any other segment must be the literal itself, and the end of one
/// path only pairs with the end of the other.
fn segment_matches(pair: (Option<&str>, Option<&str>)) -> bool {
    match pair {
        (
            Some(
                TIMELINE_SLOT | ROOM_SLOT | ERASURE_SLOT | EXPORT_SLOT | PREVIEW_SEGMENT
                | MEMBER_SEGMENT | FORK_SEGMENT | ENSEMBLE_SEGMENT | PREFERENCE_SEGMENT
                | OPTION_SPEC_SEGMENT | REPLAY_SEGMENT,
            ),
            Some(segment),
        ) => !segment.is_empty(),
        (Some(REVISION_SEGMENT), Some(segment)) => is_revision(segment),
        (template, segment) => template == segment,
    }
}

/// A positive decimal integer without a leading zero.
fn is_revision(segment: &str) -> bool {
    !segment.starts_with('0')
        && !segment.is_empty()
        && segment.bytes().all(|byte| byte.is_ascii_digit())
}

fn route_of(path: &str) -> Option<RouteV2> {
    let base = path.split('?').next().unwrap_or_default();
    ROUTES.into_iter().find(|route| route.matches(base))
}

/// Printable ASCII of `minimum..=maximum` bytes; `space` admits the space character.
fn printable(text: &str, minimum: usize, maximum: usize, space: bool) -> bool {
    (minimum..=maximum).contains(&text.len())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || (space && byte == b' '))
}

fn subcase_id_is_valid(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix)
        .and_then(|rest| rest.strip_prefix('.'))
        .is_some_and(|number| !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether every exchange is in the grammar; each one's route is recorded as it is matched.
fn exchanges_are_valid(exchanges: &mut [ExchangeV2]) -> bool {
    let mut captured: Vec<&str> = Vec::new();
    (1..=128).contains(&exchanges.len())
        && exchanges.iter_mut().all(|exchange| {
            exchange.route = route_of(&exchange.path);
            let valid = exchange.path.starts_with('/')
                && printable(&exchange.path, 1, 256, false)
                && exchange.route.is_some()
                && exchange.actor != Some(false)
                && exchange.waits_and_keys_are_valid()
                && SLOTS
                    .into_iter()
                    .all(|slot| captured.contains(&slot) || !exchange.uses(slot));
            captured.extend(
                exchange
                    .capture
                    .map(CaptureV2::fills)
                    .into_iter()
                    .flatten()
                    .map(|fill| fill.0),
            );
            valid
        })
}

fn subcase_is_valid(subcase: &mut SubCaseV2, prefix: &str) -> bool {
    subcase_id_is_valid(&subcase.id, prefix)
        && printable(&subcase.title, 1, 160, true)
        && subcase
            .canary
            .as_deref()
            .is_none_or(|canary| printable(canary, 1, 64, false))
        && exchanges_are_valid(&mut subcase.exchanges)
}

/// The sub-cases of a payload of `family` whose sub-case IDs start with `prefix`, or `None`
/// for a payload outside the grammar.
pub(super) fn parse(bytes: &[u8], family: &str, prefix: &str) -> Option<Vec<SubCaseV2>> {
    serde_json::from_slice::<PayloadV2>(bytes)
        .ok()
        .and_then(|mut payload| {
            let valid = payload.schema == SCHEMA_ID
                && payload.family == family
                && (1..=64).contains(&payload.subcases.len())
                && payload
                    .subcases
                    .iter_mut()
                    .all(|subcase| subcase_is_valid(subcase, prefix));
            valid.then_some(payload.subcases)
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const REQUIREMENTS: &str = include_str!(
        "../../../../fixtures/conformance/profiles/gateway-client-conformance/normative-requirements.md"
    );
    const GENERATOR: &str =
        include_str!("../../../../scripts/generate_gateway_conformance_fixtures.py");

    /// The `(path, capability)` rows of the requirements' route table (section 2), with `:id`
    /// written as the Timeline slot, `:room` as the room slot, `:erasure` as the erasure slot,
    /// `:preview` as the preview segment, `:fork` as the Fork segment, `:ensemble` as the
    /// Ensemble segment, `:preference` and `:option-spec` as theirs and `:revision` as the
    /// revision segment.
    fn documented_routes() -> Vec<(String, String)> {
        let section = REQUIREMENTS
            .split("## 2. Routes and capabilities")
            .nth(1)
            .and_then(|rest| rest.split("## 3.").next())
            .unwrap_or_default();
        section
            .lines()
            .filter_map(|line| {
                let cells = line.split('|').map(str::trim).collect::<Vec<_>>();
                let route = cells.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
                let (_, path) = route.split_once(' ')?;
                let capability = cells.get(3)?.strip_prefix('`')?.strip_suffix('`')?;
                Some((
                    path.replace(":id", TIMELINE_SLOT)
                        .replace(":room", ROOM_SLOT)
                        .replace(":erasure", ERASURE_SLOT)
                        .replace(":preview", PREVIEW_SEGMENT)
                        .replace(":fork", FORK_SEGMENT)
                        .replace(":ensemble", ENSEMBLE_SEGMENT)
                        .replace(":preference", PREFERENCE_SEGMENT)
                        .replace(":option-spec", OPTION_SPEC_SEGMENT)
                        .replace(":export", EXPORT_SLOT)
                        .replace(":replay", REPLAY_SEGMENT)
                        .replace(":member", MEMBER_SEGMENT)
                        .replace(":revision", REVISION_SEGMENT),
                    capability.to_owned(),
                ))
            })
            .collect()
    }

    /// The capabilities of the generator's `ROUTE_CAPABILITY` map.
    fn generator_capabilities() -> Vec<String> {
        let map = GENERATOR
            .split("ROUTE_CAPABILITY = {")
            .nth(1)
            .and_then(|rest| rest.split("\n}").next())
            .unwrap_or_default();
        let mut capabilities = map
            .lines()
            .filter_map(|line| line.trim().split_once(": "))
            .map(|(_, value)| value.trim_end_matches(',').trim_matches('"').to_owned())
            .collect::<Vec<_>>();
        capabilities.sort_unstable();
        capabilities.dedup();
        capabilities
    }

    #[test]
    fn the_route_table_is_the_documented_one() {
        let documented = documented_routes();
        assert_eq!(documented.len(), ROUTES.len(), "{documented:?}");
        for (route, (path, capability)) in ROUTES.iter().zip(&documented) {
            assert_eq!(
                (route.path, route.capability),
                (path.as_str(), capability.as_str())
            );
            let concrete = path.replace(REVISION_SEGMENT, "12");
            assert_eq!(route_of(&concrete), Some(*route), "{path}");
            assert_eq!(
                route_of(&format!("{concrete}?limit=1")),
                Some(*route),
                "{path}"
            );
        }
        let mut capabilities = ROUTES.map(RouteV2::capability).map(str::to_owned).to_vec();
        capabilities.sort_unstable();
        capabilities.dedup();
        assert_eq!(generator_capabilities(), capabilities);
        assert_eq!(
            ROUTES.map(RouteV2::events),
            [
                0, 0, 0, 0, 0, 1, 1, 0, 1, 0, 0, 0, 0, 0, 2, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 0, 0, 0, 0,
            ]
        );
    }

    /// An expired erasure bundle closes admissions with the closed authority's `503`, so the
    /// wire alone cannot tell `authorized-erasure-expired` from `authorized-erasure-closed`:
    /// each composition's bundle is pinned here.
    #[test]
    fn each_erasure_composition_names_its_bundle_expiry() {
        for (composition, expiry) in [
            (CompositionV2::AuthorizedErasure, Some(0)),
            (CompositionV2::AuthorizedErasureHeld, Some(0)),
            (CompositionV2::AuthorizedErasureExpired, Some(1)),
            (CompositionV2::AuthorizedErasureClosed, None),
            (CompositionV2::Authorized, None),
        ] {
            assert_eq!(composition.erasure_bundle_expiry(), expiry);
        }
    }

    #[test]
    fn other_prefixes_and_suffixes_name_no_route() {
        for route in ROUTES {
            let concrete = route
                .path
                .replace(TIMELINE_SLOT, "t")
                .replace(ROOM_SLOT, "r")
                .replace(ERASURE_SLOT, "e")
                .replace(PREVIEW_SEGMENT, "p")
                .replace(FORK_SEGMENT, "f")
                .replace(ENSEMBLE_SEGMENT, "n")
                .replace(PREFERENCE_SEGMENT, "q")
                .replace(OPTION_SPEC_SEGMENT, "o")
                .replace(EXPORT_SLOT, "x")
                .replace(MEMBER_SEGMENT, "m")
                .replace(REVISION_SEGMENT, "1");
            // A path ending in a slot names that route for any segment, so
            // its longer neighbour is a further segment.
            let longer = if route.path.ends_with('}') { "/x" } else { "x" };
            for path in [
                format!("{concrete}{longer}"),
                format!("{concrete}/"),
                format!("/x{concrete}"),
                concrete.to_uppercase(),
            ] {
                assert_eq!(route_of(&path), None, "{path}");
            }
        }
        for path in [
            "/v1/timelines//events",
            "/v1/timelines/a/b/events",
            "/v1/timelines/t",
            "/v1/session/events",
            "/v1/scenario-rooms//revisions",
            "/v1/me/erasures/",
            "/v1/me/erasures/e/x",
            "/v1/me/exports/",
            "/v1/me/exports//members/1",
            "/v1/me/exports/x/members/",
            "/v1/me/exports/x/members/1/y",
            "/v1/me/exports/x/y/1",
            "/v1/scenario-rooms/r/revisions/0",
            "/v1/scenario-rooms/r/revisions/01",
            "/v1/scenario-rooms/r/revisions/",
            "/v1/scenario-rooms/r/revisions/x1",
            "/v1/scenario-rooms/r/revisions/1/x",
            "/v1/decision-previews/",
            "/v1/decision-previews/p/x",
            "/v3/session",
            "/v2/timelines/t/events",
            "/v1/preferences/p/revisions/0",
            "/v1/option-specs//revisions/1",
            "",
        ] {
            assert_eq!(route_of(path), None, "{path}");
        }
    }
}
