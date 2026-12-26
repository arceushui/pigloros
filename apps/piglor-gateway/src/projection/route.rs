//! The served `getProjection` route.
//!
//! `GET /v1/timelines/{timeline_id}/projection` answers one page of the
//! Projection of a root Timeline at a cut. A malformed `timeline_id`,
//! `at_seq`, `limit` or `cursor`, a cursor of another Timeline and a cursor
//! whose cut differs from `at_seq` are `400` before the authority decision.
//! The decided request is folded by `Gateway::read_projection` and
//! answered as the `ProjectionView` resource. Every response carries
//! `Cache-Control: no-store` (see `http::finish`).

use std::collections::BTreeMap;

use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use pos_core::{EntityId, Hash, Seq, TimelineId};
use pos_state::{
    projection_provenance_digest_v1, projection_withheld_provenance_digest_v1, ProjectionEntryV1,
    ProjectionPageLimitV1, MAX_PROJECTION_PAGE_ENTRIES_V1,
};
use serde_json::{json, Value};

use super::{ProjectionRequestV1, ProjectionV1};
use crate::{
    decision_preview::route::availability_json,
    operation::{OperationAuthority, ReadProjectionOperation},
    problem::{ProblemCodeV1, ProblemV1},
    revision::canonical_ulid,
    Gateway, MAX_EVENTS_RESPONSE_BYTES,
};

/// The `$id` of the `ProjectionView` resource.
const PROJECTION_SCHEMA_ID: &str = "urn:pigloros:gateway:v1:schema:projection";
/// The owner of every folded entry.
const PROJECTION_OWNER: &str = "world";
/// The state schema of every folded entry.
const PROJECTION_STATE_SCHEMA_ID: &str = "world.body.v1";
/// The largest `at_seq` the contract's integer type holds.
const MAX_AT_SEQ: u64 = (1 << 53) - 1;
/// The most withheld members one `availability` report lists.
const MAX_WITHHELD_MEMBERS: usize = 64;
/// The response bytes a page leaves for everything but its entries.
const ENVELOPE_RESERVE_BYTES: usize = 16 * 1024;
/// The entry bytes one page holds.
const MAX_ENTRY_BYTES: usize = MAX_EVENTS_RESPONSE_BYTES - ENVELOPE_RESERVE_BYTES;
/// The version prefix of a Projection cursor.
const CURSOR_VERSION: &str = "p1";
/// The detail of a malformed ID.
const MALFORMED_ID: &str = "the path names no canonical Timeline ID";
/// The detail of a query outside the contract.
const MALFORMED_QUERY: &str = "the query is not a projection query";
/// The detail of a cursor that does not continue this read.
const MALFORMED_CURSOR: &str = "the cursor does not continue this projection";

/// The `400 invalid-request` of a request outside the contract.
fn invalid_request(detail: &'static str) -> ProblemV1 {
    ProblemV1::new(
        ProblemCodeV1::InvalidRequest,
        StatusCode::BAD_REQUEST,
        detail,
    )
}

/// The members of a `getProjection` query, as they were written.
#[derive(Default)]
struct QueryV1 {
    at_seq: Option<u64>,
    limit: Option<usize>,
    cursor: Option<String>,
}

/// Put `value` in the empty `slot`; a member given twice is refused.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), ProblemV1> {
    slot.replace(value)
        .map_or(Ok(()), |_| Err(invalid_request(MALFORMED_QUERY)))
}

/// A sequence of the contract: an unsigned integer up to 2^53 - 1.
fn parse_sequence(text: &str) -> Option<u64> {
    text.parse::<u64>().ok().filter(|seq| *seq <= MAX_AT_SEQ)
}

impl QueryV1 {
    /// The query with the member `name` set to `value`.
    fn with_field(self, name: &str, value: &str) -> Result<Self, ProblemV1> {
        match name {
            "at_seq" => self.with_at_seq(value),
            "limit" => self.with_limit(value),
            "cursor" => self.with_cursor(value),
            _ => Err(invalid_request(MALFORMED_QUERY)),
        }
    }

    fn with_at_seq(mut self, value: &str) -> Result<Self, ProblemV1> {
        let seq = parse_sequence(value).ok_or_else(|| invalid_request(MALFORMED_QUERY))?;
        once(&mut self.at_seq, seq)?;
        Ok(self)
    }

    fn with_limit(mut self, value: &str) -> Result<Self, ProblemV1> {
        let limit = value
            .parse()
            .map_err(|_| invalid_request(MALFORMED_QUERY))?;
        once(&mut self.limit, limit)?;
        Ok(self)
    }

    fn with_cursor(mut self, value: &str) -> Result<Self, ProblemV1> {
        once(&mut self.cursor, value.to_owned())?;
        Ok(self)
    }
}

/// The query with the member `field` (`name=value`) applied.
fn apply_field(query: QueryV1, field: &str) -> Result<QueryV1, ProblemV1> {
    let (name, value) = field
        .split_once('=')
        .ok_or_else(|| invalid_request(MALFORMED_QUERY))?;
    query.with_field(name, value)
}

/// The members of the raw query string.
fn parse_query(raw_query: Option<&str>) -> Result<QueryV1, ProblemV1> {
    raw_query.filter(|query| !query.is_empty()).map_or_else(
        || Ok(QueryV1::default()),
        |query| query.split('&').try_fold(QueryV1::default(), apply_field),
    )
}

/// The cut and the last entity a cursor names.
struct CursorV1 {
    at_seq: u64,
    after: EntityId,
}

/// The four members of a cursor of `timeline_id`.
fn cursor_fields<'a>(cursor: &'a str, timeline_id: &str) -> Option<[&'a str; 4]> {
    let fields = <[&str; 4]>::try_from(cursor.split('.').collect::<Vec<_>>()).ok()?;
    (fields[0] == CURSOR_VERSION && fields[1] == timeline_id).then_some(fields)
}

/// The cut and entity of a cursor of `timeline_id`.
fn parse_cursor(cursor: &str, timeline_id: &str) -> Option<CursorV1> {
    let [_, _, at_seq, entity] = cursor_fields(cursor, timeline_id)?;
    Some(CursorV1 {
        at_seq: parse_sequence(at_seq)?,
        after: canonical_ulid(entity).map(EntityId::from_ulid)?,
    })
}

/// The cut and start of a read: a cursor names both, and a requested cut
/// must be the cursor's.
fn cursor_cut(
    query: &QueryV1,
    timeline_id: &str,
) -> Result<(Option<Seq>, Option<EntityId>), ProblemV1> {
    let Some(cursor) = query.cursor.as_deref() else {
        return Ok((query.at_seq.map(Seq::from_u64), None));
    };
    let named = parse_cursor(cursor, timeline_id)
        .filter(|named| {
            query
                .at_seq
                .is_none_or(|requested| requested == named.at_seq)
        })
        .ok_or_else(|| invalid_request(MALFORMED_CURSOR))?;
    Ok((Some(Seq::from_u64(named.at_seq)), Some(named.after)))
}

/// The request of a `getProjection` call, before the authority decision.
///
/// # Errors
/// `400` for a malformed ID, query or cursor.
fn parse_projection_request(
    timeline_id: &str,
    raw_query: Option<&str>,
) -> Result<ProjectionRequestV1, ProblemV1> {
    let timeline = canonical_ulid(timeline_id)
        .map(TimelineId::from_ulid)
        .ok_or_else(|| invalid_request(MALFORMED_ID))?;
    let query = parse_query(raw_query)?;
    let (at_seq, after) = cursor_cut(&query, timeline_id)?;
    let limit = ProjectionPageLimitV1::from_entry_count_v1(
        query.limit.unwrap_or(MAX_PROJECTION_PAGE_ENTRIES_V1),
    )
    .ok_or_else(|| invalid_request(MALFORMED_QUERY))?;
    Ok(ProjectionRequestV1 {
        timeline_id: timeline,
        at_seq,
        after,
        limit,
    })
}

/// `digest` in lower-case hex.
fn hash_hex(digest: &Hash) -> String {
    blake3::Hash::from_bytes(*digest.as_bytes())
        .to_hex()
        .to_string()
}

/// The `value` of an entry: the State's fields, by name.
fn value_json(entry: &ProjectionEntryV1) -> Value {
    json!(entry
        .state
        .fields
        .iter()
        .collect::<BTreeMap<&String, &Value>>())
}

/// One entry of a page; a withheld entry has no value and no digest of it.
fn entry_json(entry: &ProjectionEntryV1, show_value: bool) -> Value {
    let mut member = json!({
        "owner": PROJECTION_OWNER,
        "entity_id": entry.entity_id.to_string(),
        "state_schema_id": PROJECTION_STATE_SCHEMA_ID,
    });
    if show_value {
        member["state_digest"] = json!(hash_hex(&entry.state_digest));
        member["value"] = value_json(entry);
    }
    member
}

/// The entries one page shows, and where it stopped.
#[derive(Default)]
struct ShownPageV1 {
    entries: Vec<Value>,
    withheld: Vec<Value>,
    bytes: usize,
    last: Option<EntityId>,
    stopped: bool,
}

impl ShownPageV1 {
    /// Whether an entry of `size` serialized bytes still fits the page: a withheld value
    /// needs room in the report, and every entry but the first needs room
    /// in the entry bytes.
    const fn has_room(&self, size: usize, show_value: bool, budget: usize) -> bool {
        let withheld_room = show_value || self.withheld.len() < MAX_WITHHELD_MEMBERS;
        withheld_room && (self.entries.is_empty() || self.bytes + size <= budget)
    }

    /// Show `member`, the entry of `entity`; its value is withheld unless
    /// `show_value`.
    fn push(&mut self, entity: EntityId, member: Value, size: usize, show_value: bool) {
        if !show_value {
            let position = self.entries.len();
            self.withheld.push(json!({
                "member": format!("/entries/{position}/value"),
                "reason": "unauthorized",
            }));
        }
        self.bytes += size;
        self.entries.push(member);
        self.last = Some(entity);
    }
}

/// The entries of `entries` one page shows under `budget` entry bytes.
fn shown_page(entries: &[ProjectionEntryV1], show_value: bool, budget: usize) -> ShownPageV1 {
    let mut shown = ShownPageV1::default();
    for entry in entries {
        let member = entry_json(entry, show_value);
        let size = member.to_string().len();
        if !shown.has_room(size, show_value, budget) {
            shown.stopped = true;
            break;
        }
        shown.push(entry.entity_id, member, size, show_value);
    }
    shown
}

/// The cursor that continues after `last` at the cut `at_seq` of `timeline`.
fn next_cursor(timeline: TimelineId, at_seq: Seq, last: EntityId) -> String {
    format!("{CURSOR_VERSION}.{timeline}.{}.{last}", at_seq.as_u64())
}

/// The `provenance.digest` of `view`, over only what its caller is shown.
fn provenance_digest(view: &ProjectionV1) -> Hash {
    if view.values_shown {
        projection_provenance_digest_v1(
            view.timeline_id,
            view.at_seq,
            PROJECTION_OWNER,
            &view.page.state_root,
        )
    } else {
        projection_withheld_provenance_digest_v1(
            view.timeline_id,
            view.at_seq,
            PROJECTION_OWNER,
            &view.page.entity_root,
        )
    }
}

/// The `ProjectionView` resource of `view` (budget: the entry bytes of one
/// page).
fn projection_json(view: &ProjectionV1, budget: usize) -> Value {
    let shown = shown_page(&view.page.entries, view.values_shown, budget);
    let more = view.page.more_remain || shown.stopped;
    json!({
        "schema_id": PROJECTION_SCHEMA_ID,
        "id": view.timeline_id.to_string(),
        "generation": view.generation,
        "provenance": {"digest": hash_hex(&provenance_digest(view)), "origin": "host-derived"},
        "mode_profile": view.mode.disclosure(),
        "execution_profile": {
            "profile_kind": "epf1",
            "state": "unavailable",
            "reason": "not-installed",
        },
        "availability": availability_json(&shown.withheld),
        "timeline_id": view.timeline_id.to_string(),
        "at_seq": view.at_seq.as_u64(),
        "fold_cursor": view.at_seq.as_u64(),
        "entries": shown.entries,
        "next_cursor": shown
            .last
            .filter(|_| more)
            .map(|last| next_cursor(view.timeline_id, view.at_seq, last)),
    })
}

/// `GET /v1/timelines/{timeline_id}/projection`.
pub(crate) async fn read_projection_route(
    gateway: &Gateway,
    authority: OperationAuthority<ReadProjectionOperation>,
    timeline_id: &str,
    raw_query: Option<&str>,
) -> Response {
    match parse_projection_request(timeline_id, raw_query) {
        Ok(request) => serve_projection(gateway, authority, request).await,
        Err(problem) => problem.into_response(),
    }
}

/// The answer to a well-formed request: the authority decision, then the
/// fold.
async fn serve_projection(
    gateway: &Gateway,
    authority: OperationAuthority<ReadProjectionOperation>,
    request: ProjectionRequestV1,
) -> Response {
    match authority
        .authorize(gateway, Some(request.timeline_id))
        .await
    {
        Ok(permit) => gateway.read_projection(permit, request).await.map_or_else(
            IntoResponse::into_response,
            |view| {
                (
                    StatusCode::OK,
                    Json(projection_json(&view, MAX_ENTRY_BYTES)),
                )
                    .into_response()
            },
        ),
        Err(error) => error.into_response(),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
