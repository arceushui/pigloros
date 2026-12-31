//! The disclosed forms of the stored records, which are what is served or
//! exported in their place.
//!
//! A stored record binds Events the subject may not see, through plan,
//! Timeline and result digests. Its disclosed form keeps only the other items,
//! each encoded as the stored record encodes it, so two stored records that
//! differ in a withheld item alone have the same disclosed bytes.

use pos_runtime::community_plugin_host::cbor;

use super::{
    put_digest, put_header, put_header_version, put_member_labels, put_opt, put_uint, put_ulid,
    EnsembleContentV1, ForkContentV1, ForkProvenanceV1, MemberResultV1, Named, RequestedClaimV1,
    Wire,
};

/// The items both disclosed request content records keep, after the request.
fn put_content_tail(
    out: &mut Vec<u8>,
    request_digest: &[u8; 32],
    consent_epoch: u64,
    replay_claim: RequestedClaimV1,
) {
    put_digest(out, request_digest);
    put_uint(out, consent_epoch);
    cbor::text(out, replay_claim.name());
}

impl ForkContentV1 {
    /// The `FRD1` bytes of the record.
    #[must_use]
    pub fn disclosed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_header(&mut out, "FRD1", 6);
        self.request.write(&mut out);
        put_content_tail(
            &mut out,
            &self.request_digest,
            self.consent_epoch,
            self.replay_claim,
        );
        out
    }
}

impl EnsembleContentV1 {
    /// The `ERD1` bytes of the record.
    #[must_use]
    pub fn disclosed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_header_version(&mut out, "ERD1", 2, 6);
        self.request.write(&mut out);
        put_content_tail(
            &mut out,
            &self.request_digest,
            self.consent_epoch,
            self.replay_claim,
        );
        out
    }
}

/// The provenance of a committed generation without the parent's digest.
fn put_disclosed_provenance(out: &mut Vec<u8>, provenance: &ForkProvenanceV1) {
    cbor::array(out, 5);
    put_digest(out, &provenance.descriptor_hash);
    put_uint(out, provenance.parent_logical_head_seq);
    put_uint(out, provenance.tick_boundary_seq);
    put_digest(out, &provenance.scheduler_seed);
    put_digest(out, &provenance.plugin_composition_hash);
}

impl MemberResultV1 {
    /// The `CMD1` bytes of the record.
    #[must_use]
    pub fn disclosed_bytes(&self) -> Vec<u8> {
        let mut out = Vec::new();
        put_header_version(&mut out, "CMD1", 2, 15);
        put_ulid(&mut out, &self.claim_event_id);
        put_uint(&mut out, u64::from(self.member));
        cbor::text(&mut out, self.state.name());
        put_opt(&mut out, self.timeline_id.as_ref(), put_ulid);
        put_opt(&mut out, self.fork_generation.as_ref(), |out, value| {
            put_uint(out, *value);
        });
        put_opt(
            &mut out,
            self.committed_through_tick.as_ref(),
            |out, value| {
                put_uint(out, *value);
            },
        );
        put_opt(&mut out, self.failure.as_ref(), |out, failure| {
            failure.write(out);
        });
        put_opt(
            &mut out,
            self.fork_provenance.as_ref(),
            put_disclosed_provenance,
        );
        put_member_labels(&mut out, &self.labels);
        put_opt(&mut out, self.ensemble.as_ref(), |out, ensemble| {
            ensemble.write(out);
        });
        out
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests;
