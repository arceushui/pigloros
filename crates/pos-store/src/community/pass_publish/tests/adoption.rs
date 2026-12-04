//! The adoption token minted from a committed pass, and the `Disposed` CCI1s
//! the disposal-only pass metadata key still seals after the Commit.

use pos_core::community_lifecycle::{
    CommunityArtifactHeaderInputV1, CommunityArtifactHeaderV1, CommunityArtifactKindV1,
    CommunityArtifactOperationV1, CommunityArtifactPurposeV1, CommunityCopyHolderV1,
    CommunityCopyInventoryInputV1, CommunityCopyInventoryV1, CommunityCopyStateV1,
    CommunityLifecycleErrorV1 as Error, CommunityMetadataSchemaV1, CommunityMetadataScopeV1,
    CommunityPassFrontierV1,
};
use pos_core::community_lifecycle::{
    CommunityMetadataScopeInputV1, CommunityScopeMemberV1, CommunityScopeMembersV1,
    MAX_COMMUNITY_KEY_ENCRYPTION_ORDINAL_V1,
};
use pos_core::TimelineId;
use zeroize::Zeroizing;

use super::commit::commit;
use super::{publication, target, Case, Roster, TestResult, HORIZON, METADATA, OPERATION, SEAL};
use crate::community::{CommunityAdoptedMemberV1, MemoryCommunityDomainV1};
use crate::community_initialization_fixture::hash;

fn member(roster_index: usize, byte: u8) -> CommunityAdoptedMemberV1 {
    CommunityAdoptedMemberV1 {
        roster_index,
        state: Zeroizing::new(vec![byte; 3]),
        progress_digest: hash(byte),
    }
}

/// A committed pass: Reserve published, then Commit applied.
fn committed(case: &mut Case<'_>) -> TestResult {
    let staged = case.stage(OPERATION)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    let input = commit(case, 0x77)?;
    let domain = &mut case.domain.world.domain;
    let staged = domain.stage_commit(input)?;
    domain.apply_commit(&SEAL, staged)?;
    Ok(())
}

fn scope(
    domain: &MemoryCommunityDomainV1,
    anchor: TimelineId,
    key: [u8; 16],
) -> Result<CommunityMetadataScopeV1<'static>, Box<dyn std::error::Error>> {
    let generation = domain.pass_states.get(&target()).ok_or("state")?.generation;
    Ok(super::super::reserve_scope(
        domain.store_incarnation,
        (anchor, generation),
        domain.keys.get(&key).ok_or("key")?,
        HORIZON,
    )?)
}

fn pass_operation(
    domain: &MemoryCommunityDomainV1,
) -> Result<CommunityArtifactOperationV1, Box<dyn std::error::Error>> {
    let record = domain.pass_record(target(), OPERATION).ok_or("record")?;
    Ok(CommunityArtifactOperationV1::Pass(
        record.reserved.reservation.pass_key,
    ))
}

struct Retired {
    id: u8,
    state: CommunityCopyStateV1,
    holder: CommunityCopyHolderV1,
    foreign_parent: bool,
}

impl Retired {
    fn disposed(id: u8) -> Self {
        Self {
            id,
            state: CommunityCopyStateV1::Disposed,
            holder: CommunityCopyHolderV1::RetiredCell,
            foreign_parent: false,
        }
    }

    fn build(
        &self,
        domain: &MemoryCommunityDomainV1,
    ) -> Result<CommunityCopyInventoryV1, Box<dyn std::error::Error>> {
        let generation = domain.pass_states.get(&target()).ok_or("state")?.generation;
        let parent = if self.foreign_parent {
            CommunityArtifactOperationV1::Control([9; 16])
        } else {
            pass_operation(domain)?
        };
        Ok(CommunityCopyInventoryV1::new(
            CommunityCopyInventoryInputV1 {
                copy_id: [self.id; 16],
                revision: 2,
                predecessor: Some(hash(self.id)),
                parent_operation: parent,
                timeline: target(),
                generation,
                holder: self.holder,
                holder_digest: hash(0x40),
                purpose: CommunityArtifactPurposeV1::ExecutionState,
                scope_set_digest: hash(0x41),
                object_commitment: None,
                state: self.state,
                deadline_micros: HORIZON,
            },
        )?)
    }
}

fn adopt(
    domain: &MemoryCommunityDomainV1,
    members: Vec<CommunityAdoptedMemberV1>,
) -> Result<crate::community::CommunityAdoptionV1, Error> {
    domain.adopt_committed_pass(target(), OPERATION, members)
}

#[test]
fn the_adoption_carries_the_stores_committed_values_and_the_members() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &case.domain.world.domain;
    let pass_key = domain
        .pass_record(target(), OPERATION)
        .ok_or("record")?
        .reserved
        .reservation
        .pass_key;
    let token = adopt(domain, vec![member(0, 1), member(2, 2)])?;
    assert_eq!(token.timeline(), target());
    assert_eq!(token.generation(), pass_key.generation());
    assert_eq!(token.head_digest(), hash(0x77));
    assert_eq!(token.host_tick(), 4);
    let members = token.into_members();
    assert_eq!(members.len(), 2);
    assert_eq!(members[1].roster_index, 2);
    assert_eq!(members[1].state.as_slice(), &[2, 2, 2]);
    assert_eq!(members[1].progress_digest, hash(2));
    let empty = adopt(domain, Vec::new())?;
    assert!(empty.into_members().is_empty());
    Ok(())
}

#[test]
fn an_adoption_needs_a_committed_pass() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    let staged = case.stage(OPERATION)?;
    let publication = publication(&case.profile, &case.policy);
    case.domain
        .world
        .domain
        .publish_reserved_pass(&SEAL, staged, publication, None)?;
    let domain = &case.domain.world.domain;
    assert_eq!(adopt(domain, Vec::new()).err(), Some(Error::InvalidBinding));
    assert_eq!(
        domain
            .adopt_committed_pass(target(), [0xEE; 16], Vec::new())
            .err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn an_adoption_refuses_members_out_of_order_or_beyond_the_roster() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &case.domain.world.domain;
    for members in [
        vec![member(1, 1), member(1, 2)],
        vec![member(2, 1), member(1, 2)],
        vec![member(0, 1), member(1, 2), member(2, 3), member(3, 4)],
        vec![member(9, 1)],
    ] {
        assert_eq!(adopt(domain, members).err(), Some(Error::InvalidBinding));
    }
    Ok(())
}

#[test]
fn an_adoption_takes_a_whole_roster() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &case.domain.world.domain;
    let token = adopt(domain, vec![member(0, 1), member(1, 2), member(2, 3)])?;
    assert_eq!(token.into_members().len(), 3);
    Ok(())
}

#[test]
fn an_adoption_refuses_a_view_that_moved_or_disagrees() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    domain
        .selected_views
        .get_mut(&target())
        .ok_or("view")?
        .frontier = CommunityPassFrontierV1::Initial;
    assert_eq!(adopt(domain, Vec::new()).err(), Some(Error::Conflict));
    domain.pass_states.get_mut(&target()).ok_or("state")?.head = hash(0x01);
    assert_eq!(
        adopt(domain, Vec::new()).err(),
        Some(Error::EvidenceUnavailable)
    );
    Ok(())
}

#[test]
fn a_commit_leaves_the_metadata_key_disposal_only() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &case.domain.world.domain;
    assert!(domain.keys.get(&METADATA).ok_or("key")?.is_disposal_only());
    assert!(!domain
        .keys
        .get(&super::FAILURE)
        .ok_or("key")?
        .is_disposal_only());
    Ok(())
}

#[test]
fn the_disposal_only_key_seals_disposed_cells_and_nothing_else() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let scope = scope(domain, target(), METADATA)?;
    let copies = [
        Retired::disposed(1).build(domain)?,
        Retired::disposed(2).build(domain)?,
    ];
    assert!(domain.disposed_cell_records(target(), OPERATION).is_empty());
    let addresses = domain.seal_disposed_cells(target(), OPERATION, &scope, &copies)?;
    assert_eq!(addresses.len(), 2);
    assert_ne!(addresses[0], addresses[1]);
    assert_eq!(domain.disposed_cell_records(target(), OPERATION), addresses);

    let more = [Retired::disposed(3).build(domain)?];
    let third = domain.seal_disposed_cells(target(), OPERATION, &scope, &more)?;
    assert_eq!(domain.disposed_cell_records(target(), OPERATION).len(), 3);
    assert_eq!(
        domain.disposed_cell_records(target(), OPERATION)[2],
        third[0]
    );

    let vault = domain.keys.get_mut(&METADATA).ok_or("key")?;
    let header = CommunityArtifactHeaderV1::new(CommunityArtifactHeaderInputV1 {
        timeline: target(),
        generation: [0x20; 16],
        purpose: CommunityArtifactPurposeV1::LifecycleControl,
        operation: CommunityArtifactOperationV1::Control([1; 16]),
        record_kind: CommunityArtifactKindV1::LifecycleControl,
        scope_cover_digest: hash(1),
        evidence_not_after_micros: HORIZON,
    })?;
    let burned = vault.burned_credits();
    assert_eq!(
        vault
            .seal(&scope, CommunityMetadataSchemaV1::Csi1, b"x")
            .err(),
        Some(Error::CapacityExhausted)
    );
    assert_eq!(
        vault.seal_envelope(header, b"x").err(),
        Some(Error::CapacityExhausted)
    );
    assert_eq!(vault.burned_credits(), burned);
    Ok(())
}

fn cover<'a>(
    domain: &MemoryCommunityDomainV1,
    members: &'a [CommunityScopeMemberV1],
    edit: impl FnOnce(&mut CommunityMetadataScopeInputV1<'a>),
) -> Result<CommunityMetadataScopeV1<'a>, Box<dyn std::error::Error>> {
    let generation = domain.pass_states.get(&target()).ok_or("state")?.generation;
    let mut input = CommunityMetadataScopeInputV1 {
        store_incarnation: domain.store_incarnation,
        metadata_anchor_timeline: target(),
        metadata_anchor_generation: generation,
        protection_operation_id: METADATA,
        scope_members: CommunityScopeMembersV1::from_members(members),
        metadata_not_after_micros: HORIZON,
    };
    edit(&mut input);
    Ok(CommunityMetadataScopeV1::new(input)?)
}

#[test]
fn a_refused_disposal_seals_nothing() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let good_scope = scope(domain, target(), METADATA)?;
    let ok = Retired::disposed(1);
    let ok_copy = ok.build(domain)?;
    let pending = Retired {
        state: CommunityCopyStateV1::DisposalPending,
        ..Retired::disposed(2)
    }
    .build(domain)?;
    let holder = Retired {
        holder: CommunityCopyHolderV1::SelectedCell,
        ..Retired::disposed(3)
    }
    .build(domain)?;
    let foreign = Retired {
        foreign_parent: true,
        ..Retired::disposed(4)
    }
    .build(domain)?;
    for bad in [pending, holder, foreign] {
        let copies = [Retired::disposed(6).build(domain)?, bad];
        assert_eq!(
            domain
                .seal_disposed_cells(target(), OPERATION, &good_scope, &copies)
                .err(),
            Some(Error::InvalidBinding)
        );
    }
    let twice = [ok.build(domain)?, ok.build(domain)?];
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &good_scope, &twice)
            .err(),
        Some(Error::InvalidBinding)
    );
    let too_many = [1, 2, 3, 4].map(|id| Retired::disposed(id).build(domain));
    let too_many = too_many.into_iter().collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &good_scope, &too_many)
            .err(),
        Some(Error::InvalidBinding)
    );
    assert!(domain.disposed_cell_records(target(), OPERATION).is_empty());

    domain.seal_disposed_cells(target(), OPERATION, &good_scope, &[ok_copy])?;
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &good_scope, &[ok.build(domain)?])
            .err(),
        Some(Error::InvalidBinding)
    );
    let rest = [2, 3].map(|id| Retired::disposed(id).build(domain));
    let rest = rest.into_iter().collect::<Result<Vec<_>, _>>()?;
    domain.seal_disposed_cells(target(), OPERATION, &good_scope, &rest)?;
    assert_eq!(
        domain
            .seal_disposed_cells(
                target(),
                OPERATION,
                &good_scope,
                &[Retired::disposed(5).build(domain)?]
            )
            .err(),
        Some(Error::InvalidBinding)
    );
    assert_eq!(domain.disposed_cell_records(target(), OPERATION).len(), 3);
    Ok(())
}

#[test]
fn disposal_needs_the_exact_metadata_cover() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let copy = Retired::disposed(1).build(domain)?;
    let row = [CommunityScopeMemberV1 {
        scope_reference: hash(1),
        source_timeline: target(),
        owner_reference: hash(2),
        retention_lease_reference: hash(3),
        not_after_micros: 4,
    }];
    let other_timeline = TimelineId::from_ulid(ulid::Ulid::from_bytes([0x78; 16]));
    let covers = [
        cover(domain, &[], |input| {
            input.protection_operation_id = [0x62; 16];
        })?,
        cover(domain, &[], |input| {
            input.metadata_anchor_timeline = other_timeline;
        })?,
        cover(domain, &[], |input| {
            input.metadata_anchor_generation = [0x99; 16];
        })?,
        cover(domain, &[], |input| {
            input.store_incarnation = [0x98; 16];
        })?,
        cover(domain, &row, |_| {})?,
        cover(domain, &[], |input| {
            input.metadata_not_after_micros = HORIZON + 1;
        })?,
    ];
    for bad in &covers {
        assert_eq!(
            domain
                .seal_disposed_cells(target(), OPERATION, bad, std::slice::from_ref(&copy))
                .err(),
            Some(Error::InvalidBinding)
        );
    }
    let exact = cover(domain, &[], |_| {})?;
    domain.seal_disposed_cells(target(), OPERATION, &exact, &[copy])?;
    Ok(())
}

#[test]
fn disposal_needs_a_committed_pass_and_a_disposal_only_key() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let scope = scope(domain, target(), METADATA)?;
    let copy = Retired::disposed(1).build(domain)?;
    assert_eq!(
        domain
            .seal_disposed_cells(target(), [0xEE; 16], &scope, std::slice::from_ref(&copy))
            .err(),
        Some(Error::InvalidBinding)
    );
    let vault = domain.keys.get_mut(&METADATA).ok_or("key")?;
    vault.close();
    vault.close_for_disposal();
    assert!(!vault.is_disposal_only());
    let burned = vault.burned_credits();
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &scope, std::slice::from_ref(&copy))
            .err(),
        Some(Error::InvalidBinding)
    );
    let vault = domain.keys.get_mut(&METADATA).ok_or("key")?;
    assert_eq!(
        vault.seal_disposal(&scope, &copy).err(),
        Some(Error::CapacityExhausted)
    );
    assert_eq!(vault.burned_credits(), burned);
    domain.keys.remove(&METADATA);
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &scope, &[copy])
            .err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn disposal_refuses_a_copy_that_is_not_disposed_at_the_vault() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let scope = scope(domain, target(), METADATA)?;
    let pending = Retired {
        state: CommunityCopyStateV1::DisposalPending,
        ..Retired::disposed(1)
    }
    .build(domain)?;
    let vault = domain.keys.get_mut(&METADATA).ok_or("key")?;
    assert_eq!(
        vault.seal_disposal(&scope, &pending).err(),
        Some(Error::InvalidBinding)
    );
    Ok(())
}

#[test]
fn disposal_out_of_credits_is_capacity_exhausted_and_retains_nothing() -> TestResult {
    let roster = Roster::release_one()?;
    let rows = roster.rows()?;
    let mut case = Case::new(&roster, &rows)?;
    committed(&mut case)?;
    let domain = &mut case.domain.world.domain;
    let scope = scope(domain, target(), METADATA)?;
    let copies = [
        Retired::disposed(1).build(domain)?,
        Retired::disposed(2).build(domain)?,
    ];
    let vault = domain.keys.remove(&METADATA).ok_or("key")?;
    let vault = vault.with_burned_credits(MAX_COMMUNITY_KEY_ENCRYPTION_ORDINAL_V1 - 1)?;
    domain.keys.insert(METADATA, vault);
    assert_eq!(
        domain
            .seal_disposed_cells(target(), OPERATION, &scope, &copies)
            .err(),
        Some(Error::CapacityExhausted)
    );
    assert!(domain.disposed_cell_records(target(), OPERATION).is_empty());
    let vault = domain.keys.get(&METADATA).ok_or("key")?;
    assert_eq!(
        vault.burned_credits(),
        MAX_COMMUNITY_KEY_ENCRYPTION_ORDINAL_V1
    );
    Ok(())
}
