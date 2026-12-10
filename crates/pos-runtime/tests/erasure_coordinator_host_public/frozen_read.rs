//! The host reads the B6 fence rows to tell a frozen Timeline from a failed read.

use super::{
    create_persisted_frozen_fork, open_with_authority, reference, remove_sqlite_store_files,
    test_stage, TestAuthority,
};
use pos_core::{TimelineId, ERASURE_MAX_INVENTORY_REQUESTS};
use pos_store::StoreConfig;
use std::sync::Arc;

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn a_frozen_timeline_and_its_fork_have_fence_rows_and_others_do_not() -> TestResult {
    let path =
        std::env::temp_dir().join(format!("pigloros-frozen-read-{}.sqlite", TimelineId::new()));
    let path_text = path.to_string_lossy().into_owned();
    let authority = Arc::new(TestAuthority::default());
    let (parent, child) = create_persisted_frozen_fork(&path_text, &authority)?;
    let mut host = test_stage(
        "reopen the frozen store",
        open_with_authority(
            StoreConfig::Sqlite {
                path: path_text.clone(),
            },
            authority,
            reference(30),
            ERASURE_MAX_INVENTORY_REQUESTS,
        ),
    )?;
    let mut sender = test_stage("open the read sender", host.read_sender())?;
    assert_eq!(sender.timeline_has_fence_rows(parent), Ok(true));
    assert_eq!(sender.timeline_has_fence_rows(child), Ok(true));
    assert_eq!(sender.timeline_has_fence_rows(TimelineId::new()), Ok(false));
    drop(host);
    remove_sqlite_store_files(path, &path_text)?;
    Ok(())
}
