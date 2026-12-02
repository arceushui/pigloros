//! The Projection head classification: a root answers its head, a Fork none.

use pos_core::{Seq, Timeline, TimelineMeta};

use super::segment_head;

#[test]
fn a_root_answers_its_head() {
    let mut root = Timeline::new(TimelineMeta::root("root"));
    root.head = Seq::from_u64(7);
    assert_eq!(segment_head(&root), Some(Seq::from_u64(7)));
}

#[test]
fn a_fork_answers_no_head() {
    let parent = Timeline::new(TimelineMeta::root("parent"));
    let meta = TimelineMeta::forked_from(parent.id(), Seq::from_u64(1), "fork");
    assert_eq!(segment_head(&Timeline::new(meta)), None);
}
