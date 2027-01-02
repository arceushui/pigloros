use super::*;
use crate::resident::channel::{
    ResidentChannelFilePlanV1, ResidentChannelRefusalV1, ResidentChannelRequestV1,
};

const HELLO: &str = "844452435131010080";
const START: &str = "844452435131010180";
const BEGIN: &str = "
    84445243513101028550444444444444444444444444444444440581841b00066517
    28988001025055555555555555555555555555555555825078787878787878787878
    78787878787850797979797979797979797979797979798250111111111111111111
    11111111111111507878787878787878787878787878787881501212121212121212
    1212121212121212";
const FINISH: &str = "844452435131010380";
const REFUSED: &str = "84445243513101048201f6";
const REFUSED_KEYS: &str = "8444524351310104820519012c";
const SYNC: &str = "84445243513101058105";
const SYNC_FIRST: &str = "844452435131010581f6";
const RESERVE: &str = "844452435131010681f4";
const RESERVE_KEPT_OUT: &str = "844452435131010681f5";
const HAND_OUT: &str = "8444524351310107815011111111111111111111111111111111";
const RELEASE: &str = "8444524351310108815011111111111111111111111111111111";
const DESTROY: &str = "
    844452435131010981841b0006651728988001025055555555555555555555555555
    55555582507878787878787878787878787878787850797979797979797979797979
    79797979";

fn plan() -> ResidentChannelFilePlanV1 {
    ResidentChannelFilePlanV1 {
        file_id: [0x44; 16],
        number: 5,
        log: vec![(retention(), at(1))],
        destroy: vec![[0x11; 16], [0x78; 16]],
        mark: vec![[0x12; 16]],
    }
}

fn requests() -> Vec<(&'static str, ResidentChannelRequestV1)> {
    let key_id = [0x11; 16];
    let lost = NonZeroU64::new(300).map_or(
        ResidentChannelRefusalV1::DatabaseTooOld,
        ResidentChannelRefusalV1::KeysLost,
    );
    let old = ResidentChannelRefusalV1::KeyFileLostOrOld;
    vec![
        (HELLO, ResidentChannelRequestV1::Hello),
        (START, ResidentChannelRequestV1::Start),
        (BEGIN, ResidentChannelRequestV1::Begin(plan())),
        (FINISH, ResidentChannelRequestV1::Finish),
        (REFUSED, ResidentChannelRequestV1::Refused(old)),
        (REFUSED_KEYS, ResidentChannelRequestV1::Refused(lost)),
        (
            SYNC,
            ResidentChannelRequestV1::Sync {
                noted: NonZeroU64::new(5),
            },
        ),
        (SYNC_FIRST, ResidentChannelRequestV1::Sync { noted: None }),
        (
            RESERVE,
            ResidentChannelRequestV1::Reserve {
                kept_out_of_copy: false,
            },
        ),
        (
            RESERVE_KEPT_OUT,
            ResidentChannelRequestV1::Reserve {
                kept_out_of_copy: true,
            },
        ),
        (HAND_OUT, ResidentChannelRequestV1::HandOut { key_id }),
        (RELEASE, ResidentChannelRequestV1::Release { key_id }),
        (
            DESTROY,
            ResidentChannelRequestV1::Destroy {
                deletion: retention(),
                time: at(1),
            },
        ),
    ]
}

#[test]
fn requests_match_their_vectors() -> TestResult {
    for (vector, request) in requests() {
        let bytes = hex(vector);
        assert_eq!(request.to_bytes()?, bytes, "{request:?}");
        assert_eq!(ResidentChannelRequestV1::from_bytes(&bytes)?, request);
    }
    Ok(())
}

#[test]
fn every_refusal_of_a_start_is_told() -> TestResult {
    let count = NonZeroU64::MIN;
    for refusal in [
        ResidentChannelRefusalV1::StoreDamaged,
        ResidentChannelRefusalV1::KeyFileLostOrOld,
        ResidentChannelRefusalV1::CopyNotOurs,
        ResidentChannelRefusalV1::DatabaseTooOld,
        ResidentChannelRefusalV1::UnknownHandedOutKeys(count),
        ResidentChannelRefusalV1::KeysLost(count),
    ] {
        let request = ResidentChannelRequestV1::Refused(refusal);
        let read = ResidentChannelRequestV1::from_bytes(&request.to_bytes()?)?;
        assert_eq!(read, request);
    }
    Ok(())
}

#[test]
fn the_keys_of_a_plan_may_be_in_any_order_and_its_log_keeps_its_own() -> TestResult {
    let mut given = plan();
    given.destroy.reverse();
    given.log.push((
        ResidentDeletionV1::RetentionEnded {
            room: room(0x54),
            key_ids: vec![[0x77; 16]],
        },
        at(0),
    ));
    let bytes = ResidentChannelRequestV1::Begin(given.clone()).to_bytes()?;
    given.destroy.reverse();
    assert_eq!(
        ResidentChannelRequestV1::from_bytes(&bytes)?,
        ResidentChannelRequestV1::Begin(given)
    );
    Ok(())
}

fn common_changes() -> Vec<Refusal> {
    let magic = || put(&[0], Value::Bytes(b"RCA1".to_vec()));
    vec![
        ("magic", HELLO, magic(), LAYOUT),
        ("version", HELLO, put(&[1], uint(2)), LAYOUT),
        ("members", HELLO, push(&[], uint(0)), LAYOUT),
        ("unknown kind", HELLO, put(&[2], uint(10)), LAYOUT),
        ("hello body", HELLO, push(&[3], uint(0)), LAYOUT),
        ("start body", START, push(&[3], uint(0)), LAYOUT),
        ("finish body", FINISH, push(&[3], uint(0)), LAYOUT),
        ("refusal members", REFUSED, push(&[3], uint(0)), LAYOUT),
        ("count not due", REFUSED, put(&[3, 1], uint(1)), FIELD),
        ("unknown refusal", REFUSED, put(&[3, 0], uint(6)), FIELD),
        ("no count", REFUSED_KEYS, put(&[3, 1], Value::Null), FIELD),
        ("count of zero", REFUSED_KEYS, put(&[3, 1], uint(0)), FIELD),
        ("noted zero", SYNC, put(&[3, 0], uint(0)), FIELD),
        ("sync members", SYNC, push(&[3], uint(0)), LAYOUT),
        ("reserve a number", RESERVE, put(&[3, 0], uint(0)), LAYOUT),
        (
            "hand out zeros",
            HAND_OUT,
            put(&[3, 0], bytes_of(0, 16)),
            FIELD,
        ),
        (
            "release zeros",
            RELEASE,
            put(&[3, 0], bytes_of(0, 16)),
            FIELD,
        ),
        (
            "short key id",
            RELEASE,
            put(&[3, 0], bytes_of(1, 15)),
            LAYOUT,
        ),
    ]
}

fn deletion_changes() -> Vec<Refusal> {
    let none = || Value::Array(Vec::new());
    vec![
        (
            "file id of zeros",
            BEGIN,
            put(&[3, 0], bytes_of(0, 16)),
            FIELD,
        ),
        ("plan members", BEGIN, push(&[3], uint(0)), LAYOUT),
        (
            "ended permission",
            BEGIN,
            put(&[3, 2, 0], permission(&[T])),
            FIELD,
        ),
        (
            "entry with a number",
            BEGIN,
            put(&[3, 2, 0], permission(&[1, T])),
            BOUND,
        ),
        ("entry members", BEGIN, push(&[3, 2, 0], uint(0)), LAYOUT),
        (
            "unknown deletion",
            BEGIN,
            put(&[3, 2, 0, 1], uint(4)),
            LAYOUT,
        ),
        (
            "room of zeros",
            BEGIN,
            put(&[3, 2, 0, 2], bytes_of(0, 16)),
            FIELD,
        ),
        (
            "entry without keys",
            BEGIN,
            put(&[3, 2, 0, 3], none()),
            FIELD,
        ),
        (
            "entry keys out of order",
            BEGIN,
            swap(&[3, 2, 0, 3], 0, 1),
            FIELD,
        ),
        ("destroyed out of order", BEGIN, swap(&[3, 3], 0, 1), FIELD),
        ("marked twice", BEGIN, repeat(&[3, 4], 0), FIELD),
        (
            "destroy a permission",
            DESTROY,
            put(&[3, 0], permission(&[T])),
            FIELD,
        ),
        ("destroy nothing", DESTROY, put(&[3, 0, 3], none()), FIELD),
        ("destroy a key twice", DESTROY, repeat(&[3, 0, 3], 0), FIELD),
        ("destroy members", DESTROY, push(&[3], uint(0)), LAYOUT),
    ]
}

#[test]
fn every_other_request_is_refused() -> TestResult {
    let documents: Vec<&str> = requests().into_iter().map(|(vector, _)| vector).collect();
    let mut changes = common_changes();
    changes.extend(deletion_changes());
    refuses(ResidentChannelRequestV1::from_bytes, &documents, changes)
}

#[test]
fn a_request_that_would_be_refused_isnt_written() {
    let nameless = ResidentChannelFilePlanV1 {
        file_id: [0; 16],
        ..plan()
    };
    let other_log = ResidentChannelFilePlanV1 {
        log: vec![(erasure(), at(1))],
        ..plan()
    };
    for request in [
        ResidentChannelRequestV1::Begin(nameless),
        ResidentChannelRequestV1::Begin(other_log),
        ResidentChannelRequestV1::HandOut { key_id: [0; 16] },
        ResidentChannelRequestV1::Destroy {
            deletion: erasure(),
            time: at(1),
        },
    ] {
        assert_eq!(request.to_bytes(), Err(FIELD), "{request:?}");
    }
    // 17 bytes for each key.
    let countless = ResidentChannelRequestV1::Destroy {
        deletion: ResidentDeletionV1::RetentionEnded {
            room: room(0x55),
            key_ids: vec![[1; 16]; MAX_RESIDENT_CHANNEL_BYTES / 17],
        },
        time: at(1),
    };
    assert_eq!(countless.to_bytes(), Err(BOUND));
}

#[test]
fn a_document_above_the_bound_isnt_read() {
    let mut long = vec![0; MAX_RESIDENT_CHANNEL_BYTES + 1];
    assert_eq!(ResidentChannelRequestV1::from_bytes(&long), Err(BOUND));
    long.pop();
    assert_eq!(ResidentChannelRequestV1::from_bytes(&long), Err(LAYOUT));
}

#[test]
fn the_debug_forms_of_requests_show_no_id() {
    assert_eq!(
        format!("{:?} {:?}", plan(), ResidentChannelRequestV1::Begin(plan())),
        "ResidentChannelFilePlanV1 { number: 5, log: 1, destroy: 2, mark: 1, .. } \
         ResidentChannelRequestV1 { kind: 2, .. }"
    );
}
