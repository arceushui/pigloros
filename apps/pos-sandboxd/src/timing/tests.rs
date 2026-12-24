use std::io;
use std::time::Duration;

use super::{report, timed, timed_async, with_causes};

#[derive(Debug, thiserror::Error)]
#[error("probe refused")]
struct Refused(#[source] io::Error);

fn refused() -> Refused {
    Refused(io::Error::other("timed out"))
}

fn line(outcome: &Result<(), Refused>) -> String {
    let mut sink = Vec::new();
    report(&mut sink, "step", Duration::from_millis(5001), outcome);
    String::from_utf8_lossy(&sink).into_owned()
}

#[test]
fn an_error_is_told_with_its_causes() {
    assert_eq!(with_causes(&refused()), "probe refused: timed out");
}

#[test]
fn a_timing_line_names_the_step_its_duration_and_how_it_ended() {
    assert_eq!(
        line(&Ok(())),
        "pos-sandboxd: timing: step took 5001 ms: ok\n"
    );
    assert_eq!(
        line(&Err(refused())),
        "pos-sandboxd: timing: step took 5001 ms: probe refused: timed out\n"
    );
}

#[test]
fn an_error_of_several_lines_is_told_on_one() {
    let outcome = Err(Refused(io::Error::other("timed\r\nout")));
    assert_eq!(
        line(&outcome),
        "pos-sandboxd: timing: step took 5001 ms: probe refused: timed  out\n"
    );
}

#[test]
fn a_timed_step_keeps_its_outcome() {
    assert!(matches!(timed("step", || Ok::<_, Refused>(1)), Ok(1)));
    assert!(timed("step", || Err::<(), _>(refused())).is_err());
}

#[tokio::test]
async fn a_timed_future_keeps_its_outcome() {
    let passed = timed_async("step", async { Ok::<_, Refused>(1) }).await;
    assert!(matches!(passed, Ok(1)));
    let failed = timed_async("step", async { Err::<(), _>(refused()) }).await;
    assert!(failed.is_err());
}
