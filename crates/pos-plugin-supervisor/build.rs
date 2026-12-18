use std::io::Write;

// `AddressSanitizer` shadow memory is charged against `RLIMIT_DATA`, so
// `src/launch.rs` lifts only that ceiling when `asan_build` is set. Match exact
// single-sanitizer spellings so unrelated or combined flags (such as
// `-Zsanitizer=address,leak`) fail closed. Supervisor and worker binaries must
// be built with the same flags so both agree on `asan_build`.
fn sanitizes_address(flags: &str) -> bool {
    let flags: Vec<&str> = flags.split('\x1f').collect();
    flags.contains(&"-Zsanitizer=address")
        || flags
            .windows(2)
            .any(|pair| pair == ["-Z", "sanitizer=address"])
}

fn main() {
    let mut out = std::io::stdout();
    drop(writeln!(out, "cargo::rustc-check-cfg=cfg(asan_build)"));
    drop(writeln!(out, "cargo::rerun-if-changed=build.rs"));
    let flags = std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    if sanitizes_address(&flags) {
        drop(writeln!(out, "cargo::rustc-cfg=asan_build"));
    }
}
