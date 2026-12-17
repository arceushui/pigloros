use std::io::Write;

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
