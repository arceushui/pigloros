//! `serve` stops cleanly on the signals that end it, through the built binary.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
#[path = "support/served.rs"]
pub mod served;

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::process::Command;

    use rustix::process::{kill_process, Pid, Signal};

    use super::served::Served;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const GATEWAY: &str = env!("CARGO_BIN_EXE_piglor-gateway");

    /// Whether the process has installed a handler for `signal`.
    fn catches(pid: u32, signal: Signal) -> TestResult<bool> {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("SigCgt:"))
            .ok_or("no caught-signal mask")?;
        Ok(u64::from_str_radix(mask.trim(), 16)? & (1 << (signal.as_raw() - 1)) != 0)
    }

    /// Serve a store, require both signals caught once the Gateway listens,
    /// deliver `signal` and require a successful exit, which only the clean
    /// store close reports.
    fn stops_cleanly_on(signal: Signal) -> TestResult {
        let directory = tempfile::tempdir()?;
        let mut serving = Served::spawn(
            Command::new(GATEWAY)
                .args(["serve", "--profile", "gateway-mode-local-v1", "127.0.0.1:0"])
                .arg(directory.path().join("gateway.db")),
        )?;
        let listening = serving.listening()?;
        let printed = String::from_utf8_lossy(&serving.printed);
        assert!(listening.is_some(), "the Gateway never listened: {printed}");
        for caught in [Signal::INT, Signal::TERM] {
            assert!(
                catches(serving.child.id(), caught)?,
                "{caught:?} is not caught once listening: {printed}"
            );
        }
        kill_process(Pid::from_child(&serving.child), signal)?;
        let status = serving.exit()?;
        let printed = String::from_utf8_lossy(&serving.printed);
        assert!(status.success(), "{status}: {printed}");
        Ok(())
    }

    #[test]
    fn serve_stops_cleanly_on_sigterm() -> TestResult {
        stops_cleanly_on(Signal::TERM)
    }

    #[test]
    fn serve_stops_cleanly_on_sigint() -> TestResult {
        stops_cleanly_on(Signal::INT)
    }
}
