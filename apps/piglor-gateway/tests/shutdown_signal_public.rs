//! `serve` stops cleanly on the signals that end it, through the built binary.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::time::{Duration, Instant};

    use rustix::process::{kill_process, Pid, Signal};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const GATEWAY: &str = env!("CARGO_BIN_EXE_piglor-gateway");
    const DEADLINE: Duration = Duration::from_mins(1);

    /// Kills the Gateway when a failing test leaves it running.
    struct Serving(Child);

    impl Drop for Serving {
        fn drop(&mut self) {
            drop(self.0.kill());
            drop(self.0.wait());
        }
    }

    /// Whether the process has installed a handler for `signal`.
    fn catches(pid: u32, signal: Signal) -> TestResult<bool> {
        let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
        let mask = status
            .lines()
            .find_map(|line| line.strip_prefix("SigCgt:"))
            .ok_or("no caught-signal mask")?;
        Ok(u64::from_str_radix(mask.trim(), 16)? & (1 << (signal.as_raw() - 1)) != 0)
    }

    /// Serve a store, deliver `signal` once the Gateway catches it, and require
    /// a successful exit, which only the clean store close reports.
    fn stops_cleanly_on(signal: Signal) -> TestResult {
        let directory = tempfile::tempdir()?;
        let mut serving = Serving(
            Command::new(GATEWAY)
                .args(["serve", "--profile", "gateway-mode-local-v1", "127.0.0.1:0"])
                .arg(directory.path().join("gateway.db"))
                .stderr(Stdio::piped())
                .spawn()?,
        );
        let stderr = serving.0.stderr.take().ok_or("no standard error")?;
        let listening = BufReader::new(stderr)
            .lines()
            .any(|line| line.is_ok_and(|line| line.contains("listening on")));
        assert!(listening, "the Gateway never listened");
        let started = Instant::now();
        while !(catches(serving.0.id(), Signal::INT)? && catches(serving.0.id(), Signal::TERM)?) {
            assert!(
                serving.0.try_wait()?.is_none(),
                "the Gateway stopped unasked"
            );
            assert!(
                started.elapsed() < DEADLINE,
                "the signals were never caught"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            serving.0.try_wait()?.is_none(),
            "the Gateway stopped unasked"
        );
        kill_process(Pid::from_child(&serving.0), signal)?;
        while serving.0.try_wait()?.is_none() {
            assert!(started.elapsed() < DEADLINE, "the Gateway did not stop");
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = serving.0.wait()?;
        assert!(status.success(), "{status}");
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
