//! `serve` stops cleanly on the signals that end it, through the built binary.
#![cfg(target_os = "linux")]
#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use std::fs;
    use std::io::{BufRead, BufReader};
    use std::process::{Child, Command, Stdio};
    use std::sync::mpsc;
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

    /// Serve a store, require both signals caught once the Gateway listens,
    /// deliver `signal` and require a successful exit, which only the clean
    /// store close reports.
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
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if sender.send(line).is_err() {
                    break;
                }
            }
        });
        let started = Instant::now();
        let mut printed = Vec::new();
        while !printed
            .last()
            .is_some_and(|line: &String| line.contains("listening on"))
        {
            let line = receiver
                .recv_timeout(DEADLINE.saturating_sub(started.elapsed()))
                .map_err(|error| format!("the Gateway never listened ({error}): {printed:?}"))?;
            printed.push(line);
        }
        for caught in [Signal::INT, Signal::TERM] {
            assert!(
                catches(serving.0.id(), caught)?,
                "{caught:?} is not caught once listening: {printed:?}"
            );
        }
        kill_process(Pid::from_child(&serving.0), signal)?;
        while serving.0.try_wait()?.is_none() {
            assert!(
                started.elapsed() < DEADLINE,
                "the Gateway did not stop: {printed:?}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let status = serving.0.wait()?;
        printed.extend(receiver.iter());
        assert!(status.success(), "{status}: {printed:?}");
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
