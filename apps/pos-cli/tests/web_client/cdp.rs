//! One headless Chrome driven through the `DevTools` protocol on two inherited pipes, so that a
//! test can click, type and read the page as a person does.

use std::{
    fs,
    io::{BufRead as _, BufReader, Write as _},
    path::Path,
    process::{Child, ChildStdin, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::Duration,
};

use serde_json::{json, Value};

use super::{chrome, TestResult};

/// What a test does in the page, installed in every document as `window.t`.
const HELPERS: &str = include_str!("helpers.js");
const ANSWER_LIMIT: Duration = Duration::from_mins(2);
const PAUSE: Duration = Duration::from_millis(50);
const TURNS: u32 = 1200;

/// A running browser with one page, killed when dropped.
pub(super) struct Browser {
    child: Child,
    input: ChildStdin,
    messages: Receiver<Value>,
    next: u64,
    session: Option<String>,
    /// Every address the page asked for.
    requests: Vec<String>,
    /// Every error the page or the browser reported for it.
    problems: Vec<String>,
}

impl Browser {
    /// Start Chrome with the profile in `directory`, saving downloads into `directory`.
    pub(super) fn start(directory: &Path) -> TestResult<Self> {
        let log = fs::File::create(directory.join("chrome.log"))?;
        // Chrome reads commands from descriptor 3 and writes answers to descriptor 4.
        let mut child = Command::new("sh")
            .args(["-c", r#"exec "$0" "$@" 3<&0 4>&1 1>&2"#])
            .arg(chrome()?)
            .args([
                "--headless=new",
                "--no-sandbox",
                "--disable-gpu",
                "--disable-dev-shm-usage",
                "--no-first-run",
                "--disable-field-trial-config",
                "--disable-background-networking",
                "--disable-component-update",
                "--remote-debugging-pipe",
            ])
            .arg(format!(
                "--user-data-dir={}",
                directory.join("profile").display()
            ))
            .env("HOME", directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(log)
            .spawn()?;
        let input = child.stdin.take().ok_or("piped stdin")?;
        let output = child.stdout.take().ok_or("piped stdout")?;
        let (send, messages) = mpsc::channel::<Value>();
        thread::spawn(move || {
            let answers = BufReader::new(output).split(0).map_while(Result::ok);
            for message in answers.map_while(|bytes| serde_json::from_slice(&bytes).ok()) {
                if send.send(message).is_err() {
                    break;
                }
            }
        });
        let mut browser = Self {
            child,
            input,
            messages,
            next: 0,
            session: None,
            requests: Vec::new(),
            problems: Vec::new(),
        };
        browser.call(
            "Browser.setDownloadBehavior",
            &json!({ "behavior": "allow", "downloadPath": directory }),
        )?;
        let target = browser.call("Target.createTarget", &json!({ "url": "about:blank" }))?;
        let attached = browser.call(
            "Target.attachToTarget",
            &json!({ "targetId": target["targetId"], "flatten": true }),
        )?;
        browser.session = attached["sessionId"].as_str().map(str::to_owned);
        for method in [
            "Network.enable",
            "Runtime.enable",
            "Page.enable",
            "Log.enable",
        ] {
            browser.call(method, &json!({}))?;
        }
        browser.call(
            "Page.addScriptToEvaluateOnNewDocument",
            &json!({ "source": HELPERS }),
        )?;
        Ok(browser)
    }

    fn call(&mut self, method: &str, params: &Value) -> TestResult<Value> {
        self.next += 1;
        let id = self.next;
        let mut message = json!({ "id": id, "method": method, "params": params });
        if let Some(session) = &self.session {
            message["sessionId"] = json!(session);
        }
        let mut bytes = serde_json::to_vec(&message)?;
        bytes.push(0);
        self.input.write_all(&bytes)?;
        loop {
            let received = self
                .messages
                .recv_timeout(ANSWER_LIMIT)
                .map_err(|error| format!("{method}: no answer from the browser: {error}"))?;
            if received["id"] == json!(id) {
                if let Some(error) = received.get("error") {
                    return Err(format!("{method}: {error}").into());
                }
                return Ok(received["result"].clone());
            }
            self.note(&received);
        }
    }

    fn note(&mut self, event: &Value) {
        let params = &event["params"];
        match event["method"].as_str() {
            Some("Network.requestWillBeSent") => {
                let url = params["request"]["url"].as_str().unwrap_or_default();
                self.requests.push(url.to_owned());
            }
            Some("Runtime.exceptionThrown") => {
                self.problems.push(params["exceptionDetails"].to_string());
            }
            // An answer with a problem status is logged as an error too, and is expected.
            Some("Log.entryAdded") if params["entry"]["level"] == "error" => {
                let text = params["entry"]["text"].as_str().unwrap_or_default();
                if !text.starts_with("Failed to load resource") {
                    self.problems.push(text.to_owned());
                }
            }
            _ => {}
        }
    }

    /// The value of the JavaScript `expression`, once any promise it gives has settled.
    pub(super) fn eval(&mut self, expression: &str) -> TestResult<Value> {
        let answer = self.call(
            "Runtime.evaluate",
            &json!({ "expression": expression, "awaitPromise": true, "returnByValue": true }),
        )?;
        if let Some(details) = answer.get("exceptionDetails") {
            let description = details["exception"]["description"].as_str();
            return Err(format!("{expression}: {}", description.unwrap_or_default()).into());
        }
        Ok(answer["result"]["value"].clone())
    }

    /// Run each JavaScript step in turn.
    pub(super) fn run(&mut self, steps: &[&str]) -> TestResult {
        for step in steps {
            self.eval(step)?;
        }
        Ok(())
    }

    /// Require the JavaScript `condition` to hold now.
    pub(super) fn holds(&mut self, condition: &str) -> TestResult {
        let value = self.eval(condition)?;
        if value == Value::Bool(true) {
            Ok(())
        } else {
            let page = self.eval("document.body.innerText")?;
            Err(format!("{condition} gave {value} on:\n{page}").into())
        }
    }

    /// Open `url` in a new document.
    pub(super) fn open(&mut self, url: &str) -> TestResult {
        self.eval("window.stale = true")?;
        self.call("Page.navigate", &json!({ "url": url }))?;
        self.loaded()
    }

    /// Run `step`, which loads the page again, and wait for the new document.
    pub(super) fn reload_by(&mut self, step: &str) -> TestResult {
        self.eval("window.stale = true")?;
        // A synchronous navigation (such as `location.reload()`) can tear down
        // the execution context before `Runtime.evaluate` replies; `loaded()`
        // still verifies the replacement document finishes loading.
        if let Err(err) = self.eval(step) {
            let msg = err.to_string();
            if !msg.contains("Inspected target navigated or closed")
                && !msg.contains("Execution context was destroyed")
            {
                return Err(err);
            }
        }
        self.loaded()
    }

    fn loaded(&mut self) -> TestResult {
        for _ in 0..TURNS {
            // While one document replaces another, an evaluation can fail; ask again.
            let ready =
                self.eval("!window.stale && document.readyState === 'complete' && !!window.t");
            if matches!(ready, Ok(Value::Bool(true))) {
                return Ok(());
            }
            thread::sleep(PAUSE);
        }
        Err("the page did not load".into())
    }

    /// Close the browser cleanly, so that the profile is written to disk.
    pub(super) fn close(mut self) -> TestResult {
        self.session = None;
        // The browser may close the pipe before it answers.
        drop(self.call("Browser.close", &json!({})));
        for _ in 0..TURNS {
            if self.child.try_wait()?.is_some() {
                return Ok(());
            }
            thread::sleep(PAUSE);
        }
        Err("the browser did not close".into())
    }

    /// Require that the page reported no error and asked only `origin` for anything.
    pub(super) fn assert_clean(&self, origin: &str) {
        assert_eq!(self.problems, Vec::<String>::new());
        let outside: Vec<&String> = self
            .requests
            .iter()
            .filter(|url| {
                !url.starts_with(origin) && !url.starts_with("data:") && !url.starts_with("blob:")
            })
            .collect();
        assert_eq!(outside, Vec::<&String>::new());
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}
