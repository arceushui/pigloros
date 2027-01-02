//! What the committed client's own files may and may not hold, read as text.

use std::{fs, path::Path};

use super::{committed_client, TestResult};

/// The one address a file may name: the name of the SVG language, which nothing loads.
const SVG_NAMESPACE: &str = "http://www.w3.org/2000/svg";

/// Every file of the client but its manifest, as its path in the folder and its text.
fn files() -> TestResult<Vec<(String, String)>> {
    let mut found = Vec::new();
    collect(&committed_client(), "", &mut found)?;
    assert!(found.len() > 10, "{found:?}");
    Ok(found)
}

fn collect(folder: &Path, below: &str, found: &mut Vec<(String, String)>) -> TestResult {
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        let name = format!("{below}{}", entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            collect(&entry.path(), &format!("{name}/"), found)?;
        } else if name != "manifest.json" {
            found.push((name, fs::read_to_string(entry.path())?));
        }
    }
    Ok(())
}

/// Require that no file that `applies` picks holds any of `words`.
fn assert_absent(words: &[&str], applies: impl Fn(&str) -> bool) -> TestResult {
    for (name, text) in files()? {
        for word in words.iter().filter(|_| applies(&name)) {
            assert!(!text.contains(word), "{name} holds {word}");
        }
    }
    Ok(())
}

#[test]
fn only_one_module_calls_the_gateway() -> TestResult {
    let calls = [
        "/v1",
        "/authoring/",
        "fetch(",
        "XMLHttpRequest",
        "WebSocket",
        "EventSource",
        "sendBeacon",
    ];
    assert_absent(&calls, |name| name != "gateway.js")?;
    let gateway = fs::read_to_string(committed_client().join("gateway.js"))?;
    assert!(
        gateway.contains("\"/v1\"")
            && gateway.contains("\"/authoring/\"")
            && gateway.contains("fetch(")
    );
    Ok(())
}

#[test]
fn the_world_stage_reaches_no_network() -> TestResult {
    let reach = ["gateway.js", "fetch", "import("];
    assert_absent(&reach, |name| name.starts_with("viewport/"))
}

#[test]
fn no_text_is_read_as_html_or_as_code() -> TestResult {
    let sinks = [
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
    ];
    assert_absent(&sinks, |_| true)
}

#[test]
fn only_one_module_reads_what_an_event_carries() -> TestResult {
    assert_absent(&[".payload"], |name| name != "events.js")
}

#[test]
fn the_page_holds_no_inline_code_and_names_nothing_outside_its_host() -> TestResult {
    for (name, text) in files()? {
        let text = text.replace(SVG_NAMESPACE, "");
        assert!(
            !text.contains("http://") && !text.contains("https://"),
            "{name} names another address"
        );
    }
    let page = fs::read_to_string(committed_client().join("index.html"))?;
    assert!(
        !page.contains("<style") && !page.contains("style="),
        "{page}"
    );
    assert_eq!(page.matches("<script").count(), 1);
    assert!(page.contains("<script type=\"module\" src=\"app.js\"></script>"));
    let handlers: Vec<&str> = page
        .split_whitespace()
        .filter(|word| word.starts_with("on") && word.contains('='))
        .collect();
    assert_eq!(handlers, Vec::<&str>::new());
    Ok(())
}
