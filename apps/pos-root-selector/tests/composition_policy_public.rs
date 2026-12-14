#![cfg_attr(coverage_nightly, feature(coverage_attribute))]

use std::{
    error::Error,
    fs,
    path::{Path, PathBuf},
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const RUNTIME_TYPE: &str = "RootSelectorRuntime";
const DEFINING_MODULE: &str = "crates/pos-reference/src/root_selector.rs";
const COMPOSITION: &str = "SystemdProviderLifecycle::connect";
const ADAPTER: &str = "apps/pos-sandboxd/src/provider_lifecycle.rs";

#[cfg_attr(coverage_nightly, coverage(off))]
fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn rust_sources(directory: &Path, sources: &mut Vec<PathBuf>) -> TestResult {
    for entry in fs::read_dir(directory)? {
        let path = entry?.path();
        let name = path.file_name().and_then(|name| name.to_str());
        if path.is_dir() {
            if !matches!(name, Some("tests" | "support" | "target" | "benches")) {
                rust_sources(&path, sources)?;
            }
        } else if path.extension().is_some_and(|extension| extension == "rs")
            && name != Some("tests.rs")
        {
            sources.push(path);
        }
    }
    Ok(())
}

const SELECTOR_CRATES: [&str; 3] = [
    "crates/pos-reference/",
    "apps/pos-sandboxd/",
    "apps/pos-root-selector/",
];

#[cfg_attr(coverage_nightly, coverage(off))]
fn scanned_text(path: &Path) -> TestResult<String> {
    let relative = path
        .strip_prefix(workspace_root())?
        .to_string_lossy()
        .replace('\\', "/");
    if SELECTOR_CRATES
        .iter()
        .any(|root| relative.starts_with(root))
    {
        return production_text(path);
    }
    Ok(fs::read_to_string(path)?
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n"))
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn production_text(path: &Path) -> TestResult<String> {
    let text = fs::read_to_string(path)?;
    let lines: Vec<&str> = text.lines().collect();
    let mut production = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        if lines[index] == "#[cfg(test)]" {
            let mut item = index + 1;
            while lines.get(item).is_some_and(|line| line.starts_with("#[")) {
                item += 1;
            }
            let module = lines
                .get(item)
                .is_some_and(|line| line.starts_with("mod ") && line.ends_with(" {"));
            if module {
                let tail: Vec<&str> = lines[item + 1..]
                    .iter()
                    .copied()
                    .filter(|line| !line.is_empty())
                    .collect();
                assert_eq!(tail.last(), Some(&"}"), "{}", path.display());
                assert!(
                    tail[..tail.len() - 1]
                        .iter()
                        .all(|line| line.starts_with(char::is_whitespace)),
                    "production code follows a test module in {}",
                    path.display()
                );
                break;
            }
        }
        if !lines[index].trim_start().starts_with("//") {
            production.push(lines[index]);
        }
        index += 1;
    }
    Ok(production.join("\n"))
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn pos_reference_keeps_no_root_selector_binary() -> TestResult {
    let reference = workspace_root().join("crates/pos-reference");
    assert!(!reference.join("src/bin/pos-root-selector.rs").exists());
    assert!(!reference.join("src/bin/pos-root-selector").exists());
    let manifest = fs::read_to_string(reference.join("Cargo.toml"))?;
    assert!(!manifest.contains("pos-root-selector"));
    let own = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml"))?;
    assert!(own.contains("[[bin]]\nname = \"pos-root-selector\"\npath = \"src/main.rs\""));
    Ok(())
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn production_files_containing(token: &str) -> TestResult<Vec<PathBuf>> {
    let root = workspace_root();
    let mut sources = Vec::new();
    for directory in ["crates", "apps", "plugins"] {
        rust_sources(&root.join(directory), &mut sources)?;
    }
    let mut found = Vec::new();
    for path in &sources {
        if scanned_text(path)?.contains(token) {
            found.push(fs::canonicalize(path)?);
        }
    }
    Ok(found)
}

#[cfg_attr(coverage_nightly, coverage(off))]
fn entrypoint() -> TestResult<PathBuf> {
    Ok(fs::canonicalize(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )?)
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn only_the_selector_entrypoint_activates_the_runtime() -> TestResult {
    let entrypoint = entrypoint()?;
    let defining = fs::canonicalize(workspace_root().join(DEFINING_MODULE))?;
    let mut naming = production_files_containing(RUNTIME_TYPE)?;
    naming.sort();
    let mut expected = vec![defining.clone(), entrypoint.clone()];
    expected.sort();
    assert_eq!(naming, expected);
    let main = production_text(&entrypoint)?;
    assert_eq!(main.matches("RootSelectorRuntime::activate(").count(), 1);
    assert_eq!(main.matches("activate").count(), 1, "{main}");
    let module = production_text(&defining)?;
    assert_eq!(module.matches("::activate(").count(), 0);
    Ok(())
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn exactly_one_production_lifecycle_port_is_composed_only_here() -> TestResult {
    let adapter = fs::canonicalize(workspace_root().join(ADAPTER))?;
    assert_eq!(
        production_files_containing("ProviderLifecyclePort for ")?,
        vec![adapter.clone()]
    );
    let text = production_text(&adapter)?;
    assert_eq!(
        text.matches("impl ProviderLifecyclePort for SystemdProviderLifecycle {")
            .count(),
        1
    );
    assert_eq!(text.matches("ProviderLifecyclePort for ").count(), 1);
    assert_eq!(
        production_files_containing(COMPOSITION)?,
        vec![entrypoint()?]
    );
    Ok(())
}

#[test]
#[cfg_attr(coverage_nightly, coverage(off))]
fn the_adapter_reaches_the_system_bus_only_through_connect_system() -> TestResult {
    let text = production_text(&workspace_root().join(ADAPTER))?;
    assert_eq!(
        text.matches("SystemdTransientUnitTransport::connect_system()")
            .count(),
        1
    );
    for forbidden in [
        "Connection::system",
        "unixexec",
        "Builder::address",
        "connection::Builder",
        "from_connection",
        "Address::",
    ] {
        assert!(!text.contains(forbidden), "`{forbidden}` in the adapter");
    }
    let bus = production_text(&workspace_root().join("apps/pos-sandboxd/src/system_bus.rs"))?;
    assert!(bus.contains("matches!(address.transport(), Transport::Unix(_))"));
    Ok(())
}
