# Shared code between the evaluator and the clients

Audit of the tree as of 2027-01-01. It reads manifests, import lines and commit
trailers. It is not a dependency or similarity analysis.

## Checked

- **Evaluator dependencies.** The normal and target dependencies of
  `crates/pos-reference/Cargo.toml` name no PiglorOS crate.
- **Command-line client.** Its program files import only the Python standard
  library and the client's own package.
- **Web client.** Its JavaScript imports only relative modules under
  `deploy/web/client`, and `index.html` loads only `app.js`. No third-party
  JavaScript was found there.
- **The program that serves the web client links the evaluator.** `pos` depends
  on `pos-experiment`, which depends on `pos-reference`. The serving sources
  (`apps/pos-cli/src/web.rs` and `apps/pos-cli/src/web/`) name no item of either
  crate. The code that runs in the browser is JavaScript and holds none of it.
- **BLAKE3 and CBOR.** Each client has its own code for what it needs of them.
  The evaluator uses the Rust crates `blake3` and `ciborium`. The web client's
  server shares one of them: `pos web` checks the files it serves with the same
  Rust `blake3` crate as the evaluator.
- **Shared inputs.** The clients were written against the public contract,
  `contracts/gateway/v1/`. The evaluator's transcript checker reads only that
  contract's `openapi.json`, not its examples.
- **Authorship, from commit trailers.** The client folders' commits name Claude
  Sonnet 5.6, except one web client commit with no trailer. The commits of
  `crates/pos-reference` name Claude Opus 5.5, Claude Sonnet 5.5, Claude Sonnet
  5.6 or "Claude", and many name no model.
- **Command-line client provenance.** Its own record,
  `clients/clean-room-cli/provenance/declaration.md`, says that it was written
  in a separate container that saw the contract files and its briefs, and no
  repository code.

## Not checked

- Third-party code that the Python runtime, the browser, and the Rust
  dependency trees of `pos` and of the evaluator may share.
- Similarity of the implementations, line by line or in structure.
- Whether the sessions that wrote the web client and the evaluator shared
  context. The web client was written with the repository at hand.
- The command-line client's provenance record against its session transcripts.
- Which code of the evaluator crate, if any, runs while `pos web` serves, beyond
  the source search above.
