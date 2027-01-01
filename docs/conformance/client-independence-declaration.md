# Independence of the evaluator from the clients

A client `CNR1` carries the BLAKE3 digest of this file and of the
[shared-code audit](client-shared-code-audit.md). The evaluator is the
`pos-reference` crate; the clients are the command-line client
(`clients/clean-room-cli`) and the web client (`deploy/web/client`, served by
`pos web`).

| Kind of independence | Declared | Why |
| --- | --- | --- |
| Technical | yes | The reasons and their limits are below. |
| Authorship | no | Claude models wrote the evaluator and both clients. |
| Organisational | no | One project and one owner have all three. |

## Technical independence

ADR-062 defines it as a "separately built process using only public contracts".
It is declared for these reasons:

- **Process.** The command-line client runs as a Python program and the web
  client in a browser. The evaluator judges them afterwards, in another program,
  `pos-reference-client-cnr1`, from what a recorder kept.
- **Public contracts.** The transcript checker reads only
  `contracts/gateway/v1/openapi.json`, the rules of the case and the transcript.
  Its outcome is compared with the expected record of the case, which for the
  main path the client test writes. The evaluator's crate names no PiglorOS
  crate.
- **No calls.** Neither client's own code imports or calls the evaluator. The
  audit says what was checked and what was not.

The limits of "separately built":

- In CI, `pos`, which serves the web client, and the evaluator come out of one
  cargo build and share the compiled `pos-reference`. `pos` links it through
  `pos-experiment`; the serving sources use none of it.
- The evaluator runs as a library inside a test-support program, not as the
  production evaluator process.

## Notes

- The corpus profile of a client `CNR1` requires technical independence only.
- The reviewer that a client `CNR1` names reviewed the client files, the case
  files and the recording files: the test program that records the clients, the
  host and confinement it sets up, and the contract, manifest and test vector it
  reads. That review does not cover the Gateway or other product code, or the
  evaluator.
- A Claude model that also worked on the transcript checker and on the client
  case files wrote this declaration and the audit on 2027-01-01. Both were
  corrected on 2027-01-02 after a code review. It is not an independent audit.
