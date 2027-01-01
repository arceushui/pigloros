# Independence of the evaluator from the clients

A client `CNR1` carries the BLAKE3 digest of this file and of the
[shared-code audit](client-shared-code-audit.md). The evaluator is the
`pos-reference` crate; the clients are the command-line client
(`clients/clean-room-cli`) and the web client (`deploy/web/client`, served by
`pos web`).

| Kind of independence | Declared | Why |
| --- | --- | --- |
| Technical | yes | Neither client's own code imports or calls the evaluator. The audit says what was checked and what was not. |
| Authorship | no | Claude models wrote the evaluator and both clients. |
| Organisational | no | One project and one owner have all three. |

- The corpus profile of a client `CNR1` requires technical independence only.
- The reviewer that a client `CNR1` names reviewed the client and case files.
  That review does not cover the evaluator.
- A Claude model that also worked on the transcript checker and on the client
  case files wrote this declaration and the audit on 2027-01-01. Nobody else has
  checked either file. It is not an independent audit.
