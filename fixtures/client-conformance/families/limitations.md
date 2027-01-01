# Limitations

- They are engineering evidence. The corpus is signed with a test key, the evaluator identity in them is a test build, and they are not issued reports. The production evaluator binary dispatches only with a sandbox and an executor declaration, which no client has.
- A report holds one digest per family, not one per client case. The per-case results stay in the report file.
- A family shown as not executed may also hold a case that the report file shows as failed: a missing transcript hides another case's different outcome.
- The transcripts are recorded by the client tests before the evaluation. Nothing but the CI job ties them to the named client build.
- The evaluator is technically independent of the clients and not independent of them in authorship or organisation: Claude models wrote the evaluator and both clients.
- No report is issued or handed to anyone until a reviewer who wrote neither client has reviewed the client, case and recording files it was made from. The recording files are the test program that records the clients, the host and confinement it sets up, and the contract, manifest and test vector it reads, not the Gateway or other product code. The reviewer it names did not review the evaluator.
- The corpus cannot support a Stable claim: each positive fixture lists one mode, the evaluator has no authorship independence, and the profile is a Draft signed with a test key.
- The cases that a stand-in answers, in the deletion-redaction and downgrade families, prove nothing about the Gateway.
- The downgrade family shows only that a request refused as `unsupported-version` is not sent again.
- The evaluator runs as a library inside a test process, not as a separate process.
- The claim and redaction fields describe only the comparison of each family record, not what a client was told or what can still be replayed.
- A transcript cannot show everything, including unblocked channels and Air-Gapped network use.
- An Air-Gapped result is engineering evidence only.
- The stand-in answers are the contract's examples, some with a failure code, a state or the mode identity of the case changed. They prove nothing about the Gateway.
- The stand-in's Air-Gapped authoring context is the contract's example with a governance record id put in: the example names none, and a Scenario Room without one is not a valid request.
- A stand-in case blocks no network route of a client, so it says nothing about Air-Gapped network use.
- A transcript does not show what a client displays; each client's own tests cover that.
- An outcome keeps the state and the claim of a Replay, not what it verified. The main-path tests require the clients to be told that the Replay reproduced the Timeline exactly.
