# Client corpus: pigloros.fixture.client-conformance 1.0.0

Each of the seven families has one fixture whose payload lists its client cases, each with its
peer, its stand-in reason and its rules, and the digest of the pinned Gateway contract.

A client is judged by the transcripts that a recorder kept of it. The offline checker judges
each transcript under the rules of its case. The observed record of a family holds the outcome
of each case in the order of the payload.

- A case that breaks a rule has the outcome `rejected` with the rule's code, and its family
  fails.
- Otherwise a case without a readable transcript leaves its family not executed.
- Otherwise the observed record equals the expected record byte for byte, or the family fails.

The malformed, resource-exhaustion and independent-evaluation families hold no client case. They
are not mandatory and are never executed.
