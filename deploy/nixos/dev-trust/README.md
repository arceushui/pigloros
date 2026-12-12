# Public dev/test root-hash trust domain

The key pairs in this directory are public development and test material. They
are not production trust roots. Do not use them to sign evidence for a release
appliance or another production host.

- `root-hash-dev-test.crt` is included in the QEMU evidence guest's kernel
  trust store. Its matching private key is committed so contributors can
  reproduce the signed development evidence images.
- The QEMU evidence guest does not trust `root-hash-untrusted-dev-test`. It
  uses that key for the wrong-root and `verity.d` refusal cases.

- `fixture-reviewer-dev-test.key` is the hex Ed25519 seed of a fixture provider
  conformance reviewer. The revoked-before-admission case signs its PCR1 with
  it and revokes its key id, `fixture-reviewer`. It is separate from every
  evidence reviewer key, never signs a PCR1 that is attached to a release, and
  belongs to the dev/test domain only.

- `evidence-reviewer-dev-test.id` is the dev/test reviewer key id that the
  QEMU evidence workflow passes to the checker, which writes it into the
  unsigned PCR1 of each architecture. No signing key material for it exists in
  this repository.

The release root-hash private key is not stored in this repository. A released
build must use evidence signed under its release certificate.
