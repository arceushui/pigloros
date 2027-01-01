# Thirteenth round: what an export includes by default

The contract is unchanged.

The product owner has now decided, on 2027-01-01, what your twelfth round changed back: by default an export includes everything, `events`, `revisions` and `ensemble`, for `export create` and for `golden-path`, so that nobody erases data that was never exported. The twelfth brief's request for the earlier default was made before that decision and is withdrawn. A person can still name fewer with `--include`.

Please make this change in `/work/client/`. `--include-ensemble` has no purpose once it is the default, and no released version has it, so remove it. Adjust the tests, keep all tests passing, and update `README.md`, the help text and the related item in `questions.md`. At the end, list what changed.
