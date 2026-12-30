"""Every problem type of contract/problem-types.json, in plain words."""

PREFIX = "urn:pigloros:gateway:v1:problem:"

MEANINGS = {
    "invalid-request": "The request does not follow the published rules. Correct it before trying again.",
    "unsupported-version": "The request names an API, schema or Event version this Gateway does not support. This client speaks v1 only and does not fall back.",
    "incompatible-profile": "This deployment cannot do this: it cannot serve the execution profile needed, its trust policy refuses the live profile, or it holds no keys to store your data encrypted.",
    "unauthenticated": "The Gateway has no authenticated Principal for this request. Check the acting entity and the host's Local Principal.",
    "unauthorized": "You hold no grant or capability for this operation.",
    "consent-invalid": "The consent this operation needs is absent, malformed or does not cover it.",
    "revoked": "The authority or consent this depends on has been revoked.",
    "deleted": "The data this depends on is frozen for erasure or has been erased.",
    "not-found-or-unavailable": "It does not exist, or you may not learn whether it exists.",
    "admission-rejected": "The request is well formed but the Gateway's rules for this domain rejected it. Nothing was committed.",
    "approval-rejected": "The host's approver refused the simulated action. No action was committed, though an empty factual Timeline may remain and counts against your limit.",
    "append-conflict": "The Timeline or cursor moved on since you read it. Read the current state and decide again.",
    "idempotency-conflict": "This Idempotency-Key was already used for a different request.",
    "artifact-missing": "Something the operation needs is absent: a file of the deployment, or a Replay record in the export.",
    "artifact-untrusted": "A required file failed its integrity or trust check.",
    "replay-claim-insufficient": "What can still be replayed is weaker than the operation requires.",
    "dependency-graph-incomplete": "The record of what depends on what is incomplete, so the Fork or Replay cannot be computed.",
    "mixed-fork-generation": "The request would mix results of different Fork generations. Start the read again.",
    "counterfactual-incomplete": "The what-if computation did not complete. No partial result counts.",
    "resource-limit-exceeded": "A size, rate or storage limit was reached.",
    "temporarily-unavailable": "A part of the host cannot serve the request now.",
    "internal-safe-failure": "The Gateway could not complete the request.",
    "erasure-scope-retained": "This class of data is always retained; nothing was requested. Ask for a class that can be destroyed.",
    "erasure-scope-too-large": "Your data is larger than one erasure may cover; nothing was requested.",
    "erasure-quota-exhausted": "You have used all the erasure requests this store allows you. Trying again never helps.",
    "erasure-admissions-closed": "The operator has closed new erasure requests; nothing was requested. Only the operator can reopen them.",
    "origin-refused": "The Gateway does not answer to the host name you used. Use a loopback name, or ask the operator to list yours.",
    "preview-not-ready": "The preview has not committed, so there is nothing to show yet.",
    "erasure-repeat-required": "An older database was restored; an earlier erasure must be requested again before anything else works.",
}

# failure.code values of Forks, ensemble members and previews that are not
# problem types of their own.
FAILURE_MEANINGS = {
    "input-deleted": "An input it needed was erased before it finished.",
    "input-changed": "What it was to replay changed, not by your own erasure; another owner's erasure can do this.",
}


def explain_failure(code):
    return FAILURE_MEANINGS.get(code) or MEANINGS.get(code) or "A reason newer than this client."


def explain(code, status, retryable):
    meaning = MEANINGS.get(code)
    if meaning is None:
        meaning = ("A problem type newer than this client (HTTP %d). " % status) + (
            "The same request may work later." if retryable else "Repeating it will not help.")
        return meaning
    if retryable:
        meaning += " The same request may work later."
    return meaning
