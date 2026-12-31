//! Closed compiled qualification responses (ADR-131). No arbitrary asset input.

use super::{assets::Response, fixture_assets};

/// Sealed qualification assets, available only with `test-support`.
///
/// These do not invoke an authenticator and cannot qualify real PRF results.
/// The production Windows host always uses `ListenerConfig::adr`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FixtureProfile {
    /// Valid receipt and abort through real SDK buffers, pending credentials.
    Pending,
    /// Spin in the document script, so the navigation commits and never finishes
    /// loading. Adversarial fault scheduling; never part of normal G3 delivery.
    HeldLoad,
    /// Attempt one popup, which the real handler must mark handled.
    Popup,
    /// Attempt a popup only after the shared protocol receives a valid pair.
    PopupReceipt,
    /// Request notification permission; the real permission handler must deny it.
    Permission,
    /// Attempt the fixed Settings URI for isolated External and composed denial cases.
    External,
    /// Attempt navigation to one fixed disallowed loopback path.
    Navigation,
    /// Serve the owned URL as a fixed attachment, which must be cancelled.
    Download,
    /// Serve one fixed Basic challenge, without supplying credentials.
    Authentication,
    /// After valid receipt, write the SDK request buffer posted `READ_ONLY`.
    /// Adversarial renderer-crash evidence; never a normal G3 delivery case.
    ReadOnlyWrite,
    /// The same event adapter with its write disarmed, as a no-crash control.
    ReadOnlyControl,
    /// Duplicate the first real request event before its matching reply.
    DuplicateRequest,
    /// Deliver a retired reply between a newer request and its matching reply.
    /// Withhold newer replies until that insertion actually occurs.
    InterleavedPair,
    /// Hold real SDK deliveries for 700 ms, crossing the first two retry windows.
    DelayedDelivery,
    /// Fixed public test-key assertion for the native Get plan, resolved after 100 ms.
    /// Exercises successful protocol completion; no real authenticator is used.
    SuccessfulGet,
    /// The same assertion, with the page held after `READY` until the host wipes
    /// the reply. The held page marks the reply header once it reads the release
    /// request. Exercises release expiry and host zeroization of a nonzero reply.
    SuccessfulGetReleaseDelay,
    /// Hold the getter after the core enters `WRITING`, before encoding, until
    /// the host moves the state on.
    /// Adversarial fault scheduling; never part of normal G3 delivery.
    SuccessfulGetWritingDelay,
    /// Retain real SDK events until teardown, exercising all real EMPTY retries.
    /// Adversarial delivery withholding; never a normal G3 delivery case.
    WithheldDelivery,
}

/// Each variant's sealed response, in declaration order.
const RESPONSES: [(FixtureProfile, &Response); FixtureProfile::WithheldDelivery as usize + 1] = [
    (FixtureProfile::Pending, &fixture_assets::PENDING),
    (FixtureProfile::HeldLoad, &fixture_assets::HELD_LOAD),
    (FixtureProfile::Popup, &fixture_assets::POPUP),
    (FixtureProfile::PopupReceipt, &fixture_assets::POPUP_RECEIPT),
    (FixtureProfile::Permission, &fixture_assets::PERMISSION),
    (FixtureProfile::External, &fixture_assets::EXTERNAL),
    (FixtureProfile::Navigation, &fixture_assets::NAVIGATION),
    (FixtureProfile::Download, &fixture_assets::DOWNLOAD),
    (
        FixtureProfile::Authentication,
        &fixture_assets::AUTHENTICATION,
    ),
    (
        FixtureProfile::ReadOnlyWrite,
        &fixture_assets::READONLY_WRITE,
    ),
    (
        FixtureProfile::ReadOnlyControl,
        &fixture_assets::READONLY_CONTROL,
    ),
    (
        FixtureProfile::DuplicateRequest,
        &fixture_assets::DUPLICATE_REQUEST,
    ),
    (
        FixtureProfile::InterleavedPair,
        &fixture_assets::INTERLEAVED_PAIR,
    ),
    (
        FixtureProfile::DelayedDelivery,
        &fixture_assets::DELAYED_DELIVERY,
    ),
    (
        FixtureProfile::SuccessfulGet,
        &fixture_assets::SUCCESSFUL_GET,
    ),
    (
        FixtureProfile::SuccessfulGetReleaseDelay,
        &fixture_assets::SUCCESSFUL_GET_RELEASE_DELAY,
    ),
    (
        FixtureProfile::SuccessfulGetWritingDelay,
        &fixture_assets::SUCCESSFUL_GET_WRITING_DELAY,
    ),
    (
        FixtureProfile::WithheldDelivery,
        &fixture_assets::WITHHELD_DELIVERY,
    ),
];

// `response` indexes by variant, so row `i` must hold the variant with
// discriminant `i`.
const _: () = {
    let mut rows: &[(FixtureProfile, &Response)] = &RESPONSES;
    while let [rest @ .., last] = rows {
        assert!(last.0 as usize == rest.len());
        rows = rest;
    }
};

impl FixtureProfile {
    pub(super) const fn response(self) -> &'static Response {
        RESPONSES[self as usize].1
    }
}
