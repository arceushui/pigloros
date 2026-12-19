use std::sync::LazyLock;

#[cfg(test)]
use pos_runtime::community_plugin_host::CommunityPluginProfileErrorV1;
use pos_runtime::community_plugin_host::{
    ComponentTrapClassV1, PinnedComponentRuntimeV1, PinnedEngineConfigV1, TrapOutcomeV1,
    TrapTableEntryV1,
};
use wasmtime::Trap;

use crate::lift::widen;

pub const WASMTIME_VERSION: &str = "51.0.2";

pub const MAX_WASM_STACK_BYTES: usize = 512 * 1024;

pub const RESOLVED_WASMTIME_FEATURES: [&str; 6] = [
    "component-model",
    "cranelift",
    "once_cell",
    "runtime",
    "std",
    "wasmtime-jit-icache-coherence",
];

pub const PINNED_ENGINE_CONFIG: PinnedEngineConfigV1 = PinnedEngineConfigV1 {
    max_wasm_stack: widen(MAX_WASM_STACK_BYTES),
    consume_fuel: true,
    epoch_interruption: true,
};

/// # Errors
///
/// Returns the profile's trap-table rejection; the pinned table satisfies it,
/// and a test proves that.
#[cfg(test)]
pub fn derived_runtime() -> Result<PinnedComponentRuntimeV1, CommunityPluginProfileErrorV1> {
    PinnedComponentRuntimeV1::new(
        WASMTIME_VERSION.to_owned(),
        RESOLVED_WASMTIME_FEATURES.map(str::to_owned).to_vec(),
        PINNED_ENGINE_CONFIG,
        TRAP_TABLE.clone(),
    )
}

pub(crate) fn is_pinned_runtime(runtime: &PinnedComponentRuntimeV1) -> bool {
    runtime.wasmtime_version() == WASMTIME_VERSION
        && runtime.resolved_features() == RESOLVED_WASMTIME_FEATURES
        && runtime.engine() == PINNED_ENGINE_CONFIG
        && runtime.trap_table() == TRAP_TABLE.as_slice()
}

static TRAP_TABLE: LazyLock<Vec<TrapTableEntryV1>> = LazyLock::new(trap_table);

fn trap_table() -> Vec<TrapTableEntryV1> {
    (0..=u8::MAX)
        .filter_map(Trap::from_u8)
        .map(|trap| TrapTableEntryV1 {
            trap_code: format!("{trap:?}"),
            outcome: trap_outcome(trap),
        })
        .collect()
}

pub(crate) const fn trap_outcome(trap: Trap) -> TrapOutcomeV1 {
    match trap {
        Trap::OutOfFuel => TrapOutcomeV1::FuelExhausted,
        Trap::Interrupt => TrapOutcomeV1::WatchdogStop,
        Trap::UnreachableCodeReached => TrapOutcomeV1::Trap(ComponentTrapClassV1::Unreachable),
        Trap::MemoryOutOfBounds | Trap::HeapMisaligned | Trap::ArrayOutOfBounds => {
            TrapOutcomeV1::Trap(ComponentTrapClassV1::MemoryOutOfBounds)
        }
        Trap::TableOutOfBounds => TrapOutcomeV1::Trap(ComponentTrapClassV1::TableOutOfBounds),
        Trap::IndirectCallToNull | Trap::BadSignature => {
            TrapOutcomeV1::Trap(ComponentTrapClassV1::IndirectCall)
        }
        Trap::IntegerOverflow | Trap::IntegerDivisionByZero | Trap::BadConversionToInteger => {
            TrapOutcomeV1::Trap(ComponentTrapClassV1::IntegerArithmetic)
        }
        Trap::StackOverflow => TrapOutcomeV1::Trap(ComponentTrapClassV1::StackExhausted),
        _ => TrapOutcomeV1::Trap(ComponentTrapClassV1::Other),
    }
}

#[cfg(test)]
#[cfg_attr(coverage_nightly, coverage(off))]
mod tests {
    use super::*;
    use crate::test_values::ok;
    use pos_runtime::community_plugin_host::pinned_runtime_v1;

    use ComponentTrapClassV1 as Class;

    const PINNED_TRAP_CODES: [&str; 56] = [
        "StackOverflow",
        "MemoryOutOfBounds",
        "HeapMisaligned",
        "TableOutOfBounds",
        "IndirectCallToNull",
        "BadSignature",
        "IntegerOverflow",
        "IntegerDivisionByZero",
        "BadConversionToInteger",
        "UnreachableCodeReached",
        "Interrupt",
        "OutOfFuel",
        "AtomicWaitNonSharedMemory",
        "NullReference",
        "ArrayOutOfBounds",
        "AllocationTooLarge",
        "CastFailure",
        "CannotEnterComponent",
        "NoAsyncResult",
        "UnhandledTag",
        "ContinuationAlreadyConsumed",
        "DisabledOpcode",
        "AsyncDeadlock",
        "CannotLeaveComponent",
        "CannotBlockSyncTask",
        "InvalidChar",
        "DebugAssertStringEncodingFinished",
        "DebugAssertEqualCodeUnits",
        "DebugAssertPointerAligned",
        "DebugAssertUpperBitsUnset",
        "StringOutOfBounds",
        "ListOutOfBounds",
        "InvalidDiscriminant",
        "UnalignedPointer",
        "TaskCancelNotCancelled",
        "TaskCancelOrReturnTwice",
        "SubtaskCancelAfterTerminal",
        "TaskReturnInvalid",
        "WaitableSetDropHasWaiters",
        "SubtaskDropNotResolved",
        "ThreadNewIndirectInvalidType",
        "ThreadNewIndirectUninitialized",
        "BackpressureOverflow",
        "UnsupportedCallbackCode",
        "CannotResumeThread",
        "ConcurrentFutureStreamOp",
        "ReferenceCountOverflow",
        "StreamOpTooBig",
        "WaitableSyncAndAsync",
        "UncaughtException",
        "ReadFromDroppedStream",
        "WriteToDroppedStream",
        "WriteToDroppedFuture",
        "LiftDroppedStream",
        "TaskReturnOrCancelSyncLifted",
        "HostcallFuelExhausted",
    ];

    const CLASSIFIED: [(&str, TrapOutcomeV1); 15] = [
        ("StackOverflow", TrapOutcomeV1::Trap(Class::StackExhausted)),
        (
            "MemoryOutOfBounds",
            TrapOutcomeV1::Trap(Class::MemoryOutOfBounds),
        ),
        (
            "HeapMisaligned",
            TrapOutcomeV1::Trap(Class::MemoryOutOfBounds),
        ),
        (
            "TableOutOfBounds",
            TrapOutcomeV1::Trap(Class::TableOutOfBounds),
        ),
        (
            "IndirectCallToNull",
            TrapOutcomeV1::Trap(Class::IndirectCall),
        ),
        ("BadSignature", TrapOutcomeV1::Trap(Class::IndirectCall)),
        (
            "IntegerOverflow",
            TrapOutcomeV1::Trap(Class::IntegerArithmetic),
        ),
        (
            "IntegerDivisionByZero",
            TrapOutcomeV1::Trap(Class::IntegerArithmetic),
        ),
        (
            "BadConversionToInteger",
            TrapOutcomeV1::Trap(Class::IntegerArithmetic),
        ),
        (
            "UnreachableCodeReached",
            TrapOutcomeV1::Trap(Class::Unreachable),
        ),
        ("Interrupt", TrapOutcomeV1::WatchdogStop),
        ("OutOfFuel", TrapOutcomeV1::FuelExhausted),
        (
            "ArrayOutOfBounds",
            TrapOutcomeV1::Trap(Class::MemoryOutOfBounds),
        ),
        ("InvalidChar", TrapOutcomeV1::Trap(Class::Other)),
        ("ListOutOfBounds", TrapOutcomeV1::Trap(Class::Other)),
    ];

    #[test]
    fn the_trap_table_has_one_row_per_pinned_code_in_code_order() {
        let runtime = ok(derived_runtime());
        let codes: Vec<&str> = runtime
            .trap_table()
            .iter()
            .map(|entry| entry.trap_code.as_str())
            .collect();
        assert_eq!(codes, PINNED_TRAP_CODES);
        assert!(!codes.contains(&"AlwaysTrapAdapter"));
        for entry in runtime.trap_table() {
            let expected = CLASSIFIED
                .iter()
                .find(|(code, _)| *code == entry.trap_code)
                .map_or(TrapOutcomeV1::Trap(Class::Other), |(_, outcome)| *outcome);
            assert_eq!(entry.outcome, expected, "{}", entry.trap_code);
        }
    }

    #[test]
    fn the_derived_runtime_equals_the_constant_and_is_accepted() {
        let constant = pinned_runtime_v1();
        assert_eq!(ok(derived_runtime()), constant);
        assert!(is_pinned_runtime(&constant));
    }

    #[test]
    fn a_constant_missing_one_row_is_not_the_pinned_runtime() {
        let constant = pinned_runtime_v1();
        let mut rows = constant.trap_table().to_vec();
        rows.pop();
        let shorter = ok(PinnedComponentRuntimeV1::new(
            constant.wasmtime_version().to_owned(),
            constant.resolved_features().to_vec(),
            constant.engine(),
            rows,
        ));
        assert!(!is_pinned_runtime(&shorter));
    }

    #[test]
    fn the_runtime_records_the_pin_features_and_engine_config() {
        let runtime = ok(derived_runtime());
        assert_eq!(runtime.wasmtime_version(), "51.0.2");
        assert_eq!(runtime.resolved_features(), RESOLVED_WASMTIME_FEATURES);
        assert_eq!(
            runtime.engine(),
            PinnedEngineConfigV1 {
                max_wasm_stack: 524_288,
                consume_fuel: true,
                epoch_interruption: true,
            }
        );
    }

    #[test]
    fn the_pin_checker_and_the_workspace_pin_record_the_same_runtime() {
        let checker = include_str!("../../../scripts/check_wasmtime_feature_pin.py");
        let listed = checker
            .split_once("RESOLVED_FEATURES = [")
            .and_then(|(_, rest)| rest.split_once(']'))
            .map(|(list, _)| list);
        let listed = ok(listed.ok_or("no RESOLVED_FEATURES"));
        let features: Vec<&str> = listed
            .split(',')
            .map(|item| item.trim().trim_matches('"'))
            .filter(|item| !item.is_empty())
            .collect();
        assert_eq!(features, RESOLVED_WASMTIME_FEATURES);
        assert!(checker.contains(&format!("VERSION = \"{WASMTIME_VERSION}\"")));
        let workspace = include_str!("../../../Cargo.toml");
        assert!(workspace.contains(&format!("wasmtime = {{ version = \"={WASMTIME_VERSION}\"")));
    }
}
