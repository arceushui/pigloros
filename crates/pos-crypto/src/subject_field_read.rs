use pos_core::{EntityId, FieldStateV1, TimelineId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectFieldSelectorV1 {
    PersonaPreferenceWeights,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectFieldReadError {
    KeyUnavailable,
    Integrity,
    NoValue,
}

pub type SubjectFieldReadResultV1 = Result<FieldStateV1, SubjectFieldReadError>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectFieldReadCallbackErrorV1 {
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubjectFieldOwnerReadErrorV1 {
    ContextQuarantined,
    OperationActive,
    ErasureFenced,
    ErasureFencedTransactionFinishFailed,
    ReadUnavailableBeforeDelivery,
    TransactionFinishFailedBeforeDelivery,
    CallbackFailed,
    TransactionFinishFailedAfterDelivery,
}

pub trait SubjectFieldOwnerReadPortV1 {
    /// # Errors
    ///
    /// Returns the closed outer error with the delivery count and finish state
    /// documented above. A failed finish dominates callback success/`Failed`;
    /// before delivery, erasure plus failed finish retains its combined variant.
    fn with_subject_field_read(
        &mut self,
        timeline_id: TimelineId,
        subject_id: EntityId,
        field: SubjectFieldSelectorV1,
        deliver: &mut dyn FnMut(
            SubjectFieldReadResultV1,
        ) -> Result<(), SubjectFieldReadCallbackErrorV1>,
    ) -> Result<(), SubjectFieldOwnerReadErrorV1>;
}
