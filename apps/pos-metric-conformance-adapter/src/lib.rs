#![forbid(unsafe_code)]

mod subject;

pub use subject::{
    exit_code, run, AdapterRunErrorV1, CAPABILITY_ID, CONTRACT_VERSION, PAYLOAD_INVALID,
    PROVIDER_ID, SCHEMA_ID, SUBCASE_MISMATCH,
};
