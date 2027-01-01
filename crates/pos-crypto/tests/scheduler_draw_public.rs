//! The seed draw against values computed with Python's `hmac` and `hashlib`.

use pos_crypto::scheduler_draw::{scheduler_draw, DrawCoordinatesV1};

fn counting<const N: usize>(from: u8) -> [u8; N] {
    let mut bytes = [0; N];
    for (byte, value) in bytes.iter_mut().zip(from..) {
        *byte = value;
    }
    bytes
}

const DECISION: DrawCoordinatesV1<'static> = DrawCoordinatesV1 {
    run_id: [0; 16],
    tick: 7,
    phase: 0,
    agent_id: [0; 16],
    stream_name: "pigloros.model.choice.v1",
    ordinal: 0,
};

#[test]
fn each_coordinate_selects_its_own_draw() {
    let decision = DrawCoordinatesV1 {
        run_id: counting(16),
        agent_id: counting(32),
        ..DECISION
    };
    let cases = [
        (decision, 0x24df_f0da_f1c5_f64b),
        (
            DrawCoordinatesV1 {
                tick: 8,
                ..decision
            },
            0x7a0e_4c1f_c08e_735e,
        ),
        (
            DrawCoordinatesV1 {
                phase: 1,
                ..decision
            },
            0x7df5_0427_b3c1_be57,
        ),
        (
            DrawCoordinatesV1 {
                stream_name: "pigloros.model.render.v1",
                ..decision
            },
            0x9c60_416e_a07b_42af,
        ),
        (
            DrawCoordinatesV1 {
                ordinal: 1,
                ..decision
            },
            0xaad6_33d1_230f_46ab,
        ),
        (
            DrawCoordinatesV1 {
                tick: 1 << 40,
                phase: 300,
                ordinal: u16::MAX,
                ..decision
            },
            0x8d1c_3565_a79a_a2ac,
        ),
    ];
    for (coordinates, draw) in cases {
        assert_eq!(
            scheduler_draw(&counting(0), &coordinates),
            Some(draw),
            "{coordinates:?}"
        );
    }
}
