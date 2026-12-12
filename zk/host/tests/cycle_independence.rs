use apex_predicate_lib::types::{FieldId, Op, Packet, Predicate, ScalarValue, Value};
use proptest::prelude::*;
use sha2::{Digest, Sha256};
use sp1_sdk::{CpuProver, Elf, Prover, ProverClient, SP1Stdin};
use std::sync::OnceLock;
use tokio::runtime::Runtime;

const ELF: &[u8] = include_bytes!("../../fixtures/apex-predicate-program.elf");

// One client shared across all proptest cases — creating a Runtime per case
// works but adds ~50ms overhead each time.
static CLIENT: OnceLock<(Runtime, CpuProver)> = OnceLock::new();

fn client() -> &'static (Runtime, CpuProver) {
    CLIENT.get_or_init(|| {
        let rt = Runtime::new().expect("tokio runtime");
        let client = rt.block_on(ProverClient::builder().cpu().build());
        (rt, client)
    })
}

// And[amount ≤ 1_000_000, function_name ≠ "withdraw"] — the baseline policy
// shape. Held constant so the test isolates value-independence from shape-independence.
fn baseline_predicate() -> Predicate {
    Predicate::And(vec![
        Predicate::Leaf {
            field: FieldId::Amount,
            op: Op::Lte,
            value: Value::Scalar(ScalarValue::U64(1_000_000)),
        },
        Predicate::Leaf {
            field: FieldId::FunctionName,
            op: Op::Neq,
            value: Value::Scalar(ScalarValue::Bytes(b"withdraw".to_vec())),
        },
    ])
}

// Build n packets with exactly name_len bytes in function_name and ep_len bytes
// in endpoint. Values are derived from seed via a cheap LCG so two calls with
// different seeds produce structurally identical but value-distinct vectors.
fn make_packets(n: usize, name_len: usize, ep_len: usize, seed: u64) -> Vec<Packet> {
    let mut s = seed ^ 0xdeadbeefcafe1234;
    let mut next = || -> u64 {
        s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        s
    };

    (0..n)
        .map(|_| {
            let amount = (next() % 899_999) + 1; // always ≤ predicate cap; predicate always passes
            let name: Vec<u8> = (0..name_len).map(|_| next() as u8).collect();
            let endpoint = if ep_len > 0 {
                Some((0..ep_len).map(|_| next() as u8).collect::<Vec<u8>>())
            } else {
                None
            };
            Packet {
                packet_type: 0x03,
                function_name: Some(name),
                amount: Some(amount),
                endpoint,
                status_code: Some(200),
            }
        })
        .collect()
}

async fn execute_counted(
    client: &CpuProver,
    predicate: &Predicate,
    packets: Vec<Packet>,
) -> (u64, u64) {
    let predicate_bytes = predicate.encode();
    let predicate_hash: [u8; 32] = Sha256::digest(&predicate_bytes).into();

    let mut stdin = SP1Stdin::new();
    stdin.write(&packets);
    stdin.write(&predicate_bytes);
    stdin.write(&predicate_hash);

    let (_, report) = client
        .execute(Elf::Static(ELF), stdin)
        .await
        .expect("execute failed");

    let syscall_total: u64 = report.syscall_counts.values().sum();
    (report.total_instruction_count(), syscall_total)
}

proptest! {
    #[test]
    fn cycle_count_ignores_field_values(
        name_len in 4usize..=128usize,
        ep_len   in 0usize..=256usize,
        n        in 1usize..=15usize,
        seed_a   in any::<u64>(),
        seed_b   in any::<u64>(),
    ) {
        let predicate = baseline_predicate();
        let packets_a = make_packets(n, name_len, ep_len, seed_a);
        let packets_b = make_packets(n, name_len, ep_len, seed_b);

        let (rt, c) = client();
        let (cycles_a, syscalls_a) = rt.block_on(execute_counted(c, &predicate, packets_a));
        let (cycles_b, syscalls_b) = rt.block_on(execute_counted(c, &predicate, packets_b));

        prop_assert_eq!(
            cycles_a, cycles_b,
            "cycles diverged: n={} name_len={} ep_len={} seed_a={:#x} seed_b={:#x}",
            n, name_len, ep_len, seed_a, seed_b
        );
        prop_assert_eq!(
            syscalls_a, syscalls_b,
            "syscall total diverged: n={} name_len={} ep_len={} seed_a={:#x} seed_b={:#x}",
            n, name_len, ep_len, seed_a, seed_b
        );
    }
}
