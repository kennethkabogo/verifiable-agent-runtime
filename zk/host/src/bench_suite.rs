use apex_predicate_lib::types::{FieldId, Op, Packet, Predicate, ScalarValue, Value};
use sha2::{Digest, Sha256};
use sp1_sdk::{CpuProver, Elf, Prover, ProverClient, SP1Stdin};

const ELF: &[u8] = include_bytes!("../../fixtures/apex-predicate-program.elf");

// ── Predicate complexity axis ────────────────────────────────────────────────

struct PredicateCase {
    label: &'static str,
    node_count: usize,
    predicate: Predicate,
}

fn predicate_cases() -> Vec<PredicateCase> {
    vec![
        PredicateCase {
            label: "Leaf×1",
            node_count: 1,
            predicate: leaf_amount_lte(1_000_000),
        },
        PredicateCase {
            label: "And[Leaf×2]",
            node_count: 3,
            predicate: Predicate::And(vec![
                leaf_amount_lte(1_000_000),
                leaf_fn_neq("withdraw"),
            ]),
        },
        PredicateCase {
            label: "And[Leaf×4]",
            node_count: 5,
            predicate: Predicate::And(vec![
                leaf_amount_lte(1_000_000),
                leaf_fn_neq("withdraw"),
                leaf_status_gte(200),
                leaf_packet_type_eq(0x03),
            ]),
        },
        PredicateCase {
            label: "Or[And×2[Leaf×2]]",
            node_count: 7,
            predicate: Predicate::Or(vec![
                Predicate::And(vec![leaf_amount_lte(500_000), leaf_fn_neq("withdraw")]),
                Predicate::And(vec![leaf_amount_lte(1_000_000), leaf_status_gte(200)]),
            ]),
        },
        PredicateCase {
            label: "Not[And[Leaf×2]]",
            node_count: 4,
            predicate: Predicate::Not(Box::new(Predicate::And(vec![
                leaf_amount_lte(1_000_000),
                leaf_fn_neq("withdraw"),
            ]))),
        },
        PredicateCase {
            label: "SessionSum",
            node_count: 1,
            predicate: Predicate::SessionSum {
                field: FieldId::Amount,
                filter: None,
                op: Op::Lt,
                threshold: 10_000_000_000,
            },
        },
        PredicateCase {
            label: "SessionSum+filter[Leaf]",
            node_count: 2,
            predicate: Predicate::SessionSum {
                field: FieldId::Amount,
                filter: Some(Box::new(leaf_fn_neq("withdraw"))),
                op: Op::Lt,
                threshold: 10_000_000_000,
            },
        },
        PredicateCase {
            label: "And[Leaf×2,SessionSum,SessionCount]",
            node_count: 5,
            predicate: Predicate::And(vec![
                leaf_amount_lte(1_000_000),
                leaf_fn_neq("withdraw"),
                Predicate::SessionSum {
                    field: FieldId::Amount,
                    filter: None,
                    op: Op::Lt,
                    threshold: 10_000_000_000,
                },
                Predicate::SessionCount {
                    filter: None,
                    op: Op::Lte,
                    threshold: 500,
                },
            ]),
        },
        // ── depth-3 nesting ──────────────────────────────────────────────────
        // And[ Or[And[Leaf,Leaf], Leaf], And[Leaf,Leaf] ]
        PredicateCase {
            label: "depth3: And[Or[And[L,L],L],And[L,L]]",
            node_count: 9,
            predicate: Predicate::And(vec![
                Predicate::Or(vec![
                    Predicate::And(vec![
                        leaf_amount_lte(1_000_000),
                        leaf_fn_neq("withdraw"),
                    ]),
                    leaf_status_gte(100),
                ]),
                Predicate::And(vec![
                    leaf_packet_type_eq(0x03),
                    leaf_status_gte(200),
                ]),
            ]),
        },
    ]
}

// ── InSet/NotInSet set-size sweep ────────────────────────────────────────────
//
// Entries are function names that do NOT appear in the trace ("blocked_N"),
// so NotInSet passes for every packet — same compliance outcome across set sizes.
// This isolates the O(set_size) linear scan inside the evaluator.

fn not_in_set_cases() -> Vec<(String, usize, Predicate)> {
    [1usize, 8, 32, 64]
        .iter()
        .map(|&sz| {
            let blocked: Vec<ScalarValue> = (0..sz)
                .map(|i| ScalarValue::Bytes(format!("blocked_{}", i).into_bytes()))
                .collect();
            let pred = Predicate::Leaf {
                field: FieldId::FunctionName,
                op: Op::NotInSet,
                value: Value::Set(blocked),
            };
            (format!("NotInSet[{}]", sz), sz, pred)
        })
        .collect()
}

// ── Payload size sweep ───────────────────────────────────────────────────────
//
// Varies function_name length while holding predicate shape constant
// (And[Leaf×2] — the baseline policy shape). Measures encoding + deserialization
// cost inside the circuit as packet wire size grows.

fn make_trace_wide(n: usize, name_len: usize) -> Vec<Packet> {
    let base: String = "x".repeat(name_len);
    (0..n)
        .map(|i| {
            // Suffix with index to keep names distinct; total length ≈ name_len.
            let suffix = format!("_{}", i);
            let name = if name_len > suffix.len() {
                format!("{}{}", &base[..name_len - suffix.len()], suffix)
            } else {
                suffix
            };
            Packet {
                packet_type: 0x03,
                function_name: Some(name.into_bytes()),
                amount: Some((i as u64 % 900_000) + 1),
                endpoint: None,
                status_code: Some(200),
            }
        })
        .collect()
}

// Varies endpoint length while holding function_name constant (short) and
// keeping the predicate on amount + function_name.  Isolates the
// deserialization cost of a large endpoint field the predicate never touches.
fn make_trace_endpoint_wide(n: usize, endpoint_len: usize) -> Vec<Packet> {
    let base: String = "e".repeat(endpoint_len);
    (0..n)
        .map(|i| {
            let suffix = format!("_{}", i);
            let ep = if endpoint_len > suffix.len() {
                format!("{}{}", &base[..endpoint_len - suffix.len()], suffix)
            } else {
                suffix
            };
            Packet {
                packet_type: 0x03,
                function_name: Some(format!("settle_{}", i).into_bytes()),
                amount: Some((i as u64 % 900_000) + 1),
                endpoint: Some(ep.into_bytes()),
                status_code: Some(200),
            }
        })
        .collect()
}

// ── Leaf constructors ────────────────────────────────────────────────────────

fn leaf_amount_lte(cap: u64) -> Predicate {
    Predicate::Leaf {
        field: FieldId::Amount,
        op: Op::Lte,
        value: Value::Scalar(ScalarValue::U64(cap)),
    }
}

fn leaf_fn_neq(name: &str) -> Predicate {
    Predicate::Leaf {
        field: FieldId::FunctionName,
        op: Op::Neq,
        value: Value::Scalar(ScalarValue::Bytes(name.as_bytes().to_vec())),
    }
}

fn leaf_status_gte(code: u16) -> Predicate {
    Predicate::Leaf {
        field: FieldId::StatusCode,
        op: Op::Gte,
        value: Value::Scalar(ScalarValue::U16(code)),
    }
}

fn leaf_packet_type_eq(pt: u8) -> Predicate {
    Predicate::Leaf {
        field: FieldId::PacketType,
        op: Op::Eq,
        value: Value::Scalar(ScalarValue::U8(pt)),
    }
}

// ── Runners ──────────────────────────────────────────────────────────────────

async fn measure(client: &CpuProver, label: &str, predicate: Predicate, n: usize) -> u64 {
    let predicate_bytes = predicate.encode();
    let predicate_hash: [u8; 32] = Sha256::digest(&predicate_bytes).into();
    let packets = make_trace(n);
    run_execute(client, label, predicate_bytes, predicate_hash, packets).await
}

async fn measure_wide(
    client: &CpuProver,
    label: &str,
    predicate: Predicate,
    n: usize,
    name_len: usize,
) -> u64 {
    let predicate_bytes = predicate.encode();
    let predicate_hash: [u8; 32] = Sha256::digest(&predicate_bytes).into();
    let packets = make_trace_wide(n, name_len);
    run_execute(client, label, predicate_bytes, predicate_hash, packets).await
}

async fn measure_endpoint_wide(
    client: &CpuProver,
    label: &str,
    predicate: Predicate,
    n: usize,
    endpoint_len: usize,
) -> u64 {
    let predicate_bytes = predicate.encode();
    let predicate_hash: [u8; 32] = Sha256::digest(&predicate_bytes).into();
    let packets = make_trace_endpoint_wide(n, endpoint_len);
    run_execute(client, label, predicate_bytes, predicate_hash, packets).await
}

async fn run_execute(
    client: &CpuProver,
    label: &str,
    predicate_bytes: Vec<u8>,
    predicate_hash: [u8; 32],
    packets: Vec<Packet>,
) -> u64 {
    let mut stdin = SP1Stdin::new();
    stdin.write(&packets);
    stdin.write(&predicate_bytes);
    stdin.write(&predicate_hash);

    let (_, report) = client
        .execute(Elf::Static(ELF), stdin)
        .await
        .expect("execute failed");

    let cycles = report.total_instruction_count();
    println!("{label:<44} n={n:>6}: {cycles:>14} cycles", n = packets.len());
    cycles
}

// ── Trace (standard) ────────────────────────────────────────────────────────

fn make_trace(n: usize) -> Vec<Packet> {
    (0..n)
        .map(|i| Packet {
            packet_type: 0x03,
            function_name: Some(format!("settle_{}", i).into_bytes()),
            amount: Some((i as u64 % 900_000) + 1),
            endpoint: None,
            status_code: Some(200),
        })
        .collect()
}

// ── Main ─────────────────────────────────────────────────────────────────────

#[tokio::main]
async fn main() {
    let trace_sizes = [10, 100, 1_000, 10_000];
    let client = ProverClient::builder().cpu().build().await;

    // ── Section 1: predicate complexity sweep ───────────────────────────────
    println!("\n{}", "=".repeat(72));
    println!("SECTION 1: predicate complexity × trace size");
    println!("{}", "=".repeat(72));
    println!("{:<44} {:>8}  {:>14}", "predicate", "n", "cycles");
    println!("{}", "-".repeat(72));

    for case in predicate_cases() {
        println!("\n--- {} (nodes≈{}) ---", case.label, case.node_count);
        for &n in &trace_sizes {
            measure(&client, case.label, case.predicate.clone(), n).await;
        }
    }

    // ── Section 2: InSet/NotInSet set-size sweep ─────────────────────────────
    println!("\n{}", "=".repeat(72));
    println!("SECTION 2: NotInSet set size × trace size");
    println!("{}", "=".repeat(72));
    println!("{:<44} {:>8}  {:>14}", "predicate", "n", "cycles");
    println!("{}", "-".repeat(72));

    for (label, _sz, pred) in not_in_set_cases() {
        println!("\n--- {} ---", label);
        for &n in &trace_sizes {
            measure(&client, &label, pred.clone(), n).await;
        }
    }

    // ── Section 3: payload size sweep (And[Leaf×2] shape, n=1000 fixed) ─────
    println!("\n{}", "=".repeat(72));
    println!("SECTION 3: payload size (function_name byte length), n=1000 fixed");
    println!("{}", "=".repeat(72));
    println!("{:<44} {:>8}  {:>14}", "label", "name_len", "cycles");
    println!("{}", "-".repeat(72));

    let payload_pred = Predicate::And(vec![
        leaf_amount_lte(1_000_000),
        leaf_fn_neq("withdraw"),
    ]);
    // name_len values cover short (8), medium (64), long (256), very long (1024)
    for name_len in [8usize, 64, 256, 1024] {
        let label = format!("And[Leaf×2] name_len={}", name_len);
        measure_wide(&client, &label, payload_pred.clone(), 1_000, name_len).await;
    }

    // ── Section 4: endpoint byte cost (predicate does NOT touch endpoint) ────
    // Same And[Leaf×2] shape on amount + function_name; endpoint is present but
    // unreferenced.  Confirms whether ~15 cycles/byte holds for all packet fields
    // or only for fields the predicate touches.
    println!("\n{}", "=".repeat(72));
    println!("SECTION 4: endpoint byte length (predicate ignores endpoint), n=1000");
    println!("{}", "=".repeat(72));
    println!("{:<44} {:>8}  {:>14}", "label", "ep_len", "cycles");
    println!("{}", "-".repeat(72));

    let endpoint_pred = Predicate::And(vec![
        leaf_amount_lte(1_000_000),
        leaf_fn_neq("withdraw"),
    ]);
    for ep_len in [8usize, 64, 256, 1024] {
        let label = format!("And[Leaf×2] ep_len={}", ep_len);
        measure_endpoint_wide(&client, &label, endpoint_pred.clone(), 1_000, ep_len).await;
    }
}
