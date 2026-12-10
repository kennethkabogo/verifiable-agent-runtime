/// Retrospective SP1 proof over a saved session trace.
///
/// Usage:
///   cargo run --bin prove --release -- \
///     --trace session.bin --policy policy.bin [--out proof.json]
///
/// --trace   bincode-serialized Vec<Packet> (apex_session_export_trace output)
/// --policy  APEX wire-format predicate bytes (apex-policy compile output)
/// --out     optional path to write the proof as JSON (default: print digest only)
///
/// Uses the mock prover (fast, verifier still runs the full circuit). For a
/// real proof targeting the network prover, swap the builder call below.
use apex_predicate_lib::{eval::evaluate_all, types::{Packet, Predicate}};
use sha2::{Digest, Sha256};
use sp1_sdk::{Elf, ProveRequest, Prover, ProverClient, ProvingKey, SP1Stdin};
use std::time::Instant;

const ELF: &[u8] = include_bytes!("../../fixtures/apex-predicate-program.elf");

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();

    let trace_path = flag_value(&args, "--trace")
        .unwrap_or_else(|| die("--trace <path> is required"));
    let policy_path = flag_value(&args, "--policy")
        .unwrap_or_else(|| die("--policy <path> is required"));
    let out_path = flag_value(&args, "--out");

    // Load and deserialize the trace.
    let trace_bytes = std::fs::read(&trace_path)
        .unwrap_or_else(|e| die(&format!("failed to read trace file '{trace_path}': {e}")));
    let packets: Vec<Packet> = bincode::deserialize(&trace_bytes)
        .unwrap_or_else(|e| die(&format!("failed to deserialize trace: {e}")));

    // Load and decode the policy.
    let policy_bytes = std::fs::read(&policy_path)
        .unwrap_or_else(|e| die(&format!("failed to read policy file '{policy_path}': {e}")));
    let predicate = Predicate::decode(&policy_bytes)
        .unwrap_or_else(|e| die(&format!("failed to decode predicate: {e}")));
    let policy_hash: [u8; 32] = Sha256::digest(&policy_bytes).into();

    println!("trace : {} packets  ({} bytes)", packets.len(), trace_bytes.len());
    println!("policy: {} bytes  hash={}", policy_bytes.len(), hex_str(&policy_hash));

    // Local (non-ZK) evaluation first — cheap, confirms the trace is provable.
    if !evaluate_all(&predicate, &packets) {
        eprintln!("error: trace is not compliant with the loaded policy");
        eprintln!("       retrospective proof would be false — aborting");
        std::process::exit(1);
    }
    println!("local eval: compliant ✓");

    let client = ProverClient::builder().mock().build().await;
    let pk = client.setup(Elf::Static(ELF)).await.expect("setup failed");

    // Wire the trace into SP1 stdin exactly as the circuit expects:
    //   stdin[0]: Vec<Packet>  (bincode)
    //   stdin[1]: predicate bytes (APEX wire format)
    //   stdin[2]: predicate hash ([u8;32])
    let mut stdin = SP1Stdin::new();
    stdin.write(&packets);
    stdin.write(&policy_bytes);
    stdin.write(&policy_hash);

    println!("proving (mock)...");
    let t0 = Instant::now();
    let proof = client
        .prove(&pk, stdin)
        .compressed()
        .await
        .expect("prove failed");
    println!("proof generated in {:.2?}", t0.elapsed());

    client
        .verify(&proof, pk.verifying_key(), None)
        .expect("verify failed");
    println!("verified ✓");

    if let Some(ref path) = out_path {
        proof.save(path).expect("failed to write proof");
        println!("wrote proof to {path}");
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn hex_str(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn die(msg: &str) -> ! {
    eprintln!("error: {msg}");
    std::process::exit(1);
}
