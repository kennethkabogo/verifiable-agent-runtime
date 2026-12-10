mod spec;

use apex_predicate_lib::eval::validate_predicate_shape;
use apex_predicate_lib::types::Predicate;
use sha2::{Digest, Sha256};
use spec::{compile, PolicySpec};
use std::env;
use std::error::Error;
use std::fs;

fn usage() -> ! {
    eprintln!(
        "usage:\n  \
         apex-policy compile <spec.json> <out.bin>\n  \
         apex-policy inspect <policy.bin>\n  \
         apex-policy verify <spec.json> <policy.bin>"
    );
    std::process::exit(2);
}

fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("compile") => {
            let (spec_path, out_path) = match (args.get(2), args.get(3)) {
                (Some(s), Some(o)) => (s, o),
                _ => usage(),
            };
            compile_cmd(spec_path, out_path)
        }
        Some("inspect") => {
            let path = args.get(2).unwrap_or_else(|| usage());
            inspect_cmd(path)
        }
        Some("verify") => {
            let (spec_path, policy_path) = match (args.get(2), args.get(3)) {
                (Some(s), Some(p)) => (s, p),
                _ => usage(),
            };
            verify_cmd(spec_path, policy_path)
        }
        _ => usage(),
    }
}

fn compile_cmd(spec_path: &str, out_path: &str) -> Result<(), Box<dyn Error>> {
    let predicate = load_and_compile(spec_path)?;
    let bytes = predicate.encode();

    // Round-trip immediately: guarantees what's about to be written to disk
    // is exactly what a verifier will decode back, not just what we meant
    // to write. A mismatch here means a bug in encode/decode, not in the
    // spec — refuse to write rather than ship bytes we can't stand behind.
    let decoded = Predicate::decode(&bytes)
        .map_err(|e| format!("encode produced undecodable bytes: {e}"))?;
    if decoded != predicate {
        return Err(format!(
            "internal error: encode/decode round-trip mismatch for {spec_path} — refusing to write {out_path}"
        )
        .into());
    }

    fs::write(out_path, &bytes)?;

    let hash = Sha256::digest(&bytes);
    println!("compiled {spec_path} -> {out_path} ({} bytes)", bytes.len());
    println!("policy_hash = {}", hex(&hash));
    println!("set VAR_POLICY_PATH={out_path} on the gateway to use this policy");
    Ok(())
}

fn inspect_cmd(policy_path: &str) -> Result<(), Box<dyn Error>> {
    let bytes = fs::read(policy_path)?;
    let predicate = Predicate::decode(&bytes).map_err(|e| format!("decode failed: {e}"))?;
    validate_predicate_shape(&predicate).map_err(|e| format!("shape validation failed: {e}"))?;
    let hash = Sha256::digest(&bytes);
    println!("{predicate:#?}");
    println!();
    println!("{} bytes, policy_hash = {}", bytes.len(), hex(&hash));
    Ok(())
}

fn verify_cmd(spec_path: &str, policy_path: &str) -> Result<(), Box<dyn Error>> {
    let predicate = load_and_compile(spec_path)?;
    let expected = predicate.encode();
    let actual = fs::read(policy_path)?;

    // Decode what's actually on disk and compare structurally, not just the
    // raw bytes. A length-prefix bug in encode() (e.g. a count silently
    // wrapping past u8::MAX — see spec.rs's MAX_CHILDREN/MAX_SET_ENTRIES
    // guards) would be deterministic, so two miscompiled outputs could
    // still byte-match each other while both being wrong; decoding catches
    // that a raw diff cannot.
    let decoded_actual = Predicate::decode(&actual)
        .map_err(|e| format!("{policy_path} does not decode as a valid policy: {e}"))?;
    if decoded_actual != predicate {
        return Err(format!(
            "{policy_path} decodes to a different predicate than {spec_path} compiles to — recompile with `apex-policy compile`"
        )
        .into());
    }
    if expected != actual {
        return Err(format!(
            "{policy_path} decodes the same as {spec_path} but the raw bytes differ — recompile with `apex-policy compile`"
        )
        .into());
    }
    println!("{policy_path} matches {spec_path}");
    Ok(())
}

fn load_and_compile(spec_path: &str) -> Result<Predicate, Box<dyn Error>> {
    let text = fs::read_to_string(spec_path)?;
    let spec: PolicySpec = serde_json::from_str(&text)?;
    compile(&spec)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
