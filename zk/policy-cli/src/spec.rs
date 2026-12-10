use apex_predicate_lib::eval::validate_predicate_shape;
use apex_predicate_lib::types::{FieldId, Op, Predicate, ScalarValue, Value};
use serde::Deserialize;
use std::error::Error;
use std::fmt;

/// Human-authored policy spec, deserialized from JSON and compiled into the
/// wire-format `Predicate` via `compile()`.
///
/// Deliberately a separate type from `Predicate`, not a serde derive bolted
/// onto it. The wire format (Predicate::encode/decode in apex-predicate-lib)
/// is the canonical, hashed artifact — the thing a verifier actually checks.
/// This type is only how a human writes one down; it can change shape
/// (friendlier field names, new sugar) without touching the wire format,
/// and the wire format can change without breaking every policy author's
/// JSON. Conflating the two was the mistake documented for the swap-P class
/// of bug in docs/draft-swap-p-attack.md — same principle, opposite direction.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicySpec {
    Leaf {
        field: String,
        op: String,
        value: SpecValue,
    },
    And(Vec<PolicySpec>),
    Or(Vec<PolicySpec>),
    Not(Box<PolicySpec>),
    SessionSum {
        field: String,
        #[serde(default)]
        filter: Option<Box<PolicySpec>>,
        op: String,
        threshold: u64,
    },
    SessionCount {
        #[serde(default)]
        filter: Option<Box<PolicySpec>>,
        op: String,
        threshold: u64,
    },
}

#[derive(Debug, Deserialize, Clone)]
#[serde(untagged)]
pub enum JsonScalar {
    Num(u64),
    Str(String),
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum SpecValue {
    Scalar(JsonScalar),
    Set(Vec<JsonScalar>),
}

#[derive(Debug)]
struct CompileError(String);

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}
impl Error for CompileError {}

fn fail(msg: impl Into<String>) -> Box<dyn Error> {
    Box::new(CompileError(msg.into()))
}

fn parse_field(s: &str) -> Result<FieldId, Box<dyn Error>> {
    Ok(match s {
        "packet_type" => FieldId::PacketType,
        "function_name" => FieldId::FunctionName,
        "amount" => FieldId::Amount,
        "endpoint" => FieldId::Endpoint,
        "status_code" => FieldId::StatusCode,
        other => {
            return Err(fail(format!(
                "unknown field \"{other}\" (expected one of: packet_type, function_name, amount, endpoint, status_code)"
            )))
        }
    })
}

/// Full op set legal on a Leaf, including InSet/NotInSet.
fn parse_leaf_op(s: &str) -> Result<Op, Box<dyn Error>> {
    Ok(match s {
        "eq" => Op::Eq,
        "neq" => Op::Neq,
        "lt" => Op::Lt,
        "lte" => Op::Lte,
        "gt" => Op::Gt,
        "gte" => Op::Gte,
        "in_set" => Op::InSet,
        "not_in_set" => Op::NotInSet,
        other => {
            return Err(fail(format!(
                "unknown op \"{other}\" (expected one of: eq, neq, lt, lte, gt, gte, in_set, not_in_set)"
            )))
        }
    })
}

/// Ops legal on SessionSum/SessionCount. apex-predicate-lib's
/// decode_session_sum/decode_session_count only recognize the six
/// comparison ops (types.rs) — InSet/NotInSet would encode without
/// complaint but fail to decode later. Reject them here instead, at
/// authoring time, not when the runtime loads the compiled policy.
fn parse_session_op(s: &str) -> Result<Op, Box<dyn Error>> {
    match parse_leaf_op(s)? {
        op @ (Op::Eq | Op::Neq | Op::Lt | Op::Lte | Op::Gt | Op::Gte) => Ok(op),
        _ => Err(fail(format!(
            "op \"{s}\" is not valid on session_sum/session_count — only eq, neq, lt, lte, gt, gte are"
        ))),
    }
}

/// Converts a JSON scalar into the ScalarValue variant the field expects.
/// This is what keeps a type-mismatched spec (e.g. a string value against
/// a numeric field) from ever reaching apex_predicate_lib's encode_scalar,
/// which panics on a mismatch rather than returning an error.
fn to_scalar(field: &FieldId, js: &JsonScalar) -> Result<ScalarValue, Box<dyn Error>> {
    match field {
        FieldId::PacketType => match js {
            JsonScalar::Num(n) if *n <= u8::MAX as u64 => Ok(ScalarValue::U8(*n as u8)),
            JsonScalar::Num(n) => Err(fail(format!("packet_type value {n} does not fit in a u8"))),
            JsonScalar::Str(s) => Err(fail(format!("packet_type expects a number, got \"{s}\""))),
        },
        FieldId::Amount => match js {
            JsonScalar::Num(n) => Ok(ScalarValue::U64(*n)),
            JsonScalar::Str(s) => Err(fail(format!("amount expects a number, got \"{s}\""))),
        },
        FieldId::StatusCode => match js {
            JsonScalar::Num(n) if *n <= u16::MAX as u64 => Ok(ScalarValue::U16(*n as u16)),
            JsonScalar::Num(n) => Err(fail(format!("status_code value {n} does not fit in a u16"))),
            JsonScalar::Str(s) => Err(fail(format!("status_code expects a number, got \"{s}\""))),
        },
        FieldId::FunctionName | FieldId::Endpoint => match js {
            JsonScalar::Str(s) => {
                if s.len() > MAX_BYTES_FIELD_LEN {
                    return Err(fail(format!(
                        "value is {} bytes, which exceeds the wire format's {MAX_BYTES_FIELD_LEN}-byte limit",
                        s.len()
                    )));
                }
                Ok(ScalarValue::Bytes(s.clone().into_bytes()))
            }
            JsonScalar::Num(n) => Err(fail(format!("expected a string value, got {n}"))),
        },
    }
}

fn to_value(field: &FieldId, spec: &SpecValue) -> Result<Value, Box<dyn Error>> {
    match spec {
        SpecValue::Scalar(js) => Ok(Value::Scalar(to_scalar(field, js)?)),
        SpecValue::Set(items) => {
            if items.is_empty() {
                return Err(fail("in_set/not_in_set value must not be empty"));
            }
            if items.len() > MAX_SET_ENTRIES {
                return Err(fail(format!(
                    "in_set/not_in_set may not have more than {MAX_SET_ENTRIES} entries (got {})",
                    items.len()
                )));
            }
            let scalars = items
                .iter()
                .map(|js| to_scalar(field, js))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Value::Set(scalars))
        }
    }
}

/// Wire-format limits that apex-predicate-lib's encode() cannot exceed
/// without silently truncating a length prefix (types.rs: children/set
/// counts are a single `u8`; FunctionName/Endpoint byte strings are
/// length-prefixed with a `u16`). encode() itself returns `Vec<u8>`, not
/// `Result`, so it has no way to refuse an oversized input — reject it
/// here instead, before it ever reaches encode().
const MAX_CHILDREN: usize = u8::MAX as usize;
const MAX_SET_ENTRIES: usize = u8::MAX as usize;
const MAX_BYTES_FIELD_LEN: usize = u16::MAX as usize;

/// Compiles a human-authored PolicySpec into the wire-format Predicate.
///
/// Returns a Predicate that is both syntactically well-formed (every field
/// mapped to a type the value actually matches) and shape-valid per
/// `apex_predicate_lib::eval::validate_predicate_shape` — callers never see
/// a Predicate that would later panic in evaluate_all() or silently
/// misbehave (e.g. a session filter containing a nested aggregate, which
/// evaluate() treats as an unconditional `true` rather than a restriction).
pub fn compile(spec: &PolicySpec) -> Result<Predicate, Box<dyn Error>> {
    let predicate = compile_node(spec)?;
    validate_predicate_shape(&predicate).map_err(fail)?;
    Ok(predicate)
}

fn compile_node(spec: &PolicySpec) -> Result<Predicate, Box<dyn Error>> {
    Ok(match spec {
        PolicySpec::Leaf { field, op, value } => {
            let field = parse_field(field)?;
            let op = parse_leaf_op(op)?;
            let is_set_op = matches!(op, Op::InSet | Op::NotInSet);
            let value = to_value(&field, value)?;
            if is_set_op != matches!(value, Value::Set(_)) {
                return Err(fail(if is_set_op {
                    "in_set/not_in_set requires an array value"
                } else {
                    "a non-set op requires a scalar value, not an array"
                }));
            }
            Predicate::Leaf { field, op, value }
        }
        PolicySpec::And(children) => Predicate::And(compile_children(children)?),
        PolicySpec::Or(children) => Predicate::Or(compile_children(children)?),
        PolicySpec::Not(inner) => Predicate::Not(Box::new(compile_node(inner)?)),
        PolicySpec::SessionSum {
            field,
            filter,
            op,
            threshold,
        } => Predicate::SessionSum {
            field: parse_field(field)?,
            filter: compile_filter(filter)?,
            op: parse_session_op(op)?,
            threshold: *threshold,
        },
        PolicySpec::SessionCount {
            filter,
            op,
            threshold,
        } => Predicate::SessionCount {
            filter: compile_filter(filter)?,
            op: parse_session_op(op)?,
            threshold: *threshold,
        },
    })
}

fn compile_children(children: &[PolicySpec]) -> Result<Vec<Predicate>, Box<dyn Error>> {
    if children.len() > MAX_CHILDREN {
        return Err(fail(format!(
            "and/or may not have more than {MAX_CHILDREN} children (got {})",
            children.len()
        )));
    }
    children.iter().map(compile_node).collect()
}

fn compile_filter(filter: &Option<Box<PolicySpec>>) -> Result<Option<Box<Predicate>>, Box<dyn Error>> {
    match filter {
        Some(f) => Ok(Some(Box::new(compile_node(f)?))),
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile_json(json: &str) -> Result<Predicate, Box<dyn Error>> {
        let spec: PolicySpec = serde_json::from_str(json)?;
        compile(&spec)
    }

    fn err_msg(json: &str) -> String {
        compile_json(json).unwrap_err().to_string()
    }

    // ── happy paths ──────────────────────────────────────────────────────

    #[test]
    fn leaf_numeric_scalar_compiles() {
        let pred = compile_json(r#"{"leaf":{"field":"amount","op":"lte","value":1000000}}"#)
            .expect("should compile");
        assert_eq!(
            pred,
            Predicate::Leaf {
                field: FieldId::Amount,
                op: Op::Lte,
                value: Value::Scalar(ScalarValue::U64(1_000_000)),
            }
        );
    }

    #[test]
    fn leaf_string_scalar_compiles() {
        let pred = compile_json(r#"{"leaf":{"field":"function_name","op":"neq","value":"withdraw"}}"#)
            .expect("should compile");
        assert_eq!(
            pred,
            Predicate::Leaf {
                field: FieldId::FunctionName,
                op: Op::Neq,
                value: Value::Scalar(ScalarValue::Bytes(b"withdraw".to_vec())),
            }
        );
    }

    #[test]
    fn leaf_in_set_on_numeric_field_compiles() {
        let pred = compile_json(r#"{"leaf":{"field":"amount","op":"in_set","value":[1,2,3]}}"#)
            .expect("should compile");
        assert_eq!(
            pred,
            Predicate::Leaf {
                field: FieldId::Amount,
                op: Op::InSet,
                value: Value::Set(vec![
                    ScalarValue::U64(1),
                    ScalarValue::U64(2),
                    ScalarValue::U64(3),
                ]),
            }
        );
    }

    #[test]
    fn and_or_not_nesting_compiles() {
        let pred = compile_json(
            r#"{"not":{"or":[
                {"leaf":{"field":"packet_type","op":"eq","value":3}},
                {"leaf":{"field":"status_code","op":"gte","value":500}}
            ]}}"#,
        )
        .expect("should compile");
        assert!(matches!(pred, Predicate::Not(_)));
    }

    #[test]
    fn session_sum_with_comparison_op_compiles() {
        let pred = compile_json(
            r#"{"session_sum":{"field":"amount","op":"gt","threshold":5000000}}"#,
        )
        .expect("should compile");
        assert_eq!(
            pred,
            Predicate::SessionSum {
                field: FieldId::Amount,
                filter: None,
                op: Op::Gt,
                threshold: 5_000_000,
            }
        );
    }

    #[test]
    fn session_count_with_filter_compiles() {
        let pred = compile_json(
            r#"{"session_count":{
                "filter":{"leaf":{"field":"packet_type","op":"eq","value":3}},
                "op":"gte",
                "threshold":10
            }}"#,
        )
        .expect("should compile");
        match pred {
            Predicate::SessionCount { filter, op, threshold } => {
                assert!(filter.is_some());
                assert_eq!(op, Op::Gte);
                assert_eq!(threshold, 10);
            }
            other => panic!("expected SessionCount, got {other:?}"),
        }
    }

    // ── error paths ──────────────────────────────────────────────────────

    #[test]
    fn unknown_field_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"nonsense","op":"eq","value":1}}"#);
        assert!(msg.contains("unknown field"), "got: {msg}");
    }

    #[test]
    fn unknown_op_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"amount","op":"nonsense","value":1}}"#);
        assert!(msg.contains("unknown op"), "got: {msg}");
    }

    #[test]
    fn string_value_against_numeric_field_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"amount","op":"eq","value":"not_a_number"}}"#);
        assert!(msg.contains("expects a number"), "got: {msg}");
    }

    #[test]
    fn numeric_value_against_string_field_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"function_name","op":"eq","value":42}}"#);
        assert!(msg.contains("expected a string value"), "got: {msg}");
    }

    #[test]
    fn packet_type_overflowing_u8_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"packet_type","op":"eq","value":256}}"#);
        assert!(msg.contains("does not fit in a u8"), "got: {msg}");
    }

    #[test]
    fn status_code_overflowing_u16_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"status_code","op":"eq","value":65536}}"#);
        assert!(msg.contains("does not fit in a u16"), "got: {msg}");
    }

    #[test]
    fn empty_set_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"amount","op":"in_set","value":[]}}"#);
        assert!(msg.contains("must not be empty"), "got: {msg}");
    }

    #[test]
    fn in_set_with_scalar_value_is_rejected() {
        // "in_set" demands an array even though 5 alone would otherwise be
        // a perfectly valid scalar for "amount".
        let msg = err_msg(r#"{"leaf":{"field":"amount","op":"in_set","value":5}}"#);
        assert!(msg.contains("requires an array value"), "got: {msg}");
    }

    #[test]
    fn non_set_op_with_array_value_is_rejected() {
        let msg = err_msg(r#"{"leaf":{"field":"amount","op":"eq","value":[1,2,3]}}"#);
        assert!(msg.contains("requires a scalar value"), "got: {msg}");
    }

    #[test]
    fn session_sum_rejects_in_set_op() {
        // decode_session_sum only recognizes the six comparison ops — in_set
        // would encode fine but fail to decode later, so compile() must
        // catch it instead of deferring to a runtime decode failure.
        let msg = err_msg(r#"{"session_sum":{"field":"amount","op":"in_set","threshold":5}}"#);
        assert!(msg.contains("not valid on session_sum"), "got: {msg}");
    }

    #[test]
    fn session_count_rejects_not_in_set_op() {
        let msg = err_msg(r#"{"session_count":{"op":"not_in_set","threshold":5}}"#);
        assert!(msg.contains("not valid on session_sum"), "got: {msg}");
    }

    #[test]
    fn malformed_json_is_rejected() {
        assert!(compile_json("not json at all").is_err());
    }

    // ── shape validation (folded into compile(), not just decode-time) ────

    #[test]
    fn session_sum_filter_with_nested_session_count_is_rejected() {
        // A filter is evaluated per-packet; evaluate() treats a nested
        // aggregate as an unconditional `true`, so without this check the
        // filter would silently match every packet instead of restricting
        // anything. See eval.rs's validate_predicate_shape, which compile()
        // now runs before ever returning a Predicate.
        let msg = err_msg(
            r#"{"session_sum":{
                "field":"amount",
                "filter":{"session_count":{"op":"lt","threshold":5}},
                "op":"lt",
                "threshold":10000
            }}"#,
        );
        assert!(msg.contains("nested session-aggregate"), "got: {msg}");
    }

    #[test]
    fn session_count_filter_with_nested_session_sum_is_rejected() {
        let msg = err_msg(
            r#"{"session_count":{
                "filter":{"session_sum":{"field":"amount","op":"lt","threshold":100}},
                "op":"lt",
                "threshold":10
            }}"#,
        );
        assert!(msg.contains("nested session-aggregate"), "got: {msg}");
    }

    #[test]
    fn or_mixing_leaf_and_session_aggregate_is_rejected_by_compile() {
        // compile() now runs validate_predicate_shape, so the Or/per-packet
        // vs session-aggregate mixing bug (eval.rs) is caught here too, not
        // only by a separate call the caller might forget to make.
        let msg = err_msg(
            r#"{"or":[
                {"leaf":{"field":"amount","op":"lte","value":1000000}},
                {"session_sum":{"field":"amount","op":"lt","threshold":10000}}
            ]}"#,
        );
        assert!(msg.contains("may not mix"), "got: {msg}");
    }

    #[test]
    fn session_sum_filter_pure_per_packet_compiles() {
        // The same shape, minus the nested aggregate, must still compile —
        // confirms the new check rejects the aggregate specifically, not
        // filters in general.
        let pred = compile_json(
            r#"{"session_sum":{
                "field":"amount",
                "filter":{"leaf":{"field":"packet_type","op":"eq","value":5}},
                "op":"lt",
                "threshold":10000
            }}"#,
        )
        .expect("should compile");
        assert!(matches!(pred, Predicate::SessionSum { filter: Some(_), .. }));
    }

    // ── wire-format length limits (u8/u16 length-prefix overflow) ─────────

    #[test]
    fn and_with_too_many_children_is_rejected() {
        let children: Vec<String> = (0..=u8::MAX as u32)
            .map(|i| format!(r#"{{"leaf":{{"field":"packet_type","op":"eq","value":{}}}}}"#, i % 256))
            .collect();
        let json = format!(r#"{{"and":[{}]}}"#, children.join(","));
        let msg = err_msg(&json);
        assert!(msg.contains("may not have more than"), "got: {msg}");
    }

    #[test]
    fn and_at_exactly_the_child_limit_compiles() {
        let children: Vec<String> = (0..u8::MAX as u32)
            .map(|i| format!(r#"{{"leaf":{{"field":"packet_type","op":"eq","value":{}}}}}"#, i % 256))
            .collect();
        let json = format!(r#"{{"and":[{}]}}"#, children.join(","));
        let pred = compile_json(&json).expect("should compile at exactly the limit");
        match pred {
            Predicate::And(c) => assert_eq!(c.len(), u8::MAX as usize),
            other => panic!("expected And, got {other:?}"),
        }
    }

    #[test]
    fn in_set_with_too_many_entries_is_rejected() {
        let entries: Vec<String> = (0..=u8::MAX as u32).map(|i| i.to_string()).collect();
        let json = format!(
            r#"{{"leaf":{{"field":"amount","op":"in_set","value":[{}]}}}}"#,
            entries.join(",")
        );
        let msg = err_msg(&json);
        assert!(msg.contains("may not have more than"), "got: {msg}");
    }

    #[test]
    fn function_name_over_u16_length_is_rejected() {
        let long = "a".repeat(u16::MAX as usize + 1);
        let json = format!(r#"{{"leaf":{{"field":"function_name","op":"eq","value":"{long}"}}}}"#);
        let msg = err_msg(&json);
        assert!(msg.contains("exceeds the wire format's"), "got: {msg}");
    }

    #[test]
    fn function_name_at_exactly_u16_length_compiles() {
        let long = "a".repeat(u16::MAX as usize);
        let json = format!(r#"{{"leaf":{{"field":"function_name","op":"eq","value":"{long}"}}}}"#);
        compile_json(&json).expect("should compile at exactly the limit");
    }
}
