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
            JsonScalar::Str(s) => Ok(ScalarValue::Bytes(s.clone().into_bytes())),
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
            let scalars = items
                .iter()
                .map(|js| to_scalar(field, js))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Value::Set(scalars))
        }
    }
}

/// Compiles a human-authored PolicySpec into the wire-format Predicate.
///
/// Does not encode to bytes — the caller should call `.encode()` on the
/// result and run it through `apex_predicate_lib::eval::validate_predicate_shape`
/// before trusting it (see main.rs), so a malformed shape is caught here,
/// at authoring time, rather than by evaluate_all's panic deep in a
/// request-handling path.
pub fn compile(spec: &PolicySpec) -> Result<Predicate, Box<dyn Error>> {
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
        PolicySpec::And(children) => {
            Predicate::And(children.iter().map(compile).collect::<Result<_, _>>()?)
        }
        PolicySpec::Or(children) => {
            Predicate::Or(children.iter().map(compile).collect::<Result<_, _>>()?)
        }
        PolicySpec::Not(inner) => Predicate::Not(Box::new(compile(inner)?)),
        PolicySpec::SessionSum {
            field,
            filter,
            op,
            threshold,
        } => Predicate::SessionSum {
            field: parse_field(field)?,
            filter: match filter {
                Some(f) => Some(Box::new(compile(f)?)),
                None => None,
            },
            op: parse_session_op(op)?,
            threshold: *threshold,
        },
        PolicySpec::SessionCount {
            filter,
            op,
            threshold,
        } => Predicate::SessionCount {
            filter: match filter {
                Some(f) => Some(Box::new(compile(f)?)),
                None => None,
            },
            op: parse_session_op(op)?,
            threshold: *threshold,
        },
    })
}
