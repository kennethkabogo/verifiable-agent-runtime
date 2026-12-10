//! C ABI bridge for apex-predicate-lib, linked into the VAR gateway (Zig) as
//! a cdylib so the real-time `/compute` and `/exec` gates evaluate requests
//! with the exact same predicate-evaluation code the SP1 circuit uses for the
//! retrospective proof. No logic is reimplemented on the Zig side — only
//! marshalling.
//!
//! Handle model: `apex_policy_load` decodes+validates once and returns an
//! opaque `*mut Predicate`. `apex_session_new` *clones* the predicate out of
//! that handle into its own `Session`, so a session never aliases the policy
//! handle's memory — freeing the policy handle afterward (or never freeing
//! it, since the gateway loads one policy for its whole process lifetime)
//! cannot leave a session with a dangling pointer.
//!
//! Panic safety: `evaluate_all` calls `validate_predicate_shape` and panics
//! if the shape is invalid. That invariant is established once at
//! `apex_policy_load` (which rejects an invalid shape before a handle is
//! ever returned) and the `Predicate` is never mutated afterward, so the
//! panic path should be unreachable — but unwinding across an `extern "C"`
//! boundary aborts the whole process by default, which would turn a latent
//! bug here into a denial-of-service against the gateway. `apex_session_check`
//! wraps the evaluation in `catch_unwind` and fails closed (-1) instead.

use apex_predicate_lib::eval::evaluate_all;
use apex_predicate_lib::types::{Packet, Predicate};
use std::cell::RefCell;
use std::ffi::CString;
use std::os::raw::c_char;
use std::panic;
use std::slice;

thread_local! {
    static LAST_ERROR: RefCell<Option<CString>> = RefCell::new(None);
}

fn set_last_error(msg: impl Into<Vec<u8>>) {
    // CString::new fails only on an embedded NUL; our error strings never
    // contain one, but fall back to a fixed message rather than unwrap.
    let c = CString::new(msg).unwrap_or_else(|_| {
        CString::new("apex-predicate-ffi: error message contained a NUL byte").unwrap()
    });
    LAST_ERROR.with(|cell| *cell.borrow_mut() = Some(c));
}

/// Returns the last error set on this thread, or null if none.
/// The returned pointer is valid only until the next apex_* call on the
/// same thread — copy it out immediately if you need it to outlive that.
#[no_mangle]
pub extern "C" fn apex_last_error_message() -> *const c_char {
    LAST_ERROR.with(|cell| match &*cell.borrow() {
        Some(c) => c.as_ptr(),
        None => std::ptr::null(),
    })
}

/// A loaded, shape-validated policy. One per running gateway process
/// (loaded once at startup from VAR_POLICY_PATH) — sessions clone out of it.
pub struct Policy {
    predicate: Predicate,
}

/// Running evaluation state for one gateway session. Accumulates the full
/// packet trace so `evaluate_all` (shared with the SP1 circuit) can be
/// called unchanged on every check — no incremental/aggregate logic is
/// reimplemented here.
pub struct Session {
    predicate: Predicate,
    packets: Vec<Packet>,
}

/// Hard cap on packets accumulated per session. Bounds memory growth from
/// a pathologically long-lived session; ordinary sessions never approach it.
/// Once hit, `apex_session_check` fails closed (-1) rather than growing
/// without bound.
const MAX_SESSION_PACKETS: usize = 1_000_000;

/// Defense-in-depth cap on a single `function_name`/`endpoint` field's byte
/// length. The Zig callers already bound request size well below this
/// (16 KiB per HTTP request, 64 KiB per vsock line) before it ever reaches
/// this FFI boundary, but that cap lives in a different language on the
/// other side of the ABI — this one holds even if a future caller doesn't
/// enforce it, so `MAX_SESSION_PACKETS` can't be paired with unbounded
/// per-packet fields to blow up session memory.
const MAX_FIELD_LEN: usize = 65_536;

/// Decodes and shape-validates a policy from its wire-format bytes
/// (the output of `apex-policy compile`). Returns null on any failure —
/// call `apex_last_error_message()` for why. Caller owns the returned
/// handle and must pass it to `apex_policy_free` exactly once.
#[no_mangle]
pub unsafe extern "C" fn apex_policy_load(bytes: *const u8, len: usize) -> *mut Policy {
    if bytes.is_null() {
        set_last_error("apex_policy_load: bytes is null");
        return std::ptr::null_mut();
    }
    let buf = slice::from_raw_parts(bytes, len);
    let predicate = match Predicate::decode(buf) {
        Ok(p) => p,
        Err(e) => {
            set_last_error(format!("policy decode failed: {e}"));
            return std::ptr::null_mut();
        }
    };
    if let Err(e) = apex_predicate_lib::eval::validate_predicate_shape(&predicate) {
        set_last_error(format!("policy shape invalid: {e}"));
        return std::ptr::null_mut();
    }
    Box::into_raw(Box::new(Policy { predicate }))
}

/// Frees a policy handle. Safe to call with null (no-op).
#[no_mangle]
pub unsafe extern "C" fn apex_policy_free(policy: *mut Policy) {
    if !policy.is_null() {
        drop(Box::from_raw(policy));
    }
}

/// Starts a new session bound to (a clone of) the given policy. Returns
/// null if `policy` is null.
#[no_mangle]
pub unsafe extern "C" fn apex_session_new(policy: *const Policy) -> *mut Session {
    if policy.is_null() {
        set_last_error("apex_session_new: policy is null");
        return std::ptr::null_mut();
    }
    let predicate = (*policy).predicate.clone();
    Box::into_raw(Box::new(Session {
        predicate,
        packets: Vec::new(),
    }))
}

/// Frees a session handle. Safe to call with null (no-op).
#[no_mangle]
pub unsafe extern "C" fn apex_session_free(session: *mut Session) {
    if !session.is_null() {
        drop(Box::from_raw(session));
    }
}

/// Appends one packet to the session's trace and re-evaluates the policy
/// over the full trace so far (per-packet constraints AND session-level
/// aggregates, exactly as the SP1 circuit would for a retrospective proof
/// over the same trace).
///
/// `function_name`/`endpoint` are read only when the corresponding
/// `has_*` flag is set; pass null/0 otherwise. Byte slices are copied
/// before this function returns — the caller retains ownership of the
/// buffers and may free/reuse them immediately after the call.
///
/// Returns:
///   1  — compliant, allow the action
///   0  — violates the policy, deny the action
///  -1  — internal error (null session, session packet cap exceeded, or an
///        unexpected panic in the evaluator); callers MUST treat this as a
///        deny, not as "unknown" — fail closed.
#[no_mangle]
pub unsafe extern "C" fn apex_session_check(
    session: *mut Session,
    packet_type: u8,
    has_function_name: bool,
    function_name: *const u8,
    function_name_len: usize,
    has_amount: bool,
    amount: u64,
    has_endpoint: bool,
    endpoint: *const u8,
    endpoint_len: usize,
    has_status_code: bool,
    status_code: u16,
) -> i32 {
    if session.is_null() {
        set_last_error("apex_session_check: session is null");
        return -1;
    }
    let session = &mut *session;

    if session.packets.len() >= MAX_SESSION_PACKETS {
        set_last_error("apex_session_check: session packet cap exceeded");
        return -1;
    }
    if (has_function_name && function_name_len > MAX_FIELD_LEN)
        || (has_endpoint && endpoint_len > MAX_FIELD_LEN)
    {
        set_last_error("apex_session_check: field exceeds MAX_FIELD_LEN");
        return -1;
    }

    let packet = Packet {
        packet_type,
        function_name: if has_function_name {
            Some(slice::from_raw_parts(function_name, function_name_len).to_vec())
        } else {
            None
        },
        amount: if has_amount { Some(amount) } else { None },
        endpoint: if has_endpoint {
            Some(slice::from_raw_parts(endpoint, endpoint_len).to_vec())
        } else {
            None
        },
        status_code: if has_status_code { Some(status_code) } else { None },
    };
    session.packets.push(packet);

    let predicate = &session.predicate;
    let packets = &session.packets;
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| evaluate_all(predicate, packets)));
    let outcome = match result {
        Ok(true) => 1,
        Ok(false) => 0,
        Err(_) => {
            set_last_error("apex_session_check: evaluator panicked (fail closed)");
            -1
        }
    };

    // Only a compliant packet becomes part of the session's durable trace.
    // Session-level aggregates (e.g. SessionSum) are monotonic, so if a
    // denied/erroring packet stayed in the trace it would permanently trip
    // the aggregate for every later check in this session — and since one
    // `PolicyGate` session is shared by the whole gateway process across all
    // callers, a single over-threshold request would turn into a standing
    // denial of service for every other caller for the rest of the
    // process's life. Rolling it back means a denial applies only to the
    // packet that triggered it.
    if outcome != 1 {
        session.packets.pop();
    }

    outcome
}

/// Returns the byte length of the serialized trace for this session (a sizing
/// call before `apex_session_export_trace`), or -1 on error.
#[no_mangle]
pub unsafe extern "C" fn apex_session_trace_len(session: *const Session) -> i64 {
    if session.is_null() {
        set_last_error("apex_session_trace_len: session is null");
        return -1;
    }
    let packets = &(*session).packets;
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| bincode::serialize(packets)));
    match result {
        Ok(Ok(bytes)) => bytes.len() as i64,
        Ok(Err(e)) => {
            set_last_error(format!("apex_session_trace_len: serialize failed: {e}"));
            -1
        }
        Err(_) => {
            set_last_error("apex_session_trace_len: serializer panicked (fail closed)");
            -1
        }
    }
}

/// Copies the bincode-serialized packet trace into `buf[0..len]`.
/// Call `apex_session_trace_len` first to size the buffer.
/// Returns 0 on success, -1 on error — call `apex_last_error_message` for why.
#[no_mangle]
pub unsafe extern "C" fn apex_session_export_trace(
    session: *const Session,
    buf: *mut u8,
    len: usize,
) -> i32 {
    if session.is_null() {
        set_last_error("apex_session_export_trace: session is null");
        return -1;
    }
    if buf.is_null() {
        set_last_error("apex_session_export_trace: buf is null");
        return -1;
    }
    let packets = &(*session).packets;
    let result = panic::catch_unwind(panic::AssertUnwindSafe(|| bincode::serialize(packets)));
    let bytes = match result {
        Ok(Ok(b)) => b,
        Ok(Err(e)) => {
            set_last_error(format!("apex_session_export_trace: serialize failed: {e}"));
            return -1;
        }
        Err(_) => {
            set_last_error("apex_session_export_trace: serializer panicked (fail closed)");
            return -1;
        }
    };
    if bytes.len() > len {
        set_last_error(format!(
            "apex_session_export_trace: buffer too small ({} < {})",
            len,
            bytes.len(),
        ));
        return -1;
    }
    std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf, bytes.len());
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_predicate_lib::types::{FieldId, Op, Value};

    fn amount_leq_policy_bytes(threshold: u64) -> Vec<u8> {
        Predicate::Leaf {
            field: FieldId::Amount,
            op: Op::Lte,
            value: Value::Scalar(apex_predicate_lib::types::ScalarValue::U64(threshold)),
        }
        .encode()
    }

    #[test]
    fn load_and_check_allow_then_deny() {
        let bytes = amount_leq_policy_bytes(1_000);
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            assert!(!policy.is_null());

            let session = apex_session_new(policy);
            assert!(!session.is_null());

            let allow = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 500, false, std::ptr::null(), 0,
                false, 0,
            );
            assert_eq!(allow, 1);

            let deny = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 5_000, false, std::ptr::null(),
                0, false, 0,
            );
            assert_eq!(deny, 0);

            apex_session_free(session);
            apex_policy_free(policy);
        }
    }

    #[test]
    fn load_rejects_garbage_bytes() {
        let bytes = [0xFFu8; 4];
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            assert!(policy.is_null());
            let msg = apex_last_error_message();
            assert!(!msg.is_null());
        }
    }

    #[test]
    fn load_rejects_invalid_shape() {
        // Or(per-packet leaf, SessionSum) — the same mixing bug
        // validate_predicate_shape exists to catch (see eval.rs).
        let bytes = Predicate::Or(vec![
            Predicate::Leaf {
                field: FieldId::Amount,
                op: Op::Lte,
                value: Value::Scalar(apex_predicate_lib::types::ScalarValue::U64(1_000_000)),
            },
            Predicate::SessionSum {
                field: FieldId::Amount,
                filter: None,
                op: Op::Lt,
                threshold: 10_000,
            },
        ])
        .encode();
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            assert!(policy.is_null());
        }
    }

    #[test]
    fn session_tracks_aggregate_across_calls() {
        // session_sum < 1000 across the whole session, not just one packet.
        let bytes = Predicate::SessionSum {
            field: FieldId::Amount,
            filter: None,
            op: Op::Lt,
            threshold: 1_000,
        }
        .encode();
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            let session = apex_session_new(policy);

            let first = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 600, false, std::ptr::null(), 0,
                false, 0,
            );
            assert_eq!(first, 1); // 600 < 1000

            let second = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 600, false, std::ptr::null(), 0,
                false, 0,
            );
            assert_eq!(second, 0); // 600 + 600 = 1200, not < 1000

            apex_session_free(session);
            apex_policy_free(policy);
        }
    }

    #[test]
    fn denied_packet_does_not_poison_future_checks() {
        // session_sum < 1000. A single over-threshold packet must be denied
        // for itself without permanently tripping the aggregate for every
        // packet checked afterward.
        let bytes = Predicate::SessionSum {
            field: FieldId::Amount,
            filter: None,
            op: Op::Lt,
            threshold: 1_000,
        }
        .encode();
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            let session = apex_session_new(policy);

            let over = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 5_000, false, std::ptr::null(),
                0, false, 0,
            );
            assert_eq!(over, 0);

            let after = apex_session_check(
                session, 0x05, false, std::ptr::null(), 0, true, 600, false, std::ptr::null(), 0,
                false, 0,
            );
            // Would have been denied forever pre-fix, since the 5_000 packet
            // would have stayed in the trace and kept the sum over threshold.
            assert_eq!(after, 1);

            apex_session_free(session);
            apex_policy_free(policy);
        }
    }

    #[test]
    fn oversized_field_fails_closed() {
        let bytes = amount_leq_policy_bytes(1_000_000);
        unsafe {
            let policy = apex_policy_load(bytes.as_ptr(), bytes.len());
            let session = apex_session_new(policy);

            let huge = vec![b'a'; MAX_FIELD_LEN + 1];
            let r = apex_session_check(
                session, 0x05, true, huge.as_ptr(), huge.len(), false, 0, false,
                std::ptr::null(), 0, false, 0,
            );
            assert_eq!(r, -1);

            apex_session_free(session);
            apex_policy_free(policy);
        }
    }

    #[test]
    fn null_session_fails_closed() {
        unsafe {
            let r = apex_session_check(
                std::ptr::null_mut(),
                0x01,
                false,
                std::ptr::null(),
                0,
                false,
                0,
                false,
                std::ptr::null(),
                0,
                false,
                0,
            );
            assert_eq!(r, -1);
        }
    }

    #[test]
    fn null_policy_fails_session_new() {
        unsafe {
            let session = apex_session_new(std::ptr::null());
            assert!(session.is_null());
        }
    }
}
