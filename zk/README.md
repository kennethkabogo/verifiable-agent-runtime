---
license: apache-2.0
pretty_name: SP1 zkVM Predicate Cycle Costs
tags:
  - zkvm
  - sp1
  - cycle-counting
  - cost-model
  - zero-knowledge
  - benchmarks
size_categories:
  - n<1K
task_categories:
  - other
---

# SP1 zkVM Predicate Cycle Costs

Empirical cycle counts for a structured predicate evaluator running inside the
[SP1 zkVM](https://github.com/succinctlabs/sp1). 90 rows covering 10 predicate
shapes × 9 trace sizes, with formula predictions and signed deltas.

Collected as part of the VAR protocol's adversarial cost-model stress-test
(October 2026). The methodology and formula derivation are documented in
[docs/note-cycle-formula.md](https://github.com/kennethkabogo/verifiable-agent-runtime/blob/main/docs/note-cycle-formula.md).

---

## Dataset at a Glance

| Property | Value |
|---|---|
| Rows | 90 (+ 1 header) |
| Predicate shapes | 10 |
| n-values | 1, 5, 10, 50, 100, 500, 1 000, 5 000, 10 000 |
| SP1 version | sp1-sdk (ELF baked at build time) |
| Measurement tool | `report.total_instruction_count()` |
| Formula | Upper bound: `18 000 + n×970 + Σbytes + n×8×inset_elems + n×106×leaves` |

---

## Columns

| Column | Type | Description |
|---|---|---|
| `label` | string | Human-readable predicate shape and trace variant (RFC 4180 quoted; labels contain commas) |
| `n` | int | Number of packets in the trace |
| `total_bytes` | int | Sum of wire-encoded sizes across all n packets (2-byte header + length-prefixed fields) |
| `leaves` | int | Number of predicate leaves (used in formula as worst-case; Or short-circuit may reduce actual count) |
| `inset` | int | Sum of set sizes across all InSet/NotInSet leaves in the predicate |
| `predicted` | int | Formula upper bound (cycles) |
| `actual` | int | Measured SP1 instruction count (`report.total_instruction_count()`) |
| `delta_pct` | float | `(actual − predicted) / predicted × 100`; negative = formula over-predicts (valid upper bound) |

---

## Predicate Shapes

| Label prefix | Shape | Leaves | Notes |
|---|---|---|---|
| `And[Amount<=1M, FnName!=withdraw]` | And[Leaf, Leaf] | 2 | Baseline; no short-circuit possible |
| `Or[...] sc` | Or[Leaf, Leaf] | 2 | Left always true → short-circuit; 1 leaf evaluated |
| `Or[...] full` | Or[Leaf, Leaf] | 2 | Left always false → full evaluation; 2 leaves |
| `Not[FnName==withdraw]` | Not[Leaf] | 1 | Negation wrapper |
| `And[Or[...], FnName!=withdraw]` | And[Or[L,L], L] | 3 | Depth-2 mixed; inner Or may short-circuit |
| `Or[And[...], And[...]]` | Or[And[L,L], And[L,L]] | 4 | Depth-2 Or-of-Ands; left And always true |
| `And[Amount<=1M, SessionSum<cap]` | And[Leaf, SessionSum] | 2 | Aggregate leaf (running sum across trace) |
| `InSet[fname, 2 elems] miss` | InSet[Leaf] | 1 | Set membership; function_name never in set |
| `InSet[fname, 5 elems] miss` | InSet[Leaf] | 1 | As above, 5-element set |
| `InSet[fname, 20 elems] miss` | InSet[Leaf] | 1 | As above, 20-element set |

---

## Known Limitations and Formula Gaps

### Or short-circuit (bounded range gap)

Rust `||` short-circuits: `Or(left, right)` skips `right` when `left` is true.
`leaves_evaluated` is value-dependent; the formula uses `leaf_count` (worst-case).
This makes the formula a valid upper bound, but actual cycles may be 0–12% lower
depending on trace values. The gap scales as `n × 106 × skipped_leaves`.

The ZK verifier does not receive packet values and cannot observe which branches
short-circuited. The upper bound is therefore the only sound quantity for
on-chain cycle budgets.

### InSet per-packet coefficient (deterministic convergent gap)

The formula's `n × 8 × inset_elems` term has the wrong structure.
Actual InSet lookup is O(1) per packet regardless of set size (hash-based);
the true per-packet leaf cost is ~34 cycles, not `8 × k` cycles.

The resulting error converges to a predictable ceiling:

```
InSet asymptotic error ≈ -(8×k - 34) / formula_rate_per_packet
```

For InSet[20]: predicted ceiling −18.2%, observed at n=10 000: −18.34%.

Unlike the Or gap, this error is deterministic — the same on every trace
regardless of packet values. A corrected InSet formula would use
`C_setup(k) + n × 34`, where `C_setup ≈ 375 × k` (conservative upper bound).

### InSet hit-case not covered

All InSet rows use miss traces (function_name never in the set). Hit-case
behavior (early exit on match) is not characterized here.

### C_setup not precisely fitted

InSet setup cost (hash set construction) grows with set size but is not
cleanly linear per element. Observed rough values: ~700 (k=2), ~3 000 (k=5),
~7 500 (k=20). A controlled benchmark varying only set size is needed
for a precise fit.

---

## Reproducing

The benchmark binary is [`zk/host/src/cycles.rs`](https://github.com/kennethkabogo/verifiable-agent-runtime/blob/main/zk/host/src/cycles.rs) in the VAR repository.

```sh
cargo run --bin cycles --release
```

Output is written to `zk/cycles_results.csv`. Requires the SP1 ELF at
`zk/fixtures/apex-predicate-program.elf`.

---

## Citation

If you use this dataset, please cite the methodology note:

```
VAR Protocol. "VAR Cycle Cost Formula — Empirical Derivation and Bounds."
October 2026. https://github.com/kennethkabogo/verifiable-agent-runtime
```
