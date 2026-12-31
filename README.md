# `radix-kv-scheduler` (`rkv-sim`)

Offline, deterministic, zero-dependency Rust 2021 library and CLI (`rkv-sim`, `v0.2.0`, MSRV `1.89.0`) modeling fixed-capacity paged KV-block caching with copy-on-write (CoW) radix-tree prefix sharing, `O(1)` sequence forking, reference-counted pin leases, atomic LIFO rollback, multi-tenant fair-share quota isolation, multi-tier `HBM -> DRAM -> NVMe` offloading, disaggregated Prefill/Decode (P/D) chunked routing and scheduling, strict JSONL workload replay, and an independent pointer-free flat-table reference oracle.

![Architecture](docs/assets/architecture.svg)

## Deterministic Policy Comparison

All plotted numbers below are exact integer semantic outputs from `rkv-sim bench --suite all --iterations 1`, verified continuously by integration tests against live engine outputs (zero wall-clock timing numbers are included in parity checks).

![Policy Comparison](docs/assets/policy-comparison.svg)

## Safety & Determinism Posture

- `#![forbid(unsafe_code)]` across library, CLI binary, and all integration tests.
- Zero external crates (`std` only; zero external dependencies in `Cargo.lock`), zero network access, zero threads, zero randomness (`BTreeMap`/`BTreeSet` everywhere), integer-only canonical JSON output (`hit_rate_bps` and `fairness_index_bps` in basis points).
- Strictly iterative tree walks (`pin_block`, `unpin_block`, `FlatLru` orphan detachment, ancestor attribution, prefix probes, and `check_invariants`) — linear chains up to `MAX_CAPACITY = 65_536` cannot overflow the call stack.
- Checked integer arithmetic on all trace-driven persistent counters (`clock`, `alloc_seq`, `committed_input_tokens`, `seq.total_tokens`, `Stats`, tick/ready-tick/wait counters, tiered latency/byte totals, and Jain's `u128` index) and on pin/refcount and depth increments, failing closed with `ERR_ARITH_OVERFLOW`; `hit_rate_bps` and the static `--verify-oracle` budget checks also use checked arithmetic (the budget checks fail closed with `ERR_LIMIT_ORACLE_BOUNDS`, and `hit_rate_bps` falls back to `0` on unreachable overflow). Remaining arithmetic is widening `i128` comparison deltas, cap-bounded slice/loop indices and tallies, guarded or `saturating_sub` decrements (including saturating DRR deficit debits when serving guarded requests), and FIPS 180-4 modular SHA-256 arithmetic.
- Byte-for-byte `rkv-sim/v1` backward compatibility across `run`, `compare`, and `validate`, enforced by SHA-256 golden regression tests (`tests/v1_compat_golden.rs`).

## `v0.2.0` Scheduling Engines

1. **Multi-Tenant Fair-Share KV Quota & Starvation-Free Scheduler (`src/tenant.rs`)**:
   - Bijective per-tenant local ID namespace (`"{tenant_id}/{local_id}"`) preventing cross-tenant handle collisions or unauthorized `UNPIN`/`RELEASE`.
   - Full lease and sequence pin attribution with dual charging: full-charge hard quotas enforced atomically via `Scheduler::apply_checked` (reusing `UndoLog` rollback) plus exact integer proportional `fair_share_milli` (`sum_T fair_share_milli(T) == 1_000 * unique_pinned_blocks`) for soft quotas and tie-breaks.
   - Two-band priority aging with least-recently-served guarded ordering (bounding head wait to `max_starvation_ticks + (tenant_count - 1)` when all queued heads are feasible without contention, plus freeing/bypass ticks under capacity contention), weighted Deficit Round Robin (DRR) within the same effective-priority band (priority strictly dominates DRR), Jain's fairness index over all demanding tenants (returning `10_000` when all demanding tenants have zero served tokens), OOM capacity reservation with zero-progress fallback for dependent allocating sequences (such as `[APPEND s, RELEASE s]`), dependency-safe `Release`/`Unpin` bypass, stall detection, chain-scoped quota & OOM blocked-head memoization, and a deterministic Stage-7 trial-ingest walked-token work cap (`MAX_TRIAL_WALKED_TOKENS = 16 * MAX_TOTAL_TOKENS = 16_777_216`).
2. **Multi-Tier `HBM -> DRAM -> NVMe` Eviction & Offload Simulator (`src/tiered.rs`)**:
   - Composes directly atop `Scheduler::apply_with_trace` (zero duplicated ingest logic).
   - Supports `Exclusive` and opportunistic warm-copy `Inclusive` tiering, `DemoteOnEvict`, `SelectivePrefixDepth`, and `WriteThrough` (`Inclusive` + `dram_capacity >= 1`) policies, `Lru` and `PrefixDepthLru` cold-tier eviction, idempotent `ColdTier::upsert` (safe at zero capacity), causal parent+token promotion verification, exact integer latency/bandwidth accounting, and 3-tier block conservation invariants.
3. **Disaggregated Prefill/Decode (P/D) Chunked Scheduler & Router (`src/disagg.rs`)**:
   - Models `P` prefill workers and `D` decode workers with `RoundRobin`, `LeastLoaded`, and load-skew-capped `PrefixAffinity` routing.
   - Starvation-free two-band prefill aging, chunked prefill token budgets, delta (missing-block) KV-transfer accounting with immediate fallback decode-worker re-selection on OOM (reusing the elapsed transfer window while recording exact delta blocks on the accepting worker), collision-free request-unique synthetic decode tokens (`[0x8000_0000, 0xC000_0000)`), unified static-importance recompute preemption with unconditional immunity for the globally oldest incomplete request `r*`, `O(1)` idle event fast-forward, and nearest-rank integer TTFT/TPOT percentiles.

## CLI Usage

```bash
# v0.1 (rkv-sim/v1) — RKV1 traces
rkv-sim run --trace path/to/trace.rkv --policy prefix_lru --verify-oracle
rkv-sim compare --trace - --verify-oracle < trace.rkv
rkv-sim validate --trace path/to/trace.rkv

# v0.2 (rkv-sim/v2) — JSONL workload replay, side-by-side compare, and deterministic bench
rkv-sim replay --trace path/to/workload.jsonl [--policy prefix_lru|flat_lru] [--routing round_robin|least_loaded|prefix_affinity] [--allow-oom-refusal]
rkv-sim compare-jsonl --trace path/to/workload.jsonl [--allow-oom-refusal]
rkv-sim bench --suite all --iterations 3
```

### Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success (`status: "ok"`, `error: null`) |
| `2` | Stages 1–6: CLI usage/flags, I/O & byte cap, encoding, line framing/caps, header/JSONL/command parse, or `--verify-oracle` static bounds |
| `3` | Stage 7: Runtime error (`ERR_OOM_ALL_PINNED`, `ERR_QUOTA_EXCEEDED`, `ERR_LIMIT_SIM_TICKS`, `ERR_LIMIT_TRIAL_WORK`, unknown/duplicate handle, limits, arithmetic overflow) with preserved pre-failure state |
| `4` | Stage 8: Invariant violation or oracle parity mismatch |

In `compare` and `compare-jsonl`, Stage 8 (exit `4`) takes precedence over Stage 7 (exit `3`) across compared runs; top-level `error` comes from the primary variant failing at the winning stage. Non-UTF-8 `argv` is validated before subcommand dispatch and exits `2` with `rkv-sim/v1` `ERR_CLI_USAGE`.

## Trace Format (RKV1)

Input must be valid UTF-8 with no NUL (`0x00`) bytes and no bare CR (`\r` not followed by `\n`). Blank lines and full-line `#` comments are ignored; inline comments are rejected.

```ebnf
trace    = { blank_or_comment eol } header { eol ( blank_or_comment | command ) } [ eol ] ;
eol      = "\n" | "\r\n" ;
ws       = ( " " | "\t" ) { " " | "\t" } ;
opt_ws   = { " " | "\t" } ;
blank_or_comment = opt_ws [ "#" { utf8_non_eol } ] ;
header   = opt_ws "RKV1" ws "capacity=" uint32 ws "block_size=" uint32 ws "policy=" policy opt_ws ;
policy   = "flat_lru" | "prefix_lru" ;
command  = opt_ws ( ( "ADMIT" | "APPEND" ) ws id ws uint32 { ws uint32 }
                  | "FORK" ws id ws id
                  | "PIN" ws id ws id
                  | "UNPIN" ws id
                  | "RELEASE" ws id ) opt_ws ;
id       = ascii_alpha { ascii_alnum | "_" | "-" } ;  (* 1..=64 ASCII bytes *)
uint32   = "0" | ( "1".."9" { "0".."9" } ) ;          (* 0..=4_294_967_295, no leading zeros *)
```

Static caps (Stages 2–6, exit `2`): `<= 1_048_576` bytes, `<= 65_536` lines, `<= 8_192` bytes/line payload, `capacity` in `1..=65_536`, `block_size` in `1..=256`, `<= 16_384` commands, `<= 1_024` tokens/command, and `<= 1_048_576` cumulative tokens. Runtime limits (Stage 7, exit `3`): `<= 4_096` active sequences and `<= 4_096` active leases.

## JSONL Workload Format (`rkv-workload/v1`)

`replay` and `compare-jsonl` accept strict RFC-8259 integer-only JSONL traces (UTF-8 without BOM, zero NUL/bare CR, `<= 1_048_576` bytes, `<= 65_536` lines, `<= 16_384` bytes/line, JSON nesting depth `<= 16`, unescaped duplicate-key rejection, mode-scoped field allowlists).

The first non-blank line must be a unique `config` record specifying `"schema": "rkv-workload/v1"` and `"mode": "single" | "tenant" | "tiered" | "disagg"`:

```json
{"schema":"rkv-workload/v1","type":"config","mode":"disagg","prefill_workers":2,"decode_workers":1,"prefill_capacity":8,"decode_capacity":8,"block_size":4,"chunk_token_budget":16,"max_decode_batch":8,"routing":"prefix_affinity"}
{"type":"request","request_id":"r1","tenant_id":"a1","arrival_tick":0,"priority":3,"prompt_tokens":[1,2,3,4,5,6,7,8],"max_decode_tokens":2}
```

Anti-DoS static, footprint & runtime work caps:
- `<= 16_384` records, `<= 1_024` tokens per command/prompt, `<= 1_048_576` cumulative tokens
- Total simulated slot footprint bounded at Stage 5 (validated purely numerically with zero throwaway engine allocation): `capacity <= 65_536` (`single`/`tenant`), `hbm_capacity + dram_capacity + nvme_capacity <= 196_608` (`tiered`), and `prefill_workers * prefill_capacity + decode_workers * decode_capacity <= 262_144` (`MAX_DISAGG_TOTAL_SLOTS`, `disagg`)
- `arrival_tick <= 100_000`, `max_decode_tokens <= 4_096` per request, cumulative `max_decode_tokens <= 65_536`
- `tick.count` in `1..=4_096`, cumulative explicit `tick.count <= 65_536`
- Runtime simulation step ceiling `MAX_SIM_TICKS = 200_000` (`ERR_LIMIT_SIM_TICKS`)
- Runtime tenant trial-ingest work ceiling `MAX_TRIAL_WALKED_TOKENS = 16 * MAX_TOTAL_TOKENS = 16_777_216` walked tokens per replay (`ERR_LIMIT_TRIAL_WORK`, Stage 7)
- Bounded invariant verification & trial work: `replay` and `compare-jsonl` run one full end-of-run (or on-error, preserving Stage-8-over-Stage-7 precedence) invariant pass per engine, visiting `<= total_slots` slots and hashing each live sealed block at most once; chain-scoped quota and OOM blocked-head memoization avoids redundant trial ingests while cached preconditions hold, and `MAX_TRIAL_WALKED_TOKENS` fail-closes adversarial invalidation churn at Stage 7

## Input Hygiene & Bounds

- Regular-file path safety (`--trace <path>`): checks `fs::metadata(&path)?.is_file()` before `open`, opens with `O_NONBLOCK` (zero `unsafe`, via `OpenOptionsExt::custom_flags` on supported Unix targets so a swapped FIFO cannot block `open()`), re-checks `file.metadata()?.is_file()` on the opened descriptor, and reads strictly through `Read::take(MAX_TRACE_BYTES + 1)`. On platforms without a target-specific `O_NONBLOCK` constant, a local-only residual swap-to-FIFO race between `metadata` and `open` remains documented.
- Whitespace: runs of ASCII `' '` and `'\t'` collapse and leading/trailing ASCII `' '` / `'\t'` are ignored per the `ws` / `opt_ws` rules in [Trace Format (RKV1)](#trace-format-rkv1); non-ASCII and vertical whitespace are never treated as separators.
- `--verify-oracle` static Stage-6 gate (`ERR_LIMIT_ORACLE_BOUNDS`): enforces `capacity <= 64`, `block_size <= 16`, `commands <= 256`, `total_tokens <= 2_048`, `handle_cmds <= 64`, and `(capacity + handle_cmds) * min(capacity * block_size, total_tokens) <= 65_536`.

## Offline Verification (MSRV Rust `1.89.0`)

Run the complete offline verification pipeline (format, clippy on default & `mutants`, debug/release tests, MSRV `1.89.0` clippy & tests, zero-external-dep `Cargo.lock` audit, SVG XML/safety audit, and deterministic `rkv-sim bench` semantic dominance check):

```bash
./scripts/verify.sh
./scripts/verify.sh --strict-tree --require-msrv
```

Or run Cargo commands directly:

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo +1.89.0 clippy --offline --locked --all-targets -- -D warnings
cargo +1.89.0 test --offline --locked --features mutants
cargo build --offline --locked --release
```
