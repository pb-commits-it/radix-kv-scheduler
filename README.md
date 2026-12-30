# `radix-kv-scheduler` (`rkv-sim`)

Offline, deterministic, zero-dependency Rust 2021 library and CLI (`rkv-sim`) modeling fixed-capacity paged KV-block caching with copy-on-write (CoW) radix-tree prefix sharing, `O(1)` sequence forking, reference-counted pin leases, atomic LIFO rollback, and an independent pointer-free flat-table reference oracle.

## Safety & Determinism Posture

- `#![forbid(unsafe_code)]` across library, CLI binary, and all integration tests.
- Zero external crates (`std` only), zero network access, zero threads, zero randomness (`BTreeMap`/`BTreeSet` everywhere), integer-only canonical JSON output (`hit_rate_bps` in basis points).
- Strictly iterative tree walks (`pin_block`, `unpin_block`, `FlatLru` orphan detachment, and `check_invariants`) — linear chains up to `MAX_CAPACITY = 65_536` cannot overflow the call stack.
- Checked integer arithmetic on all trace-driven persistent counters (`clock`, `alloc_seq`, `committed_input_tokens`, `seq.total_tokens`, and `Stats`) and on pin/refcount and depth increments, failing closed with `ERR_ARITH_OVERFLOW`; `hit_rate_bps` and the static `--verify-oracle` budget checks also use checked arithmetic (the budget checks fail closed with `ERR_LIMIT_ORACLE_BOUNDS`, and `hit_rate_bps` falls back to `0` on unreachable overflow). Remaining arithmetic is widening `i128` comparison deltas, cap-bounded slice/loop indices and tallies, guarded or `saturating_sub` decrements, and FIPS 180-4 modular SHA-256 arithmetic.

## CLI Usage

```bash
# Run a trace under prefix_lru or flat_lru (defaults to header policy)
rkv-sim run --trace path/to/trace.rkv --policy prefix_lru --verify-oracle

# Compare prefix_lru vs flat_lru side-by-side with exact integer deltas
rkv-sim compare --trace - --verify-oracle < trace.rkv

# Parse and statically validate Stages 1-6 without simulating
rkv-sim validate --trace path/to/trace.rkv
```

### Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Success (`status: "ok"`, `error: null`) |
| `2` | Stages 1–6: CLI usage/flags, I/O & byte cap, encoding, line framing/caps, header/command parse, or `--verify-oracle` static bounds |
| `3` | Stage 7: Runtime error (`ERR_OOM_ALL_PINNED`, unknown/duplicate seq or lease, limits, arithmetic overflow) with preserved pre-failure state |
| `4` | Stage 8: Invariant violation or oracle parity mismatch (`--verify-oracle`) |

In `compare`, Stage 8 (exit `4`) takes precedence over Stage 7 (exit `3`) across policies; top-level `error` comes from the first policy (`prefix_lru` before `flat_lru`) failing at the winning stage.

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

## Input Hygiene & Bounds

- Regular-file path safety (`--trace <path>`): checks `fs::metadata(&path)?.is_file()` before `open`, opens with `O_NONBLOCK` (zero `unsafe`, via `OpenOptionsExt::custom_flags` on supported Unix targets so a swapped FIFO cannot block `open()`), re-checks `file.metadata()?.is_file()` on the opened descriptor, and reads strictly through `Read::take(MAX_TRACE_BYTES + 1)`. On platforms without a target-specific `O_NONBLOCK` constant, a local-only residual swap-to-FIFO race between `metadata` and `open` remains documented.
- Whitespace: runs of ASCII `' '` and `'\t'` collapse and leading/trailing ASCII `' '` / `'\t'` are ignored per the `ws` / `opt_ws` rules in [Trace Format (RKV1)](#trace-format-rkv1); non-ASCII and vertical whitespace are never treated as separators.
- `--verify-oracle` static Stage-6 gate (`ERR_LIMIT_ORACLE_BOUNDS`): enforces `capacity <= 64`, `block_size <= 16`, `commands <= 256`, `total_tokens <= 2_048`, `handle_cmds <= 64`, and `(capacity + handle_cmds) * min(capacity * block_size, total_tokens) <= 65_536`. This caps peak `FlatOracle` memory at `< 1 MiB` (`<= 256 KiB` live tokens, `<= 512 KiB` including rollback-snapshot clone), worst-case token comparisons at `<= 3_775_004_672` per policy, cumulative rollback-clone copies at `<= k * (c + h) * L <= 16_777_216` `u32`s, and SHA-256 chain-hash recomputation to a small bounded number of block compressions. All valid acceptance fixtures fit well inside these bounds (largest: F05 with `c=4, b=16, k=8, t=144, h=4`, `L = 64`, `(c + h) * L = 512`).

## Offline Verification Commands

```bash
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release
cargo build --offline --locked --release
```
