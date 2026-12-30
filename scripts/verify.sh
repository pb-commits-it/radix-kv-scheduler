#!/usr/bin/env bash
set -euo pipefail

export RUSTUP_AUTO_INSTALL=0
export CARGO_NET_OFFLINE=true

STRICT_TREE=0
REQUIRE_MSRV=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --strict-tree)
      STRICT_TREE=1
      ;;
    --require-msrv)
      REQUIRE_MSRV=1
      ;;
    *)
      echo "FAIL: unknown argument: $1 (supported: --strict-tree --require-msrv)" >&2
      exit 2
      ;;
  esac
  shift
done

if [ "$STRICT_TREE" -eq 1 ]; then
  export RKV_STRICT_TREE=1
fi

echo "==> [1/7] Format & clippy checks (stable, default & mutants)"
cargo fmt --check
cargo clippy --offline --locked --all-targets -- -D warnings
cargo clippy --offline --locked --all-targets --features mutants -- -D warnings

echo "==> [2/7] Test suites (stable, default, mutants, release)"
cargo test --offline --locked
cargo test --offline --locked --features mutants
cargo test --offline --locked --release

echo "==> [3/7] MSRV 1.89.0 checks"
if command -v rustup >/dev/null 2>&1; then
  TOOLCHAINS="$(rustup toolchain list)"
else
  TOOLCHAINS=""
fi

HAS_MSRV=0
case "$TOOLCHAINS" in
  *1.89.0*)
    HAS_MSRV=1
    ;;
esac

if [ "$HAS_MSRV" -eq 1 ]; then
  cargo +1.89.0 clippy --offline --locked --all-targets -- -D warnings
  cargo +1.89.0 clippy --offline --locked --all-targets --features mutants -- -D warnings
  cargo +1.89.0 test --offline --locked
  cargo +1.89.0 test --offline --locked --features mutants
else
  if [ "$REQUIRE_MSRV" -eq 1 ]; then
    echo "FAIL: --require-msrv set, but rustup or Rust 1.89.0 toolchain is not installed" >&2
    exit 1
  fi
  echo "WARN: SKIPPING MSRV 1.89.0 checks (rustup or 1.89.0 toolchain not installed)" >&2
fi

echo "==> [4/7] Zero-external-dependency Cargo.lock verification"
python3 -I -B - Cargo.lock <<'PY'
import pathlib, sys

raw = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
pkgs = []
cur = None
for line in raw.splitlines():
    s = line.strip()
    if s == "[[package]]":
        if cur is not None:
            pkgs.append(cur)
        cur = {}
    elif s.startswith("["):
        if cur is not None:
            pkgs.append(cur)
            cur = None
    elif cur is not None and "=" in s:
        k, v = [p.strip() for p in s.split("=", 1)]
        cur[k] = v.strip('"')
if cur is not None:
    pkgs.append(cur)

if len(pkgs) != 1 or pkgs[0].get("name") != "radix-kv-scheduler":
    raise SystemExit(f"FAIL: Cargo.lock must contain only radix-kv-scheduler, got {pkgs!r}")
for forbidden_key in ("source", "checksum", "dependencies"):
    if forbidden_key in pkgs[0]:
        raise SystemExit(f"FAIL: Cargo.lock root package has unexpected key {forbidden_key}")
if pkgs[0].get("version") != "0.2.0":
    raise SystemExit(f"FAIL: Cargo.lock version={pkgs[0].get('version')!r}, expected '0.2.0'")
print("OK: Cargo.lock verified (zero external crates, version 0.2.0)")
PY

echo "==> [5/7] Self-contained SVG asset safety & XML check"
python3 -I -B - docs/assets <<'PY'
import pathlib, sys, xml.etree.ElementTree as ET

assets_dir = pathlib.Path(sys.argv[1])
svgs = sorted(assets_dir.glob("*.svg"))
if [p.name for p in svgs] != ["architecture.svg", "policy-comparison.svg"]:
    raise SystemExit(f"FAIL: expected architecture.svg and policy-comparison.svg, found {[p.name for p in svgs]}")

for svg in svgs:
    raw = svg.read_text(encoding="utf-8")
    root = ET.fromstring(raw)
    if root.tag != "{http://www.w3.org/2000/svg}svg" or "viewBox" not in root.attrib:
        raise SystemExit(f"FAIL: SVG {svg.name} missing standard W3C SVG <svg> root or viewBox")
    stripped = raw.replace('xmlns="http://www.w3.org/2000/svg"', "")
    low_stripped = stripped.lower()
    for bad in ("<script", "<foreignobject", "http://", "https://", "javascript:", "data:", "file://"):
        if bad in low_stripped:
            raise SystemExit(f"FAIL: SVG {svg.name} contains forbidden token {bad!r}")
    for elem in root.iter():
        local_tag = elem.tag.rsplit("}", 1)[-1].lower()
        if local_tag in ("script", "foreignobject"):
            raise SystemExit(f"FAIL: SVG {svg.name} contains forbidden element <{local_tag}>")
        for attr_name in elem.attrib:
            local_attr = attr_name.rsplit("}", 1)[-1].lower()
            if local_attr.startswith("on"):
                raise SystemExit(f"FAIL: SVG {svg.name} contains event handler attribute {attr_name!r}")
print("OK: SVG assets verified (strict XML, self-contained, zero external URIs or scripts)")
PY

echo "==> [6/7] Release default-feature binary build"
cargo build --offline --locked --release --bin rkv-sim

TARGET_DIR="${CARGO_TARGET_DIR:-target}"
BIN="${TARGET_DIR}/release/rkv-sim"

echo "==> [7/7] Deterministic bench semantic dominance check"
BENCH_OUT="$("$BIN" bench --suite all --iterations 1)"
python3 -I -B - "$BENCH_OUT" <<'PY'
import json, sys

obj = json.loads(sys.argv[1])
if obj.get("schema") != "rkv-sim/v2" or obj.get("command") != "bench" or obj.get("status") != "ok":
    raise SystemExit(f"FAIL: unexpected bench envelope: {obj!r}")

suites = {s["name"]: s["semantic"] for s in obj.get("suites", [])}
if sorted(suites.keys()) != ["disagg", "radix", "tenant", "tiered"]:
    raise SystemExit(f"FAIL: unexpected suite names: {sorted(suites.keys())}")

radix = suites["radix"]
if not (radix["block_hits"] > radix["baseline_block_hits"] and radix["prefix_breaks"] == 0 and radix["baseline_blocks_orphaned"] > 0):
    raise SystemExit(f"FAIL: radix semantic dominance failed: {radix!r}")

tenant = suites["tenant"]
if not (tenant["max_wait_ticks"] < tenant["baseline_max_wait_ticks"] and tenant["guarded_serves"] > 0):
    raise SystemExit(f"FAIL: tenant semantic dominance failed: {tenant!r}")

tiered = suites["tiered"]
if not (tiered["dram_promotions"] > 0 and tiered["nvme_promotions"] > 0 and tiered["latency_saved_us"] > 0):
    raise SystemExit(f"FAIL: tiered semantic dominance failed: {tiered!r}")

disagg = suites["disagg"]
if not (disagg["prefill_hit_rate_bps"] > disagg["baseline_prefill_hit_rate_bps"] and disagg["prefill_block_hits"] > 0):
    raise SystemExit(f"FAIL: disagg semantic dominance failed: {disagg!r}")

print("OK: all 4 bench suites passed semantic dominance checks")
PY

echo "PASS: radix-kv-scheduler offline verification succeeded"
