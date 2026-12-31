#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::Command as ProcCommand;

const BIN: &str = env!("CARGO_BIN_EXE_rkv-sim");

fn run_bench_cli(args: &[&str]) -> (i32, String, String) {
    let out = ProcCommand::new(BIN)
        .args(args)
        .output()
        .expect("run rkv-sim");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).expect("utf8 stdout"),
        String::from_utf8(out.stderr).expect("utf8 stderr"),
    )
}

// Minimal strict JSON parser for bench output assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> &BTreeMap<String, JsonVal> {
        match self {
            JsonVal::Obj(m) => m,
            other => panic!("expected obj, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(a) => a,
            other => panic!("expected arr, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected str, got {other:?}"),
        }
    }
    fn as_int(&self) -> i128 {
        match self {
            JsonVal::Int(n) => *n,
            other => panic!("expected int, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing key {key:?}"))
    }
}

struct MiniJson<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> MiniJson<'a> {
    fn parse(s: &'a str) -> JsonVal {
        let mut p = Self {
            b: s.as_bytes(),
            i: 0,
        };
        let v = p.val();
        p.ws();
        assert_eq!(p.i, p.b.len());
        v
    }
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }
    fn val(&mut self) -> JsonVal {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                self.ws();
                let mut m = BTreeMap::new();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return JsonVal::Obj(m);
                }
                loop {
                    self.ws();
                    let k = self.str();
                    self.ws();
                    assert_eq!(self.b[self.i], b':');
                    self.i += 1;
                    let v = self.val();
                    m.insert(k, v);
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    } else {
                        assert_eq!(self.b[self.i], b'}');
                        self.i += 1;
                        return JsonVal::Obj(m);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                let mut a = Vec::new();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return JsonVal::Arr(a);
                }
                loop {
                    a.push(self.val());
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    } else {
                        assert_eq!(self.b[self.i], b']');
                        self.i += 1;
                        return JsonVal::Arr(a);
                    }
                }
            }
            b'"' => JsonVal::Str(self.str()),
            b't' => {
                self.i += 4;
                JsonVal::Bool(true)
            }
            b'f' => {
                self.i += 5;
                JsonVal::Bool(false)
            }
            b'n' => {
                self.i += 4;
                JsonVal::Null
            }
            _ => {
                let st = self.i;
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                let s = std::str::from_utf8(&self.b[st..self.i]).unwrap();
                JsonVal::Int(s.parse().unwrap())
            }
        }
    }
    fn str(&mut self) -> String {
        assert_eq!(self.b[self.i], b'"');
        self.i += 1;
        let mut s = String::new();
        while self.b[self.i] != b'"' {
            if self.b[self.i] == b'\\' {
                self.i += 1;
                match self.b[self.i] {
                    b'"' => s.push('"'),
                    b'\\' => s.push('\\'),
                    b'n' => s.push('\n'),
                    b'r' => s.push('\r'),
                    b't' => s.push('\t'),
                    other => panic!("unexpected escape \\{other}"),
                }
                self.i += 1;
            } else {
                let rest = std::str::from_utf8(&self.b[self.i..]).unwrap();
                let ch = rest.chars().next().unwrap();
                s.push(ch);
                self.i += ch.len_utf8();
            }
        }
        self.i += 1;
        s
    }
}

fn extract_svg_metric_int(svg: &str, id: &str) -> i128 {
    let needle = format!(r#"id="{id}""#);
    let pos = svg
        .find(&needle)
        .unwrap_or_else(|| panic!("missing SVG element with {needle}"));
    let after_id = &svg[pos + needle.len()..];
    let gt = after_id
        .find('>')
        .unwrap_or_else(|| panic!("malformed SVG tag for {id}"));
    let body = &after_id[gt + 1..];
    let lt = body
        .find('<')
        .unwrap_or_else(|| panic!("missing closing tag for {id}"));
    body[..lt]
        .trim()
        .parse::<i128>()
        .unwrap_or_else(|e| panic!("non-integer text in SVG {id}: {:?} ({e})", &body[..lt]))
}

#[test]
fn bench_cli_runs_all_and_individual_suites_with_semantic_determinism() {
    let (rc1, out1, err1) = run_bench_cli(&["bench", "--suite", "all", "--iterations", "2"]);
    let (rc2, out2, err2) = run_bench_cli(&["bench", "--suite", "all", "--iterations", "2"]);
    assert_eq!(rc1, 0, "bench run 1 failed: {out1} {err1}");
    assert_eq!(rc2, 0, "bench run 2 failed: {out2} {err2}");
    assert!(err1.is_empty());
    assert!(err2.is_empty());

    let j1 = MiniJson::parse(&out1);
    let j2 = MiniJson::parse(&out2);
    assert_eq!(j1.get("schema").as_str(), "rkv-sim/v2");
    assert_eq!(j1.get("command").as_str(), "bench");
    assert_eq!(j1.get("status").as_str(), "ok");
    assert_eq!(j1.get("iterations").as_int(), 2);

    let s1 = j1.get("suites").as_arr();
    let s2 = j2.get("suites").as_arr();
    assert_eq!(s1.len(), 4);
    assert_eq!(s2.len(), 4);

    // Strictly compare semantic subobjects and suite ordering (excluding wall-clock timing fields).
    for (a, b) in s1.iter().zip(s2.iter()) {
        assert_eq!(a.get("name"), b.get("name"));
        assert_eq!(a.get("semantic"), b.get("semantic"));
        let timing = a.get("timing").as_obj();
        assert!(timing.contains_key("total_ops"));
        assert!(timing.contains_key("elapsed_us"));
        assert!(timing.contains_key("ops_per_sec"));
        assert!(timing.contains_key("tokens_per_sec"));
        assert!(timing["total_ops"].as_int() > 0);
    }

    // Verify each individual suite flag works cleanly.
    for suite in ["radix", "tenant", "tiered", "disagg"] {
        let (rc, out, err) = run_bench_cli(&["bench", "--suite", suite, "--iterations", "1"]);
        assert_eq!(rc, 0, "bench --suite {suite} failed: {out} {err}");
        let j = MiniJson::parse(&out);
        let arr = j.get("suites").as_arr();
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0].get("name").as_str(), suite);
    }
}

#[test]
fn bench_cli_rejects_invalid_suite_iterations_and_unknown_flags() {
    let cases: &[(&[&str], &str)] = &[
        (
            &["bench", "--suite", "bogus"],
            "ERR_CLI_INVALID_BENCH_SUITE",
        ),
        (
            &["bench", "--iterations", "0"],
            "ERR_CLI_INVALID_ITERATIONS",
        ),
        (
            &["bench", "--iterations", "101"],
            "ERR_CLI_INVALID_ITERATIONS",
        ),
        (
            &["bench", "--iterations", "abc"],
            "ERR_CLI_INVALID_ITERATIONS",
        ),
        (
            &["bench", "--iterations", "+5"],
            "ERR_CLI_INVALID_ITERATIONS",
        ),
        (
            &["bench", "--iterations", "007"],
            "ERR_CLI_INVALID_ITERATIONS",
        ),
        (
            &["bench", "--suite", "radix", "--suite", "tenant"],
            "ERR_CLI_DUPLICATE_FLAG",
        ),
        (&["bench", "--trace", "-"], "ERR_CLI_UNKNOWN_FLAG"),
        (&["bench", "--policy", "flat_lru"], "ERR_CLI_UNKNOWN_FLAG"),
    ];

    for &(args, expected_code) in cases {
        let (rc, out, err) = run_bench_cli(args);
        assert_eq!(rc, 2, "expected exit 2 for {args:?}, got {rc}");
        assert!(err.contains(expected_code));
        let j = MiniJson::parse(&out);
        assert_eq!(j.get("schema").as_str(), "rkv-sim/v2");
        assert_eq!(j.get("status").as_str(), "error");
        assert_eq!(j.get("error").get("code").as_str(), expected_code);
    }
}

#[test]
fn policy_comparison_svg_matches_live_bench_semantic_integers_exactly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let svg_path = root.join("docs/assets/policy-comparison.svg");
    let svg = fs::read_to_string(&svg_path).expect("read policy-comparison.svg");

    let (rc, out, err) = run_bench_cli(&["bench", "--suite", "all", "--iterations", "1"]);
    assert_eq!(rc, 0, "live bench failed: {out} {err}");
    let j = MiniJson::parse(&out);
    let mut by_name: BTreeMap<&str, &JsonVal> = BTreeMap::new();
    for s in j.get("suites").as_arr() {
        by_name.insert(s.get("name").as_str(), s.get("semantic"));
    }

    let radix = by_name["radix"];
    let tenant = by_name["tenant"];
    let tiered = by_name["tiered"];
    let disagg = by_name["disagg"];

    let checks: &[(&str, i128)] = &[
        (
            "metric-radix-hit-rate-bps",
            radix.get("hit_rate_bps").as_int(),
        ),
        (
            "metric-radix-baseline-hit-rate-bps",
            radix.get("baseline_hit_rate_bps").as_int(),
        ),
        ("metric-radix-block-hits", radix.get("block_hits").as_int()),
        (
            "metric-radix-prefix-breaks",
            radix.get("prefix_breaks").as_int(),
        ),
        (
            "metric-radix-baseline-block-hits",
            radix.get("baseline_block_hits").as_int(),
        ),
        (
            "metric-radix-baseline-prefix-breaks",
            radix.get("baseline_prefix_breaks").as_int(),
        ),
        (
            "metric-radix-baseline-blocks-orphaned",
            radix.get("baseline_blocks_orphaned").as_int(),
        ),
        (
            "metric-tenant-max-wait-ticks",
            tenant.get("max_wait_ticks").as_int(),
        ),
        (
            "metric-tenant-baseline-max-wait-ticks",
            tenant.get("baseline_max_wait_ticks").as_int(),
        ),
        (
            "metric-tenant-fairness-index-bps",
            tenant.get("fairness_index_bps").as_int(),
        ),
        (
            "metric-tenant-guarded-serves",
            tenant.get("guarded_serves").as_int(),
        ),
        (
            "metric-tenant-requests-served",
            tenant.get("requests_served").as_int(),
        ),
        (
            "metric-tenant-prefix-breaks",
            tenant.get("prefix_breaks").as_int(),
        ),
        (
            "metric-tiered-simulated-total-us",
            tiered.get("simulated_total_us").as_int(),
        ),
        (
            "metric-tiered-no-offload-baseline-us",
            tiered.get("no_offload_baseline_us").as_int(),
        ),
        (
            "metric-tiered-latency-saved-us",
            tiered.get("latency_saved_us").as_int(),
        ),
        (
            "metric-tiered-dram-promotions",
            tiered.get("dram_promotions").as_int(),
        ),
        (
            "metric-tiered-nvme-promotions",
            tiered.get("nvme_promotions").as_int(),
        ),
        (
            "metric-disagg-prefill-hit-rate-bps",
            disagg.get("prefill_hit_rate_bps").as_int(),
        ),
        (
            "metric-disagg-baseline-prefill-hit-rate-bps",
            disagg.get("baseline_prefill_hit_rate_bps").as_int(),
        ),
        (
            "metric-disagg-prefill-block-hits",
            disagg.get("prefill_block_hits").as_int(),
        ),
        (
            "metric-disagg-baseline-prefill-block-hits",
            disagg.get("baseline_prefill_block_hits").as_int(),
        ),
        (
            "metric-disagg-p50-ttft-ticks",
            disagg.get("p50_ttft_ticks").as_int(),
        ),
        (
            "metric-disagg-p95-ttft-ticks",
            disagg.get("p95_ttft_ticks").as_int(),
        ),
        (
            "metric-disagg-p99-tpot-ticks",
            disagg.get("p99_tpot_ticks").as_int(),
        ),
    ];

    for &(id, expected) in checks {
        let got = extract_svg_metric_int(&svg, id);
        assert_eq!(
            got, expected,
            "SVG metric {id} ({got}) diverged from live bench semantic output ({expected})"
        );
    }
}
