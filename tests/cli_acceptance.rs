#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command as ProcCommand, Stdio};

use radix_kv_scheduler::{Command, Policy, Scheduler};

#[cfg(feature = "mutants")]
use radix_kv_scheduler::{parse_trace, ErrorCode, FlatOracle, Mutant};

// Minimal stdlib-only strict RFC-8259 JSON parser for test assertions.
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
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn as_arr(&self) -> &[JsonVal] {
        match self {
            JsonVal::Arr(a) => a,
            other => panic!("expected JSON array, got {other:?}"),
        }
    }

    fn as_str(&self) -> &str {
        match self {
            JsonVal::Str(s) => s,
            other => panic!("expected JSON string, got {other:?}"),
        }
    }

    fn as_int(&self) -> i128 {
        match self {
            JsonVal::Int(n) => *n,
            other => panic!("expected JSON int, got {other:?}"),
        }
    }

    fn get(&self, key: &str) -> &JsonVal {
        self.as_obj()
            .get(key)
            .unwrap_or_else(|| panic!("missing JSON key {key:?} in {self:?}"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> JsonVal {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let v = p.parse_value();
        p.skip_ws();
        assert_eq!(
            p.pos,
            p.bytes.len(),
            "trailing bytes in JSON at pos {}",
            p.pos
        );
        v
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> JsonVal {
        self.skip_ws();
        match self.peek().expect("unexpected EOF in JSON") {
            b'n' => {
                self.expect_lit(b"null");
                JsonVal::Null
            }
            b't' => {
                self.expect_lit(b"true");
                JsonVal::Bool(true)
            }
            b'f' => {
                self.expect_lit(b"false");
                JsonVal::Bool(false)
            }
            b'"' => JsonVal::Str(self.parse_string()),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => JsonVal::Int(self.parse_int()),
            other => panic!("unexpected JSON byte {other:#x} at pos {}", self.pos),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) {
        assert!(
            self.bytes[self.pos..].starts_with(lit),
            "expected literal {:?} at pos {}",
            std::str::from_utf8(lit),
            self.pos
        );
        self.pos += lit.len();
    }

    fn parse_string(&mut self) -> String {
        assert_eq!(self.bytes[self.pos], b'"');
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return out,
                b'\\' => {
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .expect("valid hex in \\uXXXX");
                            let code = u32::from_str_radix(hex, 16).expect("parse \\uXXXX");
                            self.pos += 4;
                            out.push(char::from_u32(code).expect("valid scalar"));
                        }
                        other => panic!("invalid JSON escape \\{}", other as char),
                    }
                }
                _ => {
                    // Decode UTF-8 char from slice starting at self.pos - 1.
                    let start = self.pos - 1;
                    let s = std::str::from_utf8(&self.bytes[start..]).expect("valid UTF-8");
                    let ch = s.chars().next().expect("char");
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        panic!("unterminated JSON string");
    }

    fn parse_int(&mut self) -> i128 {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos]).expect("ascii int");
        s.parse::<i128>()
            .unwrap_or_else(|e| panic!("invalid JSON integer {s:?}: {e}"))
    }

    fn parse_array(&mut self) -> JsonVal {
        assert_eq!(self.bytes[self.pos], b'[');
        self.pos += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return JsonVal::Arr(items);
        }
        loop {
            items.push(self.parse_value());
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return JsonVal::Arr(items);
                }
                other => panic!("expected ',' or ']' in array, got {other:?}"),
            }
        }
    }

    fn parse_object(&mut self) -> JsonVal {
        assert_eq!(self.bytes[self.pos], b'{');
        self.pos += 1;
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return JsonVal::Obj(map);
        }
        loop {
            self.skip_ws();
            let key = self.parse_string();
            self.skip_ws();
            assert_eq!(self.bytes[self.pos], b':');
            self.pos += 1;
            let val = self.parse_value();
            assert!(
                map.insert(key.clone(), val).is_none(),
                "duplicate JSON key {key:?}"
            );
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return JsonVal::Obj(map);
                }
                other => panic!("expected ',' or '}}' in object, got {other:?}"),
            }
        }
    }
}

fn run_cli(args: &[&str], stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut child = ProcCommand::new(env!("CARGO_BIN_EXE_rkv-sim"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rkv-sim");
    {
        let stdin = child.stdin.as_mut().expect("piped stdin");
        stdin.write_all(stdin_bytes).expect("write stdin");
    }
    let out = child.wait_with_output().expect("wait rkv-sim");
    let code = out.status.code().expect("exit code");
    let stdout = String::from_utf8(out.stdout).expect("valid UTF-8 stdout");
    let stderr = String::from_utf8(out.stderr).expect("valid UTF-8 stderr");
    (code, stdout, stderr)
}

fn join_trace_lines(fixture: &JsonVal) -> String {
    let lines = fixture.get("trace_lines").as_arr();
    let mut s = String::new();
    for line in lines {
        s.push_str(line.as_str());
        s.push('\n');
    }
    s
}

fn assert_obj_subset(ctx: &str, expected: &JsonVal, actual: &JsonVal) {
    let exp_map = expected.as_obj();
    let act_map = actual.as_obj();
    for (k, ev) in exp_map {
        let av = act_map
            .get(k)
            .unwrap_or_else(|| panic!("{ctx}: missing key {k:?} in actual {actual:?}"));
        assert_eq!(av, ev, "{ctx}: mismatch on key {k:?}");
    }
}

fn assert_slots_match(ctx: &str, expected_slots: &JsonVal, actual_slots: &JsonVal) {
    let exp = expected_slots.as_arr();
    let act = actual_slots.as_arr();
    assert_eq!(act.len(), exp.len(), "{ctx}: slot count mismatch");
    for (i, (es, aslot)) in exp.iter().zip(act.iter()).enumerate() {
        assert_obj_subset(&format!("{ctx} slot[{i}]"), es, aslot);
    }
}

fn load_fixtures() -> JsonVal {
    JsonParser::parse(include_str!("fixtures.json"))
}

fn find_fixture<'a>(root: &'a JsonVal, id_prefix: &str) -> &'a JsonVal {
    root.get("fixtures")
        .as_arr()
        .iter()
        .find(|f| f.get("id").as_str().starts_with(id_prefix))
        .unwrap_or_else(|| panic!("fixture {id_prefix} not found"))
}

/// Executes all 17 fixtures and all 20 runs directly from each run's expectations
/// (never inferring pass/fail from fixture `kind`, covering F16's exit-0 validate run).
#[test]
fn all_fixtures_and_runs_match_contract() {
    let root = load_fixtures();
    let fixtures = root.get("fixtures").as_arr();
    assert_eq!(fixtures.len(), 17, "expected 17 frozen fixtures");

    let mut total_runs = 0usize;
    for fixture in fixtures {
        let fid = fixture.get("id").as_str();
        let trace = join_trace_lines(fixture);
        let runs = fixture.get("runs").as_arr();

        for (ridx, run) in runs.iter().enumerate() {
            total_runs += 1;
            let ctx = format!("{fid} run[{ridx}]");
            let args: Vec<&str> = run
                .get("cli_args")
                .as_arr()
                .iter()
                .map(JsonVal::as_str)
                .collect();
            let expected_exit = run.get("expected_exit_code").as_int() as i32;

            let (code, stdout, stderr) = run_cli(&args, trace.as_bytes());
            assert_eq!(
                code, expected_exit,
                "{ctx}: exit code mismatch (stdout={stdout:?}, stderr={stderr:?})"
            );
            assert!(
                stdout.ends_with('\n'),
                "{ctx}: stdout must be LF-terminated"
            );

            let parsed = JsonParser::parse(&stdout);
            assert_eq!(parsed.get("schema").as_str(), "rkv-sim/v1", "{ctx}: schema");

            let expected_status = if expected_exit == 0 { "ok" } else { "error" };
            assert_eq!(
                parsed.get("status").as_str(),
                expected_status,
                "{ctx}: status"
            );

            match run.get("expected_error_code") {
                JsonVal::Null => {
                    assert_eq!(parsed.get("error"), &JsonVal::Null, "{ctx}: error null");
                }
                JsonVal::Str(exp_code) => {
                    let err_obj = parsed.get("error");
                    assert_eq!(err_obj.get("code").as_str(), exp_code, "{ctx}: error.code");
                    assert!(
                        !err_obj.get("message").as_str().is_empty(),
                        "{ctx}: error.message non-empty"
                    );
                    if let Some(exp_line) = run.as_obj().get("expected_error_line") {
                        assert_eq!(err_obj.get("line"), exp_line, "{ctx}: error.line");
                    }
                    if let Some(exp_cmd) = run.as_obj().get("expected_error_cmd_index") {
                        assert_eq!(err_obj.get("cmd_index"), exp_cmd, "{ctx}: error.cmd_index");
                    }
                }
                other => panic!("{ctx}: invalid expected_error_code {other:?}"),
            }

            if let Some(exp_state) = run.as_obj().get("expected_state") {
                assert_obj_subset(&format!("{ctx} state"), exp_state, parsed.get("state"));
            }
            if let Some(exp_summary) = run.as_obj().get("expected_summary") {
                assert_obj_subset(
                    &format!("{ctx} summary"),
                    exp_summary,
                    parsed.get("summary"),
                );
            }
            if let Some(exp_slots) = run.as_obj().get("expected_slots") {
                assert_slots_match(&format!("{ctx} slots"), exp_slots, parsed.get("slots"));
            }
        }
    }
    assert_eq!(total_runs, 20, "expected 20 frozen runs across 17 fixtures");
}

#[test]
fn f01_compare_side_by_side_deltas() {
    let root = load_fixtures();
    let f01 = find_fixture(&root, "F01_");
    let trace = join_trace_lines(f01);

    let (code, stdout, stderr) = run_cli(
        &["compare", "--trace", "-", "--verify-oracle"],
        trace.as_bytes(),
    );
    assert_eq!(code, 0, "F01 compare failed: {stdout} / {stderr}");
    let out = JsonParser::parse(&stdout);
    assert_eq!(out.get("schema").as_str(), "rkv-sim/v1");
    assert_eq!(out.get("command").as_str(), "compare");
    assert_eq!(out.get("status").as_str(), "ok");
    assert_eq!(out.get("error"), &JsonVal::Null);

    assert_obj_subset(
        "F01 compare deltas",
        f01.get("expected_compare_deltas"),
        out.get("deltas"),
    );

    let runs = f01.get("runs").as_arr();
    assert_obj_subset(
        "F01 compare prefix_lru state",
        runs[0].get("expected_state"),
        out.get("prefix_lru").get("state"),
    );
    assert_obj_subset(
        "F01 compare prefix_lru summary",
        runs[0].get("expected_summary"),
        out.get("prefix_lru").get("summary"),
    );
    assert_slots_match(
        "F01 compare prefix_lru slots",
        runs[0].get("expected_slots"),
        out.get("prefix_lru").get("slots"),
    );
    assert_obj_subset(
        "F01 compare flat_lru state",
        runs[1].get("expected_state"),
        out.get("flat_lru").get("state"),
    );
    assert_obj_subset(
        "F01 compare flat_lru summary",
        runs[1].get("expected_summary"),
        out.get("flat_lru").get("summary"),
    );
    assert_slots_match(
        "F01 compare flat_lru slots",
        runs[1].get("expected_slots"),
        out.get("flat_lru").get("slots"),
    );
}

#[test]
fn f04_compare_oom_recovery_and_divergence() {
    let root = load_fixtures();
    let f04 = find_fixture(&root, "F04_");
    let trace = join_trace_lines(f04);

    let (code, stdout, stderr) = run_cli(
        &[
            "compare",
            "--trace",
            "-",
            "--allow-oom-refusal",
            "--verify-oracle",
        ],
        trace.as_bytes(),
    );
    assert_eq!(code, 0, "F04 compare failed: {stdout} / {stderr}");
    let out = JsonParser::parse(&stdout);
    assert_eq!(out.get("status").as_str(), "ok");

    let deltas = out.get("deltas");
    assert_eq!(deltas.get("delta_block_hits").as_int(), 0);
    assert_eq!(deltas.get("delta_tokens_hit").as_int(), 0);
    assert_eq!(deltas.get("delta_evictions").as_int(), 0);
    assert_eq!(deltas.get("delta_prefix_breaks").as_int(), -1);
    assert_eq!(deltas.get("delta_blocks_orphaned").as_int(), -1);

    let p_slots = out.get("prefix_lru").get("slots").as_arr();
    assert_eq!(p_slots[0].get("state").as_str(), "sealed");
    assert_eq!(
        p_slots[0].get("chain_hash_prefix").as_str(),
        "b6f04fcbe24225f8"
    );
    let f_slots = out.get("flat_lru").get("slots").as_arr();
    assert_eq!(f_slots[1].get("state").as_str(), "orphaned");
}

#[test]
fn f06_compare_recycled_block_id_parity() {
    let root = load_fixtures();
    let f06 = find_fixture(&root, "F06_");
    let trace = join_trace_lines(f06);

    let (code, stdout, stderr) = run_cli(
        &["compare", "--trace", "-", "--verify-oracle"],
        trace.as_bytes(),
    );
    assert_eq!(code, 0, "F06 compare failed: {stdout} / {stderr}");
    let out = JsonParser::parse(&stdout);
    let deltas = out.get("deltas");
    for k in [
        "delta_block_hits",
        "delta_tokens_hit",
        "delta_evictions",
        "delta_prefix_breaks",
        "delta_blocks_orphaned",
    ] {
        assert_eq!(deltas.get(k).as_int(), 0, "F06 delta {k}");
    }
    assert_eq!(
        out.get("prefix_lru")
            .get("summary")
            .get("prefix_breaks")
            .as_int(),
        0
    );
    assert_eq!(
        out.get("flat_lru")
            .get("summary")
            .get("prefix_breaks")
            .as_int(),
        0
    );
}

#[test]
fn equal_capacity_non_eviction_parity_f02_and_f05() {
    let root = load_fixtures();
    for prefix in ["F02_", "F05_"] {
        let fx = find_fixture(&root, prefix);
        let trace = join_trace_lines(fx);
        let (code, stdout, stderr) = run_cli(
            &["compare", "--trace", "-", "--verify-oracle"],
            trace.as_bytes(),
        );
        assert_eq!(code, 0, "{prefix} compare failed: {stdout} / {stderr}");
        let out = JsonParser::parse(&stdout);
        assert_eq!(
            out.get("prefix_lru").get("summary"),
            out.get("flat_lru").get("summary"),
            "{prefix}: summaries must match"
        );
        assert_eq!(
            out.get("prefix_lru").get("slots"),
            out.get("flat_lru").get("slots"),
            "{prefix}: slots must match"
        );
        for k in [
            "delta_block_hits",
            "delta_tokens_hit",
            "delta_evictions",
            "delta_prefix_breaks",
            "delta_blocks_orphaned",
        ] {
            assert_eq!(out.get("deltas").get(k).as_int(), 0, "{prefix} {k}");
        }
    }
}

#[test]
fn valid_empty_body_trace() {
    let trace = "# comment before header\n\nRKV1 capacity=4 block_size=4 policy=prefix_lru\n# trailing comment\n";
    let (code, stdout, stderr) = run_cli(
        &["run", "--trace", "-", "--verify-oracle"],
        trace.as_bytes(),
    );
    assert_eq!(code, 0, "empty-body trace failed: {stdout} / {stderr}");
    let out = JsonParser::parse(&stdout);
    assert_eq!(out.get("status").as_str(), "ok");
    assert_eq!(out.get("state").get("clock").as_int(), 0);
    assert_eq!(out.get("state").get("live_blocks").as_int(), 0);
    assert_eq!(out.get("state").get("free_blocks").as_int(), 4);
    assert_eq!(out.get("summary").get("commands_executed").as_int(), 0);
    assert_eq!(out.get("summary").get("hit_rate_bps").as_int(), 0);

    let (vcode, vout, _) = run_cli(&["validate", "--trace", "-"], trace.as_bytes());
    assert_eq!(vcode, 0);
    let vp = JsonParser::parse(&vout);
    assert_eq!(vp.get("command").as_str(), "validate");
    assert_eq!(vp.get("counts").get("lines").as_int(), 4);
    assert_eq!(vp.get("counts").get("commands").as_int(), 0);
    assert_eq!(vp.get("counts").get("total_tokens").as_int(), 0);
    assert_eq!(vp.get("counts").get("handle_cmds").as_int(), 0);
}

#[test]
fn d7_o1_fork_complexity_independent_of_depth() {
    // Depth 1 sealed-only FORK => fork_pin_ops == 1.
    let mut s1 = Scheduler::new(8, 2, Policy::PrefixLru).expect("new");
    s1.apply(
        &Command::Admit {
            seq_id: "root".to_string(),
            tokens: vec![1, 2],
        },
        false,
    )
    .expect("admit");
    let out1 = s1
        .apply(
            &Command::Fork {
                src_seq_id: "root".to_string(),
                dst_seq_id: "c1".to_string(),
            },
            false,
        )
        .expect("fork d=1");
    assert_eq!(out1.fork_pin_ops, 1);

    // Partial-only FORK => fork_pin_ops == 1.
    s1.apply(
        &Command::Admit {
            seq_id: "part".to_string(),
            tokens: vec![9],
        },
        false,
    )
    .expect("admit partial");
    let out_part = s1
        .apply(
            &Command::Fork {
                src_seq_id: "part".to_string(),
                dst_seq_id: "part2".to_string(),
            },
            false,
        )
        .expect("fork partial");
    assert_eq!(out_part.fork_pin_ops, 1);

    // Depth 4096 sealed-only FORK => fork_pin_ops == 1; with partial tail => 2.
    let mut deep = Scheduler::new(4_100, 2, Policy::PrefixLru).expect("new deep");
    let first: Vec<u32> = (0..1_024).collect();
    deep.apply(
        &Command::Admit {
            seq_id: "d".to_string(),
            tokens: first,
        },
        false,
    )
    .expect("admit 512 blocks");
    for chunk_idx in 1..8u32 {
        let base = chunk_idx * 1_024;
        let toks: Vec<u32> = (base..base + 1_024).collect();
        deep.apply(
            &Command::Append {
                seq_id: "d".to_string(),
                tokens: toks,
            },
            false,
        )
        .expect("append 512 blocks");
    }
    let out_deep = deep
        .apply(
            &Command::Fork {
                src_seq_id: "d".to_string(),
                dst_seq_id: "d_clone".to_string(),
            },
            false,
        )
        .expect("fork d=4096");
    assert_eq!(
        out_deep.fork_pin_ops, 1,
        "sealed-only depth=4096 fork must be O(1)"
    );

    // Append 1 token to create partial tail on d, then FORK => fork_pin_ops == 2.
    deep.apply(
        &Command::Append {
            seq_id: "d".to_string(),
            tokens: vec![999_999],
        },
        false,
    )
    .expect("append tail");
    let out_deep_tail = deep
        .apply(
            &Command::Fork {
                src_seq_id: "d".to_string(),
                dst_seq_id: "d_tail_clone".to_string(),
            },
            false,
        )
        .expect("fork d=4096 + tail");
    assert_eq!(
        out_deep_tail.fork_pin_ops, 2,
        "sealed + partial-tail fork must touch exactly 2 nodes"
    );
    deep.check_invariants().expect("deep invariants");
}

#[test]
fn compare_stage7_error_selection_and_preserved_state() {
    let root = load_fixtures();
    let f03 = find_fixture(&root, "F03_");
    let trace = join_trace_lines(f03);

    let (code, stdout, stderr) = run_cli(
        &["compare", "--trace", "-", "--verify-oracle"],
        trace.as_bytes(),
    );
    assert_eq!(code, 3, "F03 compare must exit 3: {stdout} / {stderr}");
    let out = JsonParser::parse(&stdout);
    assert_eq!(out.get("status").as_str(), "error");
    assert_eq!(out.get("error").get("code").as_str(), "ERR_OOM_ALL_PINNED");
    assert_eq!(out.get("deltas"), &JsonVal::Null);
    assert_eq!(out.get("prefix_lru").get("status").as_str(), "error");
    assert_eq!(out.get("flat_lru").get("status").as_str(), "error");
}

// Controlled red-on-mutation discriminators D1..D7 (verified via `--features mutants`).
#[cfg(feature = "mutants")]
mod mutant_discriminators {
    use super::*;

    fn run_fixture_with_mutant(
        id_prefix: &str,
        policy_override: Option<Policy>,
        allow_oom: bool,
        mutant: Mutant,
    ) -> (Scheduler, FlatOracle, bool) {
        let root = load_fixtures();
        let fx = find_fixture(&root, id_prefix);
        let trace_text = join_trace_lines(fx);
        let parsed = parse_trace(trace_text.as_bytes()).expect("parse fixture");
        let pol = policy_override.unwrap_or(parsed.policy);
        let mut sched = Scheduler::new_with_mutant(parsed.capacity, parsed.block_size, pol, mutant)
            .expect("sched");
        let mut oracle = FlatOracle::new(parsed.capacity, parsed.block_size, pol).expect("oracle");

        let mut diverged = false;
        for pc in &parsed.commands {
            let sr = sched.apply(&pc.command, allow_oom);
            let or = oracle.apply(&pc.command, allow_oom);
            if sched.check_invariants().is_err() {
                diverged = true;
            }
            match (&sr, &or) {
                (Ok(so), Ok(oo)) if so == oo => {}
                (Err(se), Err(oe)) if se.code == oe.code => {}
                _ => diverged = true,
            }
            if oracle.assert_matches(&sched).is_err() {
                diverged = true;
            }
            if sr.is_err() || or.is_err() {
                break;
            }
        }
        (sched, oracle, diverged)
    }

    #[test]
    fn d1_mutant_breaks_prefix_lru_on_f01() {
        let (sched, _oracle, diverged) = run_fixture_with_mutant(
            "F01_",
            Some(Policy::PrefixLru),
            false,
            Mutant::D1FlatEvictionInPrefixLru,
        );
        assert!(diverged, "D1 must diverge from PrefixLru oracle on F01");
        let snap = sched.snapshot();
        assert_eq!(snap.summary.block_hits, 2);
        assert_eq!(snap.summary.prefix_breaks, 2);
    }

    #[test]
    fn d2_mutant_causes_false_hit_on_f13() {
        let (sched, _oracle, diverged) = run_fixture_with_mutant(
            "F13_",
            Some(Policy::PrefixLru),
            false,
            Mutant::D2UnchainedBlockLookup,
        );
        assert!(diverged, "D2 must diverge from oracle on F13");
        let snap = sched.snapshot();
        assert_eq!(snap.summary.block_hits, 1);
    }

    #[test]
    fn d3_mutant_corrupts_state_on_f07_oom() {
        let (sched, _oracle, diverged) = run_fixture_with_mutant(
            "F07_",
            Some(Policy::PrefixLru),
            false,
            Mutant::D3NoUndoRollback,
        );
        assert!(diverged, "D3 must diverge/corrupt state on F07 OOM");
        assert!(
            sched.check_invariants().is_err() || sched.snapshot().summary.evictions > 0,
            "D3 must leave unrolled mid-command side effects"
        );
    }

    #[test]
    fn d4_mutant_breaks_pin_lease_refcount_on_f03() {
        let (sched, _oracle, diverged) = run_fixture_with_mutant(
            "F03_",
            Some(Policy::PrefixLru),
            false,
            Mutant::D4BoolPinFlag,
        );
        assert!(diverged, "D4 must fail to refuse Step 7 on F03");
        assert_eq!(
            sched.snapshot().state.clock,
            7,
            "D4 spuriously commits Step 7 instead of refusing at clock 6"
        );
    }

    #[test]
    fn d5_mutant_corrupts_cow_partial_tail_on_f02() {
        let (sched, _oracle, diverged) = run_fixture_with_mutant(
            "F02_",
            Some(Policy::PrefixLru),
            false,
            Mutant::D5SharedMutableTail,
        );
        assert!(diverged, "D5 must diverge from oracle on F02");
        assert!(
            sched.snapshot().summary.cow_splits < 2,
            "D5 skips CoW split on shared partial tail"
        );
    }

    #[test]
    fn d6_mutant_spurious_oom_on_f02_step8() {
        let root = load_fixtures();
        let fx = find_fixture(&root, "F02_");
        let parsed = parse_trace(join_trace_lines(fx).as_bytes()).expect("parse F02");
        let mut sched = Scheduler::new_with_mutant(
            parsed.capacity,
            parsed.block_size,
            parsed.policy,
            Mutant::D6EagerFullPoolOomCheck,
        )
        .expect("sched");
        let mut last_err = None;
        for pc in &parsed.commands {
            if let Err(e) = sched.apply(&pc.command, false) {
                last_err = Some((pc.cmd_index, e.code));
                break;
            }
        }
        assert_eq!(
            last_err,
            Some((8, ErrorCode::ErrOomAllPinned)),
            "D6 must spuriously fail Step 8 with ERR_OOM_ALL_PINNED"
        );
    }

    #[test]
    fn d7_mutant_walks_ancestors_on_deep_fork() {
        let mut sched =
            Scheduler::new_with_mutant(128, 1, Policy::PrefixLru, Mutant::D7AncestorWalkOnFork)
                .expect("sched");
        let toks: Vec<u32> = (0..64).collect();
        sched
            .apply(
                &Command::Admit {
                    seq_id: "s0".to_string(),
                    tokens: toks,
                },
                false,
            )
            .expect("admit depth 64");
        let outcome = sched
            .apply(
                &Command::Fork {
                    src_seq_id: "s0".to_string(),
                    dst_seq_id: "s1".to_string(),
                },
                false,
            )
            .expect("fork");
        assert_eq!(
            outcome.fork_pin_ops, 64,
            "D7 must report O(depth) ancestor pin ops"
        );
    }
}
