#![forbid(unsafe_code)]

use std::io::Write;
use std::process::{Command as ProcCommand, Stdio};

use radix_kv_scheduler::{
    compare_jsonl, parse_jsonl_trace, replay_jsonl, replay_jsonl_with_metrics, ErrorCode, Policy,
    ReplayOptions, RoutingOverride, MAX_ARRIVAL_TICK, MAX_DECODE_TOKENS_PER_REQ,
    MAX_DISAGG_TOTAL_SLOTS,
};

const BIN: &str = env!("CARGO_BIN_EXE_rkv-sim");

fn run_cli(args: &[&str], stdin_bytes: &[u8]) -> (i32, String, String) {
    let mut child = ProcCommand::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rkv-sim");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_bytes);
    }
    let out = child.wait_with_output().expect("wait");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).expect("stdout utf8"),
        String::from_utf8(out.stderr).expect("stderr utf8"),
    )
}

const SINGLE_TRACE: &str = concat!(
    "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4,\"policy\":\"prefix_lru\"}\n",
    "{\"type\":\"admit\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4,5,6,7,8]}\n",
    "{\"type\":\"release\",\"seq_id\":\"s1\"}\n",
    "{\"type\":\"admit\",\"seq_id\":\"s2\",\"tokens\":[1,2,3,4,9,10,11,12]}\n",
    "{\"type\":\"release\",\"seq_id\":\"s2\"}\n",
);

const TENANT_TRACE: &str = concat!(
    "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":8,\"block_size\":4,\"policy\":\"prefix_lru\",\"aging_interval\":4,\"max_starvation_ticks\":12,\"drr_quantum_tokens\":8}\n",
    "{\"type\":\"tenant\",\"tenant_id\":\"alpha\",\"weight\":2,\"hard_quota_blocks\":4,\"soft_quota_blocks\":2,\"base_priority\":3}\n",
    "{\"type\":\"tenant\",\"tenant_id\":\"beta\",\"weight\":1,\"hard_quota_blocks\":4,\"soft_quota_blocks\":2,\"base_priority\":1}\n",
    "{\"type\":\"admit\",\"tenant_id\":\"alpha\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4,5,6,7,8]}\n",
    "{\"type\":\"admit\",\"tenant_id\":\"beta\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4,9,10,11,12],\"priority\":2}\n",
    "{\"type\":\"tick\",\"count\":2}\n",
    "{\"type\":\"release\",\"tenant_id\":\"alpha\",\"seq_id\":\"s1\"}\n",
    "{\"type\":\"release\",\"tenant_id\":\"beta\",\"seq_id\":\"s1\"}\n",
);

const TIERED_TRACE: &str = concat!(
    "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tiered\",\"hbm_capacity\":2,\"dram_capacity\":4,\"nvme_capacity\":4,\"block_size\":4,\"policy\":\"prefix_lru\",\"offload_policy\":\"demote_on_evict\",\"inclusion\":\"exclusive\",\"cold_eviction\":\"lru\"}\n",
    "{\"type\":\"admit\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4,5,6,7,8]}\n",
    "{\"type\":\"release\",\"seq_id\":\"s1\"}\n",
    "{\"type\":\"admit\",\"seq_id\":\"s2\",\"tokens\":[11,12,13,14,15,16,17,18]}\n",
    "{\"type\":\"release\",\"seq_id\":\"s2\"}\n",
    "{\"type\":\"admit\",\"seq_id\":\"s3\",\"tokens\":[1,2,3,4,5,6,7,8]}\n",
);

const DISAGG_TRACE: &str = concat!(
    "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":2,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8,\"routing\":\"prefix_affinity\"}\n",
    "{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"a1\",\"arrival_tick\":0,\"priority\":3,\"prompt_tokens\":[1,2,3,4,5,6,7,8],\"max_decode_tokens\":2}\n",
    "{\"type\":\"request\",\"request_id\":\"r2\",\"tenant_id\":\"a2\",\"arrival_tick\":0,\"priority\":3,\"prompt_tokens\":[11,12,13,14,15,16,17,18],\"max_decode_tokens\":2}\n",
    "{\"type\":\"request\",\"request_id\":\"r3\",\"tenant_id\":\"a1\",\"arrival_tick\":2,\"priority\":3,\"prompt_tokens\":[1,2,3,4,5,6,7,8],\"max_decode_tokens\":2}\n",
    "{\"type\":\"tick\",\"count\":1}\n",
);

#[test]
fn replay_and_compare_all_four_modes_single_tenant_tiered_disagg() {
    for (mode, trace) in [
        ("single", SINGLE_TRACE),
        ("tenant", TENANT_TRACE),
        ("tiered", TIERED_TRACE),
        ("disagg", DISAGG_TRACE),
    ] {
        let (rc, out, err) = run_cli(&["replay", "--trace", "-"], trace.as_bytes());
        assert_eq!(rc, 0, "replay {mode} failed: out={out} err={err}");
        assert!(err.is_empty());
        assert!(out.contains("\"schema\":\"rkv-sim/v2\""));
        assert!(out.contains("\"command\":\"replay\""));
        assert!(out.contains(&format!("\"mode\":\"{mode}\"")));
        assert!(out.contains("\"status\":\"ok\""));

        let (crc, cout, cerr) = run_cli(&["compare-jsonl", "--trace", "-"], trace.as_bytes());
        assert_eq!(crc, 0, "compare-jsonl {mode} failed: out={cout} err={cerr}");
        assert!(cerr.is_empty());
        assert!(cout.contains("\"schema\":\"rkv-sim/v2\""));
        assert!(cout.contains("\"command\":\"compare-jsonl\""));
        assert!(cout.contains("\"status\":\"ok\""));
        assert!(cout.contains("\"deltas\":{"));
    }
}

#[test]
fn byte_identical_repeatability_across_all_four_modes() {
    for trace in [SINGLE_TRACE, TENANT_TRACE, TIERED_TRACE, DISAGG_TRACE] {
        let (rc1, out1, err1) = run_cli(&["replay", "--trace", "-"], trace.as_bytes());
        let (rc2, out2, err2) = run_cli(&["replay", "--trace", "-"], trace.as_bytes());
        assert_eq!(rc1, 0);
        assert_eq!(rc1, rc2);
        assert_eq!(out1, out2);
        assert_eq!(err1, err2);

        let (crc1, cout1, _) = run_cli(&["compare-jsonl", "--trace", "-"], trace.as_bytes());
        let (crc2, cout2, _) = run_cli(&["compare-jsonl", "--trace", "-"], trace.as_bytes());
        assert_eq!(crc1, 0);
        assert_eq!(crc1, crc2);
        assert_eq!(cout1, cout2);
    }
}

#[test]
fn escaped_duplicate_keys_rejected_with_err_jsonl_duplicate_key() {
    let dup = "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"typ\\u0065\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n";
    let err = parse_jsonl_trace(dup.as_bytes()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrJsonlDuplicateKey);
    assert_eq!(err.line, Some(1));

    let (rc, out, _) = run_cli(&["replay", "--trace", "-"], dup.as_bytes());
    assert_eq!(rc, 2);
    assert!(out.contains("\"schema\":\"rkv-sim/v2\""));
    assert!(out.contains("\"ERR_JSONL_DUPLICATE_KEY\""));
}

#[test]
fn utf8_bom_and_late_or_duplicate_config_rejected() {
    // 1. UTF-8 BOM rejected with ERR_JSONL_SYNTAX.
    let mut with_bom = vec![0xEF, 0xBB, 0xBF];
    with_bom.extend_from_slice(SINGLE_TRACE.as_bytes());
    let err_bom = parse_jsonl_trace(&with_bom).unwrap_err();
    assert_eq!(err_bom.code, ErrorCode::ErrJsonlSyntax);

    // 2. Late/duplicate config record rejected with ERR_JSONL_INVALID_SCHEMA.
    let dup_cfg = format!(
        "{SINGLE_TRACE}{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}}\n"
    );
    let err_dup = parse_jsonl_trace(dup_cfg.as_bytes()).unwrap_err();
    assert_eq!(err_dup.code, ErrorCode::ErrJsonlInvalidSchema);

    // 3. Missing initial config rejected with ERR_JSONL_INVALID_SCHEMA.
    let no_cfg = "{\"type\":\"admit\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n";
    let err_no = parse_jsonl_trace(no_cfg.as_bytes()).unwrap_err();
    assert_eq!(err_no.code, ErrorCode::ErrJsonlInvalidSchema);
}

#[test]
fn non_tenant_mode_rejects_tenant_id_and_priority_as_unknown_field() {
    let bad_single = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"t1\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
    );
    assert_eq!(
        parse_jsonl_trace(bad_single.as_bytes()).unwrap_err().code,
        ErrorCode::ErrJsonlUnknownField
    );

    let bad_tiered = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tiered\",\"hbm_capacity\":4,\"dram_capacity\":4,\"nvme_capacity\":4,\"block_size\":4}\n",
        "{\"type\":\"admit\",\"priority\":2,\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
    );
    assert_eq!(
        parse_jsonl_trace(bad_tiered.as_bytes()).unwrap_err().code,
        ErrorCode::ErrJsonlUnknownField
    );
}

#[test]
fn cli_flag_precedence_and_routing_override_rejected_on_non_disagg() {
    // --policy flat_lru overrides config policy=prefix_lru on single mode.
    let (rc, out, _) = run_cli(
        &["replay", "--trace", "-", "--policy", "flat_lru"],
        SINGLE_TRACE.as_bytes(),
    );
    assert_eq!(rc, 0);
    assert!(out.contains("\"policy\":\"flat_lru\""));

    // --routing round_robin overrides config routing=prefix_affinity on disagg mode.
    let (rc_d, out_d, _) = run_cli(
        &["replay", "--trace", "-", "--routing", "round_robin"],
        DISAGG_TRACE.as_bytes(),
    );
    assert_eq!(rc_d, 0);
    assert!(out_d.contains("\"routing\":\"round_robin\""));

    // --routing passed on non-disagg trace fails closed with ERR_JSONL_INVALID_VALUE (exit 2).
    let (rc_bad, out_bad, _) = run_cli(
        &["replay", "--trace", "-", "--routing", "round_robin"],
        SINGLE_TRACE.as_bytes(),
    );
    assert_eq!(rc_bad, 2);
    assert!(out_bad.contains("\"schema\":\"rkv-sim/v2\""));
    assert!(out_bad.contains("\"ERR_JSONL_INVALID_VALUE\""));

    // Invalid --routing string fails Stage 1 with ERR_CLI_INVALID_ROUTING (exit 2, schema v2).
    let (rc_inv, out_inv, _) = run_cli(
        &["replay", "--trace", "-", "--routing", "random"],
        DISAGG_TRACE.as_bytes(),
    );
    assert_eq!(rc_inv, 2);
    assert!(out_inv.contains("\"schema\":\"rkv-sim/v2\""));
    assert!(out_inv.contains("\"ERR_CLI_INVALID_ROUTING\""));
}

#[test]
fn compare_jsonl_rejects_policy_and_routing_flags() {
    let (rc1, out1, _) = run_cli(
        &["compare-jsonl", "--trace", "-", "--policy", "flat_lru"],
        SINGLE_TRACE.as_bytes(),
    );
    assert_eq!(rc1, 2);
    assert!(out1.contains("\"schema\":\"rkv-sim/v2\""));
    assert!(out1.contains("\"ERR_CLI_UNKNOWN_FLAG\""));

    let (rc2, out2, _) = run_cli(
        &["compare-jsonl", "--trace", "-", "--routing", "round_robin"],
        DISAGG_TRACE.as_bytes(),
    );
    assert_eq!(rc2, 2);
    assert!(out2.contains("\"schema\":\"rkv-sim/v2\""));
    assert!(out2.contains("\"ERR_CLI_UNKNOWN_FLAG\""));
}

#[test]
fn anti_dos_static_caps_reject_excessive_arrival_decode_and_ticks() {
    // 1. arrival_tick > MAX_ARRIVAL_TICK.
    let bad_arrival = format!(
        "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8}}\n\
         {{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"t1\",\"arrival_tick\":{},\"priority\":1,\"prompt_tokens\":[1,2,3,4],\"max_decode_tokens\":1}}\n",
        MAX_ARRIVAL_TICK + 1
    );
    assert_eq!(
        parse_jsonl_trace(bad_arrival.as_bytes()).unwrap_err().code,
        ErrorCode::ErrJsonlInvalidValue
    );

    // 2. max_decode_tokens > MAX_DECODE_TOKENS_PER_REQ.
    let bad_decode = format!(
        "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8}}\n\
         {{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"t1\",\"arrival_tick\":0,\"priority\":1,\"prompt_tokens\":[1,2,3,4],\"max_decode_tokens\":{}}}\n",
        MAX_DECODE_TOKENS_PER_REQ + 1
    );
    assert_eq!(
        parse_jsonl_trace(bad_decode.as_bytes()).unwrap_err().code,
        ErrorCode::ErrJsonlInvalidValue
    );

    // 3. Cumulative explicit tick sum > MAX_TOTAL_EXPLICIT_TICKS (17 * 4096 = 69632 > 65536).
    let mut bad_ticks = String::from(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":8,\"block_size\":4}\n",
    );
    for _ in 0..17 {
        bad_ticks.push_str("{\"type\":\"tick\",\"count\":4096}\n");
    }
    assert_eq!(
        parse_jsonl_trace(bad_ticks.as_bytes()).unwrap_err().code,
        ErrorCode::ErrJsonlInvalidValue
    );
}

#[test]
fn strict_json_parser_rejects_floats_leading_zeros_neg_zero_depth_and_unpaired_surrogates() {
    let cases = [
        ("{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4.0,\"block_size\":4}\n", ErrorCode::ErrJsonlSyntax),
        ("{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":1e2,\"block_size\":4}\n", ErrorCode::ErrJsonlSyntax),
        ("{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":04,\"block_size\":4}\n", ErrorCode::ErrJsonlSyntax),
        ("{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":-0,\"block_size\":4}\n", ErrorCode::ErrJsonlSyntax),
        ("{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4,\"bad\":\"\\uD800\"}\n", ErrorCode::ErrJsonlSyntax),
        ("{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":{\"a\":1}}}}}}}}}}}}}}}}}\n", ErrorCode::ErrJsonlMaxDepth),
    ];
    for (input, exp_code) in cases {
        let err = parse_jsonl_trace(input.as_bytes()).unwrap_err();
        assert_eq!(err.code, exp_code, "wrong code for input: {input}");
    }
}

#[test]
fn fifo_nonblocking_regular_file_safety_for_replay_cli() {
    #[cfg(unix)]
    {
        use std::fs;
        let tmp = std::env::temp_dir().join(format!("rkv-jsonl-fifo-{}.fifo", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mk = ProcCommand::new("mkfifo")
            .arg(&tmp)
            .status()
            .expect("mkfifo");
        assert!(mk.success());

        let (rc, out, err) = run_cli(&["replay", "--trace", tmp.to_str().unwrap()], b"");
        let _ = fs::remove_file(&tmp);
        assert_eq!(rc, 2);
        assert!(out.contains("\"schema\":\"rkv-sim/v2\""));
        assert!(out.contains("\"ERR_IO_NOT_REGULAR_FILE\""));
        assert!(err.contains("ERR_IO_NOT_REGULAR_FILE"));
    }
}

#[test]
fn tenant_stall_strict_vs_allow_oom_refusal_and_library_api_parity() {
    let stall_trace = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":4,\"block_size\":4}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"t\",\"weight\":1,\"hard_quota_blocks\":1,\"soft_quota_blocks\":1,\"base_priority\":2}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"t\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"t\",\"seq_id\":\"s2\",\"tokens\":[5,6,7,8]}\n",
    );

    // Strict mode returns exit 3 with ERR_QUOTA_EXCEEDED.
    let (rc_strict, out_strict, _) = run_cli(&["replay", "--trace", "-"], stall_trace.as_bytes());
    assert_eq!(rc_strict, 3);
    assert!(out_strict.contains("\"ERR_QUOTA_EXCEEDED\""));

    // With --allow-oom-refusal, returns exit 0 reporting stalled_queued = 1!
    let (rc_allow, out_allow, _) = run_cli(
        &["replay", "--trace", "-", "--allow-oom-refusal"],
        stall_trace.as_bytes(),
    );
    assert_eq!(rc_allow, 0);
    assert!(out_allow.contains("\"stalled_queued\":1"));

    // Direct library replay & compare check.
    let parsed = parse_jsonl_trace(DISAGG_TRACE.as_bytes()).expect("parse disagg");
    let rep = replay_jsonl(
        &parsed,
        &ReplayOptions {
            policy_override: Some(Policy::PrefixLru),
            routing_override: Some(RoutingOverride::PrefixAffinity),
            allow_oom_refusal: false,
        },
    )
    .expect("replay");
    assert_eq!(rep.exit_code(), 0);
    let cmp = compare_jsonl(&parsed, false);
    assert_eq!(cmp.exit_code, 0);
    assert!(cmp.deltas.is_some());
}

#[test]
fn strict_replay_completes_append_then_release_under_oom_reservation() {
    let trace = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":6,\"block_size\":1,\"aging_interval\":1,\"max_starvation_ticks\":1,\"drr_quantum_tokens\":1}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"a\",\"weight\":1,\"hard_quota_blocks\":6,\"soft_quota_blocks\":0,\"base_priority\":0}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"b\",\"weight\":1,\"hard_quota_blocks\":6,\"soft_quota_blocks\":0,\"base_priority\":0}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"b\",\"seq_id\":\"b\",\"tokens\":[1,2,3,4]}\n",
        "{\"type\":\"tick\",\"count\":1}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"a\",\"seq_id\":\"a\",\"tokens\":[9,9,9,9]}\n",
        "{\"type\":\"append\",\"tenant_id\":\"b\",\"seq_id\":\"b\",\"tokens\":[5]}\n",
        "{\"type\":\"release\",\"tenant_id\":\"b\",\"seq_id\":\"b\"}\n",
    );

    let (rc, out, err) = run_cli(&["replay", "--trace", "-"], trace.as_bytes());
    assert_eq!(rc, 0, "strict replay must complete: out={out} err={err}");
    assert!(err.is_empty());
    assert!(out.contains("\"status\":\"ok\""));
    assert!(out.contains("\"requests_served\":4"));
    assert!(out.contains("\"stalled_queued\":0"));
}

#[test]
fn tenant_drain_error_reports_source_line_and_clean_local_id() {
    let trace = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":4,\"block_size\":4}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"b\",\"weight\":1,\"hard_quota_blocks\":4,\"soft_quota_blocks\":2,\"base_priority\":0}\n",
        "{\"type\":\"release\",\"tenant_id\":\"b\",\"seq_id\":\"c\"}\n",
    );
    let (rc, out, _) = run_cli(&["replay", "--trace", "-"], trace.as_bytes());
    assert_eq!(rc, 3);
    assert!(out.contains("\"ERR_UNKNOWN_SEQ\""));
    assert!(out.contains("\"line\":3"));
    assert!(out.contains("\"cmd_index\":2"));
    assert!(
        !out.contains("b/c"),
        "stdout error must not expose internal namespaced id: {out}"
    );
}

#[test]
fn bounded_replay_invariant_work_and_disagg_slot_footprint() {
    // 1. Disagg 64+64 workers x 65,536 slots (8,388,608 slots) fails closed at Stage 5 numerically!
    let disagg_oversized = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":64,\"decode_workers\":64,\"prefill_capacity\":65536,\"decode_capacity\":65536,\"block_size\":1,\"chunk_token_budget\":1,\"max_decode_batch\":1}\n",
        "{\"type\":\"request\",\"request_id\":\"r0\",\"tenant_id\":\"t\",\"arrival_tick\":0,\"priority\":0,\"prompt_tokens\":[1],\"max_decode_tokens\":0}\n",
    );
    let err = parse_jsonl_trace(disagg_oversized.as_bytes()).unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrInvalidDisaggConfig);

    // 2. Single-mode 65,536-slot trace with 64 x 1,024-token admits + 16,300 FORK/RELEASE records:
    // invariant verification runs ONCE at end-of-run, visiting exactly 65,536 slots and hashing
    // each sealed block exactly once (65,536 hashes, not 2x and not 16,364x!).
    let mut single_lines = Vec::with_capacity(16_365);
    single_lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":65536,\"block_size\":1}"
            .to_string(),
    );
    let zeros = vec!["0"; 1023].join(",");
    for i in 0..64u32 {
        single_lines.push(format!(
            "{{\"type\":\"admit\",\"seq_id\":\"a{i}\",\"tokens\":[{},{zeros}]}}",
            i + 1
        ));
    }
    for _ in 0..8_150 {
        single_lines
            .push("{\"type\":\"fork\",\"src_seq_id\":\"a0\",\"dst_seq_id\":\"b\"}".to_string());
        single_lines.push("{\"type\":\"release\",\"seq_id\":\"b\"}".to_string());
    }
    let single_trace = single_lines.join("\n") + "\n";
    assert!(single_trace.len() < 1_048_576);
    let parsed_single = parse_jsonl_trace(single_trace.as_bytes()).expect("parse single");
    let (out_single, m_single) =
        replay_jsonl_with_metrics(&parsed_single, &ReplayOptions::default())
            .expect("replay single");
    assert_eq!(out_single.exit_code(), 0);
    assert_eq!(m_single.invariant_checks, 1);
    assert_eq!(m_single.invariant_slots_visited, 65_536);
    assert_eq!(m_single.invariant_hashes_verified, 65_536);

    // 3. Disagg at maximum allowed total slot footprint (64+64 workers x 2,048 = 262,144 slots)
    // with 16,382 bare tick records runs exactly 1 end-of-run invariant check!
    let mut disagg_lines = Vec::with_capacity(16_384);
    disagg_lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":64,\"decode_workers\":64,\"prefill_capacity\":2048,\"decode_capacity\":2048,\"block_size\":1,\"chunk_token_budget\":1,\"max_decode_batch\":1}"
            .to_string(),
    );
    disagg_lines.push(
        "{\"type\":\"request\",\"request_id\":\"r0\",\"tenant_id\":\"t\",\"arrival_tick\":0,\"priority\":0,\"prompt_tokens\":[1],\"max_decode_tokens\":0}"
            .to_string(),
    );
    for _ in 0..16_382 {
        disagg_lines.push("{\"type\":\"tick\"}".to_string());
    }
    let disagg_trace = disagg_lines.join("\n") + "\n";
    assert!(disagg_trace.len() < 1_048_576);
    let parsed_disagg = parse_jsonl_trace(disagg_trace.as_bytes()).expect("parse disagg");
    let (out_disagg, m_disagg) =
        replay_jsonl_with_metrics(&parsed_disagg, &ReplayOptions::default())
            .expect("replay disagg");
    assert_eq!(out_disagg.exit_code(), 0);
    assert_eq!(m_disagg.invariant_checks, 1);
    assert_eq!(
        m_disagg.invariant_slots_visited,
        MAX_DISAGG_TOTAL_SLOTS as u64
    );

    // 4. Tenant mode at capacity 65,536 with 1,000 bare tick records runs exactly 1 invariant check!
    let mut tenant_lines = Vec::with_capacity(1_001);
    tenant_lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":65536,\"block_size\":1}"
            .to_string(),
    );
    for _ in 0..1_000 {
        tenant_lines.push("{\"type\":\"tick\"}".to_string());
    }
    let tenant_trace = tenant_lines.join("\n") + "\n";
    let parsed_tenant = parse_jsonl_trace(tenant_trace.as_bytes()).expect("parse tenant");
    let (out_tenant, m_tenant) =
        replay_jsonl_with_metrics(&parsed_tenant, &ReplayOptions::default())
            .expect("replay tenant");
    assert_eq!(out_tenant.exit_code(), 0);
    assert_eq!(m_tenant.invariant_checks, 1);
    assert_eq!(m_tenant.invariant_slots_visited, 65_536);
}
