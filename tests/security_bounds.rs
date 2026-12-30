#![forbid(unsafe_code)]

use std::ffi::OsStr;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command as ProcCommand, Stdio};

use radix_kv_scheduler::Sha256;

fn run_cli_bytes(args: &[&str], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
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
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

fn run_cli_os(args: &[&OsStr], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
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
    (
        out.status.code().expect("exit code"),
        out.stdout,
        out.stderr,
    )
}

fn assert_cli_error(
    args: &[&str],
    stdin_bytes: &[u8],
    expected_exit: i32,
    expected_code: &str,
) -> String {
    let (code, stdout_bytes, stderr_bytes) = run_cli_bytes(args, stdin_bytes);
    let stdout = String::from_utf8(stdout_bytes).expect("valid UTF-8 stdout");
    let stderr = String::from_utf8(stderr_bytes).expect("valid UTF-8 stderr");
    assert_eq!(
        code, expected_exit,
        "args={args:?}: expected exit {expected_exit}, got {code}; stdout={stdout:?}; stderr={stderr:?}"
    );
    assert!(stdout.ends_with('\n'), "stdout must end with LF");
    assert!(
        stdout.contains("\"schema\":\"rkv-sim/v1\"")
            || stdout.contains("\"schema\": \"rkv-sim/v1\""),
        "missing schema in {stdout}"
    );
    assert!(
        stdout.contains("\"status\":\"error\"") || stdout.contains("\"status\": \"error\""),
        "missing status error in {stdout}"
    );
    let code_needle_compact = format!("\"code\":\"{expected_code}\"");
    let code_needle_spaced = format!("\"code\": \"{expected_code}\"");
    assert!(
        stdout.contains(&code_needle_compact) || stdout.contains(&code_needle_spaced),
        "expected {expected_code} in stdout={stdout:?}"
    );
    stdout
}

fn temp_test_dir(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!(
        "rkv-sim-test-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    std::fs::create_dir_all(&p).expect("create temp test dir");
    p
}

#[test]
fn stage1_cli_argument_errors_and_non_utf8_argv() {
    assert_cli_error(&[], b"", 2, "ERR_CLI_USAGE");
    assert_cli_error(&["unknown"], b"", 2, "ERR_CLI_USAGE");
    assert_cli_error(&["run", "extra_pos"], b"", 2, "ERR_CLI_USAGE");
    assert_cli_error(&["run", "--trace"], b"", 2, "ERR_CLI_USAGE");
    assert_cli_error(&["run", "--policy"], b"", 2, "ERR_CLI_USAGE");

    assert_cli_error(&["run", "--bogus"], b"", 2, "ERR_CLI_UNKNOWN_FLAG");
    assert_cli_error(
        &["validate", "--verify-oracle"],
        b"",
        2,
        "ERR_CLI_UNKNOWN_FLAG",
    );
    assert_cli_error(
        &["compare", "--policy", "flat_lru"],
        b"",
        2,
        "ERR_CLI_UNKNOWN_FLAG",
    );

    assert_cli_error(
        &["run", "--policy", "flat_lru", "--policy", "prefix_lru"],
        b"",
        2,
        "ERR_CLI_DUPLICATE_FLAG",
    );
    assert_cli_error(
        &["validate", "--trace", "-", "--trace", "-"],
        b"",
        2,
        "ERR_CLI_DUPLICATE_FLAG",
    );
    assert_cli_error(
        &["run", "--verify-oracle", "--verify-oracle"],
        b"",
        2,
        "ERR_CLI_DUPLICATE_FLAG",
    );
    assert_cli_error(
        &["run", "--allow-oom-refusal", "--allow-oom-refusal"],
        b"",
        2,
        "ERR_CLI_DUPLICATE_FLAG",
    );

    assert_cli_error(
        &["run", "--policy", "lfu"],
        b"",
        2,
        "ERR_CLI_INVALID_POLICY",
    );

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad = OsString::from_vec(vec![0xFF, 0xFE, b'x']);
        let (code, stdout_bytes, _stderr) = run_cli_os(&[bad.as_os_str()], b"");
        let stdout = String::from_utf8(stdout_bytes).expect("valid UTF-8 stdout on non-UTF8 argv");
        assert_eq!(code, 2, "non-UTF-8 argv must exit 2 cleanly, never panic");
        assert!(stdout.contains("ERR_CLI_USAGE"), "stdout={stdout:?}");

        let run_arg = OsStr::new("run");
        let trace_flag = OsStr::new("--trace");
        let (code2, stdout_bytes2, _stderr2) =
            run_cli_os(&[run_arg, trace_flag, bad.as_os_str()], b"");
        let stdout2 = String::from_utf8(stdout_bytes2).expect("valid UTF-8 stdout");
        assert_eq!(code2, 2, "non-UTF-8 --trace value must exit 2 cleanly");
        assert!(stdout2.contains("ERR_CLI_USAGE"), "stdout2={stdout2:?}");
    }
}

#[test]
fn stage2_io_errors_non_regular_file_and_stderr_hygiene() {
    // Missing file -> ERR_IO_OPEN
    assert_cli_error(
        &["validate", "--trace", "/nonexistent/rkv1-missing-file-test"],
        b"",
        2,
        "ERR_IO_OPEN",
    );

    // Control-byte escaping on stderr for crafted path
    let crafted = "/nonexistent/\x1b[31mred\x7f\x07path";
    let (code, stdout_bytes, stderr_bytes) = run_cli_bytes(&["validate", "--trace", crafted], b"");
    assert_eq!(code, 2);
    let stdout = String::from_utf8(stdout_bytes).expect("utf8 stdout");
    assert!(stdout.contains("ERR_IO_OPEN"));
    for &b in &stderr_bytes {
        assert!(
            b == b'\n' || (b >= 0x20 && b != 0x7F),
            "raw control byte {b:#x} leaked to stderr"
        );
    }

    // Directory -> ERR_IO_NOT_REGULAR_FILE
    let dir = temp_test_dir("non-regular-file");
    let dir_str = dir.to_str().expect("utf8 dir");
    assert_cli_error(
        &["validate", "--trace", dir_str],
        b"",
        2,
        "ERR_IO_NOT_REGULAR_FILE",
    );

    // FIFO -> ERR_IO_NOT_REGULAR_FILE (must NOT block!)
    #[cfg(unix)]
    {
        let fifo = dir.join("test.fifo");
        let status = ProcCommand::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("invoke mkfifo");
        assert!(status.success(), "mkfifo failed");
        let fifo_str = fifo.to_str().expect("utf8 fifo");
        assert_cli_error(
            &["validate", "--trace", fifo_str],
            b"",
            2,
            "ERR_IO_NOT_REGULAR_FILE",
        );
        let _ = std::fs::remove_file(&fifo);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stage2_to_4_byte_encoding_and_line_caps() {
    // Stage 2: 1_048_577 bytes -> ERR_LIMIT_TRACE_BYTES
    let oversized = vec![b'#'; 1_048_577];
    assert_cli_error(
        &["validate", "--trace", "-"],
        &oversized,
        2,
        "ERR_LIMIT_TRACE_BYTES",
    );

    // Stage 3: invalid UTF-8
    assert_cli_error(
        &["validate", "--trace", "-"],
        &[0xFF, 0xFE, b'\n'],
        2,
        "ERR_PARSE_INVALID_UTF8",
    );

    // Stage 3: NUL byte
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\0\n",
        2,
        "ERR_PARSE_NUL_BYTE",
    );

    // Stage 3: bare CR
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\r",
        2,
        "ERR_PARSE_BARE_CR",
    );

    // Stage 3: valid CRLF succeeds
    let (crlf_code, _, _) = run_cli_bytes(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\r\nADMIT s1 1 2 3 4\r\n",
    );
    assert_eq!(crlf_code, 0, "valid CRLF trace must succeed");

    // Stage 4: 65_537 lines -> ERR_LIMIT_TRACE_LINES with line=65537
    let mut too_many_lines = String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\n");
    for _ in 0..65_536 {
        too_many_lines.push_str("#\n");
    }
    let out = assert_cli_error(
        &["validate", "--trace", "-"],
        too_many_lines.as_bytes(),
        2,
        "ERR_LIMIT_TRACE_LINES",
    );
    assert!(
        out.contains("\"line\":65537") || out.contains("\"line\": 65537"),
        "expected line 65537 in {out}"
    );

    // Exact 65_536 lines with trailing LF must pass
    let mut exact_lines = String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\n");
    for _ in 0..65_535 {
        exact_lines.push_str("#\n");
    }
    let (exact_code, _, _) = run_cli_bytes(&["validate", "--trace", "-"], exact_lines.as_bytes());
    assert_eq!(exact_code, 0, "65_536 lines with trailing LF must succeed");

    // Stage 4: 8_193-byte line payload (excl. LF) -> ERR_LIMIT_LINE_BYTES
    let mut long_line = String::from("#");
    long_line.push_str(&"a".repeat(8_192));
    long_line.push('\n');
    assert_cli_error(
        &["validate", "--trace", "-"],
        long_line.as_bytes(),
        2,
        "ERR_LIMIT_LINE_BYTES",
    );

    // Exact 8_192-byte line payload + CRLF must pass
    let mut ok_line = String::from("#");
    ok_line.push_str(&"a".repeat(8_191));
    ok_line.push_str("\r\nRKV1 capacity=4 block_size=4 policy=prefix_lru\r\n");
    let (ok_code, _, _) = run_cli_bytes(&["validate", "--trace", "-"], ok_line.as_bytes());
    assert_eq!(ok_code, 0, "8_192-byte payload + CRLF must succeed");
}

#[test]
fn stage5_header_edge_cases_and_whitespace_collapsing() {
    // Empty and comment-only -> ERR_PARSE_MISSING_HEADER with line: null
    for input in ["", "# only comments\n  \t \n# another\n"] {
        let out = assert_cli_error(
            &["validate", "--trace", "-"],
            input.as_bytes(),
            2,
            "ERR_PARSE_MISSING_HEADER",
        );
        assert!(
            out.contains("\"line\":null") || out.contains("\"line\": null"),
            "missing header must have line: null: {out}"
        );
    }

    // Structural / non-canonical header defects -> ERR_PARSE_BAD_HEADER
    for bad in [
        "RKV1 capacity=0 block_size=4\n",
        "RKV1 capacity=01 block_size=4 policy=prefix_lru\n",
        "RKV1 capacity=4294967296 block_size=4 policy=prefix_lru\n",
        "RKV1 capacity= block_size=4 policy=prefix_lru\n",
        "RKV1 capacity=+4 block_size=4 policy=prefix_lru\n",
        "RKV1 capacity=4 block_size=04 policy=prefix_lru\n",
        "RKV1 capacity=4 block_size=4 policy=prefix_lru extra\n",
        "RKV1 capacity=4 block_size=4 policy=prefix_lru # inline\n",
        "ADMIT s1 1 2 3 4\n",
    ] {
        assert_cli_error(
            &["validate", "--trace", "-"],
            bad.as_bytes(),
            2,
            "ERR_PARSE_BAD_HEADER",
        );
    }

    // Runs of ASCII ' ' and '\t' plus leading/trailing ASCII whitespace must succeed.
    let ws_header = "  \t RKV1  \t capacity=4 \t\t block_size=4   policy=prefix_lru \t \nADMIT  \t s1   1 \t 2  3  4 \t\n";
    let (ws_code, ws_out, ws_err) = run_cli_bytes(
        &["run", "--trace", "-", "--verify-oracle"],
        ws_header.as_bytes(),
    );
    assert_eq!(
        ws_code,
        0,
        "double-space/tab header must succeed: stdout={:?} stderr={:?}",
        String::from_utf8_lossy(&ws_out),
        String::from_utf8_lossy(&ws_err)
    );

    // Capacity limits
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=0 block_size=4 policy=prefix_lru\n",
        2,
        "ERR_LIMIT_CAPACITY",
    );
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=65537 block_size=4 policy=prefix_lru\n",
        2,
        "ERR_LIMIT_CAPACITY",
    );

    // Block size limits
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=4 block_size=0 policy=prefix_lru\n",
        2,
        "ERR_LIMIT_BLOCK_SIZE",
    );
    assert_cli_error(
        &["validate", "--trace", "-"],
        b"RKV1 capacity=4 block_size=257 policy=prefix_lru\n",
        2,
        "ERR_LIMIT_BLOCK_SIZE",
    );

    // Invalid header policy MUST fail Stage 5 even with `run --policy flat_lru`
    let bad_pol = b"RKV1 capacity=4 block_size=4 policy=bogus\n";
    assert_cli_error(
        &["validate", "--trace", "-"],
        bad_pol,
        2,
        "ERR_PARSE_INVALID_POLICY",
    );
    assert_cli_error(
        &["run", "--trace", "-", "--policy", "flat_lru"],
        bad_pol,
        2,
        "ERR_PARSE_INVALID_POLICY",
    );
}

#[test]
fn stage6_command_parse_and_caps() {
    let hdr = "RKV1 capacity=4 block_size=4 policy=prefix_lru\n";

    // ERR_LIMIT_COMMANDS: header + 16_385 commands
    let mut too_many_cmds = String::from(hdr);
    for _ in 0..16_385 {
        too_many_cmds.push_str("RELEASE x\n");
    }
    assert_cli_error(
        &["validate", "--trace", "-"],
        too_many_cmds.as_bytes(),
        2,
        "ERR_LIMIT_COMMANDS",
    );

    // ERR_PARSE_UNKNOWN_CMD
    assert_cli_error(
        &["validate", "--trace", "-"],
        format!("{hdr}EVICT s1\n").as_bytes(),
        2,
        "ERR_PARSE_UNKNOWN_CMD",
    );

    // ERR_PARSE_ARITY
    for bad in [
        "FORK s1\n",
        "ADMIT s1\n",
        "APPEND s1\n",
        "PIN l1\n",
        "UNPIN\n",
        "RELEASE s1 extra\n",
    ] {
        assert_cli_error(
            &["validate", "--trace", "-"],
            format!("{hdr}{bad}").as_bytes(),
            2,
            "ERR_PARSE_ARITY",
        );
    }

    // ERR_PARSE_INVALID_ID (65-byte ID, leading digit, path traversal)
    let id65 = "a".repeat(65);
    for bad in [
        format!("ADMIT {id65} 1\n"),
        "ADMIT 1bad 1\n".to_string(),
        "ADMIT ../etc/passwd 1\n".to_string(),
    ] {
        assert_cli_error(
            &["validate", "--trace", "-"],
            format!("{hdr}{bad}").as_bytes(),
            2,
            "ERR_PARSE_INVALID_ID",
        );
    }
    // Valid 64-byte ID succeeds
    let id64 = "a".repeat(64);
    let (ok64, _, _) = run_cli_bytes(
        &["validate", "--trace", "-"],
        format!("{hdr}ADMIT {id64} 1\n").as_bytes(),
    );
    assert_eq!(ok64, 0);

    // ERR_PARSE_INVALID_TOKEN (leading zero, overflow, '+', inline comment)
    for bad in [
        "ADMIT s1 01\n",
        "ADMIT s1 4294967296\n",
        "ADMIT s1 +1\n",
        "ADMIT s1 1 # inline comment\n",
    ] {
        assert_cli_error(
            &["validate", "--trace", "-"],
            format!("{hdr}{bad}").as_bytes(),
            2,
            "ERR_PARSE_INVALID_TOKEN",
        );
    }

    // ERR_LIMIT_TOKENS_PER_CMD (1_025 tokens)
    let mut big_cmd = format!("{hdr}ADMIT s1");
    for _ in 0..1_025 {
        big_cmd.push_str(" 1");
    }
    big_cmd.push('\n');
    assert_cli_error(
        &["validate", "--trace", "-"],
        big_cmd.as_bytes(),
        2,
        "ERR_LIMIT_TOKENS_PER_CMD",
    );
}

#[test]
fn all_six_oracle_bounds_fail_closed_at_stage6() {
    // 1. capacity = 65 > 64
    let t_cap = "RKV1 capacity=65 block_size=4 policy=prefix_lru\nADMIT s1 1 2 3 4\n".to_string();

    // 2. block_size = 17 > 16
    let t_bs = "RKV1 capacity=4 block_size=17 policy=prefix_lru\nADMIT s1 1\n".to_string();

    // 3. commands = 257 > 256 (only 1 handle cmd, 256 RELEASEs)
    let mut t_cmds = String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s1 1\n");
    for _ in 0..256 {
        t_cmds.push_str("RELEASE s1\n");
    }

    // 4. total_tokens = 2_049 > 2_048 (3 commands: 1000 + 1000 + 49)
    let mut t_toks = String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s1");
    for _ in 0..1_000 {
        t_toks.push_str(" 1");
    }
    t_toks.push_str("\nAPPEND s1");
    for _ in 0..1_000 {
        t_toks.push_str(" 2");
    }
    t_toks.push_str("\nAPPEND s1");
    for _ in 0..49 {
        t_toks.push_str(" 3");
    }
    t_toks.push('\n');

    // 5. handle_cmds = 65 > 64 (1 ADMIT + 64 FORKs)
    let mut t_handles =
        String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s0 1 2 3 4\n");
    for i in 1..=64 {
        t_handles.push_str(&format!("FORK s0 f{i}\n"));
    }

    // 6. Joint prefix-token budget: c=64, b=16, h=64, t=1024, k=65 => (64+64)*1024 = 131_072 > 65_536
    // All 5 individual caps pass: c<=64, b<=16, k=65<=256, t=1024<=2048, h=64<=64.
    let mut t_joint = String::from("RKV1 capacity=64 block_size=16 policy=prefix_lru\nADMIT s0");
    for i in 0..1_024 {
        t_joint.push_str(&format!(" {i}"));
    }
    t_joint.push('\n');
    for i in 1..=63 {
        t_joint.push_str(&format!("FORK s0 f{i}\n"));
    }

    for (label, trace) in [
        ("capacity", t_cap),
        ("block_size", t_bs),
        ("commands", t_cmds),
        ("total_tokens", t_toks),
        ("handle_cmds", t_handles),
        ("prefix_tokens", t_joint),
    ] {
        // Must pass `validate` (exit 0)
        let (vc, vo, ve) = run_cli_bytes(&["validate", "--trace", "-"], trace.as_bytes());
        assert_eq!(
            vc,
            0,
            "{label}: validate must pass; stdout={:?} stderr={:?}",
            String::from_utf8_lossy(&vo),
            String::from_utf8_lossy(&ve)
        );
        // Must fail closed at Stage 6 under `run --verify-oracle` (exit 2, line: null)
        let out = assert_cli_error(
            &["run", "--trace", "-", "--verify-oracle"],
            trace.as_bytes(),
            2,
            "ERR_LIMIT_ORACLE_BOUNDS",
        );
        assert!(
            out.contains("\"line\":null") || out.contains("\"line\": null"),
            "{label}: expected line: null in {out}"
        );
        // Also under `compare --verify-oracle`
        assert_cli_error(
            &["compare", "--trace", "-", "--verify-oracle"],
            trace.as_bytes(),
            2,
            "ERR_LIMIT_ORACLE_BOUNDS",
        );
    }
}

#[test]
fn stage7_runtime_limits_and_unknown_errors() {
    // ERR_LIMIT_ACTIVE_SEQS: 1 ADMIT + 4096 FORKs -> 4097th active seq fails
    let mut seq_limit =
        String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s0 1 2 3 4\n");
    for i in 1..=4_096 {
        seq_limit.push_str(&format!("FORK s0 f{i}\n"));
    }
    assert_cli_error(
        &["run", "--trace", "-"],
        seq_limit.as_bytes(),
        3,
        "ERR_LIMIT_ACTIVE_SEQS",
    );

    // ERR_LIMIT_ACTIVE_LEASES: 1 ADMIT + 4097 PINs -> 4097th lease fails
    let mut lease_limit =
        String::from("RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s0 1 2 3 4\n");
    for i in 1..=4_097 {
        lease_limit.push_str(&format!("PIN l{i} s0\n"));
    }
    assert_cli_error(
        &["run", "--trace", "-"],
        lease_limit.as_bytes(),
        3,
        "ERR_LIMIT_ACTIVE_LEASES",
    );

    // ERR_UNKNOWN_LEASE
    assert_cli_error(
        &["run", "--trace", "-", "--verify-oracle"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nUNPIN missing\n",
        3,
        "ERR_UNKNOWN_LEASE",
    );

    // ERR_UNKNOWN_SEQ (APPEND & RELEASE)
    assert_cli_error(
        &["run", "--trace", "-", "--verify-oracle"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nAPPEND ghost 1\n",
        3,
        "ERR_UNKNOWN_SEQ",
    );
    assert_cli_error(
        &["run", "--trace", "-", "--verify-oracle"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nRELEASE ghost\n",
        3,
        "ERR_UNKNOWN_SEQ",
    );

    // ERR_DUPLICATE_SEQ on ADMIT
    assert_cli_error(
        &["run", "--trace", "-", "--verify-oracle"],
        b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s1 1 2 3 4\nADMIT s1 5 6 7 8\n",
        3,
        "ERR_DUPLICATE_SEQ",
    );
}

#[test]
fn determinism_and_deep_chain_stack_safety() {
    // 16_384-deep linear chain (capacity=16384, block_size=1):
    // 1 ADMIT + 15 APPENDs of 1_024 tokens each = 16_384 sealed blocks, depth 16_384.
    // Then FORK, RELEASE, RELEASE (full 16_384-node iterative unpin walk),
    // then ADMIT new block (evicting leaf under prefix_lru, or orphaning 16_383 nodes under flat_lru).
    let mut trace = String::from("RKV1 capacity=16384 block_size=1 policy=prefix_lru\n");
    for cmd_i in 0..16u32 {
        if cmd_i == 0 {
            trace.push_str("ADMIT deep");
        } else {
            trace.push_str("APPEND deep");
        }
        for j in 0..1_024u32 {
            trace.push(' ');
            trace.push_str(&(cmd_i * 1_024 + j).to_string());
        }
        trace.push('\n');
    }
    trace.push_str("FORK deep deep2\nRELEASE deep\nRELEASE deep2\nADMIT fresh 999999\n");

    let (c1, out1, err1) = run_cli_bytes(&["run", "--trace", "-"], trace.as_bytes());
    assert_eq!(
        c1,
        0,
        "deep prefix_lru run 1 failed: stderr={:?}",
        String::from_utf8_lossy(&err1)
    );
    let (c2, out2, _) = run_cli_bytes(&["run", "--trace", "-"], trace.as_bytes());
    assert_eq!(c2, 0, "deep prefix_lru run 2 failed");
    assert_eq!(
        out1, out2,
        "two identical runs must produce byte-identical stdout"
    );

    let mut h1 = Sha256::new();
    h1.update(&out1);
    let mut h2 = Sha256::new();
    h2.update(&out2);
    assert_eq!(h1.finalize(), h2.finalize());

    // Also run under flat_lru to exercise 16_383-deep iterative subtree orphaning!
    let (cf, outf, errf) = run_cli_bytes(
        &["run", "--trace", "-", "--policy", "flat_lru"],
        trace.as_bytes(),
    );
    assert_eq!(
        cf,
        0,
        "deep flat_lru run failed: stderr={:?}",
        String::from_utf8_lossy(&errf)
    );
    let outf_str = String::from_utf8(outf).expect("utf8");
    assert!(
        outf_str.contains("\"blocks_orphaned\":16383")
            || outf_str.contains("\"blocks_orphaned\": 16383"),
        "expected 16383 blocks orphaned on depth-16384 flat_lru eviction"
    );
}
