#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::process::{Command as ProcCommand, Stdio};

use radix_kv_scheduler::{hex_encode, Sha256};

const BIN: &str = env!("CARGO_BIN_EXE_rkv-sim");

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_encode(&h.finalize())
}

fn run_bin_os(args: &[OsString], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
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
    let out = child.wait_with_output().expect("wait rkv-sim");
    (out.status.code().unwrap_or(-1), out.stdout, out.stderr)
}

fn run_bin(args: &[&str], stdin_bytes: &[u8]) -> (i32, Vec<u8>, Vec<u8>) {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    run_bin_os(&os_args, stdin_bytes)
}

// Minimal strict JSON parser for loading tests/fixtures.json.
#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool,
    Int,
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    fn as_obj(&self) -> &BTreeMap<String, Json> {
        match self {
            Json::Obj(m) => m,
            other => panic!("expected obj, got {other:?}"),
        }
    }
    fn as_arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!("expected arr, got {other:?}"),
        }
    }
    fn as_str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected str, got {other:?}"),
        }
    }
    fn get(&self, key: &str) -> &Json {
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
    fn parse(s: &'a str) -> Json {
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
    fn val(&mut self) -> Json {
        self.ws();
        match self.b[self.i] {
            b'{' => {
                self.i += 1;
                self.ws();
                let mut m = BTreeMap::new();
                if self.b[self.i] == b'}' {
                    self.i += 1;
                    return Json::Obj(m);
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
                        return Json::Obj(m);
                    }
                }
            }
            b'[' => {
                self.i += 1;
                self.ws();
                let mut a = Vec::new();
                if self.b[self.i] == b']' {
                    self.i += 1;
                    return Json::Arr(a);
                }
                loop {
                    a.push(self.val());
                    self.ws();
                    if self.b[self.i] == b',' {
                        self.i += 1;
                    } else {
                        assert_eq!(self.b[self.i], b']');
                        self.i += 1;
                        return Json::Arr(a);
                    }
                }
            }
            b'"' => Json::Str(self.str()),
            b't' => {
                self.i += 4;
                Json::Bool
            }
            b'f' => {
                self.i += 5;
                Json::Bool
            }
            b'n' => {
                self.i += 4;
                Json::Null
            }
            _ => {
                if self.b[self.i] == b'-' {
                    self.i += 1;
                }
                while self.i < self.b.len() && self.b[self.i].is_ascii_digit() {
                    self.i += 1;
                }
                Json::Int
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
                    b'"' => {
                        s.push('"');
                        self.i += 1;
                    }
                    b'\\' => {
                        s.push('\\');
                        self.i += 1;
                    }
                    b'n' => {
                        s.push('\n');
                        self.i += 1;
                    }
                    b'r' => {
                        s.push('\r');
                        self.i += 1;
                    }
                    b't' => {
                        s.push('\t');
                        self.i += 1;
                    }
                    b'u' => {
                        self.i += 1;
                        let hex = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap();
                        let code = u32::from_str_radix(hex, 16).unwrap();
                        s.push(char::from_u32(code).unwrap());
                        self.i += 4;
                    }
                    other => panic!("unexpected escape \\{other}"),
                }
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

/// Exact `(case_name, exit_code, sha256(stdout), sha256(stderr))` captured directly from
/// the v0.1.0 baseline default-feature `rkv-sim` binary.
const V1_GOLDENS: &[(&str, i32, &str, &str)] = &[
    (
        "F01_branching_tool_loop_discriminator:run0",
        0,
        "03507edc76901ef9420b98f6064a937d259555695821a509ac445dfe9aa41465",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F01_branching_tool_loop_discriminator:run1",
        0,
        "227e07e7f0ac3fa68ecb7dd3269f16e97ce1876a5d505a7df0740263127140c7",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F01_branching_tool_loop_discriminator:compare",
        0,
        "d0710c7d05b7a7a9796d9febeb6f543cc69fa53561fa4a5997adfba2e829a9f6",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F02_cow_partial_tail_fork_split_dedup:run0",
        0,
        "a945a4f3e8edeb75b53cb54f5e813376f80b5319135ee12c0d9ebe088c1a3988",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F03_pin_leases_and_atomic_oom_abort:run0",
        3,
        "ddb4bdd17aa26550290b6e99709fb6be47d16fe04019384fdd721df877fd8b2f",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F03_pin_leases_and_atomic_oom_abort:compare",
        3,
        "e9d8a4ce6543f4a76a98e7a27158f5b0b5ee9c4977dd4bb14888180105e9b6e7",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F04_oom_backpressure_recovery:run0",
        0,
        "88cd8d447bd5c3baed253603346f4008be1b0a2f31e2bb800d3851ad8dbdb95c",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F04_oom_backpressure_recovery:run1",
        0,
        "98882d869b870496d4ab1c583da893fa186fab6e771f3b55e6206e0fe0ddc115",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F04_oom_backpressure_recovery:compare_oom",
        0,
        "09b9dc3ec99c322cf483bd90bc73e126ce8de7109f0655828ffa325e1ac9abb0",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F05_standard_block16_shared_prefix:run0",
        0,
        "ff38733620fc5090629a6fcf4fc2ce6fa26aa508b30fbdc536fa2e66acc2d2f8",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F06_tie_breaking_recycled_block_id:run0",
        0,
        "bae47b7b3894ba5b936319ebc00bdb3c1ed38a6afc3f03255e11764ea01259bc",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F06_tie_breaking_recycled_block_id:compare",
        0,
        "152b8fcca3e25fd6e9df99b84c09f0fe723da2e0f903b86c5d99596f35595114",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F07_partial_step_oom_atomicity:run0",
        3,
        "06c429d5ab2411d107c39a098b65687cb734fa9e1faccc3f3df43dc0b73b4c00",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F08_reject_bad_header_capacity_zero:run0",
        2,
        "bfae217e893c5b20b03ee394d3cd9d9d26199594e99e1293423239ca840d3b5e",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F09_reject_parse_before_runtime:run0",
        2,
        "a456e7c2ea97ac0f4185fff5fad69a05080c0da69174eef2921c0074f4d4ca3f",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F10_reject_self_fork_duplicate_seq:run0",
        3,
        "99b3879858edaca94e166c0e108420c7d221660f4724185f24a43f1e47a5630c",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F11_reject_pin_unsealed_partial_only:run0",
        3,
        "b8f81c42891889983f4ca9fae467ad562a9b606ba57c6d487ca0270ef9829ab8",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F12_reject_invalid_id_injection:run0",
        2,
        "3d293cab507168d8de6f2df29562881a83dfb9160b7f7a657a0385087b144300",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F13_negative_control_chain_hash_isolation:run0",
        0,
        "313900a84e4d0481ccfa6802fa471900ff4b84eabff96ae71ae510ed6b10af55",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F14_stage7_fork_unknown_src_before_dup_dst:run0",
        3,
        "bfa98199488a27a725f2c7fec6c1c3a6333894f3d85ce69e6bef65aeadc3562e",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F15_stage7_pin_dup_lease_before_unknown_seq:run0",
        3,
        "d9ac3b6ad5b9fe870f8be4cec7f3e46f5f6697ae1bd496d6057d165f69385a31",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F16_reject_oracle_bounds_over_capacity:run0",
        0,
        "263a80854ebb2ebedd5a215bdea62c66d46432f4f0b597598e42fb59a7895466",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F16_reject_oracle_bounds_over_capacity:run1",
        2,
        "b52fde998054a369c4a040d9cd436f927545e82cc9f30d23f67f556d87083caa",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "F17_reject_header_structure_before_value:run0",
        2,
        "c87e4efbc088c6a386eca5b0469d053238ec7ceffe8ea43e2d1142bf28c63954",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
    (
        "cli:run_bogus",
        2,
        "5e2fed6ee8ee55b99a090a5d5d55c25f278e72d0bd5076862541a9a20eab6c09",
        "b0474039e29394fc743ac2fddb3e0599f2da7b044d856f1dd93306d5560029ab",
    ),
    (
        "cli:run_dup_policy",
        2,
        "bc8da87616b54b0ff8bd146dc315b4108d8910322cf0182cb6193a82f8c34471",
        "e0de3115e2d24756dc8e56d8b16dfec35b5615632b12b139d490615a91044e76",
    ),
    (
        "cli:run_bad_policy",
        2,
        "20149e7bee440f7b5d38c4bf8d02013768d8e2e8b2dc9902d6b906d6e5eeea7e",
        "6f331010fa47eca2c35f22d86f909dc9fd5260b18cc6f83789e81b8c73610063",
    ),
    (
        "cli:validate_verify_oracle",
        2,
        "4543fe637e71a8c81274c2dd067a01769967423725feb34d8a2803a0d2ca6ad8",
        "adad4ce943f7d40c398576371508651990feceaa9380b654164492ebcf440fa0",
    ),
    (
        "cli:non_utf8_argv",
        2,
        "7595fe9b70161b3328cd6e79c86a889c2b1264b72696c2310e01940079824745",
        "b6131a4248a858d4bb42ccf1dd0d7c3b15f6b74a0230fef56bced7a2e67b1b1c",
    ),
];

#[test]
fn v1_byte_for_byte_sha256_golden_parity() {
    let golden_map: BTreeMap<&str, (i32, &str, &str)> = V1_GOLDENS
        .iter()
        .map(|&(k, rc, out, err)| (k, (rc, out, err)))
        .collect();

    let fx_text = include_str!("fixtures.json");
    let root = MiniJson::parse(fx_text);
    let fixtures = root.get("fixtures").as_arr();

    let mut checked = 0usize;
    let mut assert_golden = |name: &str, args: &[&str], stdin_bytes: &[u8]| {
        let &(exp_rc, exp_out, exp_err) = golden_map
            .get(name)
            .unwrap_or_else(|| panic!("missing golden {name:?}"));
        let (rc, out, err) = run_bin(args, stdin_bytes);
        assert_eq!(rc, exp_rc, "rc mismatch on {name}");
        assert_eq!(
            sha256_hex(&out),
            exp_out,
            "stdout SHA-256 mismatch on {name}"
        );
        assert_eq!(
            sha256_hex(&err),
            exp_err,
            "stderr SHA-256 mismatch on {name}"
        );
        checked += 1;
    };

    for fx in fixtures {
        let id = fx.get("id").as_str();
        let mut trace = String::new();
        for line in fx.get("trace_lines").as_arr() {
            trace.push_str(line.as_str());
            trace.push('\n');
        }
        let trace_bytes = trace.as_bytes();
        for (ridx, run) in fx.get("runs").as_arr().iter().enumerate() {
            let cli_args: Vec<&str> = run
                .get("cli_args")
                .as_arr()
                .iter()
                .map(Json::as_str)
                .collect();
            assert_golden(&format!("{id}:run{ridx}"), &cli_args, trace_bytes);
        }
        if id.starts_with("F01_") || id.starts_with("F03_") || id.starts_with("F06_") {
            assert_golden(
                &format!("{id}:compare"),
                &["compare", "--trace", "-", "--verify-oracle"],
                trace_bytes,
            );
        }
        if id.starts_with("F04_") {
            assert_golden(
                &format!("{id}:compare_oom"),
                &[
                    "compare",
                    "--trace",
                    "-",
                    "--allow-oom-refusal",
                    "--verify-oracle",
                ],
                trace_bytes,
            );
        }
    }

    assert_golden("cli:run_bogus", &["run", "--bogus"], b"");
    assert_golden(
        "cli:run_dup_policy",
        &["run", "--policy", "flat_lru", "--policy", "prefix_lru"],
        b"",
    );
    assert_golden("cli:run_bad_policy", &["run", "--policy", "lfu"], b"");
    assert_golden(
        "cli:validate_verify_oracle",
        &["validate", "--verify-oracle"],
        b"",
    );

    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let &(exp_rc, exp_out, exp_err) = golden_map.get("cli:non_utf8_argv").unwrap();
        let (rc, out, err) = run_bin_os(&[OsString::from_vec(vec![0xFF, 0xFE])], b"");
        assert_eq!(rc, exp_rc);
        assert_eq!(sha256_hex(&out), exp_out);
        assert_eq!(sha256_hex(&err), exp_err);
        checked += 1;
    }
    #[cfg(not(unix))]
    {
        checked += 1;
    }

    assert_eq!(checked, V1_GOLDENS.len());
}

#[test]
fn v1_usage_envelope_and_pre_dispatch_non_utf8_routing() {
    // Assert structured envelope and additive subcommand list rather than pinning usage bytes.
    for args in [&[][..], &["unknown"][..]] {
        let (rc, out, _) = run_bin(args, b"");
        assert_eq!(rc, 2);
        let text = std::str::from_utf8(&out).expect("utf8 stdout");
        let parsed = MiniJson::parse(text);
        assert_eq!(parsed.get("schema").as_str(), "rkv-sim/v1");
        assert_eq!(parsed.get("status").as_str(), "error");
        let err = parsed.get("error");
        assert_eq!(err.get("code").as_str(), "ERR_CLI_USAGE");
        let msg = err.get("message").as_str();
        assert!(
            msg.contains("run | compare | validate | replay | compare-jsonl"),
            "usage message missing additive subcommand list: {msg:?}"
        );
    }

    // Non-UTF-8 argument even after `replay` must fail pre-dispatch with schema `rkv-sim/v1`.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt;
        let (rc, out, _) = run_bin_os(
            &[
                OsString::from("replay"),
                OsString::from("--trace"),
                OsString::from_vec(vec![0xFF, 0xFE]),
            ],
            b"",
        );
        assert_eq!(rc, 2);
        let text = std::str::from_utf8(&out).expect("utf8");
        let parsed = MiniJson::parse(text);
        assert_eq!(parsed.get("schema").as_str(), "rkv-sim/v1");
        assert_eq!(parsed.get("error").get("code").as_str(), "ERR_CLI_USAGE");
    }
}
