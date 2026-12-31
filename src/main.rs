#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::process::ExitCode;

use radix_kv_scheduler::json::{
    escape_stderr_text, write_bench_output, write_compare_jsonl_output, write_compare_output,
    write_replay_output, write_run_output, write_stage1_to_6_error, write_v2_error,
    write_validate_ok, CompareDeltas, CompareOutput, PolicyRunOutput,
};
use radix_kv_scheduler::{
    check_oracle_bounds, compare_jsonl, parse_jsonl_trace, parse_trace, read_bounded_reader,
    replay_jsonl, run_bench, BenchSuiteSelection, ErrorCode, FlatOracle, ParsedTrace, Policy,
    ReplayOptions, RoutingOverride, Scheduler, StructuredError, DEFAULT_BENCH_ITERATIONS,
    MAX_BENCH_ITERATIONS, MAX_TRACE_BYTES,
};

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "x86",
        target_arch = "arm",
        target_arch = "riscv64"
    )
))]
const O_NONBLOCK_FLAG: i32 = 0o4000;

#[cfg(target_os = "macos")]
const O_NONBLOCK_FLAG: i32 = 0x0004;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Subcommand {
    Run {
        trace: String,
        policy_override: Option<Policy>,
        allow_oom_refusal: bool,
        verify_oracle: bool,
    },
    Compare {
        trace: String,
        allow_oom_refusal: bool,
        verify_oracle: bool,
    },
    Validate {
        trace: String,
    },
    Replay {
        trace: String,
        policy_override: Option<Policy>,
        routing_override: Option<RoutingOverride>,
        allow_oom_refusal: bool,
    },
    CompareJsonl {
        trace: String,
        allow_oom_refusal: bool,
    },
    Bench {
        suite: BenchSuiteSelection,
        iterations: u32,
    },
}

fn parse_cli_args(
    raw_args: impl IntoIterator<Item = OsString>,
) -> Result<Subcommand, (bool, StructuredError)> {
    let mut args = Vec::new();
    for raw in raw_args {
        match raw.into_string() {
            Ok(s) => args.push(s),
            Err(_) => {
                // Non-UTF-8 argv fails pre-dispatch under rkv-sim/v1.
                return Err((
                    false,
                    StructuredError::new(
                        ErrorCode::ErrCliUsage,
                        None,
                        None,
                        "non-UTF-8 command-line argument",
                    ),
                ));
            }
        }
    }

    let Some(sub) = args.first().map(String::as_str) else {
        return Err((
            false,
            StructuredError::new(
                ErrorCode::ErrCliUsage,
                None,
                None,
                "missing subcommand; expected: run | compare | validate | replay | compare-jsonl | bench",
            ),
        ));
    };

    if !matches!(
        sub,
        "run" | "compare" | "validate" | "replay" | "compare-jsonl" | "bench"
    ) {
        return Err((
            false,
            StructuredError::new(
                ErrorCode::ErrCliUsage,
                None,
                None,
                format!(
                    "unknown subcommand {sub:?}; expected: run | compare | validate | replay | compare-jsonl | bench"
                ),
            ),
        ));
    }

    let is_v2 = matches!(sub, "replay" | "compare-jsonl" | "bench");
    let mut trace: Option<String> = None;
    let mut policy_override: Option<Policy> = None;
    let mut routing_override: Option<RoutingOverride> = None;
    let mut bench_suite: Option<BenchSuiteSelection> = None;
    let mut bench_iterations: Option<u32> = None;
    let mut allow_oom_refusal = false;
    let mut verify_oracle = false;
    let mut seen_allow_oom = false;
    let mut seen_verify_oracle = false;

    let mut i = 1usize;
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "--trace" => {
                if sub == "bench" {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            "--trace is not valid for subcommand bench",
                        ),
                    ));
                }
                if trace.is_some() {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --trace flag",
                        ),
                    ));
                }
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUsage,
                            None,
                            None,
                            "--trace requires a path or '-'",
                        ),
                    ));
                };
                trace = Some(val.clone());
            }
            "--policy" => {
                if !matches!(sub, "run" | "replay") {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--policy is not valid for subcommand {sub}"),
                        ),
                    ));
                }
                if policy_override.is_some() {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --policy flag",
                        ),
                    ));
                }
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUsage,
                            None,
                            None,
                            "--policy requires flat_lru or prefix_lru",
                        ),
                    ));
                };
                policy_override = Some(match val.as_str() {
                    "flat_lru" => Policy::FlatLru,
                    "prefix_lru" => Policy::PrefixLru,
                    _ => {
                        return Err((
                            is_v2,
                            StructuredError::new(
                                ErrorCode::ErrCliInvalidPolicy,
                                None,
                                None,
                                format!(
                                    "invalid --policy {val:?}; expected flat_lru or prefix_lru"
                                ),
                            ),
                        ));
                    }
                });
            }
            "--routing" => {
                if sub != "replay" {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--routing is not valid for subcommand {sub}"),
                        ),
                    ));
                }
                if routing_override.is_some() {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --routing flag",
                        ),
                    ));
                }
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUsage,
                            None,
                            None,
                            "--routing requires round_robin, least_loaded, or prefix_affinity",
                        ),
                    ));
                };
                let Some(ro) = RoutingOverride::parse_cli(val.as_str()) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliInvalidRouting,
                            None,
                            None,
                            format!(
                                "invalid --routing {val:?}; expected round_robin, least_loaded, or prefix_affinity"
                            ),
                        ),
                    ));
                };
                routing_override = Some(ro);
            }
            "--suite" => {
                if sub != "bench" {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--suite is not valid for subcommand {sub}"),
                        ),
                    ));
                }
                if bench_suite.is_some() {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --suite flag",
                        ),
                    ));
                }
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUsage,
                            None,
                            None,
                            "--suite requires all, radix, tenant, tiered, or disagg",
                        ),
                    ));
                };
                let Some(sel) = BenchSuiteSelection::parse_cli(val.as_str()) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliInvalidBenchSuite,
                            None,
                            None,
                            format!(
                                "invalid --suite {val:?}; expected all, radix, tenant, tiered, or disagg"
                            ),
                        ),
                    ));
                };
                bench_suite = Some(sel);
            }
            "--iterations" => {
                if sub != "bench" {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--iterations is not valid for subcommand {sub}"),
                        ),
                    ));
                }
                if bench_iterations.is_some() {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --iterations flag",
                        ),
                    ));
                }
                i += 1;
                let Some(val) = args.get(i) else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUsage,
                            None,
                            None,
                            "--iterations requires an integer in 1..=100",
                        ),
                    ));
                };
                let is_canonical_pos_uint = !val.is_empty()
                    && val.bytes().all(|b| b.is_ascii_digit())
                    && !val.starts_with('0');
                let parsed_it = if is_canonical_pos_uint {
                    val.parse::<u32>()
                        .ok()
                        .filter(|&n| (1..=MAX_BENCH_ITERATIONS).contains(&n))
                } else {
                    None
                };
                let Some(n) = parsed_it else {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliInvalidIterations,
                            None,
                            None,
                            format!(
                                "invalid --iterations {val:?}; expected integer in 1..={MAX_BENCH_ITERATIONS}"
                            ),
                        ),
                    ));
                };
                bench_iterations = Some(n);
            }
            "--allow-oom-refusal" => {
                if matches!(sub, "validate" | "bench") {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--allow-oom-refusal is not valid for {sub}"),
                        ),
                    ));
                }
                if seen_allow_oom {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --allow-oom-refusal flag",
                        ),
                    ));
                }
                seen_allow_oom = true;
                allow_oom_refusal = true;
            }
            "--verify-oracle" => {
                if !matches!(sub, "run" | "compare") {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliUnknownFlag,
                            None,
                            None,
                            format!("--verify-oracle is not valid for {sub}"),
                        ),
                    ));
                }
                if seen_verify_oracle {
                    return Err((
                        is_v2,
                        StructuredError::new(
                            ErrorCode::ErrCliDuplicateFlag,
                            None,
                            None,
                            "duplicate --verify-oracle flag",
                        ),
                    ));
                }
                seen_verify_oracle = true;
                verify_oracle = true;
            }
            other if other.starts_with('-') => {
                return Err((
                    is_v2,
                    StructuredError::new(
                        ErrorCode::ErrCliUnknownFlag,
                        None,
                        None,
                        format!("unknown flag {other:?}"),
                    ),
                ));
            }
            other => {
                return Err((
                    is_v2,
                    StructuredError::new(
                        ErrorCode::ErrCliUsage,
                        None,
                        None,
                        format!("unexpected positional argument {other:?}"),
                    ),
                ));
            }
        }
        i += 1;
    }

    let trace = trace.unwrap_or_else(|| "-".to_string());
    Ok(match sub {
        "run" => Subcommand::Run {
            trace,
            policy_override,
            allow_oom_refusal,
            verify_oracle,
        },
        "compare" => Subcommand::Compare {
            trace,
            allow_oom_refusal,
            verify_oracle,
        },
        "validate" => Subcommand::Validate { trace },
        "replay" => Subcommand::Replay {
            trace,
            policy_override,
            routing_override,
            allow_oom_refusal,
        },
        "compare-jsonl" => Subcommand::CompareJsonl {
            trace,
            allow_oom_refusal,
        },
        "bench" => Subcommand::Bench {
            suite: bench_suite.unwrap_or(BenchSuiteSelection::All),
            iterations: bench_iterations.unwrap_or(DEFAULT_BENCH_ITERATIONS),
        },
        _ => unreachable!(),
    })
}

/// Stage 2 bounded input reader with pre-open regular-file check, non-blocking open (`O_NONBLOCK`,
/// zero `unsafe`) on supported Unix platforms to prevent blocking on a swapped FIFO, and post-open
/// descriptor `is_file()` verification.
fn read_trace_input(path: &str) -> Result<Vec<u8>, StructuredError> {
    if path == "-" {
        let stdin = io::stdin();
        let lock = stdin.lock();
        return read_bounded_reader(lock, MAX_TRACE_BYTES).map_err(|e| e.into_structured());
    }

    let pre_meta = fs::metadata(path).map_err(|e| {
        StructuredError::new(
            ErrorCode::ErrIoOpen,
            None,
            None,
            format!("cannot stat trace path: {e}"),
        )
    })?;
    if !pre_meta.is_file() {
        return Err(StructuredError::new(
            ErrorCode::ErrIoNotRegularFile,
            None,
            None,
            "trace path is not a regular file",
        ));
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(any(
        all(
            target_os = "linux",
            any(
                target_arch = "x86_64",
                target_arch = "aarch64",
                target_arch = "x86",
                target_arch = "arm",
                target_arch = "riscv64"
            )
        ),
        target_os = "macos"
    ))]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NONBLOCK_FLAG);
    }

    let file = opts.open(path).map_err(|e| {
        StructuredError::new(
            ErrorCode::ErrIoOpen,
            None,
            None,
            format!("cannot open trace path: {e}"),
        )
    })?;

    let fd_meta = file.metadata().map_err(|e| {
        StructuredError::new(
            ErrorCode::ErrIoOpen,
            None,
            None,
            format!("cannot fstat opened trace file: {e}"),
        )
    })?;
    if !fd_meta.is_file() {
        return Err(StructuredError::new(
            ErrorCode::ErrIoNotRegularFile,
            None,
            None,
            "opened trace descriptor is not a regular file",
        ));
    }

    read_bounded_reader(file, MAX_TRACE_BYTES).map_err(|e| e.into_structured())
}

fn execute_policy(
    trace: &ParsedTrace,
    policy: Policy,
    allow_oom_refusal: bool,
    verify_oracle: bool,
) -> PolicyRunOutput {
    let mut sched = match Scheduler::new(trace.capacity, trace.block_size, policy) {
        Ok(s) => s,
        Err(e) => {
            // Unreachable after Stage 5 validation, handled cleanly without panic.
            let dummy = Scheduler::new(1, 1, policy).expect("1x1 fallback");
            return PolicyRunOutput {
                error: Some(StructuredError::new(e.code, None, None, e.message)),
                snapshot: dummy.snapshot(),
            };
        }
    };
    let mut oracle = if verify_oracle {
        Some(FlatOracle::new(trace.capacity, trace.block_size, policy).expect("validated caps"))
    } else {
        None
    };

    execute_with_instances(trace, &mut sched, oracle.as_mut(), allow_oom_refusal)
}

fn execute_with_instances(
    trace: &ParsedTrace,
    sched: &mut Scheduler,
    mut oracle: Option<&mut FlatOracle>,
    allow_oom_refusal: bool,
) -> PolicyRunOutput {
    for pc in &trace.commands {
        let sched_res = sched.apply(&pc.command, allow_oom_refusal);

        // Stage 8 runs after EVERY command when --verify-oracle is active, even on Stage 7 Err,
        // so Stage 8 (exit 4) strictly wins over Stage 7 (exit 3).
        if let Some(ref mut orc) = oracle {
            if let Err(inv) = sched.check_invariants() {
                return PolicyRunOutput {
                    error: Some(StructuredError::new(
                        inv.code,
                        Some(pc.line),
                        Some(pc.cmd_index),
                        inv.message,
                    )),
                    snapshot: sched.snapshot(),
                };
            }
            let orc_res = orc.apply(&pc.command, allow_oom_refusal);
            let outcome_matches = match (&sched_res, &orc_res) {
                (Ok(so), Ok(oo)) => so == oo,
                (Err(se), Err(oe)) => se.code == oe.code,
                _ => false,
            };
            if !outcome_matches {
                return PolicyRunOutput {
                    error: Some(StructuredError::new(
                        ErrorCode::ErrOracleMismatch,
                        Some(pc.line),
                        Some(pc.cmd_index),
                        format!(
                            "outcome divergence between Scheduler ({sched_res:?}) and FlatOracle ({orc_res:?})"
                        ),
                    )),
                    snapshot: sched.snapshot(),
                };
            }
            if let Err(mm) = orc.assert_matches(sched) {
                return PolicyRunOutput {
                    error: Some(StructuredError::new(
                        mm.code,
                        Some(pc.line),
                        Some(pc.cmd_index),
                        mm.message,
                    )),
                    snapshot: sched.snapshot(),
                };
            }
        }

        if let Err(se) = sched_res {
            return PolicyRunOutput {
                error: Some(StructuredError::new(
                    se.code,
                    Some(pc.line),
                    Some(pc.cmd_index),
                    se.message,
                )),
                snapshot: sched.snapshot(),
            };
        }
    }

    PolicyRunOutput {
        error: None,
        snapshot: sched.snapshot(),
    }
}

/// Selects the top-level `compare` error, deltas, and exit code.
///
/// Cross-stage rule: Stage 8 (exit 4) wins over Stage 7 (exit 3) across policies, and the
/// emitted top-level `error` comes from the first policy (`prefix_lru` before `flat_lru`)
/// failing at the **winning stage**.
fn finalize_compare(
    prefix_out: &PolicyRunOutput,
    flat_out: &PolicyRunOutput,
) -> (Option<StructuredError>, Option<CompareDeltas>, u8) {
    // Stage 8 takes precedence over Stage 7 across both policies.
    for out in [prefix_out, flat_out] {
        if let Some(err) = &out.error {
            if err.code.stage() == 8 {
                return (Some(err.clone()), None, 4);
            }
        }
    }
    for out in [prefix_out, flat_out] {
        if let Some(err) = &out.error {
            return (Some(err.clone()), None, err.code.exit_code());
        }
    }
    let deltas = CompareDeltas::compute(&prefix_out.snapshot.summary, &flat_out.snapshot.summary);
    (None, Some(deltas), 0)
}

fn emit_stage1_or_2_stderr(err: &StructuredError) {
    if err.code.stage() <= 2 {
        let safe_msg = escape_stderr_text(&err.message);
        let stderr = io::stderr();
        let mut lock = stderr.lock();
        let _ = writeln!(lock, "{}: {safe_msg}", err.code.as_str());
    }
}

fn run_app(raw_args: impl IntoIterator<Item = OsString>) -> u8 {
    let stdout = io::stdout();
    let mut out = BufWriter::new(stdout.lock());

    let sub = match parse_cli_args(raw_args) {
        Ok(s) => s,
        Err((is_v2, err)) => {
            emit_stage1_or_2_stderr(&err);
            if is_v2 {
                let _ = write_v2_error(&mut out, &err);
            } else {
                let _ = write_stage1_to_6_error(&mut out, &err);
            }
            return err.code.exit_code();
        }
    };

    // Route v2 subcommands (replay, compare-jsonl) separately from byte-frozen v1 paths.
    match sub {
        Subcommand::Replay {
            trace,
            policy_override,
            routing_override,
            allow_oom_refusal,
        } => {
            let bytes = match read_trace_input(&trace) {
                Ok(b) => b,
                Err(err) => {
                    emit_stage1_or_2_stderr(&err);
                    let _ = write_v2_error(&mut out, &err);
                    return err.code.exit_code();
                }
            };
            let parsed = match parse_jsonl_trace(&bytes) {
                Ok(t) => t,
                Err(e) => {
                    let err = e.into_structured();
                    let _ = write_v2_error(&mut out, &err);
                    return err.code.exit_code();
                }
            };
            let opts = ReplayOptions {
                policy_override,
                routing_override,
                allow_oom_refusal,
            };
            match replay_jsonl(&parsed, &opts) {
                Ok(outcome) => {
                    let exit = outcome.exit_code();
                    let _ = write_replay_output(&mut out, &outcome);
                    return exit;
                }
                Err(err) => {
                    let _ = write_v2_error(&mut out, &err);
                    return err.code.exit_code();
                }
            }
        }
        Subcommand::CompareJsonl {
            trace,
            allow_oom_refusal,
        } => {
            let bytes = match read_trace_input(&trace) {
                Ok(b) => b,
                Err(err) => {
                    emit_stage1_or_2_stderr(&err);
                    let _ = write_v2_error(&mut out, &err);
                    return err.code.exit_code();
                }
            };
            let parsed = match parse_jsonl_trace(&bytes) {
                Ok(t) => t,
                Err(e) => {
                    let err = e.into_structured();
                    let _ = write_v2_error(&mut out, &err);
                    return err.code.exit_code();
                }
            };
            let cmp = compare_jsonl(&parsed, allow_oom_refusal);
            let exit = cmp.exit_code;
            let _ = write_compare_jsonl_output(&mut out, &cmp);
            return exit;
        }
        Subcommand::Bench { suite, iterations } => match run_bench(suite, iterations) {
            Ok(report) => {
                let _ = write_bench_output(&mut out, &report);
                return 0;
            }
            Err(se) => {
                let err = StructuredError::new(se.code, None, None, se.message);
                let _ = write_v2_error(&mut out, &err);
                return err.code.exit_code();
            }
        },
        _ => {}
    }

    let (trace_path, need_oracle_gate) = match &sub {
        Subcommand::Run {
            trace,
            verify_oracle,
            ..
        }
        | Subcommand::Compare {
            trace,
            verify_oracle,
            ..
        } => (trace.as_str(), *verify_oracle),
        Subcommand::Validate { trace } => (trace.as_str(), false),
        Subcommand::Replay { .. } | Subcommand::CompareJsonl { .. } | Subcommand::Bench { .. } => {
            unreachable!()
        }
    };

    let bytes = match read_trace_input(trace_path) {
        Ok(b) => b,
        Err(err) => {
            emit_stage1_or_2_stderr(&err);
            let _ = write_stage1_to_6_error(&mut out, &err);
            return err.code.exit_code();
        }
    };

    let parsed = match parse_trace(&bytes) {
        Ok(t) => t,
        Err(e) => {
            let err = e.into_structured();
            let _ = write_stage1_to_6_error(&mut out, &err);
            return err.code.exit_code();
        }
    };

    if need_oracle_gate {
        if let Err(e) = check_oracle_bounds(&parsed) {
            let err = e.into_structured();
            let _ = write_stage1_to_6_error(&mut out, &err);
            return err.code.exit_code();
        }
    }

    match sub {
        Subcommand::Validate { .. } => {
            let _ = write_validate_ok(&mut out, &parsed);
            0
        }
        Subcommand::Run {
            policy_override,
            allow_oom_refusal,
            verify_oracle,
            ..
        } => {
            let policy = policy_override.unwrap_or(parsed.policy);
            let res = execute_policy(&parsed, policy, allow_oom_refusal, verify_oracle);
            let exit = res.error.as_ref().map_or(0, |e| e.code.exit_code());
            let _ = write_run_output(&mut out, policy, allow_oom_refusal, &res);
            exit
        }
        Subcommand::Compare {
            allow_oom_refusal,
            verify_oracle,
            ..
        } => {
            // Run prefix_lru first and drop its Scheduler/FlatOracle before running flat_lru.
            let prefix_out =
                execute_policy(&parsed, Policy::PrefixLru, allow_oom_refusal, verify_oracle);
            let flat_out =
                execute_policy(&parsed, Policy::FlatLru, allow_oom_refusal, verify_oracle);
            let (top_err, deltas, exit) = finalize_compare(&prefix_out, &flat_out);
            let _ = write_compare_output(
                &mut out,
                &CompareOutput {
                    capacity: parsed.capacity,
                    block_size: parsed.block_size,
                    allow_oom_refusal,
                    top_error: top_err.as_ref(),
                    prefix_out: &prefix_out,
                    flat_out: &flat_out,
                    deltas: deltas.as_ref(),
                },
            );
            exit
        }
        Subcommand::Replay { .. } | Subcommand::CompareJsonl { .. } | Subcommand::Bench { .. } => {
            unreachable!()
        }
    }
}

fn main() -> ExitCode {
    let code = run_app(std::env::args_os().skip(1));
    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use radix_kv_scheduler::Command;

    #[test]
    fn stage8_beats_stage7_when_oracle_disagrees_on_error() {
        let trace = parse_trace(b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nRELEASE s1\n")
            .expect("parse");
        let mut sched = Scheduler::new(4, 4, Policy::PrefixLru).expect("sched");
        let mut oracle = FlatOracle::new(4, 4, Policy::PrefixLru).expect("oracle");
        // Pre-populate ONLY the oracle with `s1` so `sched` returns Stage-7 ERR_UNKNOWN_SEQ
        // while `oracle` returns Ok => Stage 8 ERR_ORACLE_MISMATCH (exit 4) must win over exit 3!
        oracle
            .apply(
                &Command::Admit {
                    seq_id: "s1".to_string(),
                    tokens: vec![1, 2, 3, 4],
                },
                false,
            )
            .expect("oracle admit");

        let out = execute_with_instances(&trace, &mut sched, Some(&mut oracle), false);
        let err = out.error.expect("must error");
        assert_eq!(err.code, ErrorCode::ErrOracleMismatch);
        assert_eq!(err.code.exit_code(), 4);
        assert_eq!(err.line, Some(2));
        assert_eq!(err.cmd_index, Some(1));
    }

    #[test]
    fn compare_cross_stage_selects_stage8_error_even_if_prefix_failed_stage7() {
        let dummy_prefix = Scheduler::new(2, 2, Policy::PrefixLru).expect("p");
        let dummy_flat = Scheduler::new(2, 2, Policy::FlatLru).expect("f");

        let prefix_out = PolicyRunOutput {
            error: Some(StructuredError::new(
                ErrorCode::ErrOomAllPinned,
                Some(5),
                Some(4),
                "prefix stage 7 oom",
            )),
            snapshot: dummy_prefix.snapshot(),
        };
        let flat_out = PolicyRunOutput {
            error: Some(StructuredError::new(
                ErrorCode::ErrInvariantViolation,
                Some(6),
                Some(5),
                "flat stage 8 invariant",
            )),
            snapshot: dummy_flat.snapshot(),
        };

        let (top_err, deltas, exit) = finalize_compare(&prefix_out, &flat_out);
        assert_eq!(exit, 4);
        assert!(deltas.is_none());
        let top = top_err.expect("top error");
        assert_eq!(top.code, ErrorCode::ErrInvariantViolation);
        assert_eq!(top.line, Some(6));
        assert_eq!(top.cmd_index, Some(5));
    }
}
