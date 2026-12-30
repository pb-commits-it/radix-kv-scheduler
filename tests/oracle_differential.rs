#![forbid(unsafe_code)]

use radix_kv_scheduler::{
    check_oracle_bounds, parse_trace, Command, FlatOracle, Policy, Scheduler,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }
}

fn format_trace(capacity: u32, block_size: u32, policy: Policy, cmds: &[Command]) -> String {
    let pol = match policy {
        Policy::FlatLru => "flat_lru",
        Policy::PrefixLru => "prefix_lru",
    };
    let mut s = format!("RKV1 capacity={capacity} block_size={block_size} policy={pol}\n");
    for cmd in cmds {
        match cmd {
            Command::Admit { seq_id, tokens } => {
                s.push_str("ADMIT ");
                s.push_str(seq_id);
                for t in tokens {
                    s.push(' ');
                    s.push_str(&t.to_string());
                }
                s.push('\n');
            }
            Command::Append { seq_id, tokens } => {
                s.push_str("APPEND ");
                s.push_str(seq_id);
                for t in tokens {
                    s.push(' ');
                    s.push_str(&t.to_string());
                }
                s.push('\n');
            }
            Command::Fork {
                src_seq_id,
                dst_seq_id,
            } => {
                s.push_str(&format!("FORK {src_seq_id} {dst_seq_id}\n"));
            }
            Command::Pin { lease_id, seq_id } => {
                s.push_str(&format!("PIN {lease_id} {seq_id}\n"));
            }
            Command::Unpin { lease_id } => {
                s.push_str(&format!("UNPIN {lease_id}\n"));
            }
            Command::Release { seq_id } => {
                s.push_str(&format!("RELEASE {seq_id}\n"));
            }
        }
    }
    s
}

#[test]
fn seeded_200_trace_differential_fuzz_against_flat_oracle() {
    let capacities: [u32; 6] = [1, 2, 3, 5, 8, 16];
    let block_sizes: [u32; 4] = [1, 2, 4, 16];
    let mut rng = SplitMix64::new(0x524B_5631_2026_1228);

    let mut total_steps = 0usize;
    let mut total_evictions = 0u64;
    let mut total_oom_refusals = 0u64;
    let mut total_cow_splits = 0u64;
    let mut total_seal_dedups = 0u64;
    let mut total_orphans = 0u64;

    for trace_idx in 0..200usize {
        let capacity = capacities[trace_idx % capacities.len()];
        let block_size = block_sizes[(trace_idx / capacities.len()) % block_sizes.len()];
        let policy = if trace_idx % 2 == 0 {
            Policy::PrefixLru
        } else {
            Policy::FlatLru
        };
        let allow_oom = (trace_idx / 2) % 2 == 0;

        // Small shared alphabet + shared prefix bank to force hits, CoW splits,
        // seal-dedup merges, evictions, orphans, and OOM bursts.
        let shared_prefixes: Vec<Vec<u32>> = (0..3)
            .map(|p| {
                let len = (block_size as usize) * (1 + (p % 2));
                (0..len)
                    .map(|i| (p as u32) * 100 + (i as u32) % 5)
                    .collect()
            })
            .collect();

        let target_cmds = 24 + rng.gen_range(96); // 24..=119 <= 128
        let mut cmds: Vec<Command> = Vec::with_capacity(target_cmds);
        let mut known_seqs: Vec<String> = Vec::new();
        let mut known_leases: Vec<String> = Vec::new();
        let mut seq_counter = 0u32;
        let mut lease_counter = 0u32;
        let mut handle_cmds = 0usize;
        let mut total_tokens = 0usize;

        for _ in 0..target_cmds {
            if cmds.len() >= 128 || total_tokens >= 960 {
                break;
            }
            if known_seqs.is_empty() && handle_cmds >= 48 {
                break;
            }
            let roll = rng.gen_range(100);
            let cmd = if (known_seqs.is_empty() || roll < 24) && handle_cmds < 48 {
                // ADMIT (either reusing a shared prefix or fresh tokens)
                let seq_id = if !known_seqs.is_empty() && rng.gen_range(16) == 0 {
                    // Occasional duplicate seq error probe
                    known_seqs[rng.gen_range(known_seqs.len())].clone()
                } else {
                    seq_counter += 1;
                    let id = format!("s{seq_counter}");
                    known_seqs.push(id.clone());
                    id
                };
                let mut tokens = Vec::new();
                if rng.gen_range(3) != 0 {
                    let pref = &shared_prefixes[rng.gen_range(shared_prefixes.len())];
                    let take = pref.len().min(32);
                    tokens.extend_from_slice(&pref[..take]);
                }
                let extra = 1 + rng.gen_range((block_size as usize * 2).clamp(1, 20));
                for _ in 0..extra {
                    tokens.push((rng.gen_range(6) + 1) as u32);
                }
                if total_tokens + tokens.len() > 1_024 {
                    continue;
                }
                total_tokens += tokens.len();
                handle_cmds += 1;
                Command::Admit { seq_id, tokens }
            } else if roll < 52 {
                // APPEND (aligned or unaligned)
                let seq_id = if rng.gen_range(20) == 0 {
                    "ghost_seq".to_string()
                } else {
                    known_seqs[rng.gen_range(known_seqs.len())].clone()
                };
                let len = match rng.gen_range(4) {
                    0 => 1,
                    1 => block_size as usize,
                    2 => 1 + rng.gen_range(block_size as usize),
                    _ => (block_size as usize) * 2 + rng.gen_range(block_size as usize),
                };
                let len = len.clamp(1, 36);
                if total_tokens + len > 1_024 {
                    continue;
                }
                let tokens: Vec<u32> = (0..len).map(|_| (rng.gen_range(4) + 1) as u32).collect();
                total_tokens += tokens.len();
                Command::Append { seq_id, tokens }
            } else if roll < 68 && handle_cmds < 48 {
                // FORK
                let src = known_seqs[rng.gen_range(known_seqs.len())].clone();
                let dst = if rng.gen_range(16) == 0 {
                    src.clone()
                } else {
                    seq_counter += 1;
                    let id = format!("f{seq_counter}");
                    known_seqs.push(id.clone());
                    id
                };
                handle_cmds += 1;
                Command::Fork {
                    src_seq_id: src,
                    dst_seq_id: dst,
                }
            } else if roll < 78 && handle_cmds < 48 {
                // PIN
                let seq_id = known_seqs[rng.gen_range(known_seqs.len())].clone();
                let lease_id = if !known_leases.is_empty() && rng.gen_range(12) == 0 {
                    known_leases[rng.gen_range(known_leases.len())].clone()
                } else {
                    lease_counter += 1;
                    let id = format!("l{lease_counter}");
                    known_leases.push(id.clone());
                    id
                };
                handle_cmds += 1;
                Command::Pin { lease_id, seq_id }
            } else if roll < 86 && !known_leases.is_empty() {
                // UNPIN
                let idx = rng.gen_range(known_leases.len());
                let lease_id = known_leases.swap_remove(idx);
                Command::Unpin { lease_id }
            } else {
                // RELEASE
                let idx = rng.gen_range(known_seqs.len());
                let seq_id = known_seqs.swap_remove(idx);
                Command::Release { seq_id }
            };
            cmds.push(cmd);
        }

        let text = format_trace(capacity, block_size, policy, &cmds);
        let parsed = parse_trace(text.as_bytes()).expect("generated trace must parse");
        check_oracle_bounds(&parsed).unwrap_or_else(|e| {
            panic!("trace {trace_idx} exceeded oracle bounds: {e:?}");
        });

        let mut sched = Scheduler::new(capacity, block_size, policy).expect("sched");
        let mut oracle = FlatOracle::new(capacity, block_size, policy).expect("oracle");

        for pc in &parsed.commands {
            total_steps += 1;
            let sr = sched.apply(&pc.command, allow_oom);
            let or = oracle.apply(&pc.command, allow_oom);

            sched.check_invariants().unwrap_or_else(|e| {
                panic!(
                    "trace {trace_idx} step {} ({:?}): invariant failed: {e:?}",
                    pc.cmd_index, pc.command
                )
            });

            match (&sr, &or) {
                (Ok(so), Ok(oo)) => {
                    assert_eq!(
                        so, oo,
                        "trace {trace_idx} step {}: outcome mismatch",
                        pc.cmd_index
                    );
                }
                (Err(se), Err(oe)) => {
                    assert_eq!(
                        se.code, oe.code,
                        "trace {trace_idx} step {}: error code mismatch",
                        pc.cmd_index
                    );
                }
                _ => panic!(
                    "trace {trace_idx} step {}: Ok/Err mismatch: sched={sr:?}, oracle={or:?}",
                    pc.cmd_index
                ),
            }

            oracle.assert_matches(&sched).unwrap_or_else(|e| {
                panic!(
                    "trace {trace_idx} step {} ({:?}): oracle parity failed: {e:?}",
                    pc.cmd_index, pc.command
                )
            });
        }

        let snap = sched.snapshot();
        total_evictions += snap.summary.evictions;
        total_oom_refusals += snap.summary.oom_refusals;
        total_cow_splits += snap.summary.cow_splits;
        total_seal_dedups += snap.summary.seal_dedup_merges;
        total_orphans += snap.summary.blocks_orphaned;
    }

    assert!(total_steps > 5_000, "fuzz must exercise thousands of steps");
    assert!(total_evictions > 0, "fuzz must exercise evictions");
    assert!(total_oom_refusals > 0, "fuzz must exercise OOM refusals");
    assert!(total_cow_splits > 0, "fuzz must exercise CoW splits");
    assert!(
        total_seal_dedups > 0,
        "fuzz must exercise seal-dedup merges"
    );
    assert!(total_orphans > 0, "fuzz must exercise FlatLru orphaning");
}

/// Tests FlatLru mid-command OOM rollback AFTER evicting an internal node and orphaning
/// a multi-node descendant subtree, proving compact UndoLog orphan deltas restore bit-for-bit.
#[test]
fn flat_lru_mid_command_oom_rollback_restores_orphaned_subtree() {
    // capacity = 4, block_size = 2.
    // Build chain S0 (slot 0, lru=1) -> S1 (slot 1, lru=1) -> S2 (slot 2, lru=1), release it.
    // Admit pin_seq holding slot 3 (pinned).
    // Now APPEND pin_seq with 8 tokens (4 blocks):
    //   blk 1 evicts slot 0 (S0), orphaning S1 & S2 (prefix_breaks=1, blocks_orphaned=2), pins slot 0.
    //   blk 2 evicts slot 1 (S1 orphan), pins slot 1.
    //   blk 3 evicts slot 2 (S2 orphan), pins slot 2.
    //   blk 4 hits ERR_OOM_ALL_PINNED (all 4 slots pinned by pin_seq)!
    // UndoLog must restore S0 -> S1 -> S2 intact with zero prefix_breaks and zero orphans.
    let trace = "\
RKV1 capacity=4 block_size=2 policy=flat_lru
ADMIT chain 1 2 3 4 5 6
RELEASE chain
ADMIT p 90 91
APPEND p 10 11 12 13 14 15 16 17
";
    let parsed = parse_trace(trace.as_bytes()).expect("parse");
    check_oracle_bounds(&parsed).expect("oracle bounds");

    let mut sched = Scheduler::new(4, 2, Policy::FlatLru).expect("sched");
    let mut oracle = FlatOracle::new(4, 2, Policy::FlatLru).expect("oracle");

    for (i, pc) in parsed.commands.iter().enumerate() {
        let sr = sched.apply(&pc.command, false);
        let or = oracle.apply(&pc.command, false);
        sched.check_invariants().expect("invariants");
        if i == 3 {
            assert!(sr.is_err());
            assert!(or.is_err());
            assert_eq!(sr.unwrap_err().code, or.unwrap_err().code);
        } else {
            assert_eq!(sr.expect("ok"), or.expect("ok"));
        }
        oracle
            .assert_matches(&sched)
            .expect("parity after rollback");
    }

    let snap = sched.snapshot();
    assert_eq!(snap.state.clock, 3);
    assert_eq!(snap.state.live_sealed_reachable, 4);
    assert_eq!(snap.state.live_sealed_orphaned, 0);
    assert_eq!(snap.summary.evictions, 0);
    assert_eq!(snap.summary.prefix_breaks, 0);
    assert_eq!(snap.summary.blocks_orphaned, 0);

    // Follow-up: verify S0 -> S1 -> S2 are still fully reachable by hitting all 3 blocks!
    let hit_cmd = Command::Admit {
        seq_id: "verify_hit".to_string(),
        tokens: vec![1, 2, 3, 4, 5, 6],
    };
    let sr = sched.apply(&hit_cmd, false).expect("hit restored chain");
    let or = oracle.apply(&hit_cmd, false).expect("oracle hit");
    assert_eq!(sr, or);
    sched.check_invariants().expect("invariants after hit");
    oracle
        .assert_matches(&sched)
        .expect("oracle parity after hit");
    assert_eq!(sched.snapshot().summary.block_hits, 3);
}
