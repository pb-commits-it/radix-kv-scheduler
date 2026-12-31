#![forbid(unsafe_code)]

use radix_kv_scheduler::{
    parse_jsonl_trace, replay_jsonl, ClusterRequest, DisaggCluster, DisaggConfig, ErrorCode,
    Policy, ReplayOptions, ReplayOutcome, RoutingStrategy, DECODE_TOKEN_BASE, MAX_ACTIVE_SEQS,
};

fn default_disagg_config(
    prefill_workers: usize,
    decode_workers: usize,
    routing: RoutingStrategy,
) -> DisaggConfig {
    DisaggConfig {
        prefill_workers,
        decode_workers,
        prefill_capacity: 32,
        decode_capacity: 32,
        block_size: 4,
        policy: Policy::PrefixLru,
        chunk_token_budget: 16,
        max_decode_batch: 16,
        max_concurrent_prefills_per_worker: 8,
        kv_transfer_base_ticks: 1,
        kv_transfer_ticks_per_block: 0,
        prefill_aging_interval: 4,
        prefill_max_starvation_ticks: 12,
        routing,
    }
}

fn req(
    id: &str,
    tenant: &str,
    arrival_tick: u64,
    priority: u8,
    prompt_tokens: Vec<u32>,
    max_decode_tokens: u32,
) -> ClusterRequest {
    ClusterRequest {
        request_id: id.to_string(),
        tenant_id: tenant.to_string(),
        arrival_tick,
        priority,
        prompt_tokens,
        max_decode_tokens,
    }
}

#[test]
fn prefix_affinity_beats_round_robin_on_multi_agent_shared_prefixes() {
    // 4 prefill workers with tight capacity (8 blocks each) serving 4 distinct multi-agent
    // system prompts (each 4 blocks = 16 tokens + 4 unique user tokens).
    // RoundRobin spreads agents across workers and causes cache thrash/misses;
    // PrefixAffinity steers each agent back to its warm worker for a strict hit-rate win!
    let mut workload = Vec::new();
    for wave in 0..8u32 {
        for agent in 0..4u32 {
            // Vary arrival order across waves so round-robin cannot accidentally align with agent % 4!
            let shifted_agent = (agent + wave) % 4;
            let mut prompt = Vec::with_capacity(20);
            for k in 0..16u32 {
                prompt.push(1_000 * (shifted_agent + 1) + k);
            }
            for u in 0..4u32 {
                prompt.push(100_000 + wave * 100 + shifted_agent * 10 + u);
            }
            let arrival = u64::from(wave) * 6 + u64::from(agent);
            workload.push(req(
                &format!("r_{wave}_{shifted_agent}"),
                &format!("agent{shifted_agent}"),
                arrival,
                2,
                prompt,
                2,
            ));
        }
    }

    let mut cfg_rr = default_disagg_config(4, 2, RoutingStrategy::RoundRobin);
    cfg_rr.prefill_capacity = 8;
    let mut rr = DisaggCluster::new(cfg_rr).expect("rr");
    for r in &workload {
        rr.submit(r.clone()).unwrap();
    }
    let st_rr = rr.run_until_complete().expect("run rr");
    rr.check_invariants().expect("inv rr");

    let mut cfg_pa = default_disagg_config(
        4,
        2,
        RoutingStrategy::PrefixAffinity {
            hit_weight_bps: 10_000,
            load_penalty_bps: 100,
            max_load_skew_tokens: 64,
        },
    );
    cfg_pa.prefill_capacity = 8;
    let mut pa = DisaggCluster::new(cfg_pa).expect("pa");
    for r in &workload {
        pa.submit(r.clone()).unwrap();
    }
    let st_pa = pa.run_until_complete().expect("run pa");
    pa.check_invariants().expect("inv pa");

    assert_eq!(st_pa.requests_completed, workload.len() as u64);
    assert_eq!(st_rr.requests_completed, workload.len() as u64);
    assert!(
        st_pa.prefill_hit_rate_bps > st_rr.prefill_hit_rate_bps,
        "PrefixAffinity ({} bps) must strictly beat RoundRobin ({} bps)",
        st_pa.prefill_hit_rate_bps,
        st_rr.prefill_hit_rate_bps
    );
    assert!(st_pa.prefill_block_hits > st_rr.prefill_block_hits);
}

#[test]
fn chunked_prefill_respects_token_budget_and_isolates_decode_tpot() {
    let mut cfg = default_disagg_config(1, 1, RoutingStrategy::LeastLoaded);
    cfg.chunk_token_budget = 8; // 32-token prompt takes 4 prefill ticks!
    cfg.kv_transfer_base_ticks = 1;
    cfg.prefill_capacity = 32;
    cfg.decode_capacity = 32;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    // Short request enters decode early; huge 32-token prefill arrives while short request decodes.
    cluster
        .submit(req("short", "t1", 0, 3, vec![1, 2, 3, 4], 10))
        .unwrap();
    let long_prompt: Vec<u32> = (100..132).collect();
    cluster
        .submit(req("long", "t2", 2, 7, long_prompt, 4))
        .unwrap();

    while !cluster.is_complete() {
        cluster.step_tick().expect("tick");
        cluster.check_invariants().expect("inv every tick");
    }
    let st = cluster.stats();
    assert_eq!(st.requests_completed, 2);
    // Ample decode capacity isolates decode TPOT from chunked prefill bursts -> exact p99_tpot == 1!
    assert_eq!(st.p50_tpot_ticks, 1);
    assert_eq!(st.p95_tpot_ticks, 1);
    assert_eq!(st.p99_tpot_ticks, 1);
    // Long request (32 tokens at budget 8 = 4 prefill ticks + 1 transfer tick) has TTFT >= 4.
    let sums = cluster.request_summaries();
    let long_sum = sums.iter().find(|s| s.request_id == "long").unwrap();
    assert!(long_sum.ttft_ticks.unwrap() >= 4);
}

#[test]
fn load_skew_cap_prevents_hot_prefix_worker_overload() {
    // 2 prefill workers; warm worker 0 with a 16-token shared prefix, then enqueue a burst
    // of 4 requests at the same tick with max_load_skew_tokens = 16.
    // Without skew cap, all 4 would pile onto worker 0; with max_load_skew_tokens = 16,
    // load spills onto worker 1 so both workers process prefill blocks!
    let mut cfg = default_disagg_config(
        2,
        1,
        RoutingStrategy::PrefixAffinity {
            hit_weight_bps: 50_000,
            load_penalty_bps: 1,
            max_load_skew_tokens: 16,
        },
    );
    cfg.chunk_token_budget = 8;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    let shared: Vec<u32> = (1..=16).collect();
    // Warm worker 0.
    cluster
        .submit(req("warm", "t0", 0, 3, shared.clone(), 1))
        .unwrap();
    for _ in 0..5 {
        cluster.step_tick().unwrap();
    }

    // Now submit 4 simultaneous 16-token requests sharing the exact warm prefix on worker 0.
    let t_burst = cluster.current_tick();
    for i in 0..4u32 {
        cluster
            .submit(req(&format!("b{i}"), "t1", t_burst, 3, shared.clone(), 1))
            .unwrap();
    }
    cluster.run_until_complete().expect("complete");
    cluster.check_invariants().expect("inv");

    let w0_cmds = cluster.prefill_worker(0).unwrap().stats().commands_executed;
    let w1_cmds = cluster.prefill_worker(1).unwrap().stats().commands_executed;
    assert!(w0_cmds > 0);
    assert!(
        w1_cmds > 0,
        "load skew cap must spill excess burst onto worker 1 (w0={w0_cmds}, w1={w1_cmds})"
    );
}

#[test]
fn kv_transfer_delta_accounting_and_decode_worker_reselection_on_oom() {
    // Part 1: Delta KV transfer accounting — identical 8-token prefix cached on decode worker
    // yields 0 missing blocks on second request!
    let mut cfg_delta = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    cfg_delta.decode_capacity = 8;
    cfg_delta.kv_transfer_base_ticks = 0;
    cfg_delta.kv_transfer_ticks_per_block = 0;
    let mut c_delta = DisaggCluster::new(cfg_delta).expect("delta");
    c_delta
        .submit(req("d1", "t1", 0, 2, vec![1, 2, 3, 4, 5, 6, 7, 8], 1))
        .unwrap();
    c_delta
        .submit(req("d2", "t1", 5, 2, vec![1, 2, 3, 4, 5, 6, 7, 8], 1))
        .unwrap();
    let st_d = c_delta.run_until_complete().expect("run delta");
    c_delta.check_invariants().expect("inv delta");
    // First request transfers 2 blocks; second hits both blocks in decode worker's trie -> 0 delta!
    assert_eq!(st_d.kv_blocks_transferred, 2);

    // Part 2: Decode worker re-selection on OOM!
    // 2 decode workers, decode_capacity = 3 (block_size = 4).
    // Request r1 (high prio, 2 blocks + 4 decode tokens -> holds 3 blocks on d0).
    // Request r2 finishes prefill and targets d0 (or d1) while d0 fills up -> re-selects d1!
    let mut cfg_re = default_disagg_config(2, 2, RoutingStrategy::RoundRobin);
    cfg_re.decode_capacity = 3;
    cfg_re.prefill_capacity = 8;
    cfg_re.kv_transfer_base_ticks = 2;
    let mut c_re = DisaggCluster::new(cfg_re).expect("reselect");

    // r0 arrives tick 0, targets d0 (2 blocks -> expands to 3 blocks during decode).
    c_re.submit(req("r0", "t0", 0, 7, vec![1, 2, 3, 4, 5, 6, 7, 8], 4))
        .unwrap();
    // r1 arrives tick 0, targets d1 (1 block, finishes quickly after 1 decode token -> frees d1!).
    c_re.submit(req("r1", "t1", 0, 7, vec![10, 11, 12, 13], 1))
        .unwrap();
    // r2 arrives tick 1 (while r0 holds 2 blocks on d0 and r1 holds 1 block on d1); wait:
    // Make d0 appear lower load than d1 at transfer schedule time by giving d1 2 blocks that
    // release before r2's ready_tick, while d0 grows to 3 blocks!
    let mut cfg_re2 = default_disagg_config(2, 2, RoutingStrategy::RoundRobin);
    cfg_re2.decode_capacity = 3;
    cfg_re2.prefill_capacity = 8;
    cfg_re2.kv_transfer_base_ticks = 3;
    let mut c_re2 = DisaggCluster::new(cfg_re2).expect("reselect2");
    // a0 (8 tokens = 2 blocks, 4 decode tokens -> will pin 3 blocks on d0 by tick 5).
    c_re2
        .submit(req("a0", "t0", 0, 7, vec![1, 2, 3, 4, 5, 6, 7, 8], 4))
        .unwrap();
    // a1 (12 tokens = 3 blocks, 1 decode token -> on d1 with load 3 at tick 4, completes at tick 5 -> d1 load 0!).
    c_re2
        .submit(req(
            "a1",
            "t1",
            0,
            7,
            vec![11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22],
            0,
        ))
        .unwrap();
    // a2 arrives tick 1 (1 block? 2 blocks -> targets d0 because d0 load = 2 < d1 load = 3!).
    // By the time a2's transfer is ready, d0 is full (3/3 pinned by a0), while d1 is free -> re-selects d1!
    c_re2
        .submit(req(
            "a2",
            "t2",
            1,
            5,
            vec![31, 32, 33, 34, 35, 36, 37, 38],
            1,
        ))
        .unwrap();
    let st_re2 = c_re2.run_until_complete().expect("run re2");
    c_re2.check_invariants().expect("inv re2");
    assert_eq!(st_re2.requests_completed, 3);
    assert!(
        st_re2.decode_worker_reselections >= 1,
        "expected decode worker re-selection when primary worker was full, stats={st_re2:?}"
    );
    let _ = c_re.run_until_complete().expect("run re1");
    c_re.check_invariants().expect("inv re1");
}

#[test]
fn request_unique_synthetic_decode_tokens_prevent_cross_request_dedup() {
    // Two requests submit identical 4-token prompts and generate 8 decode tokens each on 1 decode worker.
    // Because synthetic decode tokens are request-unique (>= 0x8000_0000 with submit_seq stride),
    // the second request hits the 1-block shared prompt on decode worker, NOT the first request's
    // generated decode blocks!
    let mut cfg = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    cfg.decode_capacity = 16;
    cfg.kv_transfer_base_ticks = 0;
    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("r1", "t1", 0, 3, vec![7, 8, 9, 10], 8))
        .unwrap();
    cluster
        .submit(req("r2", "t1", 0, 3, vec![7, 8, 9, 10], 8))
        .unwrap();
    let st = cluster.run_until_complete().expect("complete");
    cluster.check_invariants().expect("inv");
    assert_eq!(st.decode_tokens_generated, 16);

    // On decode worker: r1 seals 1 prompt block + 2 decode blocks = 3 misses.
    // r2 hits 1 prompt block + seals 2 distinct decode blocks = 1 hit, 2 misses!
    // Total decode worker block_hits must be exactly 1 (zero false decode dedup!).
    let d_stats = cluster.decode_worker(0).unwrap().stats();
    assert_eq!(d_stats.block_hits, 1);
    assert_eq!(d_stats.seal_dedup_merges, 0);
}

#[test]
fn decode_side_oom_with_zero_handoffs_resolves_via_preemption_without_deadlock() {
    // Exact decode-OOM deadlock counterexample:
    // decode_workers = 1, decode_capacity = 4, block_size = 4.
    // Two 8-token prompts (2 blocks each -> fill all 4 decode slots on admission!) each need
    // max_decode_tokens = 8 (2 more blocks each -> total 4 blocks <= decode_capacity).
    // With ZERO pending handoffs, both requests stall in Step D unless decode preemption fires!
    let mut cfg = default_disagg_config(2, 1, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 8;
    cfg.decode_capacity = 4;
    cfg.block_size = 4;
    cfg.chunk_token_budget = 16;
    cfg.kv_transfer_base_ticks = 0;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("r1", "t1", 0, 3, vec![1, 2, 3, 4, 5, 6, 7, 8], 8))
        .unwrap();
    cluster
        .submit(req(
            "r2",
            "t2",
            0,
            3,
            vec![11, 12, 13, 14, 15, 16, 17, 18],
            8,
        ))
        .unwrap();

    while !cluster.is_complete() {
        cluster.step_tick().expect("tick");
        cluster.check_invariants().expect("inv every tick");
    }
    let st = cluster.stats();
    assert_eq!(st.requests_completed, 2);
    assert_eq!(st.decode_tokens_generated, 16);
    assert!(
        st.decode_preemptions >= 1,
        "expected decode preemption to break 4-slot 2-request OOM deadlock"
    );
    // Verify zero leaked handles post-drain.
    assert_eq!(cluster.prefill_worker(0).unwrap().active_seq_count(), 0);
    assert_eq!(cluster.prefill_worker(1).unwrap().active_seq_count(), 0);
    assert_eq!(cluster.decode_worker(0).unwrap().active_seq_count(), 0);
}

#[test]
fn oldest_request_preempts_higher_priority_decode_even_after_same_tick_commit() {
    // Unified preemption rule verification:
    // decode_capacity = 5, block_size = 4.
    // r_old (r*, priority 0, arrival 0) has 8 prompt tokens (2 blocks) + 8 decode tokens.
    // r_hi  (priority 7, arrival 0, submit_seq 1) has 8 prompt tokens (2 blocks) + 8 decode tokens.
    // On the first decode tick: r_hi (priority 7) runs FIRST and COMMITS token 1 using the 5th
    // slot (now 5/5 pinned). Then r_old (r*, priority 0) runs on the SAME tick, hits OOM, and
    // MUST preempt r_hi immediately (not blocked by r_hi's same-tick commit!).
    let mut cfg = default_disagg_config(2, 1, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 8;
    cfg.decode_capacity = 5;
    cfg.block_size = 4;
    cfg.chunk_token_budget = 16;
    cfg.kv_transfer_base_ticks = 0;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("r_old", "t0", 0, 0, vec![1, 2, 3, 4, 5, 6, 7, 8], 8))
        .unwrap();
    cluster
        .submit(req(
            "r_hi",
            "t1",
            0,
            7,
            vec![21, 22, 23, 24, 25, 26, 27, 28],
            8,
        ))
        .unwrap();

    while !cluster.is_complete() {
        cluster.step_tick().expect("tick");
        cluster.check_invariants().expect("inv");
    }
    let st = cluster.stats();
    assert_eq!(st.requests_completed, 2);
    assert!(st.decode_preemptions >= 1);

    // r_old (r*) is immune from preemption (0 preemptions), while r_hi was preempted by r_old!
    let sums = cluster.request_summaries();
    let old_sum = sums.iter().find(|s| s.request_id == "r_old").unwrap();
    let hi_sum = sums.iter().find(|s| s.request_id == "r_hi").unwrap();
    assert_eq!(
        old_sum.preemptions, 0,
        "oldest request r* must never be preempted"
    );
    assert!(
        hi_sum.preemptions >= 1,
        "r* must preempt r_hi even after r_hi committed on the same tick"
    );
    assert!(
        old_sum.completed_tick.unwrap() < hi_sum.completed_tick.unwrap(),
        "r* must complete before preempted r_hi"
    );
}

#[test]
fn lower_importance_handoff_never_preempts_higher_importance_active_decode() {
    // Unified preemption rule in Step B:
    // decode_capacity = 4, block_size = 4.
    // r_hi (priority 7, arrival 0, submit_seq 0 -> both r* and highest importance!) occupies 3 blocks
    // on decode worker 0 (12 prompt tokens + 4 decode tokens).
    // r_mid (priority 6, arrival 0, submit_seq 1) occupies 3 blocks? Wait: make r_star stay on prefill
    // so NEITHER r_hi nor r_lo is r*, isolating pure importance ordering!
    // Specifically:
    // - r_star (arrival 0, priority 0, prompt of 32 tokens, chunk budget 4 -> takes 8 prefill ticks on p0!)
    // - r_hi   (arrival 1, priority 7, 12-token prompt = 3 blocks, 4 decode tokens -> active on d0!)
    // - r_lo   (arrival 2, priority 1, 8-token prompt = 2 blocks, 1 decode token -> arrives at Step B on d0!)
    // r_lo is NOT r* and importance(r_lo) < importance(r_hi), so Step B MUST NOT preempt r_hi!
    let mut cfg = default_disagg_config(3, 1, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 16;
    cfg.decode_capacity = 4;
    cfg.block_size = 4;
    cfg.chunk_token_budget = 12;
    cfg.kv_transfer_base_ticks = 0;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    let star_prompt: Vec<u32> = (1000..1016).collect(); // 4 blocks (fits decode_capacity=4), 0 decode tokens
    cluster
        .submit(req("r_star", "t0", 0, 0, star_prompt, 0))
        .unwrap();
    // Make r_star stay in prefill for multiple ticks by setting arrival_tick=0, prompt=16 tokens,
    // while r_hi (arrival 0, 12 tokens) finishes prefill on tick 0 and enters decode on tick 1!
    let mut cfg2 = default_disagg_config(3, 1, RoutingStrategy::RoundRobin);
    cfg2.prefill_capacity = 16;
    cfg2.decode_capacity = 4;
    cfg2.block_size = 4;
    cfg2.chunk_token_budget = 4; // 1 block per tick: r_star (16 toks) takes 4 ticks, r_hi (12 toks) takes 3 ticks!
    cfg2.kv_transfer_base_ticks = 0;
    let mut c2 = DisaggCluster::new(cfg2).expect("new2");
    // r_star: 16 tokens (4 ticks prefill -> finishes tick 3), 0 decode tokens
    c2.submit(req("r_star", "t0", 0, 0, (100..116).collect(), 0))
        .unwrap();
    // r_hi: 12 tokens (3 blocks, finishes prefill tick 2, enters decode tick 3 with 4 decode tokens -> needs 4 blocks!)
    c2.submit(req("r_hi", "t1", 0, 7, (200..212).collect(), 4))
        .unwrap();
    // r_lo: 8 tokens (2 blocks, arrives tick 1 -> finishes prefill tick 2, tries Step B handoff on tick 3 while r_hi is on d0!)
    c2.submit(req("r_lo", "t2", 1, 1, (300..308).collect(), 1))
        .unwrap();

    while !c2.is_complete() {
        c2.step_tick().expect("tick");
        c2.check_invariants().expect("inv");
    }
    let sums = c2.request_summaries();
    let hi_sum = sums.iter().find(|s| s.request_id == "r_hi").unwrap();
    assert_eq!(
        hi_sum.preemptions, 0,
        "lower-importance handoff r_lo must NEVER preempt higher-importance active decode r_hi"
    );
    let _ = cluster.run_until_complete().expect("c1");
}

#[test]
fn concurrent_prefill_oom_deadlock_resolved_by_deterministic_preemption() {
    // 1 prefill worker, prefill_capacity = 4, block_size = 4, chunk_token_budget = 4,
    // max_concurrent_prefills_per_worker = 2.
    // Two concurrent 12-token (3-block) prefills both start on p0 (pinning 2 blocks each = 4/4)
    // and then both need a 3rd block -> OOM on p0 -> deterministic prefill preemption resolves it!
    let mut cfg = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 4;
    cfg.decode_capacity = 8;
    cfg.block_size = 4;
    cfg.chunk_token_budget = 8; // allows 2 chunks of 4 tokens? Give each 12-token prompt budget 12?
                                // Wait: to interleave two prefills on p0 before either finishes, set chunk_token_budget = 4
                                // and give p1/p2 equal priority or start p2 via aging! Even simpler: prefill_capacity = 4,
                                // r1 (16 tokens = 4 blocks, priority 0, arrival 0 -> r*) starts with 8 tokens (2 blocks) at tick 0,
                                // r2 (12 tokens = 3 blocks, priority 7, arrival 1) starts with 8 tokens (2 blocks) at tick 1 -> 4/4 pinned!
                                // At tick 2, r2 (prio 7) wants its 3rd block -> OOM (cannot preempt r1 because r1 == r*!),
                                // then r1 (r*) wants its 3rd block -> OOM -> preempts r2 and completes!
    cfg.chunk_token_budget = 8;
    cfg.max_concurrent_prefills_per_worker = 2;
    cfg.kv_transfer_base_ticks = 0;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("r1", "t1", 0, 0, (1..=16).collect(), 0))
        .unwrap();
    cluster
        .submit(req("r2", "t2", 1, 7, (101..=112).collect(), 1))
        .unwrap();

    while !cluster.is_complete() {
        cluster.step_tick().expect("tick");
        cluster.check_invariants().expect("inv");
    }
    let st = cluster.stats();
    assert_eq!(st.requests_completed, 2);
    assert!(
        st.prefill_preemptions >= 1,
        "expected concurrent prefill OOM to resolve via deterministic prefill preemption"
    );
}

#[test]
fn prefill_aging_prevents_long_low_priority_prompt_starvation() {
    // Continuous stream of priority-7 short prompts on 1 prefill worker vs 1 priority-0 prompt.
    // With prefill_max_starvation_ticks = 6, priority-0 prompt ages into Band 1 and finishes
    // well before the continuous priority-7 stream ends!
    let mut cfg = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    cfg.chunk_token_budget = 4;
    cfg.prefill_aging_interval = 2;
    cfg.prefill_max_starvation_ticks = 6;
    cfg.kv_transfer_base_ticks = 0;

    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("low", "t_low", 0, 0, vec![1, 2, 3, 4], 1))
        .unwrap();
    for t in 0..30u64 {
        cluster
            .submit(req(
                &format!("hi{t}"),
                "t_hi",
                t,
                7,
                vec![
                    100 + t as u32,
                    101 + t as u32,
                    102 + t as u32,
                    103 + t as u32,
                ],
                1,
            ))
            .unwrap();
    }

    let st = cluster.run_until_complete().expect("complete");
    cluster.check_invariants().expect("inv");
    assert_eq!(st.requests_completed, 31);

    let sums = cluster.request_summaries();
    let low_sum = sums.iter().find(|s| s.request_id == "low").unwrap();
    // Without aging, "low" would wait ~30 ticks; with aging (max_starvation=6), TTFT <= 10!
    assert!(
        low_sum.ttft_ticks.unwrap() <= 10,
        "low-priority prefill starved: ttft={:?}",
        low_sum.ttft_ticks
    );
}

#[test]
fn idle_fast_forward_handles_sparse_arrivals_and_enforces_sim_tick_budget() {
    let cfg = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    let mut cluster = DisaggCluster::new(cfg).expect("new");
    cluster
        .submit(req("early", "t1", 0, 3, vec![1, 2, 3, 4], 2))
        .unwrap();
    cluster
        .submit(req("late", "t1", 90_000, 3, vec![5, 6, 7, 8], 2))
        .unwrap();

    let st = cluster.run_until_complete().expect("fast-forward complete");
    cluster.check_invariants().expect("inv");
    assert_eq!(st.requests_completed, 2);
    assert!(st.idle_fast_forwards >= 1);
    assert!(
        st.sim_steps < 50,
        "expected O(1) idle fast-forward (<50 steps), took {}",
        st.sim_steps
    );
    assert!(st.final_tick >= 90_000);

    // Enforcing MAX_SIM_TICKS via run_ticks exceeding budget returns ERR_LIMIT_SIM_TICKS.
    let mut c_cap =
        DisaggCluster::new(default_disagg_config(1, 1, RoutingStrategy::RoundRobin)).expect("cap");
    let err = c_cap.run_ticks(200_001).unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrLimitSimTicks);
}

#[test]
fn oversized_request_and_reserved_prompt_token_fail_closed() {
    let mut cfg = default_disagg_config(1, 1, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 4;
    cfg.decode_capacity = 2; // min(4, 2) = 2 blocks = 8 tokens max!
    cfg.block_size = 4;
    let mut cluster = DisaggCluster::new(cfg).expect("new");

    // 1. Oversized request (5 prompt + 4 decode = 9 tokens = 3 blocks > min_cap 2) -> ERR_REQUEST_EXCEEDS_CAPACITY.
    let err_cap = cluster
        .submit(req("big", "t1", 0, 2, vec![1, 2, 3, 4, 5], 4))
        .unwrap_err();
    assert_eq!(err_cap.code, ErrorCode::ErrRequestExceedsCapacity);

    // 2. Reserved prompt token >= DECODE_TOKEN_BASE -> ERR_INVALID_DISAGG_CONFIG.
    let err_tok = cluster
        .submit(req("bad_tok", "t1", 0, 2, vec![1, DECODE_TOKEN_BASE], 1))
        .unwrap_err();
    assert_eq!(err_tok.code, ErrorCode::ErrInvalidDisaggConfig);

    // 3. Duplicate request_id -> ERR_DUPLICATE_REQUEST.
    cluster
        .submit(req("ok1", "t1", 0, 2, vec![1, 2, 3, 4], 1))
        .unwrap();
    let err_dup = cluster
        .submit(req("ok1", "t1", 1, 2, vec![1, 2, 3, 4], 1))
        .unwrap_err();
    assert_eq!(err_dup.code, ErrorCode::ErrDuplicateRequest);
    cluster.check_invariants().expect("inv");
}

#[test]
fn disagg_total_slot_footprint_cap_rejects_oversized_cluster_numerically() {
    let mut cfg = default_disagg_config(64, 64, RoutingStrategy::RoundRobin);
    cfg.prefill_capacity = 65_536;
    cfg.decode_capacity = 65_536;
    cfg.block_size = 1;
    cfg.chunk_token_budget = 1;
    cfg.max_decode_batch = 1;

    let err = cfg.validate().unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrInvalidDisaggConfig);
    let err2 = DisaggCluster::new(cfg).err().expect("must fail closed");
    assert_eq!(err2.code, ErrorCode::ErrInvalidDisaggConfig);
}

#[test]
fn disagg_replay_completes_over_4096_resident_decode_requests_with_backpressure() {
    // Exact 614 KB trace shape: 4,700 requests (> MAX_ACTIVE_SEQS = 4,096) targeting a single
    // decode worker (max_decode_batch = 1, max_decode_tokens = 8, decode_capacity = 36,000).
    // Handoff admission must apply active-sequence backpressure instead of aborting with
    // ERR_LIMIT_ACTIVE_SEQS while keeping every worker strictly within MAX_ACTIVE_SEQS.
    let mut lines = Vec::with_capacity(4_701);
    lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":4000,\"decode_capacity\":36000,\"block_size\":1,\"chunk_token_budget\":1,\"max_decode_batch\":1}"
            .to_string(),
    );
    for i in 0..4_700u32 {
        lines.push(format!(
            "{{\"type\":\"request\",\"request_id\":\"r{i}\",\"tenant_id\":\"t\",\"arrival_tick\":0,\"priority\":{},\"prompt_tokens\":[{}],\"max_decode_tokens\":8}}",
            i % 8,
            i + 1
        ));
    }
    let trace = lines.join("\n") + "\n";
    assert!(
        trace.len() < 1_048_576,
        "trace must stay within 1 MiB cap (len={})",
        trace.len()
    );

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("parse 4700-request disagg trace");
    let out = replay_jsonl(&parsed, &ReplayOptions::default()).expect("replay disagg trace");
    assert_eq!(out.exit_code(), 0);
    if let ReplayOutcome::Disagg(d) = out {
        assert!(d.error.is_none(), "unexpected error: {:?}", d.error);
        assert_eq!(d.stats.requests_submitted, 4_700);
        assert_eq!(d.stats.requests_completed, 4_700);
        assert_eq!(d.stats.decode_tokens_generated, 4_700 * 8);
        assert!(
            d.stats.handoff_oom_deferrals > 0,
            "decode worker active-sequence backpressure must engage above MAX_ACTIVE_SEQS"
        );
    } else {
        panic!("expected disagg replay outcome");
    }
}

#[test]
fn disagg_prefill_and_decode_workers_both_handle_active_sequence_saturation_cleanly() {
    // 8,500 requests (> 2 * MAX_ACTIVE_SEQS = 8,192) with high prefill throughput
    // (chunk_token_budget = 64) and slow decode (max_decode_batch = 1, max_decode_tokens = 1):
    // saturates BOTH the decode worker (4,096 Decoding) AND the prefill worker (4,096
    // Transferring) simultaneously, exercising both handoff and prefill active-sequence
    // backpressure without aborting or deadlocking.
    let cfg = DisaggConfig {
        prefill_workers: 1,
        decode_workers: 1,
        prefill_capacity: 5_000,
        decode_capacity: 10_000,
        block_size: 1,
        policy: Policy::PrefixLru,
        chunk_token_budget: 64,
        max_decode_batch: 1,
        max_concurrent_prefills_per_worker: 8,
        kv_transfer_base_ticks: 1,
        kv_transfer_ticks_per_block: 0,
        prefill_aging_interval: 4,
        prefill_max_starvation_ticks: 16,
        routing: RoutingStrategy::RoundRobin,
    };
    let mut cluster = DisaggCluster::new(cfg).expect("cluster");
    let total_reqs: u32 = (MAX_ACTIVE_SEQS as u32) * 2 + 308;
    for i in 0..total_reqs {
        cluster
            .submit(req(&format!("r{i}"), "t", 0, (i % 8) as u8, vec![i + 1], 1))
            .unwrap();
    }
    let stats = cluster
        .run_until_complete()
        .expect("cluster must complete all requests under dual worker saturation");
    assert_eq!(stats.requests_submitted, u64::from(total_reqs));
    assert_eq!(stats.requests_completed, u64::from(total_reqs));
    assert_eq!(stats.decode_tokens_generated, u64::from(total_reqs));
    assert!(stats.handoff_oom_deferrals > 0);
    assert!(stats.prefill_oom_deferrals > 0);
    cluster.check_invariants().expect("inv");
}
