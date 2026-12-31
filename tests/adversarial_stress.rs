#![forbid(unsafe_code)]

use radix_kv_scheduler::{
    check_oracle_bounds, generate_disagg_skew_burst, generate_hash_chain_collision_trap,
    generate_high_fanout_cow_storm, generate_multi_tenant_flood, generate_pathological_comb,
    generate_tiered_thrash_wave, parse_jsonl_trace, parse_trace, replay_jsonl, ClusterRequest,
    ColdTierEviction, Command, DisaggCluster, DisaggConfig, DrainStatus, ErrorCode,
    FairShareConfig, FlatOracle, OffloadPolicy, Policy, ReplayOptions, RoutingStrategy, Scheduler,
    SplitMix64, TenantConfig, TenantScheduler, TenantWorkloadStep, TierInclusion, TierLatencyModel,
    TieredConfig, TieredKvCache, MAX_ARRIVAL_TICK, MAX_DECODE_TOKENS_PER_REQ,
    MAX_TRIAL_WALKED_TOKENS,
};

#[test]
fn p1_pathological_oracle_parity_over_500_steps() {
    let mut total_compared_steps: usize = 0;

    for seed in 1..=8u64 {
        let workloads = [
            generate_pathological_comb(seed, 4, 4, 8),
            generate_high_fanout_cow_storm(seed + 100, 6, 4, 12),
            generate_hash_chain_collision_trap(seed + 200, 4, 3, 4),
        ];

        for wl in &workloads {
            for policy in [Policy::PrefixLru, Policy::FlatLru] {
                let trace_text = wl.to_rkv1_trace(policy);
                let parsed = parse_trace(trace_text.as_bytes()).expect("valid RKV1 trace");
                check_oracle_bounds(&parsed).expect("generated trace must fit oracle bounds");

                let mut sched =
                    Scheduler::new(parsed.capacity, parsed.block_size, policy).expect("sched");
                let mut oracle =
                    FlatOracle::new(parsed.capacity, parsed.block_size, policy).expect("oracle");

                for pc in &parsed.commands {
                    let s_res = sched.apply(&pc.command, true);
                    let o_res = oracle.apply(&pc.command, true);
                    sched.check_invariants().expect("sched invariants");
                    match (&s_res, &o_res) {
                        (Ok(so), Ok(oo)) => assert_eq!(so, oo, "outcome mismatch on seed={seed}"),
                        (Err(se), Err(oe)) => {
                            assert_eq!(se.code, oe.code, "error mismatch on seed={seed}")
                        }
                        _ => panic!("divergence on seed={seed}: {s_res:?} vs {o_res:?}"),
                    }
                    oracle
                        .assert_matches(&sched)
                        .expect("bit-for-bit oracle parity");
                    total_compared_steps += 1;
                }
            }
        }
    }

    assert!(
        total_compared_steps >= 500,
        "expected >= 500 compared oracle steps, got {total_compared_steps}"
    );
}

#[test]
fn p2_non_vacuous_prefix_lru_zero_orphan_dominance() {
    for seed in 1..=12u64 {
        let wl = generate_pathological_comb(seed, 4, 4, 6);

        let mut pref = Scheduler::new(wl.capacity, wl.block_size, Policy::PrefixLru).expect("p");
        let mut flat = Scheduler::new(wl.capacity, wl.block_size, Policy::FlatLru).expect("f");

        for cmd in &wl.commands {
            pref.apply(cmd, true).expect("pref apply");
            flat.apply(cmd, true).expect("flat apply");
            pref.check_invariants().expect("pref inv");
            flat.check_invariants().expect("flat inv");
        }

        let ps = pref.stats();
        let fs = flat.stats();
        assert!(
            ps.evictions > 0,
            "seed {seed}: PrefixLru must exercise evictions"
        );
        assert!(
            fs.blocks_orphaned > 0,
            "seed {seed}: FlatLru must experience orphaning on comb workload"
        );
        assert_eq!(
            ps.prefix_breaks, 0,
            "seed {seed}: PrefixLru must never break prefixes"
        );
        assert_eq!(
            ps.blocks_orphaned, 0,
            "seed {seed}: PrefixLru must never orphan blocks"
        );
        assert!(
            ps.block_hits > fs.block_hits,
            "seed {seed}: PrefixLru hits ({}) must strictly exceed FlatLru hits ({})",
            ps.block_hits,
            fs.block_hits
        );
    }
}

#[test]
fn p3_exact_starvation_bound_reservation_bypass_and_dual_charging_conservation() {
    // Part 1: Multi-tenant pre-existing + continuous priority-7 flood across 8 seeds.
    for seed in 1..=8u64 {
        let wl = generate_multi_tenant_flood(seed, 24, 4);
        let mut ts = TenantScheduler::new(
            wl.capacity,
            wl.block_size,
            Policy::PrefixLru,
            wl.fair_share.clone(),
        )
        .expect("new");
        for tc in &wl.tenants {
            ts.register_tenant(tc.clone()).expect("reg");
        }

        let tenant_count = ts.tenant_count() as u64;
        // Exact least-recently-served guarded bound for feasible victim head:
        // when victim enqueues multiple requests sequentially in its own FIFO queue, measure
        // wait from the first victim request (which is at head upon arrival!).
        let exact_first_victim_bound = wl.fair_share.max_starvation_ticks + (tenant_count - 1);
        let mut first_victim_req_id: Option<u64> = None;
        let mut first_victim_wait: Option<u64> = None;

        for step in &wl.steps {
            match step {
                TenantWorkloadStep::Enqueue {
                    tenant_id,
                    priority,
                    command,
                } => {
                    let req_id = ts
                        .enqueue(tenant_id, command.clone(), *priority)
                        .expect("enqueue");
                    if tenant_id == &wl.victim_tenant_id && first_victim_req_id.is_none() {
                        first_victim_req_id = Some(req_id);
                    }
                }
                TenantWorkloadStep::Tick(n) => {
                    for _ in 0..*n {
                        let out = ts.schedule_tick().expect("tick");
                        ts.check_invariants().expect("inv");
                        verify_tenant_conservation(&ts);
                        if let Some(served) = out.served {
                            if Some(served.request_id) == first_victim_req_id {
                                first_victim_wait = Some(served.wait_ticks);
                            }
                        }
                    }
                }
            }
        }

        // Drain remainder step-by-step verifying invariants and dual-charging every tick.
        let mut drain_steps = 0u32;
        while ts.total_queued() > 0 {
            drain_steps += 1;
            assert!(drain_steps <= 500, "seed {seed}: bounded drain exceeded");
            let out = ts.schedule_tick().expect("drain tick");
            ts.check_invariants().expect("drain inv");
            verify_tenant_conservation(&ts);
            if let Some(served) = out.served {
                if Some(served.request_id) == first_victim_req_id {
                    first_victim_wait = Some(served.wait_ticks);
                }
            }
            assert!(
                !out.stalled,
                "seed {seed}: completable flood workload stalled"
            );
        }

        let wait = first_victim_wait.expect("victim must be served");
        assert!(
            wait <= exact_first_victim_bound,
            "seed {seed}: priority-0 victim wait {wait} exceeded exact bound {exact_first_victim_bound}"
        );
    }

    // Part 2: Reservation-skipped allocating head bypass stress across seeds.
    for seed in 1..=6u64 {
        let mut rng = SplitMix64::new(seed ^ 0xBEEF_0002);
        let mut ts = TenantScheduler::new(
            4,
            4,
            Policy::PrefixLru,
            FairShareConfig {
                aging_interval: 2,
                max_starvation_ticks: 4,
                drr_quantum_tokens: 8,
            },
        )
        .expect("new");
        ts.register_tenant(TenantConfig {
            tenant_id: "guarded_big".to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 4,
            base_priority: 0,
        })
        .unwrap();
        ts.register_tenant(TenantConfig {
            tenant_id: "holder".to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 4,
            base_priority: 7,
        })
        .unwrap();

        let base = (rng.next_u32() & 0xFFFF) + 1;
        let held_toks: Vec<u32> = (0..12).map(|k| base + k).collect();
        ts.enqueue(
            "holder",
            Command::Admit {
                seq_id: "h1".to_string(),
                tokens: held_toks,
            },
            None,
        )
        .unwrap();
        ts.schedule_tick().unwrap();

        let big_toks: Vec<u32> = (0..12).map(|k| base + 100 + k).collect();
        ts.enqueue(
            "guarded_big",
            Command::Admit {
                seq_id: "b1".to_string(),
                tokens: big_toks,
            },
            Some(0),
        )
        .unwrap();
        for _ in 0..3 {
            let _ = ts.schedule_tick().unwrap();
        }
        // Holder has [ADMIT h2 (allocating), RELEASE h1 (dependency-safe)].
        ts.enqueue(
            "holder",
            Command::Admit {
                seq_id: "h2".to_string(),
                tokens: vec![base + 200, base + 201, base + 202, base + 203],
            },
            Some(7),
        )
        .unwrap();
        ts.enqueue(
            "holder",
            Command::Release {
                seq_id: "h1".to_string(),
            },
            Some(7),
        )
        .unwrap();

        let status = ts.drain(20).expect("drain reservation bypass");
        assert!(
            matches!(status, DrainStatus::Completed { .. }),
            "seed {seed}: reservation-skipped head must trigger bypass and complete, got {status:?}"
        );
        assert!(ts.stats().bypassed_releases >= 1);
        assert!(ts.stats().reservation_deferrals >= 1);
        ts.check_invariants().expect("inv");
    }
}

fn verify_tenant_conservation(ts: &TenantScheduler) {
    let mut sum_milli: u64 = 0;
    for u in ts.all_tenant_usages() {
        assert!(u.attributed_blocks <= u.hard_quota_blocks);
        assert_eq!(u.exclusive_blocks + u.shared_blocks, u.attributed_blocks);
        sum_milli += u.fair_share_milli;
    }
    assert_eq!(sum_milli, 1_000 * ts.unique_pinned_blocks() as u64);
}

#[test]
fn p4_cross_tier_conservation_across_all_inclusions_and_offload_policies() {
    let configs: &[(&str, Policy, TierInclusion, OffloadPolicy, usize, usize)] = &[
        (
            "prefix_excl_demote",
            Policy::PrefixLru,
            TierInclusion::Exclusive,
            OffloadPolicy::DemoteOnEvict,
            6,
            8,
        ),
        (
            "flat_excl_demote",
            Policy::FlatLru,
            TierInclusion::Exclusive,
            OffloadPolicy::DemoteOnEvict,
            6,
            8,
        ),
        (
            "prefix_incl_demote",
            Policy::PrefixLru,
            TierInclusion::Inclusive,
            OffloadPolicy::DemoteOnEvict,
            6,
            8,
        ),
        (
            "flat_incl_demote",
            Policy::FlatLru,
            TierInclusion::Inclusive,
            OffloadPolicy::DemoteOnEvict,
            6,
            8,
        ),
        (
            "prefix_excl_selective",
            Policy::PrefixLru,
            TierInclusion::Exclusive,
            OffloadPolicy::SelectivePrefixDepth {
                min_depth: 1,
                max_depth: 1,
            },
            6,
            8,
        ),
        (
            "prefix_incl_wt_nvme",
            Policy::PrefixLru,
            TierInclusion::Inclusive,
            OffloadPolicy::WriteThrough,
            6,
            8,
        ),
        (
            "prefix_incl_wt_zero_nvme",
            Policy::PrefixLru,
            TierInclusion::Inclusive,
            OffloadPolicy::WriteThrough,
            6,
            0,
        ),
    ];

    for seed in 1..=3u64 {
        for &(label, policy, inclusion, offload, dram_cap, nvme_cap) in configs {
            let wl = generate_tiered_thrash_wave(seed, 4, dram_cap, nvme_cap, 4);
            let mut cache = TieredKvCache::new(TieredConfig {
                hbm_capacity: wl.hbm_capacity,
                block_size: wl.block_size,
                hbm_policy: policy,
                dram_capacity: wl.dram_capacity,
                nvme_capacity: wl.nvme_capacity,
                offload_policy: offload,
                inclusion,
                cold_eviction: ColdTierEviction::PrefixDepthLru,
                latency: TierLatencyModel::default(),
            })
            .expect("tiered new");

            for cmd in &wl.commands {
                let prev_stats = cache.stats().clone();
                let outcome = cache.apply(cmd, true).expect("apply");
                cache
                    .check_invariants()
                    .unwrap_or_else(|e| panic!("{label} seed={seed}: {}", e.message));
                if !outcome.committed {
                    assert_eq!(cache.stats().oom_refusals, prev_stats.oom_refusals + 1);
                }
            }

            let st = cache.stats();
            assert!(
                st.dram_promotions + st.nvme_promotions > 0,
                "{label} seed={seed}: expected non-zero cold promotions"
            );
            assert!(
                st.oom_refusals >= 1,
                "{label} seed={seed}: expected OOM burst probe to execute"
            );
        }
    }
}

#[test]
fn p5_disaggregated_budget_compliance_preemption_and_strict_prefix_affinity_win() {
    // Part 1: Canonical skew burst across 6 seeds — strict PrefixAffinity > RoundRobin win.
    for seed in 1..=6u64 {
        let wl = generate_disagg_skew_burst(seed, 4, 2, 4);

        let mut pa = DisaggCluster::new(wl.config.clone()).expect("pa");
        for r in &wl.requests {
            pa.submit(r.clone()).unwrap();
        }
        while !pa.is_complete() {
            pa.step_tick().expect("pa tick");
            pa.check_invariants().expect("pa inv");
        }
        let st_pa = pa.stats();

        let mut rr_cfg = wl.config.clone();
        rr_cfg.routing = RoutingStrategy::RoundRobin;
        let mut rr = DisaggCluster::new(rr_cfg).expect("rr");
        for r in &wl.requests {
            rr.submit(r.clone()).unwrap();
        }
        let st_rr = rr.run_until_complete().expect("rr complete");
        rr.check_invariants().expect("rr inv");

        assert_eq!(st_pa.requests_completed, wl.requests.len() as u64);
        assert_eq!(st_rr.requests_completed, wl.requests.len() as u64);
        assert!(st_pa.prefill_block_hits > 0);
        assert!(
            st_pa.prefill_hit_rate_bps > st_rr.prefill_hit_rate_bps,
            "seed {seed}: PrefixAffinity ({} bps) must strictly beat RoundRobin ({} bps)",
            st_pa.prefill_hit_rate_bps,
            st_rr.prefill_hit_rate_bps
        );

        // Zero leaked handles on all workers post-drain.
        for p in 0..wl.config.prefill_workers {
            assert_eq!(pa.prefill_worker(p).unwrap().active_seq_count(), 0);
        }
        for d in 0..wl.config.decode_workers {
            assert_eq!(pa.decode_worker(d).unwrap().active_seq_count(), 0);
        }
    }

    // Part 2: Tight decode pool preemption stress (guaranteed 100% completion, decode_preemptions > 0).
    for seed in 1..=4u64 {
        let mut rng = SplitMix64::new(seed ^ 0xDEC0_DE04);
        let cfg = DisaggConfig {
            prefill_workers: 2,
            decode_workers: 1,
            prefill_capacity: 8,
            decode_capacity: 4,
            block_size: 4,
            policy: Policy::PrefixLru,
            chunk_token_budget: 16,
            max_decode_batch: 4,
            max_concurrent_prefills_per_worker: 4,
            kv_transfer_base_ticks: 0,
            kv_transfer_ticks_per_block: 0,
            prefill_aging_interval: 2,
            prefill_max_starvation_ticks: 6,
            routing: RoutingStrategy::RoundRobin,
        };
        let mut cluster = DisaggCluster::new(cfg).expect("tight");
        for i in 0..4u32 {
            let prompt: Vec<u32> = (0..8)
                .map(|k| (rng.next_u32() & 0xFFFF) + k + i * 100)
                .collect();
            cluster
                .submit(ClusterRequest {
                    request_id: format!("t{i}"),
                    tenant_id: format!("u{i}"),
                    arrival_tick: u64::from(i / 2),
                    priority: (i as u8) * 2,
                    prompt_tokens: prompt,
                    max_decode_tokens: 6,
                })
                .unwrap();
        }
        while !cluster.is_complete() {
            cluster.step_tick().expect("tight tick");
            cluster.check_invariants().expect("tight inv");
            assert!(cluster.sim_steps() <= 500, "bounded step budget");
        }
        let st = cluster.stats();
        assert_eq!(st.requests_completed, 4);
        assert!(st.decode_preemptions > 0);
        assert_eq!(cluster.decode_worker(0).unwrap().active_seq_count(), 0);
    }
}

#[test]
fn p6_adversarial_jsonl_and_anti_dos_mutation_fuzzing() {
    let mut rng = SplitMix64::new(0xA0B0_C0D0_E0F0_1234);
    let mut rejected_cases: usize = 0;

    // 1. Targeted malformed and anti-DoS JSONL payloads.
    let mut targeted: Vec<Vec<u8>> = vec![
        b"\xEF\xBB\xBF{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"typ\\u0065\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4.5,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":1e2,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":-0,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":04,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":999999999999999999999999,\"block_size\":4}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\r{\"type\":\"admit\"}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\x00\n".to_vec(),
        vec![0xFF, 0xFE, 0xFD, b'\n'],
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4,\"x\":\"\x01\"}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4,\"x\":\"\\uD800\"}\n".to_vec(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4,\"x\":\"\\uDC00\"}\n".to_vec(),
        format!(
            "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8}}\n{{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"t1\",\"arrival_tick\":{},\"priority\":1,\"prompt_tokens\":[1,2,3,4],\"max_decode_tokens\":1}}\n",
            u64::MAX
        ).into_bytes(),
        format!(
            "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8}}\n{{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"t1\",\"arrival_tick\":{},\"priority\":1,\"prompt_tokens\":[1,2,3,4],\"max_decode_tokens\":{}}}\n",
            MAX_ARRIVAL_TICK, MAX_DECODE_TOKENS_PER_REQ + 1
        ).into_bytes(),
        b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":4,\"block_size\":4,\"aging_interval\":999999999}\n".to_vec(),
    ];

    // Deep nesting depths 17..=48.
    for depth in 17..=48usize {
        let mut s = String::new();
        for _ in 0..depth {
            s.push_str("{\"a\":");
        }
        s.push('1');
        for _ in 0..depth {
            s.push('}');
        }
        s.push('\n');
        targeted.push(s.into_bytes());
    }

    for payload in &targeted {
        let err = parse_jsonl_trace(payload).unwrap_err();
        assert!(
            (2..=6).contains(&err.code.stage()),
            "expected Stage 2-6 error, got {:?}",
            err.code
        );
        rejected_cases += 1;
    }

    // 2. 1,000+ seeded adversarial mutations of valid templates.
    let templates: &[&str] = &[
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n{\"type\":\"admit\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":8,\"block_size\":4}\n{\"type\":\"tenant\",\"tenant_id\":\"a\",\"weight\":1,\"hard_quota_blocks\":4,\"soft_quota_blocks\":2,\"base_priority\":1}\n{\"type\":\"admit\",\"tenant_id\":\"a\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tiered\",\"hbm_capacity\":4,\"dram_capacity\":4,\"nvme_capacity\":4,\"block_size\":4}\n{\"type\":\"admit\",\"seq_id\":\"s1\",\"tokens\":[1,2,3,4]}\n",
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"disagg\",\"prefill_workers\":1,\"decode_workers\":1,\"prefill_capacity\":8,\"decode_capacity\":8,\"block_size\":4,\"chunk_token_budget\":16,\"max_decode_batch\":8}\n{\"type\":\"request\",\"request_id\":\"r1\",\"tenant_id\":\"t1\",\"arrival_tick\":0,\"priority\":1,\"prompt_tokens\":[1,2,3,4],\"max_decode_tokens\":2}\n",
    ];

    for i in 0..1_024u64 {
        let base = templates[(i as usize) % templates.len()]
            .as_bytes()
            .to_vec();
        let mut mutated = base.clone();
        let kind = rng.gen_range(9);
        match kind {
            0 => {
                // Truncate mid-line.
                let cut = (rng.gen_range(mutated.len().max(1) as u64) as usize).max(1);
                mutated.truncate(cut);
            }
            1 => {
                // Flip a byte to an invalid UTF-8 or syntax byte.
                let pos = rng.gen_range(mutated.len() as u64) as usize;
                mutated[pos] =
                    [0x00, 0x0D, 0x1F, 0xFF, b'.', b',', b'}', b']'][rng.gen_range(8) as usize];
            }
            2 => {
                // Append duplicate config line.
                mutated.extend_from_slice(
                    b"{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"single\",\"capacity\":4,\"block_size\":4}\n",
                );
            }
            3 => {
                // Append unknown field record.
                mutated.extend_from_slice(
                    b"{\"type\":\"admit\",\"seq_id\":\"s9\",\"tokens\":[1,2],\"extra_bad\":123}\n",
                );
            }
            4 => {
                // Append float token.
                mutated.extend_from_slice(
                    b"{\"type\":\"admit\",\"seq_id\":\"s9\",\"tokens\":[1.5]}\n",
                );
            }
            5 => {
                // Append escaped duplicate key.
                mutated.extend_from_slice(
                    b"{\"type\":\"release\",\"\\u0074ype\":\"release\",\"seq_id\":\"s1\"}\n",
                );
            }
            6 => {
                // Append huge tick count.
                mutated.extend_from_slice(b"{\"type\":\"tick\",\"count\":999999999}\n");
            }
            7 => {
                // Append invalid unpaired surrogate.
                mutated.extend_from_slice(
                    b"{\"type\":\"admit\",\"seq_id\":\"\\uD83D\",\"tokens\":[1]}\n",
                );
            }
            _ => {
                // Prepend BOM.
                let mut b = vec![0xEF, 0xBB, 0xBF];
                b.extend_from_slice(&mutated);
                mutated = b;
            }
        }

        // Must never panic; either parses cleanly and replays deterministically or rejects with Stage 2-7 ErrorCode.
        match parse_jsonl_trace(&mutated) {
            Ok(parsed) => {
                let _ = replay_jsonl(&parsed, &ReplayOptions::default());
            }
            Err(err) => {
                assert!((2..=6).contains(&err.code.stage()));
                rejected_cases += 1;
            }
        }
    }
    assert!(
        rejected_cases >= 1_000,
        "expected >= 1,000 adversarial rejected cases, got {rejected_cases}"
    );

    // 3. Anti-DoS bounded trial-ingest check on crafted <= 1 MiB tenant quota-blocked trace:
    // 128 high-priority tenants each hold 1 block (at hard_quota=1) with a 256-token (1-block)
    // quota-blocked head queued above 1 productive tenant executing 80 commands.
    let mut trace = String::from(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":256,\"block_size\":256,\"aging_interval\":500,\"max_starvation_ticks\":1000,\"drr_quantum_tokens\":256}\n",
    );
    let mut toks_256 = String::from("[");
    for k in 0..256u32 {
        if k > 0 {
            toks_256.push(',');
        }
        toks_256.push_str(&(k + 1).to_string());
    }
    toks_256.push(']');

    for i in 0..128u32 {
        trace.push_str(&format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"b{i}\",\"weight\":1,\"hard_quota_blocks\":1,\"soft_quota_blocks\":1,\"base_priority\":7}}\n"
        ));
        trace.push_str(&format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"b{i}\",\"seq_id\":\"h\",\"tokens\":[{}]}}\n",
            i + 1000
        ));
    }
    trace.push_str(
        "{\"type\":\"tenant\",\"tenant_id\":\"prod\",\"weight\":1,\"hard_quota_blocks\":4,\"soft_quota_blocks\":4,\"base_priority\":0}\n",
    );
    trace.push_str("{\"type\":\"tick\",\"count\":128}\n");
    for i in 0..128u32 {
        trace.push_str(&format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"b{i}\",\"seq_id\":\"q\",\"tokens\":{toks_256}}}\n"
        ));
    }
    for j in 0..40u32 {
        trace.push_str(&format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"prod\",\"seq_id\":\"p{j}\",\"tokens\":[1,2,3,4]}}\n"
        ));
        trace.push_str(&format!(
            "{{\"type\":\"release\",\"tenant_id\":\"prod\",\"seq_id\":\"p{j}\"}}\n"
        ));
    }
    assert!(
        trace.len() < 1_048_576,
        "crafted trace must stay within 1 MiB cap"
    );

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("valid crafted tenant trace");
    let out = replay_jsonl(
        &parsed,
        &ReplayOptions {
            allow_oom_refusal: true,
            ..ReplayOptions::default()
        },
    )
    .expect("replay crafted trace");
    assert_eq!(out.exit_code(), 0);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        // 128 initial admits + 128 single-shot blocked trials + 40 prod admits = 296 total trials
        // (memoization avoids 128 * 80 = 10,240 redundant 256-token rollback trials!).
        assert_eq!(t.tenant_stats.trial_ingests, 128 + 128 + 40);
        assert!(t.tenant_stats.memoized_skips >= 128 * 79);
        assert_eq!(t.stalled_queued, 128);
    } else {
        panic!("expected tenant replay outcome");
    }

    // 4. Anti-DoS bounded OOM trial-ingest check on crafted <= 1 MiB tenant OOM-blocked trace:
    // Holder pins 1,000 blocks (cap = 1,001, bs = 1); 80 priority-7 tenants each queue a
    // 1,001-token ADMIT hitting 999 cached blocks and failing OOM needing 2 free slots;
    // priority-0 tenant alternates ADMIT/RELEASE 8,105 times!
    // Monotonic-stack + shortfall OOM memoization must try each blocked head ONCE (80 total)
    // instead of 80 * 8,105 = 648,400 redundant 1,000-block trial ingests!
    let mut oom_lines = Vec::with_capacity(16_384);
    oom_lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":1001,\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}"
            .to_string(),
    );
    oom_lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"h\",\"weight\":1,\"hard_quota_blocks\":1000,\"soft_quota_blocks\":0,\"base_priority\":7}"
            .to_string(),
    );
    oom_lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"c\",\"weight\":1,\"hard_quota_blocks\":2,\"soft_quota_blocks\":0,\"base_priority\":0}"
            .to_string(),
    );
    for i in 0..80u32 {
        oom_lines.push(format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1001,\"soft_quota_blocks\":0,\"base_priority\":7}}"
        ));
    }
    let zeros_1000 = vec!["0"; 1000].join(",");
    oom_lines.push(format!(
        "{{\"type\":\"admit\",\"tenant_id\":\"h\",\"seq_id\":\"h\",\"tokens\":[{zeros_1000}]}}"
    ));
    oom_lines.push("{\"type\":\"tick\",\"count\":1}".to_string());
    let zeros_999 = vec!["0"; 999].join(",");
    for i in 0..80u32 {
        oom_lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_999},1,2]}}"
        ));
    }
    let c_admit = "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"a\",\"tokens\":[5]}";
    let c_release = "{\"type\":\"release\",\"tenant_id\":\"c\",\"seq_id\":\"a\"}";
    for _ in 0..8 {
        for _ in 0..1_000 {
            oom_lines.push(c_admit.to_string());
            oom_lines.push(c_release.to_string());
        }
        oom_lines.push("{\"type\":\"tick\",\"count\":2000}".to_string());
    }
    for _ in 0..105 {
        oom_lines.push(c_admit.to_string());
        oom_lines.push(c_release.to_string());
    }
    oom_lines.push("{\"type\":\"tick\",\"count\":210}".to_string());
    let oom_trace = oom_lines.join("\n") + "\n";
    assert!(
        oom_trace.len() < 1_048_576,
        "OOM probe trace must fit within 1 MiB cap (len={})",
        oom_trace.len()
    );
    let parsed_oom = parse_jsonl_trace(oom_trace.as_bytes()).expect("parse oom probe");
    let out_oom = replay_jsonl(&parsed_oom, &ReplayOptions::default()).expect("replay oom probe");
    assert_eq!(out_oom.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out_oom {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrOomAllPinned);
        // Exact trial ingest count: 1 (h) + 80 (x0..x79 once each) + 8,105 (c admits) = 8,186!
        assert_eq!(t.tenant_stats.trial_ingests, 1 + 80 + 8_105);
        assert!(t.tenant_stats.memoized_skips >= 80 * 16_000);
        assert_eq!(t.stalled_queued, 80);
    } else {
        panic!("expected tenant replay outcome for OOM probe");
    }
}

#[test]
fn overlapping_pin_churn_bounds_quota_memo_trial_ingests_on_one_mib_trace() {
    // Reproduces the 1,048,516-byte overlapping-churn quota storm:
    // Holder `h` pins a 999-block chain; 80 priority-7 tenants each hold 1 private block and queue
    // a 1,000-token ADMIT sharing `h`'s 999-block prefix (needing 1 free slot, failing hard quota
    // 1,000 with 1,001 blocks); priority-0 tenant `c` alternates `ADMIT k(i+1)` before `RELEASE k(i)`
    // for 7,365 pairs so every release unpins a block pinned prior to the blocked heads' trial.
    // Chain-scoped quota memoization must try each blocked head ONCE (7,528 total trials) instead
    // of re-running 589,200 redundant 1,000-token trial ingests.
    let nx: usize = 80;
    let pairs: usize = 7_365;
    let capacity = 999 + nx + 5;
    let mut lines = Vec::with_capacity(15_000);
    lines.push(format!(
        "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":{capacity},\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}}"
    ));
    lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"h\",\"weight\":1,\"hard_quota_blocks\":999,\"soft_quota_blocks\":0,\"base_priority\":7}"
            .to_string(),
    );
    lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"c\",\"weight\":1,\"hard_quota_blocks\":3,\"soft_quota_blocks\":0,\"base_priority\":0}"
            .to_string(),
    );
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1000,\"soft_quota_blocks\":0,\"base_priority\":7}}"
        ));
    }
    let zeros_999 = vec!["0"; 999].join(",");
    lines.push(format!(
        "{{\"type\":\"admit\",\"tenant_id\":\"h\",\"seq_id\":\"h\",\"tokens\":[{zeros_999}]}}"
    ));
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"o\",\"tokens\":[{}]}}",
            100_000 + i
        ));
    }
    lines.push(
        "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k0\",\"tokens\":[7]}".to_string(),
    );
    lines.push(
        "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k1\",\"tokens\":[8]}".to_string(),
    );
    lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", nx + 3));
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_999},1]}}"
        ));
    }
    lines.push("{\"type\":\"tick\",\"count\":1}".to_string());

    let mut start = 1usize;
    while start <= pairs {
        let n = 2_000usize.min(pairs + 1 - start);
        for i in start..start + n {
            lines.push(format!(
                "{{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k{}\",\"tokens\":[{}]}}",
                i + 1,
                1_000 + i
            ));
            lines.push(format!(
                "{{\"type\":\"release\",\"tenant_id\":\"c\",\"seq_id\":\"k{i}\"}}"
            ));
        }
        lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", 2 * n));
        start += 2_000;
    }

    let trace = lines.join("\n") + "\n";
    assert_eq!(trace.len(), 1_048_516);
    assert!(trace.len() <= 1_048_576);

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("parse overlapping-churn quota storm");
    let out = replay_jsonl(&parsed, &ReplayOptions::default()).expect("replay quota storm");
    assert_eq!(out.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrQuotaExceeded);
        // 1 (h) + 80 (x0..x79 holds) + 2 (k0, k1) + 80 (x0..x79 tried once) + 7,365 (c admits) = 7,528.
        assert_eq!(t.tenant_stats.trial_ingests, (3 + 2 * nx + pairs) as u64);
        assert!(t.tenant_stats.memoized_skips >= (nx * 2 * pairs) as u64);
        assert!(t.tenant_stats.trial_walked_tokens < 200_000);
        assert_eq!(t.stalled_queued, nx);
    } else {
        panic!("expected tenant replay outcome for overlapping-churn quota storm");
    }
}

#[test]
fn shared_prefix_flap_churn_stays_memo_bounded_on_one_mib_trace() {
    // 231 quota-blocked heads sharing a 999-block prefix whose deepest block X is repeatedly
    // unpinned and re-pinned between head evaluations across 2,635 cycles (<= 1 MiB).
    // Chain-hash-aware quota memoization keeps every blocked head on a single trial ingest.
    let nx: usize = 231;
    let cycles: usize = 2_635;
    let capacity = 999 + nx + 3;
    let mut lines = Vec::with_capacity(11_500);
    lines.push(format!(
        "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":{capacity},\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}}"
    ));
    lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"c\",\"weight\":1,\"hard_quota_blocks\":999,\"soft_quota_blocks\":0,\"base_priority\":7}"
            .to_string(),
    );
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1000,\"soft_quota_blocks\":0,\"base_priority\":0}}"
        ));
    }
    let zeros_998 = vec!["0"; 998].join(",");
    lines.push(format!(
        "{{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"b\",\"tokens\":[{zeros_998}]}}"
    ));
    lines.push(
        "{\"type\":\"fork\",\"tenant_id\":\"c\",\"src_seq_id\":\"b\",\"dst_seq_id\":\"s\"}"
            .to_string(),
    );
    lines.push(
        "{\"type\":\"append\",\"tenant_id\":\"c\",\"seq_id\":\"s\",\"tokens\":[1]}".to_string(),
    );
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"o\",\"tokens\":[{}]}}",
            100_000 + i
        ));
    }
    lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", nx + 3));
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_998},1,2]}}"
        ));
    }
    lines.push("{\"type\":\"tick\",\"count\":1}".to_string());

    for _ in 0..cycles {
        lines.push("{\"type\":\"release\",\"tenant_id\":\"c\",\"seq_id\":\"s\"}".to_string());
        lines.push(
            "{\"type\":\"fork\",\"tenant_id\":\"c\",\"src_seq_id\":\"b\",\"dst_seq_id\":\"s\"}"
                .to_string(),
        );
        lines.push(
            "{\"type\":\"append\",\"tenant_id\":\"c\",\"seq_id\":\"s\",\"tokens\":[1]}".to_string(),
        );
        lines.push("{\"type\":\"tick\",\"count\":4}".to_string());
    }

    let trace = lines.join("\n") + "\n";
    assert!(
        trace.len() <= 1_048_576,
        "flap trace must stay within 1 MiB cap (len={})",
        trace.len()
    );

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("parse flap trace");
    let out = replay_jsonl(&parsed, &ReplayOptions::default()).expect("replay flap trace");
    assert_eq!(out.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrQuotaExceeded);
        assert_eq!(t.tenant_stats.trial_ingests, (2 + 2 * nx + cycles) as u64);
        assert!(t.tenant_stats.memoized_skips >= (nx * cycles) as u64);
        assert!(t.tenant_stats.trial_walked_tokens < 500_000);
        assert_eq!(t.stalled_queued, nx);
    } else {
        panic!("expected tenant replay outcome for flap trace");
    }
}

#[test]
fn shrinking_shared_prefix_leases_fail_closed_under_trial_work_budget() {
    // 255 quota-blocked heads sharing a 1,023-block chain held by 1,023 leases at depths 1..=1,023.
    // Unpinning leases from deepest up one block per step genuinely invalidates every head's
    // deepest pinned block on every step and must fail closed at MAX_TRIAL_WALKED_TOKENS.
    let nx: usize = 255;
    let depth: usize = 1_023;
    let capacity = depth + nx + 1;
    let mut lines = Vec::with_capacity(4_000);
    lines.push(format!(
        "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":{capacity},\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}}"
    ));
    lines.push(format!(
        "{{\"type\":\"tenant\",\"tenant_id\":\"h\",\"weight\":1,\"hard_quota_blocks\":{depth},\"soft_quota_blocks\":0,\"base_priority\":0}}"
    ));
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1024,\"soft_quota_blocks\":0,\"base_priority\":7}}"
        ));
    }

    lines.push(
        "{\"type\":\"admit\",\"tenant_id\":\"h\",\"seq_id\":\"s\",\"tokens\":[0]}".to_string(),
    );
    lines.push(
        "{\"type\":\"pin\",\"tenant_id\":\"h\",\"lease_id\":\"l0\",\"seq_id\":\"s\"}".to_string(),
    );
    for k in 1..depth {
        lines.push(
            "{\"type\":\"append\",\"tenant_id\":\"h\",\"seq_id\":\"s\",\"tokens\":[0]}".to_string(),
        );
        lines.push(format!(
            "{{\"type\":\"pin\",\"tenant_id\":\"h\",\"lease_id\":\"l{k}\",\"seq_id\":\"s\"}}"
        ));
    }
    lines.push("{\"type\":\"release\",\"tenant_id\":\"h\",\"seq_id\":\"s\"}".to_string());
    lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", 2 * depth + 1));

    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"o\",\"tokens\":[{}]}}",
            100_000 + i
        ));
    }
    lines.push(format!("{{\"type\":\"tick\",\"count\":{nx}}}"));

    let zeros_1023 = vec!["0"; depth].join(",");
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_1023},1]}}"
        ));
    }
    lines.push("{\"type\":\"tick\",\"count\":1}".to_string());

    for k in (0..depth).rev() {
        lines.push(format!(
            "{{\"type\":\"unpin\",\"tenant_id\":\"h\",\"lease_id\":\"l{k}\"}}"
        ));
    }
    lines.push(format!("{{\"type\":\"tick\",\"count\":{depth}}}"));

    let trace = lines.join("\n") + "\n";
    assert!(
        trace.len() <= 1_048_576,
        "shrink trace must stay within 1 MiB cap (len={})",
        trace.len()
    );

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("parse shrink trace");
    // Must fail closed with Stage-7 ERR_LIMIT_TRIAL_WORK even under --allow-oom-refusal.
    let out = replay_jsonl(
        &parsed,
        &ReplayOptions {
            allow_oom_refusal: true,
            ..ReplayOptions::default()
        },
    )
    .expect("replay shrink trace");
    assert_eq!(out.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        let err = t.error.as_ref().expect("expected trial-work limit error");
        assert_eq!(err.code, ErrorCode::ErrLimitTrialWork);
        assert!(err.line.is_some());
        assert!(t.tenant_stats.trial_walked_tokens <= MAX_TRIAL_WALKED_TOKENS);
        assert!(t.tenant_stats.trial_walked_tokens > MAX_TRIAL_WALKED_TOKENS - 1_024);
    } else {
        panic!("expected tenant replay outcome for shrink trace");
    }
}

#[test]
fn free_slot_toggle_preserves_small_classification_and_caps_one_mib_trace() {
    fn build_toggle_trace(nx: usize, cycles: usize) -> String {
        let capacity = 1_023 + nx + 1;
        let mut lines = Vec::with_capacity(3 * nx + 2 * cycles + 16);
        lines.push(format!(
            "{{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":{capacity},\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}}"
        ));
        lines.push(
            "{\"type\":\"tenant\",\"tenant_id\":\"h\",\"weight\":1,\"hard_quota_blocks\":1023,\"soft_quota_blocks\":0,\"base_priority\":7}"
                .to_string(),
        );
        lines.push(
            "{\"type\":\"tenant\",\"tenant_id\":\"c\",\"weight\":1,\"hard_quota_blocks\":1,\"soft_quota_blocks\":0,\"base_priority\":0}"
                .to_string(),
        );
        for i in 0..nx {
            lines.push(format!(
                "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1024,\"soft_quota_blocks\":0,\"base_priority\":7}}"
            ));
        }
        let zeros_1023 = vec!["0"; 1_023].join(",");
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"h\",\"seq_id\":\"h\",\"tokens\":[{zeros_1023}]}}"
        ));
        for i in 0..nx {
            lines.push(format!(
                "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"o\",\"tokens\":[{}]}}",
                100_000 + i
            ));
        }
        lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", nx + 1));
        for i in 0..nx {
            lines.push(format!(
                "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_1023},1]}}"
            ));
        }
        lines.push("{\"type\":\"tick\",\"count\":1}".to_string());

        let mut remaining = cycles;
        while remaining > 0 {
            let batch = remaining.min(1_000);
            for _ in 0..batch {
                lines.push(
                    "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"a\",\"tokens\":[5]}"
                        .to_string(),
                );
                lines.push(
                    "{\"type\":\"release\",\"tenant_id\":\"c\",\"seq_id\":\"a\"}".to_string(),
                );
            }
            lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", 2 * batch));
            remaining -= batch;
        }
        lines.join("\n") + "\n"
    }

    // 1. Small toggle (4 heads, 400 cycles): stays below MAX_TRIAL_WALKED_TOKENS and preserves
    // exact alternating Quota / OOM classification (1,608 quota deferrals / 1,600 OOM deferrals).
    let small_trace = build_toggle_trace(4, 400);
    let parsed_small = parse_jsonl_trace(small_trace.as_bytes()).expect("parse small toggle");
    let out_small =
        replay_jsonl(&parsed_small, &ReplayOptions::default()).expect("replay small toggle");
    assert_eq!(out_small.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out_small {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrQuotaExceeded);
        assert_eq!(t.tenant_stats.quota_deferrals, 1_608);
        assert_eq!(t.tenant_stats.oom_deferrals, 1_600);
        assert!(t.tenant_stats.trial_walked_tokens < MAX_TRIAL_WALKED_TOKENS);
        assert_eq!(t.stalled_queued, 4);
    } else {
        panic!("expected tenant replay outcome for small toggle");
    }

    // 2. Full <= 1 MiB toggle (234 heads, 3,284 cycles): fails closed cleanly under
    // MAX_TRIAL_WALKED_TOKENS with Stage-7 ERR_LIMIT_TRIAL_WORK.
    let full_trace = build_toggle_trace(234, 3_284);
    assert!(
        full_trace.len() <= 1_048_576,
        "full toggle trace must stay within 1 MiB cap (len={})",
        full_trace.len()
    );
    let parsed_full = parse_jsonl_trace(full_trace.as_bytes()).expect("parse full toggle");
    let out_full =
        replay_jsonl(&parsed_full, &ReplayOptions::default()).expect("replay full toggle");
    assert_eq!(out_full.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out_full {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrLimitTrialWork);
        assert!(t.tenant_stats.trial_walked_tokens <= MAX_TRIAL_WALKED_TOKENS);
        assert!(t.tenant_stats.trial_walked_tokens > MAX_TRIAL_WALKED_TOKENS - 1_024);
    } else {
        panic!("expected tenant replay outcome for full toggle");
    }
}

#[test]
fn overlapping_churn_four_head_oom_storm_stays_bounded_under_trial_work_budget() {
    // 4 OOM-blocked heads (needing 3 fresh blocks while 1-2 are free) under 8,181 overlapping
    // ADMIT k(i+1) / RELEASE k(i) pairs (974,593 B): stays bounded under MAX_TRIAL_WALKED_TOKENS.
    let nx: usize = 4;
    let pairs: usize = 8_181;
    let mut lines = Vec::with_capacity(16_384);
    lines.push(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":1002,\"block_size\":1,\"aging_interval\":10000,\"max_starvation_ticks\":50000,\"drr_quantum_tokens\":1}"
            .to_string(),
    );
    lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"h\",\"weight\":1,\"hard_quota_blocks\":999,\"soft_quota_blocks\":0,\"base_priority\":7}"
            .to_string(),
    );
    lines.push(
        "{\"type\":\"tenant\",\"tenant_id\":\"c\",\"weight\":1,\"hard_quota_blocks\":3,\"soft_quota_blocks\":0,\"base_priority\":0}"
            .to_string(),
    );
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"tenant\",\"tenant_id\":\"x{i}\",\"weight\":1,\"hard_quota_blocks\":1002,\"soft_quota_blocks\":0,\"base_priority\":7}}"
        ));
    }
    let zeros_999 = vec!["0"; 999].join(",");
    lines.push(format!(
        "{{\"type\":\"admit\",\"tenant_id\":\"h\",\"seq_id\":\"h\",\"tokens\":[{zeros_999}]}}"
    ));
    lines.push(
        "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k0\",\"tokens\":[7]}".to_string(),
    );
    lines.push(
        "{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k1\",\"tokens\":[8]}".to_string(),
    );
    lines.push("{\"type\":\"tick\",\"count\":3}".to_string());
    for i in 0..nx {
        lines.push(format!(
            "{{\"type\":\"admit\",\"tenant_id\":\"x{i}\",\"seq_id\":\"x\",\"tokens\":[{zeros_999},1,2,3]}}"
        ));
    }
    lines.push("{\"type\":\"tick\",\"count\":1}".to_string());

    let mut start = 1usize;
    while start <= pairs {
        let n = 2_000usize.min(pairs + 1 - start);
        for i in start..start + n {
            lines.push(format!(
                "{{\"type\":\"admit\",\"tenant_id\":\"c\",\"seq_id\":\"k{}\",\"tokens\":[{}]}}",
                i + 1,
                1_000 + i
            ));
            lines.push(format!(
                "{{\"type\":\"release\",\"tenant_id\":\"c\",\"seq_id\":\"k{i}\"}}"
            ));
        }
        lines.push(format!("{{\"type\":\"tick\",\"count\":{}}}", 2 * n));
        start += 2_000;
    }

    let trace = lines.join("\n") + "\n";
    assert_eq!(trace.len(), 974_593);
    assert!(trace.len() <= 1_048_576);

    let parsed = parse_jsonl_trace(trace.as_bytes()).expect("parse 4-head OOM storm");
    let out = replay_jsonl(&parsed, &ReplayOptions::default()).expect("replay 4-head OOM storm");
    assert_eq!(out.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        assert_eq!(t.error.as_ref().unwrap().code, ErrorCode::ErrOomAllPinned);
        assert!(t.tenant_stats.trial_walked_tokens <= MAX_TRIAL_WALKED_TOKENS);
        assert_eq!(t.stalled_queued, nx);
    } else {
        panic!("expected tenant replay outcome for 4-head OOM storm");
    }
}

#[test]
fn p7_negative_control_property_discriminators() {
    // 1. Disabled aging (max_starvation_ticks >> workload horizon): priority-0 victim waits
    // strictly longer than the tight guarded bound under priority-7 backlog.
    let mut ts_no_age = TenantScheduler::new(
        32,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 10_000,
            max_starvation_ticks: 50_000,
            drr_quantum_tokens: 16,
        },
    )
    .expect("new");
    ts_no_age
        .register_tenant(TenantConfig {
            tenant_id: "hi".to_string(),
            weight: 1,
            hard_quota_blocks: 8,
            soft_quota_blocks: 8,
            base_priority: 7,
        })
        .unwrap();
    ts_no_age
        .register_tenant(TenantConfig {
            tenant_id: "lo".to_string(),
            weight: 1,
            hard_quota_blocks: 8,
            soft_quota_blocks: 8,
            base_priority: 0,
        })
        .unwrap();
    for i in 0..30u32 {
        ts_no_age
            .enqueue(
                "hi",
                Command::Admit {
                    seq_id: format!("h{i}"),
                    tokens: vec![1, 2, 3, 4],
                },
                Some(7),
            )
            .unwrap();
        ts_no_age
            .enqueue(
                "hi",
                Command::Release {
                    seq_id: format!("h{i}"),
                },
                Some(7),
            )
            .unwrap();
    }
    ts_no_age.schedule_tick().unwrap();
    let v_id = ts_no_age
        .enqueue(
            "lo",
            Command::Admit {
                seq_id: "v".to_string(),
                tokens: vec![5, 6, 7, 8],
            },
            Some(0),
        )
        .unwrap();
    let mut no_age_wait = 0u64;
    while ts_no_age.total_queued() > 0 {
        if let Some(s) = ts_no_age.schedule_tick().unwrap().served {
            if s.request_id == v_id {
                no_age_wait = s.wait_ticks;
            }
        }
    }
    assert!(
        no_age_wait > 20,
        "without aging, priority-0 victim must wait behind entire backlog (got {no_age_wait})"
    );

    // 2. Simulated disabled Exclusive duplicate-orphan guard trips TieredKvCache::check_invariants(),
    // while the enabled guard drops the duplicate orphan and preserves all invariants.
    let guard_cfg = TieredConfig {
        hbm_capacity: 3,
        block_size: 4,
        hbm_policy: Policy::FlatLru,
        dram_capacity: 4,
        nvme_capacity: 4,
        offload_policy: OffloadPolicy::DemoteOnEvict,
        inclusion: TierInclusion::Exclusive,
        cold_eviction: ColdTierEviction::Lru,
        latency: TierLatencyModel::default(),
    };
    let guard_cmds = [
        Command::Admit {
            seq_id: "s1".to_string(),
            tokens: vec![1, 2, 3, 4, 5, 6, 7, 8],
        },
        Command::Release {
            seq_id: "s1".to_string(),
        },
        Command::Admit {
            seq_id: "s2".to_string(),
            tokens: vec![10, 11, 12, 13],
        },
        Command::Release {
            seq_id: "s2".to_string(),
        },
        Command::Admit {
            seq_id: "s3".to_string(),
            tokens: vec![20, 21, 22, 23],
        },
        Command::Release {
            seq_id: "s3".to_string(),
        },
        Command::Admit {
            seq_id: "s4".to_string(),
            tokens: vec![1, 2, 3, 4, 5, 6, 7, 8],
        },
    ];

    #[cfg(feature = "mutants")]
    {
        let mut tiered_disabled = TieredKvCache::new(guard_cfg.clone()).expect("disabled guard");
        tiered_disabled.set_exclusive_orphan_guard_enabled(false);
        for cmd in &guard_cmds {
            tiered_disabled.apply(cmd, false).unwrap();
        }
        let inv_err = tiered_disabled
            .check_invariants()
            .expect_err("disabling Exclusive duplicate-orphan guard must trip check_invariants()");
        assert_eq!(inv_err.code, ErrorCode::ErrInvariantViolation);
    }

    let mut tiered_guard = TieredKvCache::new(guard_cfg).expect("enabled guard");
    for cmd in &guard_cmds {
        tiered_guard.apply(cmd, false).unwrap();
    }
    assert!(
        tiered_guard.stats().hbm_duplicate_orphan_drops >= 1,
        "Exclusive orphan presence guard must actively fire"
    );
    tiered_guard.check_invariants().expect("inv");

    // 3. Simulated disabled DisaggCluster preemption deadlocks on the 4-slot 2-request
    // decode-OOM workload, while enabled preemption completes 100% cleanly.
    let disagg_deadlock_cfg = DisaggConfig {
        prefill_workers: 2,
        decode_workers: 1,
        prefill_capacity: 8,
        decode_capacity: 4,
        block_size: 4,
        policy: Policy::PrefixLru,
        chunk_token_budget: 16,
        max_decode_batch: 4,
        max_concurrent_prefills_per_worker: 4,
        kv_transfer_base_ticks: 0,
        kv_transfer_ticks_per_block: 0,
        prefill_aging_interval: 4,
        prefill_max_starvation_ticks: 12,
        routing: RoutingStrategy::RoundRobin,
    };
    let deadlock_reqs = [
        ClusterRequest {
            request_id: "r1".to_string(),
            tenant_id: "t1".to_string(),
            arrival_tick: 0,
            priority: 3,
            prompt_tokens: vec![1, 2, 3, 4, 5, 6, 7, 8],
            max_decode_tokens: 8,
        },
        ClusterRequest {
            request_id: "r2".to_string(),
            tenant_id: "t2".to_string(),
            arrival_tick: 0,
            priority: 3,
            prompt_tokens: vec![11, 12, 13, 14, 15, 16, 17, 18],
            max_decode_tokens: 8,
        },
    ];

    #[cfg(feature = "mutants")]
    {
        let mut no_preempt = DisaggCluster::new(disagg_deadlock_cfg.clone()).expect("no_preempt");
        no_preempt.set_preemption_enabled(false);
        for r in &deadlock_reqs {
            no_preempt.submit(r.clone()).unwrap();
        }
        no_preempt.run_ticks(50).expect("50 ticks bounded");
        assert!(
            !no_preempt.is_complete(),
            "without preemption, 4-slot 2-request decode workload must stall in deadlock"
        );
        let np_stats = no_preempt.stats();
        assert_eq!(np_stats.decode_preemptions, 0);
        assert_eq!(np_stats.decode_tokens_generated, 0);
        assert!(np_stats.decode_oom_deferrals >= 50);
    }

    let mut with_preempt = DisaggCluster::new(disagg_deadlock_cfg).expect("with_preempt");
    for r in &deadlock_reqs {
        with_preempt.submit(r.clone()).unwrap();
    }
    let wp_stats = with_preempt
        .run_until_complete()
        .expect("with preemption must complete");
    assert_eq!(wp_stats.requests_completed, 2);
    assert!(wp_stats.decode_preemptions >= 1);
    with_preempt.check_invariants().expect("inv");

    // 4. RoundRobin strictly loses hit-rate comparison against PrefixAffinity on canonical skew burst.
    let wl = generate_disagg_skew_burst(42, 4, 2, 4);
    let mut pa = DisaggCluster::new(wl.config.clone()).unwrap();
    let mut rr_cfg = wl.config.clone();
    rr_cfg.routing = RoutingStrategy::RoundRobin;
    let mut rr = DisaggCluster::new(rr_cfg).unwrap();
    for r in &wl.requests {
        pa.submit(r.clone()).unwrap();
        rr.submit(r.clone()).unwrap();
    }
    let st_pa = pa.run_until_complete().unwrap();
    let st_rr = rr.run_until_complete().unwrap();
    assert!(st_rr.prefill_hit_rate_bps < st_pa.prefill_hit_rate_bps);

    // 5. dram_capacity=0, nvme_capacity=0 produces strictly zero cold promotions.
    let twl = generate_tiered_thrash_wave(7, 4, 0, 0, 4);
    let mut hbm_only = TieredKvCache::new(TieredConfig {
        hbm_capacity: twl.hbm_capacity,
        block_size: twl.block_size,
        hbm_policy: Policy::PrefixLru,
        dram_capacity: 0,
        nvme_capacity: 0,
        offload_policy: OffloadPolicy::DemoteOnEvict,
        inclusion: TierInclusion::Exclusive,
        cold_eviction: ColdTierEviction::Lru,
        latency: TierLatencyModel::default(),
    })
    .unwrap();
    for cmd in &twl.commands {
        hbm_only.apply(cmd, true).unwrap();
    }
    hbm_only.check_invariants().expect("hbm_only inv");
    assert_eq!(hbm_only.stats().dram_promotions, 0);
    assert_eq!(hbm_only.stats().nvme_promotions, 0);
    assert_eq!(hbm_only.stats().latency_saved_us(), 0);
}
