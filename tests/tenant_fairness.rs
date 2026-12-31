#![forbid(unsafe_code)]

use radix_kv_scheduler::{
    Command, DrainStatus, ErrorCode, FairShareConfig, Policy, TenantConfig, TenantScheduler,
    MAX_QUEUED_REQUESTS,
};

fn admit(seq: &str, tokens: Vec<u32>) -> Command {
    Command::Admit {
        seq_id: seq.to_string(),
        tokens,
    }
}

fn append(seq: &str, tokens: Vec<u32>) -> Command {
    Command::Append {
        seq_id: seq.to_string(),
        tokens,
    }
}

fn pin(lease: &str, seq: &str) -> Command {
    Command::Pin {
        lease_id: lease.to_string(),
        seq_id: seq.to_string(),
    }
}

fn unpin(lease: &str) -> Command {
    Command::Unpin {
        lease_id: lease.to_string(),
    }
}

fn release(seq: &str) -> Command {
    Command::Release {
        seq_id: seq.to_string(),
    }
}

fn fork(src: &str, dst: &str) -> Command {
    Command::Fork {
        src_seq_id: src.to_string(),
        dst_seq_id: dst.to_string(),
    }
}

#[test]
fn hard_quota_enforced_via_undo_rollback_with_zero_scheduler_side_effects() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "alpha".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 1,
        base_priority: 2,
    })
    .expect("reg alpha");

    ts.enqueue("alpha", admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .expect("enq s1 (2 blocks)");
    let t1 = ts.schedule_tick().expect("tick 1");
    assert!(t1.served.is_some());
    ts.check_invariants().expect("inv after s1");

    let snap_before = ts.scheduler().snapshot();
    // Second sequence needs 1 new block -> would reach 3 > hard_quota_blocks (2).
    ts.enqueue("alpha", admit("s2", vec![9, 10, 11, 12]), None)
        .expect("enq s2 (1 block passes static fail-fast)");
    let t2 = ts.schedule_tick().expect("tick 2 quota deferred");
    assert!(t2.served.is_none());
    assert_eq!(t2.quota_deferrals, 1);
    assert!(t2.stalled);
    // Underlying Scheduler state and Stats must be byte-for-byte identical after UndoLog rollback.
    assert_eq!(ts.scheduler().snapshot(), snap_before);
    ts.check_invariants().expect("inv after rollback");
}

#[test]
fn pin_release_hard_quota_bypass_blocked_and_cross_tenant_unpin_rejected() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "ta".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 2,
        base_priority: 2,
    })
    .expect("reg ta");
    ts.register_tenant(TenantConfig {
        tenant_id: "tb".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 2,
        base_priority: 2,
    })
    .expect("reg tb");

    // Tenant A admits 2 blocks, pins lease l1, then releases s1.
    ts.enqueue("ta", admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .expect("admit s1");
    ts.enqueue("ta", pin("l1", "s1"), None).expect("pin l1");
    ts.enqueue("ta", release("s1"), None).expect("release s1");
    for _ in 0..3 {
        let out = ts.schedule_tick().expect("tick");
        assert!(out.served.is_some());
        ts.check_invariants().expect("inv");
    }

    // Lease ancestor chain (2 blocks) must still be charged to Tenant A!
    let usage_a = ts.tenant_usage("ta").expect("usage ta");
    assert_eq!(usage_a.active_seqs, 0);
    assert_eq!(usage_a.active_leases, 1);
    assert_eq!(usage_a.attributed_blocks, 2);

    // Attempting to admit another distinct block under Tenant A must be blocked by hard quota.
    ts.enqueue("ta", admit("s2", vec![90, 91, 92, 93]), None)
        .expect("enq s2");
    let blocked = ts.schedule_tick().expect("tick blocked");
    assert!(blocked.served.is_none());
    assert_eq!(blocked.quota_deferrals, 1);

    // Tenant B attempting to UNPIN Tenant A's lease name "l1" must fail with ERR_UNKNOWN_LEASE.
    ts.enqueue("tb", unpin("l1"), Some(7))
        .expect("enq tb unpin");
    let err = ts.schedule_tick().unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrUnknownLease);
    ts.check_invariants().expect("inv after rejected unpin");

    // Only Tenant A unpinning l1 releases its lease attribution and lets s2 commit.
    // Clear tb's failing head first by using a fresh scheduler check or enqueueing ta unpin behind s2:
    // Actually verify ta's dependency-safe UNPIN bypass frees l1 so s2 commits!
    let mut ts2 =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts2.register_tenant(TenantConfig {
        tenant_id: "ta".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 2,
        base_priority: 2,
    })
    .expect("reg ta");
    ts2.enqueue("ta", admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .unwrap();
    ts2.enqueue("ta", pin("l1", "s1"), None).unwrap();
    ts2.enqueue("ta", release("s1"), None).unwrap();
    ts2.enqueue("ta", admit("s2", vec![90, 91, 92, 93]), None)
        .unwrap();
    ts2.enqueue("ta", unpin("l1"), None).unwrap();

    let status = ts2.drain(20).expect("drain");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    assert_eq!(ts2.tenant_usage("ta").unwrap().attributed_blocks, 1);
    assert_eq!(ts2.stats().bypassed_releases, 1);
    ts2.check_invariants().expect("inv after unpin bypass");
}

#[test]
fn per_tenant_id_namespace_prevents_cross_tenant_id_collision() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    for tid in ["t1", "t2"] {
        ts.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 2,
            base_priority: 3,
        })
        .expect("reg");
    }

    // Both tenants use identical local seq_id "s1" and lease_id "l1" without collision!
    ts.enqueue("t1", admit("s1", vec![1, 2, 3, 4]), None)
        .unwrap();
    ts.enqueue("t1", pin("l1", "s1"), None).unwrap();
    ts.enqueue("t1", fork("s1", "s2"), None).unwrap();
    ts.enqueue("t2", admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .unwrap();
    ts.enqueue("t2", pin("l1", "s1"), None).unwrap();

    let status = ts.drain(20).expect("drain");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    ts.check_invariants().expect("inv");

    assert_eq!(ts.tenant_usage("t1").unwrap().active_seqs, 2);
    assert_eq!(ts.tenant_usage("t1").unwrap().active_leases, 1);
    assert_eq!(ts.tenant_usage("t2").unwrap().active_seqs, 1);
    assert_eq!(ts.tenant_usage("t2").unwrap().active_leases, 1);

    // Tenant t2 cannot release t1's s2 (it does not exist in t2's namespace).
    ts.enqueue("t2", release("s2"), Some(7)).unwrap();
    let err = ts.schedule_tick().unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrUnknownSeq);
    ts.check_invariants()
        .expect("inv after cross-tenant release reject");
}

#[test]
fn dual_charging_fair_share_milli_conservation_and_cosharer_release() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    for tid in ["a", "b"] {
        ts.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 2,
            base_priority: 2,
        })
        .expect("reg");
    }

    // Both tenants admit the exact same 1-block shared prefix [10, 20, 30, 40].
    ts.enqueue("a", admit("s", vec![10, 20, 30, 40]), None)
        .unwrap();
    ts.enqueue("b", admit("s", vec![10, 20, 30, 40]), None)
        .unwrap();
    let status = ts.drain(10).expect("drain");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    ts.check_invariants().expect("inv shared");

    let ua = ts.tenant_usage("a").unwrap();
    let ub = ts.tenant_usage("b").unwrap();
    assert_eq!(ua.attributed_blocks, 1);
    assert_eq!(ua.exclusive_blocks, 0);
    assert_eq!(ua.shared_blocks, 1);
    assert_eq!(ua.fair_share_milli, 500);
    assert_eq!(ub.attributed_blocks, 1);
    assert_eq!(ub.fair_share_milli, 500);
    assert_eq!(
        ua.fair_share_milli + ub.fair_share_milli,
        1_000 * ts.unique_pinned_blocks() as u64
    );

    // Co-sharer b releases its sequence: a's fair_share_milli rises by exact +500
    // without changing a's full-charge attributed_blocks.
    ts.enqueue("b", release("s"), None).unwrap();
    ts.drain(10).expect("drain release");
    ts.check_invariants().expect("inv after cosharer release");

    let ua2 = ts.tenant_usage("a").unwrap();
    let ub2 = ts.tenant_usage("b").unwrap();
    assert_eq!(ua2.attributed_blocks, 1);
    assert_eq!(ua2.exclusive_blocks, 1);
    assert_eq!(ua2.shared_blocks, 0);
    assert_eq!(ua2.fair_share_milli, 1_000);
    assert_eq!(ub2.attributed_blocks, 0);
    assert_eq!(ub2.fair_share_milli, 0);
}

#[test]
fn weighted_drr_proportional_fair_share_within_priority_band_and_jain_penalizes_starved_demand() {
    // Part 1: Starved tenant with demand (0 served tokens) drops Jain's index to exact 5_000 bps.
    let mut ts_starve = TenantScheduler::new(
        16,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 100,
            max_starvation_ticks: 200,
            drr_quantum_tokens: 16,
        },
    )
    .expect("new");
    ts_starve
        .register_tenant(TenantConfig {
            tenant_id: "hi".to_string(),
            weight: 1,
            hard_quota_blocks: 8,
            soft_quota_blocks: 8,
            base_priority: 7,
        })
        .unwrap();
    ts_starve
        .register_tenant(TenantConfig {
            tenant_id: "lo".to_string(),
            weight: 1,
            hard_quota_blocks: 8,
            soft_quota_blocks: 8,
            base_priority: 0,
        })
        .unwrap();

    // Before any service, Jain's index returns 10_000 by convention.
    assert_eq!(ts_starve.fairness_index_bps().unwrap(), 10_000);
    ts_starve
        .enqueue("hi", admit("s1", vec![1, 2, 3, 4]), None)
        .unwrap();
    ts_starve
        .enqueue("lo", admit("s1", vec![5, 6, 7, 8]), None)
        .unwrap();
    assert_eq!(ts_starve.fairness_index_bps().unwrap(), 10_000);

    // Tick 1 serves only "hi" (priority 7 > 0); "lo" has demand but 0 tokens served.
    ts_starve.schedule_tick().expect("tick 1");
    assert_eq!(ts_starve.fairness_index_bps().unwrap(), 5_000);

    // Part 2: Weighted DRR proportional fair share within the same priority band (weight 3 vs 1).
    let mut ts_drr = TenantScheduler::new(
        32,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 200,
            max_starvation_ticks: 500,
            drr_quantum_tokens: 4,
        },
    )
    .expect("new drr");
    ts_drr
        .register_tenant(TenantConfig {
            tenant_id: "heavy".to_string(),
            weight: 3,
            hard_quota_blocks: 16,
            soft_quota_blocks: 16,
            base_priority: 3,
        })
        .unwrap();
    ts_drr
        .register_tenant(TenantConfig {
            tenant_id: "light".to_string(),
            weight: 1,
            hard_quota_blocks: 16,
            soft_quota_blocks: 16,
            base_priority: 3,
        })
        .unwrap();

    // Enqueue 40 equal 4-token appends/admits for each tenant (releasing periodically to stay under quota).
    ts_drr
        .enqueue("heavy", admit("h0", vec![1, 2, 3, 4]), None)
        .unwrap();
    ts_drr
        .enqueue("light", admit("l0", vec![101, 102, 103, 104]), None)
        .unwrap();
    for i in 1..40u32 {
        ts_drr
            .enqueue(
                "heavy",
                admit(
                    &format!("h{i}"),
                    vec![i * 4, i * 4 + 1, i * 4 + 2, i * 4 + 3],
                ),
                None,
            )
            .unwrap();
        ts_drr
            .enqueue("heavy", release(&format!("h{}", i - 1)), None)
            .unwrap();
        ts_drr
            .enqueue(
                "light",
                admit(
                    &format!("l{i}"),
                    vec![1000 + i * 4, 1001 + i * 4, 1002 + i * 4, 1003 + i * 4],
                ),
                None,
            )
            .unwrap();
        ts_drr
            .enqueue("light", release(&format!("l{}", i - 1)), None)
            .unwrap();
    }

    // Run 32 ticks (well inside normal band so DRR controls share).
    for _ in 0..32 {
        ts_drr.schedule_tick().expect("drr tick");
    }
    ts_drr.check_invariants().expect("inv drr");
    let uh = ts_drr.tenant_usage("heavy").unwrap();
    let ul = ts_drr.tenant_usage("light").unwrap();
    assert!(
        uh.tokens_served > ul.tokens_served * 2,
        "weight-3 tenant ({}) should receive substantially more tokens than weight-1 tenant ({})",
        uh.tokens_served,
        ul.tokens_served
    );
    let jain = ts_drr.fairness_index_bps().expect("jain");
    assert!(
        jain >= 9_500,
        "weighted Jain index should be near 10_000 bps under balanced DRR, got {jain}"
    );
}

#[test]
fn adversarial_starvation_proof_bound_under_preexisting_priority7_backlog() {
    // Exact scenario: Tenant X enqueues 50 priority-7 requests at tick 0; Victim V enqueues
    // one priority-0 request at tick 1 with max_starvation_ticks = 10, aging_interval = 5.
    // Under least-recently-served guarded ordering, V MUST commit within
    // `wait <= max_starvation_ticks + (tenant_count - 1)`.
    let max_starve = 10u64;
    let mut ts = TenantScheduler::new(
        64,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 5,
            max_starvation_ticks: max_starve,
            drr_quantum_tokens: 16,
        },
    )
    .expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "flooder".to_string(),
        weight: 10,
        hard_quota_blocks: 32,
        soft_quota_blocks: 32,
        base_priority: 7,
    })
    .unwrap();
    ts.register_tenant(TenantConfig {
        tenant_id: "victim".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 4,
        base_priority: 0,
    })
    .unwrap();

    // Pre-existing 50 priority-7 requests at tick 0.
    for i in 0..50u32 {
        ts.enqueue(
            "flooder",
            admit(&format!("f{i}"), vec![1, 2, 3, 4]),
            Some(7),
        )
        .unwrap();
        if i > 0 {
            ts.enqueue("flooder", release(&format!("f{}", i - 1)), Some(7))
                .unwrap();
        }
    }

    // Advance 1 tick so victim arrives at tick 1.
    ts.schedule_tick().expect("tick 1");
    assert_eq!(ts.tick(), 1);
    let victim_req_id = ts
        .enqueue("victim", admit("v0", vec![9, 10, 11, 12]), Some(0))
        .unwrap();

    let mut victim_wait = None;
    for _ in 0..200 {
        let out = ts.schedule_tick().expect("tick");
        ts.check_invariants().expect("inv");
        if let Some(served) = out.served {
            if served.request_id == victim_req_id {
                victim_wait = Some(served.wait_ticks);
                break;
            }
        }
    }

    let wait = victim_wait.expect("victim must be served");
    let exact_bound = max_starve + (ts.tenant_count() as u64 - 1);
    assert!(
        wait <= exact_bound,
        "victim wait {wait} exceeded exact liveness bound {exact_bound}"
    );

    // Multi-tenant stress: 4 flooder tenants each with pre-existing + continuous priority-7 backlog.
    let mut ts_multi = TenantScheduler::new(
        64,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 4,
            max_starvation_ticks: 12,
            drr_quantum_tokens: 8,
        },
    )
    .expect("new multi");
    for f in 0..4u32 {
        ts_multi
            .register_tenant(TenantConfig {
                tenant_id: format!("flood{f}"),
                weight: 5,
                hard_quota_blocks: 8,
                soft_quota_blocks: 8,
                base_priority: 7,
            })
            .unwrap();
    }
    ts_multi
        .register_tenant(TenantConfig {
            tenant_id: "victim".to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 4,
            base_priority: 0,
        })
        .unwrap();

    for f in 0..4u32 {
        for i in 0..20u32 {
            ts_multi
                .enqueue(
                    &format!("flood{f}"),
                    admit(&format!("s{i}"), vec![f * 100 + 1, 2, 3, 4]),
                    Some(7),
                )
                .unwrap();
            ts_multi
                .enqueue(&format!("flood{f}"), release(&format!("s{i}")), Some(7))
                .unwrap();
        }
    }
    ts_multi.schedule_tick().expect("tick 1");
    let v_id = ts_multi
        .enqueue("victim", admit("v0", vec![500, 501, 502, 503]), Some(0))
        .unwrap();

    let mut multi_wait = None;
    for step in 0..100u32 {
        // Continuous priority-7 arrivals on flood0.
        let _ = ts_multi.enqueue(
            "flood0",
            admit(&format!("c{step}"), vec![1, 2, 3, 4]),
            Some(7),
        );
        let _ = ts_multi.enqueue("flood0", release(&format!("c{step}")), Some(7));
        let out = ts_multi.schedule_tick().expect("multi tick");
        if let Some(served) = out.served {
            if served.request_id == v_id {
                multi_wait = Some(served.wait_ticks);
                break;
            }
        }
    }
    let mw = multi_wait.expect("multi victim must commit");
    let multi_bound = 12 + (ts_multi.tenant_count() as u64 - 1);
    assert!(
        mw <= multi_bound,
        "multi-tenant victim wait {mw} exceeded exact bound {multi_bound}"
    );
    ts_multi.check_invariants().expect("inv multi");
}

#[test]
fn oom_reservation_blocks_allocating_backfill_until_guarded_large_head_commits() {
    // Pool capacity = 4 blocks (block_size = 4).
    // Tenant "holder" pins 3 blocks; only 1 free block exists.
    // Tenant "big" enters guarded band wanting 3 blocks -> OOM-deferred -> activates reservation!
    // Tenant "backfill" wants 1 block (would steal the 1 free block without reservation).
    // Reservation must skip "backfill"'s allocating head while allowing "holder"'s Release.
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

    for (tid, quota, prio) in [("holder", 4, 5), ("big", 4, 0), ("backfill", 4, 7)] {
        ts.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: quota,
            soft_quota_blocks: quota,
            base_priority: prio,
        })
        .unwrap();
    }

    // Holder pins 3 blocks on tick 1.
    ts.enqueue(
        "holder",
        admit("h1", vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
        None,
    )
    .unwrap();
    ts.schedule_tick().expect("holder admit");
    assert_eq!(ts.scheduler().free_block_count(), 1);

    // Enqueue big (needs 3 blocks) at tick 1.
    ts.enqueue(
        "big",
        admit("b1", vec![21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]),
        Some(0),
    )
    .unwrap();

    // Advance 3 ticks with empty queues on other tenants so big ages to wait = 4 on tick 5.
    for _ in 0..3 {
        let _ = ts.schedule_tick().expect("age");
    }

    // Now at tick 4, enqueue a 1-block allocating request on high-priority backfill AND holder's release.
    ts.enqueue("backfill", admit("bf1", vec![41, 42, 43, 44]), Some(7))
        .unwrap();
    ts.enqueue("holder", release("h1"), Some(1)).unwrap();

    // Tick 5: big has wait = 5 - 1 = 4 >= max_starvation_ticks (4), so big is top_guarded!
    // big is OOM-deferred -> oom_reservation_active = true -> backfill's Admit is reservation-skipped
    // -> holder's non-allocating Release commits!
    let t5 = ts.schedule_tick().expect("tick 5");
    assert!(t5.oom_reservation_active);
    assert_eq!(t5.reservation_deferrals, 1);
    let s5 = t5
        .served
        .expect("holder release must commit under reservation");
    assert_eq!(s5.tenant_id, "holder");

    // Tick 6: big immediately commits its 3-block Admit!
    let t6 = ts.schedule_tick().expect("tick 6");
    let s6 = t6.served.expect("big must commit after holder release");
    assert_eq!(s6.tenant_id, "big");

    // Tick 7: backfill commits its 1-block Admit!
    let t7 = ts.schedule_tick().expect("tick 7");
    let s7 = t7.served.expect("backfill commits cleanly");
    assert_eq!(s7.tenant_id, "backfill");
    ts.check_invariants().expect("inv");
}

#[test]
fn dependency_safe_release_bypass_breaks_fifo_hold_and_wait_deadlock() {
    // Pool capacity = 4 blocks (block_size = 4).
    // Tenant A holds a1 (2 blocks); Tenant B holds b1 (2 blocks) -> 0 free blocks.
    // Tenant A queues [ADMIT a2 (2 blocks), RELEASE a1].
    // Tenant B queues [ADMIT b2 (2 blocks), RELEASE b1].
    // Pure FIFO would deadlock forever; dependency-safe Release bypass breaks it cleanly!
    let mut ts =
        TenantScheduler::new(4, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    for tid in ["a", "b"] {
        ts.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: 2,
            soft_quota_blocks: 2,
            base_priority: 3,
        })
        .unwrap();
    }

    ts.enqueue("a", admit("a1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .unwrap();
    ts.enqueue("b", admit("b1", vec![11, 12, 13, 14, 15, 16, 17, 18]), None)
        .unwrap();
    ts.drain(5).expect("initial admits");
    assert_eq!(ts.scheduler().free_block_count(), 0);

    ts.enqueue("a", admit("a2", vec![21, 22, 23, 24, 25, 26, 27, 28]), None)
        .unwrap();
    ts.enqueue("a", release("a1"), None).unwrap();
    ts.enqueue("b", admit("b2", vec![31, 32, 33, 34, 35, 36, 37, 38]), None)
        .unwrap();
    ts.enqueue("b", release("b1"), None).unwrap();

    let status = ts.drain(20).expect("drain deadlock break");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    assert!(ts.stats().bypassed_releases >= 1);
    ts.check_invariants().expect("inv");
}

#[test]
fn reservation_skipped_allocating_head_triggers_dependency_safe_release_bypass() {
    // Exact reservation-vs-bypass scenario:
    // Pool capacity = 4 blocks (block_size = 4).
    // Tenant "holder" pins h1 (3 blocks); 1 block is free.
    // Oldest guarded tenant "big" has 1 large ADMIT (3 blocks) -> OOM-deferred -> activates reservation.
    // Tenant "holder" has queue [ADMIT h2 (1 block, allocating -> reservation-skipped!), RELEASE h1].
    // Counting reservation-skipped allocating heads as blocked allows holder's dependency-safe
    // RELEASE h1 to bypass h2 so the workload completes instead of stalling into ERR_LIMIT_SIM_TICKS!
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
        tenant_id: "big".to_string(),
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

    // Holder pins 3 blocks at tick 1.
    ts.enqueue(
        "holder",
        admit("h1", vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
        None,
    )
    .unwrap();
    ts.schedule_tick().expect("tick 1");

    // Enqueue big (needs 3 blocks) at tick 1 and age it into the guarded band.
    ts.enqueue(
        "big",
        admit("b1", vec![21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]),
        Some(0),
    )
    .unwrap();
    for _ in 0..3 {
        let _ = ts.schedule_tick().expect("age tick");
    }

    // Now enqueue [ADMIT h2, RELEASE h1] on holder.
    ts.enqueue("holder", admit("h2", vec![41, 42, 43, 44]), Some(7))
        .unwrap();
    ts.enqueue("holder", release("h1"), Some(7)).unwrap();

    // Tick 5: big is top_guarded, OOM-deferred -> activates reservation -> holder's ADMIT h2 is
    // reservation-skipped -> bypass promotes holder's RELEASE h1!
    let t5 = ts.schedule_tick().expect("tick 5");
    assert!(t5.oom_reservation_active);
    assert_eq!(t5.reservation_deferrals, 1);
    let s5 = t5.served.expect("bypassed release must fire");
    assert_eq!(s5.tenant_id, "holder");
    assert!(s5.bypassed);

    // Remaining requests (big's b1 and holder's h2) complete cleanly in 2 ticks!
    let status = ts.drain(10).expect("drain after reservation bypass");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    ts.check_invariants().expect("inv");
}

#[test]
fn guarded_request_served_with_zero_deficit_saturates_without_overflow() {
    let mut ts = TenantScheduler::new(
        8,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 1,
            max_starvation_ticks: 2,
            drr_quantum_tokens: 4,
        },
    )
    .expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "hi".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 4,
        base_priority: 7,
    })
    .unwrap();
    ts.register_tenant(TenantConfig {
        tenant_id: "guarded_zero".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 4,
        base_priority: 0,
    })
    .unwrap();

    // Enqueue 3 requests for hi and 1 large 12-token request for guarded_zero (deficit starts at 0).
    for i in 0..3u32 {
        ts.enqueue("hi", admit(&format!("h{i}"), vec![1, 2, 3, 4]), Some(7))
            .unwrap();
    }
    ts.enqueue(
        "guarded_zero",
        admit("g0", vec![10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]),
        Some(0),
    )
    .unwrap();

    // Tick 1 serves hi (wait for guarded_zero is 1 < 2; replenish gives guarded_zero 4 < 12).
    // Even if guarded_zero had 0 deficit, serving g0 in Band 1 at tick 2 must saturate to 0
    // without ERR_ARITH_OVERFLOW!
    let t1 = ts.schedule_tick().expect("tick 1");
    assert_eq!(t1.served.unwrap().tenant_id, "hi");

    // Also test a fresh tenant that enters Band 1 with literally 0 deficit (never replenished).
    let mut ts_zero = TenantScheduler::new(
        8,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 1,
            max_starvation_ticks: 1,
            drr_quantum_tokens: 4,
        },
    )
    .expect("new zero");
    ts_zero
        .register_tenant(TenantConfig {
            tenant_id: "solo".to_string(),
            weight: 1,
            hard_quota_blocks: 4,
            soft_quota_blocks: 4,
            base_priority: 0,
        })
        .unwrap();
    ts_zero
        .enqueue("solo", admit("g1", vec![1, 2, 3, 4, 5, 6, 7, 8]), Some(0))
        .unwrap();
    // Tick 1 immediately puts g1 in Band 1 (wait = 1 >= 1), so Band 2 replenish never ran and
    // deficit is literally 0 while cost_tokens is 8!
    let served = ts_zero
        .schedule_tick()
        .expect("guarded zero-deficit must not overflow")
        .served
        .expect("served");
    assert!(served.guarded);
    assert_eq!(served.cost_tokens, 8);
    ts_zero.check_invariants().expect("inv");

    let status = ts.drain(10).expect("drain");
    assert!(matches!(status, DrainStatus::Completed { .. }));
    ts.check_invariants().expect("inv");
}

#[test]
fn fail_fast_err_quota_exceeded_and_irrecoverable_stall_detection() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "t".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 1,
        base_priority: 1,
    })
    .unwrap();

    // 9 tokens needs ceil(9/4) = 3 blocks > hard_quota_blocks (2) -> fail-fast at enqueue().
    let err = ts
        .enqueue("t", admit("too_big", vec![1, 2, 3, 4, 5, 6, 7, 8, 9]), None)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrQuotaExceeded);
    assert_eq!(ts.total_queued(), 0);

    // Irrecoverable stall: admit 2 blocks (fills quota), then append 4 more tokens (needs 3 blocks)
    // with no Release queued -> drain terminates immediately with DrainStatus::Stalled.
    ts.enqueue("t", admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), None)
        .unwrap();
    ts.enqueue("t", append("s1", vec![9, 10, 11, 12]), None)
        .unwrap();
    let status = ts.drain(1_000).expect("drain stall");
    match status {
        DrainStatus::Stalled {
            ticks_elapsed,
            remaining_queued,
            quota_blocked,
            oom_blocked,
        } => {
            assert_eq!(ticks_elapsed, 2);
            assert_eq!(remaining_queued, 1);
            assert_eq!(quota_blocked, 1);
            assert_eq!(oom_blocked, 0);
        }
        other => panic!("expected Stalled, got {other:?}"),
    }
    ts.check_invariants().expect("inv");
}

#[test]
fn queue_full_returns_err_limit_queue_full_without_mutating_state() {
    let mut ts =
        TenantScheduler::new(8, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "t".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 2,
        base_priority: 1,
    })
    .unwrap();

    for i in 0..MAX_QUEUED_REQUESTS {
        ts.enqueue("t", admit(&format!("s{i}"), vec![1, 2, 3, 4]), None)
            .expect("enqueue within limit");
    }
    assert_eq!(ts.total_queued(), MAX_QUEUED_REQUESTS);
    let enq_before = ts.stats().requests_enqueued;

    let err = ts
        .enqueue("t", admit("overflow", vec![1, 2, 3, 4]), None)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrLimitQueueFull);
    assert_eq!(ts.total_queued(), MAX_QUEUED_REQUESTS);
    assert_eq!(ts.stats().requests_enqueued, enq_before);
    ts.check_invariants().expect("inv");
}

#[test]
fn memoized_blocked_head_avoids_redundant_trial_ingests_under_quota_flood() {
    // 64 high-priority tenants each hold 1 block (at hard_quota_blocks = 1) with a 256-token
    // (1-block? block_size = 256) quota-blocked head queued above 1 productive low-priority tenant.
    // Memoization ensures each blocked head is trial-ingested ONCE rather than on every tick!
    let mut ts = TenantScheduler::new(
        128,
        4,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 100,
            max_starvation_ticks: 200,
            drr_quantum_tokens: 16,
        },
    )
    .expect("new");

    for i in 0..32u32 {
        ts.register_tenant(TenantConfig {
            tenant_id: format!("blk{i}"),
            weight: 1,
            hard_quota_blocks: 1,
            soft_quota_blocks: 1,
            base_priority: 7,
        })
        .unwrap();
        ts.enqueue(
            &format!("blk{i}"),
            admit("held", vec![i * 10 + 1, i * 10 + 2, i * 10 + 3, i * 10 + 4]),
            Some(7),
        )
        .unwrap();
    }
    ts.register_tenant(TenantConfig {
        tenant_id: "worker".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 4,
        base_priority: 0,
    })
    .unwrap();

    // Commit the 32 held blocks first.
    ts.drain(64).expect("drain held");

    // Now enqueue a quota-blocked head on all 32 high-priority tenants, and 100 cheap commands on worker.
    for i in 0..32u32 {
        ts.enqueue(
            &format!("blk{i}"),
            admit("blocked", vec![900 + i, 901 + i, 902 + i, 903 + i]),
            Some(7),
        )
        .unwrap();
    }
    for j in 0..50u32 {
        ts.enqueue("worker", admit(&format!("w{j}"), vec![1, 2, 3, 4]), Some(0))
            .unwrap();
        ts.enqueue("worker", release(&format!("w{j}")), Some(0))
            .unwrap();
    }

    let trials_before = ts.stats().trial_ingests;
    let status = ts.drain(200).expect("drain memoized");
    assert!(matches!(
        status,
        DrainStatus::Stalled {
            remaining_queued: 32,
            quota_blocked: 32,
            ..
        }
    ));

    // 32 blocked heads tried ONCE each + 50 worker admits = 82 trial ingests (NOT 32 * 100 + 50 = 3250)!
    let trials_delta = ts.stats().trial_ingests - trials_before;
    assert_eq!(trials_delta, 32 + 50);
    assert!(ts.stats().memoized_skips >= 32 * 99);
    ts.check_invariants().expect("inv");
}

#[test]
fn oom_reservation_fallback_completes_append_then_release_workload() {
    // Under OOM reservation, a competing tenant with `[APPEND b, RELEASE b]` cannot bypass
    // `RELEASE b` ahead of `APPEND b` (causal dependency). Zero-progress reservation fallback
    // must relax the reservation for one pass so `APPEND b`, `RELEASE b`, and `ADMIT a` all
    // complete cleanly instead of declaring an irrecoverable stall.
    let mut ts = TenantScheduler::new(
        6,
        1,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 1,
            max_starvation_ticks: 1,
            drr_quantum_tokens: 1,
        },
    )
    .expect("new");
    for tid in ["a", "b"] {
        ts.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: 6,
            soft_quota_blocks: 0,
            base_priority: 0,
        })
        .unwrap();
    }

    ts.enqueue("b", admit("b", vec![1, 2, 3, 4]), None).unwrap();
    ts.schedule_tick().expect("tick 1");

    ts.enqueue("a", admit("a", vec![9, 9, 9, 9]), None).unwrap();
    ts.enqueue("b", append("b", vec![5]), None).unwrap();
    ts.enqueue("b", release("b"), None).unwrap();

    let status = ts.drain(20).expect("drain must complete");
    match status {
        DrainStatus::Completed {
            ticks_elapsed,
            requests_served,
        } => {
            assert_eq!(ticks_elapsed, 3);
            assert_eq!(requests_served, 3);
        }
        other => panic!("expected Completed, got {other:?}"),
    }
    assert_eq!(ts.stats().requests_served, 4);
    assert_eq!(ts.total_queued(), 0);
    ts.check_invariants().expect("inv");

    // Also verify fallback prioritizes tenants with a queued Release ahead of non-releasing fillers.
    let mut ts2 = TenantScheduler::new(
        6,
        1,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 1,
            max_starvation_ticks: 1,
            drr_quantum_tokens: 1,
        },
    )
    .expect("new2");
    for (tid, prio) in [("a", 0), ("b", 0), ("c", 7)] {
        ts2.register_tenant(TenantConfig {
            tenant_id: tid.to_string(),
            weight: 1,
            hard_quota_blocks: 6,
            soft_quota_blocks: 0,
            base_priority: prio,
        })
        .unwrap();
    }
    ts2.enqueue("b", admit("b", vec![1, 2, 3, 4]), None)
        .unwrap();
    ts2.schedule_tick().expect("b admit");

    ts2.enqueue("a", admit("a", vec![9, 9, 9, 9]), None)
        .unwrap();
    ts2.enqueue("c", admit("c", vec![7, 8]), Some(7)).unwrap();
    ts2.enqueue("b", append("b", vec![5]), None).unwrap();
    ts2.enqueue("b", release("b"), None).unwrap();

    let status2 = ts2.drain(20).expect("drain with competing filler");
    assert!(matches!(status2, DrainStatus::Completed { .. }));
    assert_eq!(ts2.stats().requests_served, 5);
    ts2.check_invariants().expect("inv2");
}

#[test]
fn oom_blocked_head_memoization_skips_unrelated_churn_and_unblocks_on_holder_release() {
    // Holder pins 6 blocks in a 7-block pool (1 free). Blocked tenants want 2 new blocks
    // (shortfall = 1). Unrelated tenant `c` alternates 1-block ADMIT/RELEASE 60 times.
    // OOM memoization must NOT re-trial blocked heads during `c`'s churn, yet MUST unblock
    // them immediately once holder releases!
    let mut ts = TenantScheduler::new(
        7,
        1,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 10_000,
            max_starvation_ticks: 50_000,
            drr_quantum_tokens: 1,
        },
    )
    .expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "h".to_string(),
        weight: 1,
        hard_quota_blocks: 6,
        soft_quota_blocks: 0,
        base_priority: 7,
    })
    .unwrap();
    ts.register_tenant(TenantConfig {
        tenant_id: "c".to_string(),
        weight: 1,
        hard_quota_blocks: 2,
        soft_quota_blocks: 0,
        base_priority: 0,
    })
    .unwrap();
    for i in 0..8u32 {
        ts.register_tenant(TenantConfig {
            tenant_id: format!("x{i}"),
            weight: 1,
            hard_quota_blocks: 7,
            soft_quota_blocks: 0,
            base_priority: 7,
        })
        .unwrap();
    }

    ts.enqueue("h", admit("h1", vec![10, 11, 12, 13, 14, 15]), Some(7))
        .unwrap();
    ts.schedule_tick().expect("h admit");

    for i in 0..8u32 {
        ts.enqueue(
            &format!("x{i}"),
            admit("x", vec![10, 11, 12, 13, 14, 90 + i, 100 + i]),
            Some(7),
        )
        .unwrap();
    }
    for j in 0..60u32 {
        ts.enqueue("c", admit(&format!("c{j}"), vec![500]), Some(0))
            .unwrap();
        ts.enqueue("c", release(&format!("c{j}")), Some(0)).unwrap();
    }

    let trials_before = ts.stats().trial_ingests;
    for _ in 0..120 {
        let out = ts.schedule_tick().expect("churn tick");
        assert!(out.served.is_some());
    }
    let trials_delta = ts.stats().trial_ingests - trials_before;
    // Exact: 8 single-shot OOM failures for x0..x7 + 60 cheap admits for c = 68 total trials!
    assert_eq!(trials_delta, 8 + 60);
    assert!(ts.stats().memoized_skips >= 8 * 119);

    // Now holder releases h1 -> blocked tenants MUST invalidate and commit immediately!
    ts.enqueue("h", release("h1"), Some(7)).unwrap();
    let release_tick = ts.schedule_tick().expect("holder release");
    assert_eq!(release_tick.served.unwrap().tenant_id, "h");

    let unblock_tick = ts.schedule_tick().expect("blocked head commits");
    let served = unblock_tick
        .served
        .expect("x0 must retry and commit after holder release");
    assert!(served.tenant_id.starts_with('x'));
    ts.check_invariants().expect("inv");
}

#[test]
fn runtime_error_messages_do_not_expose_internal_namespaced_ids() {
    let mut ts =
        TenantScheduler::new(4, 4, Policy::PrefixLru, FairShareConfig::default()).expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "beta".to_string(),
        weight: 1,
        hard_quota_blocks: 4,
        soft_quota_blocks: 2,
        base_priority: 1,
    })
    .unwrap();
    ts.enqueue_with_source("beta", release("missing_seq"), None, Some(42), Some(7))
        .unwrap();
    let err = ts.schedule_tick().unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrUnknownSeq);
    assert!(
        !err.message.contains("beta/missing_seq"),
        "error message leaked internal namespace prefix: {:?}",
        err.message
    );
    assert!(err.message.contains("missing_seq"));
    assert_eq!(ts.last_error_source(), (Some(42), Some(7)));
}

#[test]
fn quota_memo_never_masks_oom_classification_or_suppresses_oom_reservation() {
    // 1. Direct TenantScheduler check: tenant `a` is top-guarded and initially fails hard quota
    // while free slots exist, then tenant `b` fills the remaining capacity so `a`'s head is now
    // OOM-blocked. Evaluating `a` MUST re-classify as OOM, activate OOM reservation, and report
    // `oom_blocked = 1, quota_blocked = 0` on stall.
    let mut ts = TenantScheduler::new(
        6,
        1,
        Policy::PrefixLru,
        FairShareConfig {
            aging_interval: 1,
            max_starvation_ticks: 2,
            drr_quantum_tokens: 4,
        },
    )
    .expect("new");
    ts.register_tenant(TenantConfig {
        tenant_id: "a".to_string(),
        weight: 1,
        hard_quota_blocks: 3,
        soft_quota_blocks: 0,
        base_priority: 0,
    })
    .unwrap();
    ts.register_tenant(TenantConfig {
        tenant_id: "b".to_string(),
        weight: 1,
        hard_quota_blocks: 6,
        soft_quota_blocks: 0,
        base_priority: 0,
    })
    .unwrap();

    ts.enqueue("a", admit("a1", vec![1]), None).unwrap();
    ts.schedule_tick().unwrap();

    // `a2` needs 3 blocks (4 total > hard_quota 3), while 5 free slots exist -> Quota-blocked.
    ts.enqueue("a", admit("a2", vec![2, 3, 4]), None).unwrap();
    let t_quota = ts.schedule_tick().unwrap();
    assert!(t_quota.served.is_none());
    assert_eq!(t_quota.quota_deferrals, 1);
    assert_eq!(t_quota.oom_deferrals, 0);
    assert!(!t_quota.oom_reservation_active);

    // `b1` pins the remaining 5 blocks; pool is now 6/6 pinned (0 free/unpinned).
    ts.enqueue("b", admit("b1", vec![7, 8, 9, 10, 11]), None)
        .unwrap();
    let t_b = ts.schedule_tick().unwrap();
    assert_eq!(t_b.served.unwrap().tenant_id, "b");

    // Next tick: `a2` has waited >= max_starvation_ticks (top guarded) and pool is full.
    // Quota memo MUST NOT mask OOM or suppress reservation activation.
    let t_oom = ts.schedule_tick().unwrap();
    assert!(t_oom.served.is_none());
    assert!(t_oom.stalled);
    assert!(t_oom.oom_reservation_active);
    assert_eq!(t_oom.oom_deferrals, 1);
    assert_eq!(t_oom.quota_deferrals, 0);

    let drain = ts.drain(4).unwrap();
    assert!(matches!(
        drain,
        DrainStatus::Stalled {
            remaining_queued: 1,
            quota_blocked: 0,
            oom_blocked: 1,
            ..
        }
    ));
    ts.check_invariants().expect("inv");

    // 2. Exact JSONL replay reproduction: strict replay MUST report ERR_OOM_ALL_PINNED (exit 3),
    // never ERR_QUOTA_EXCEEDED.
    let trace = concat!(
        "{\"schema\":\"rkv-workload/v1\",\"type\":\"config\",\"mode\":\"tenant\",\"capacity\":6,\"block_size\":1}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"a\",\"weight\":1,\"hard_quota_blocks\":3,\"soft_quota_blocks\":0,\"base_priority\":0}\n",
        "{\"type\":\"tenant\",\"tenant_id\":\"b\",\"weight\":1,\"hard_quota_blocks\":6,\"soft_quota_blocks\":0,\"base_priority\":0}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"a\",\"seq_id\":\"a1\",\"tokens\":[1]}\n",
        "{\"type\":\"tick\"}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"a\",\"seq_id\":\"a2\",\"tokens\":[2,3,4]}\n",
        "{\"type\":\"tick\"}\n",
        "{\"type\":\"admit\",\"tenant_id\":\"b\",\"seq_id\":\"b1\",\"tokens\":[7,8,9,10,11]}\n",
    );
    let parsed = radix_kv_scheduler::parse_jsonl_trace(trace.as_bytes()).expect("parse trace");
    let out =
        radix_kv_scheduler::replay_jsonl(&parsed, &radix_kv_scheduler::ReplayOptions::default())
            .expect("replay trace");
    assert_eq!(out.exit_code(), 3);
    if let radix_kv_scheduler::ReplayOutcome::Tenant(t) = out {
        let err = t.error.expect("expected OOM stall error");
        assert_eq!(err.code, ErrorCode::ErrOomAllPinned);
        assert_eq!(t.stalled_queued, 1);
    } else {
        panic!("expected tenant replay outcome");
    }
}
