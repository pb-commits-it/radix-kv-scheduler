#![forbid(unsafe_code)]

use radix_kv_scheduler::{
    ColdTierEviction, Command, ErrorCode, OffloadPolicy, Policy, TierInclusion, TierLatencyModel,
    TieredConfig, TieredKvCache,
};

fn admit(seq: &str, tokens: Vec<u32>) -> Command {
    Command::Admit {
        seq_id: seq.to_string(),
        tokens,
    }
}

fn release(seq: &str) -> Command {
    Command::Release {
        seq_id: seq.to_string(),
    }
}

fn base_config(hbm_capacity: u32, dram_capacity: usize, nvme_capacity: usize) -> TieredConfig {
    TieredConfig {
        hbm_capacity,
        block_size: 4,
        hbm_policy: Policy::PrefixLru,
        dram_capacity,
        nvme_capacity,
        offload_policy: OffloadPolicy::DemoteOnEvict,
        inclusion: TierInclusion::Exclusive,
        cold_eviction: ColdTierEviction::Lru,
        latency: TierLatencyModel::default(),
    }
}

#[test]
fn hbm_eviction_demotes_to_dram_and_promotes_back_on_prefix_hit() {
    let mut cache = TieredKvCache::new(base_config(2, 4, 4)).expect("new");

    // Admit s1 (2 blocks) and release -> both blocks unpinned in HBM.
    cache
        .apply(&admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), false)
        .unwrap();
    cache.apply(&release("s1"), false).unwrap();
    cache.check_invariants().expect("inv 1");

    // Admit s2 (2 distinct blocks) -> evicts both s1 blocks from HBM into DRAM.
    cache
        .apply(&admit("s2", vec![11, 12, 13, 14, 15, 16, 17, 18]), false)
        .unwrap();
    cache.apply(&release("s2"), false).unwrap();
    cache.check_invariants().expect("inv 2");
    assert_eq!(cache.stats().hbm_demoted_new_to_dram, 2);
    assert_eq!(cache.dram_len(), 2);

    // Re-admit s1 -> both blocks promote from DRAM back to HBM (and evict s2 into DRAM).
    cache
        .apply(&admit("s1_again", vec![1, 2, 3, 4, 5, 6, 7, 8]), false)
        .unwrap();
    cache.check_invariants().expect("inv 3");
    assert_eq!(cache.stats().dram_promotions, 2);
    assert_eq!(cache.stats().dram_promotions_removed, 2);
    assert!(cache.stats().latency_saved_us() > 0);
    assert!(cache.stats().bytes_dram_to_hbm > 0);
}

#[test]
fn dram_overflow_cascades_to_nvme_and_promotes_from_nvme() {
    // HBM=1, DRAM=1, NVMe=4.
    let mut cache = TieredKvCache::new(base_config(1, 1, 4)).expect("new");

    // Block A -> HBM.
    cache.apply(&admit("a", vec![1, 2, 3, 4]), false).unwrap();
    cache.apply(&release("a"), false).unwrap();
    // Block B -> HBM, A demotes to DRAM.
    cache.apply(&admit("b", vec![5, 6, 7, 8]), false).unwrap();
    cache.apply(&release("b"), false).unwrap();
    assert_eq!(cache.dram_len(), 1);
    assert_eq!(cache.nvme_len(), 0);

    // Block C -> HBM, B demotes to DRAM, A cascades DRAM -> NVMe!
    cache
        .apply(&admit("c", vec![9, 10, 11, 12]), false)
        .unwrap();
    cache.apply(&release("c"), false).unwrap();
    cache.check_invariants().expect("inv cascade");
    assert_eq!(cache.dram_len(), 1);
    assert_eq!(cache.nvme_len(), 1);
    assert_eq!(cache.stats().dram_evictions_to_nvme, 1);
    assert_eq!(cache.stats().nvme_inserts, 1);

    // Re-admit A -> promotes from NVMe!
    cache.apply(&admit("a2", vec![1, 2, 3, 4]), false).unwrap();
    cache.check_invariants().expect("inv nvme promote");
    assert_eq!(cache.stats().nvme_promotions, 1);
    assert_eq!(cache.stats().nvme_promotions_removed, 1);
    assert!(cache.stats().bytes_nvme_to_hbm > 0);
    assert!(cache.stats().latency_saved_us() > 0);
}

#[test]
fn exclusive_inclusion_preserves_disjointness_under_flat_lru_orphan_readmit() {
    // FlatLru can evict an internal parent, creating an orphaned child block.
    // Re-admitting the same chain under Exclusive must preserve strict pairwise disjointness
    // across (HBM reachable, DRAM, NVMe) via the presence-based duplicate guard.
    let mut cfg = base_config(3, 4, 4);
    cfg.hbm_policy = Policy::FlatLru;
    cfg.inclusion = TierInclusion::Exclusive;
    let mut cache = TieredKvCache::new(cfg).expect("new");

    // Admit 2-block chain [A, B], release -> A has older lru_clock than B?
    // Wait: both sealed on tick 1; make A older than B by hitting B? No, hitting A updates A.
    // Instead: admit s1=[A], release s1 (A lru=1), then admit s2=[A, B] -> Wait, s2 hits A (lru=3)
    // and allocates B (lru=3). Even better: admit s1=[A, B] (both lru=1), release s1,
    // admit s2=[C] (slot 2, lru=3), release s2. Now FlatLru victim is min (lru, block_id) = slot 0 = A!
    cache
        .apply(&admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8]), false)
        .unwrap();
    cache.apply(&release("s1"), false).unwrap();
    cache
        .apply(&admit("s2", vec![10, 11, 12, 13]), false)
        .unwrap();
    cache.apply(&release("s2"), false).unwrap();
    cache.check_invariants().expect("inv before orphan");

    // Admit s3=[D] -> evicts A (slot 0, depth 1) while B (slot 1, depth 2) becomes ORPHANED in HBM!
    cache
        .apply(&admit("s3", vec![20, 21, 22, 23]), false)
        .unwrap();
    cache.apply(&release("s3"), false).unwrap();
    cache.check_invariants().expect("inv after orphan");
    assert_eq!(cache.hbm().stats().blocks_orphaned, 1);

    // Re-admit [A, B] while orphan B is still sitting in HBM!
    // Chunk 1 (A) promotes from DRAM and evicts orphan B (lru=1, slot 1)!
    // Chunk 2 (B) allocates B as reachable in HBM — same command evicted orphan B and made B reachable!
    // Step 3 presence guard MUST catch orphan B already reachable in HBM and drop it cleanly!
    cache
        .apply(&admit("s4", vec![1, 2, 3, 4, 5, 6, 7, 8]), false)
        .unwrap();
    cache.check_invariants().expect("inv exclusive disjoint");
    assert!(
        cache.stats().hbm_duplicate_orphan_drops >= 1,
        "expected presence guard to drop duplicate orphan B under Exclusive"
    );
}

#[test]
fn inclusive_demote_on_evict_repeated_promote_evict_refreshes_without_breaking_conservation() {
    // HBM=1, DRAM=1, NVMe=2, Inclusive + DemoteOnEvict.
    // Demote -> promote (retains warm copy) -> re-evict (refreshes DRAM!) -> cascade (refreshes NVMe!).
    let mut cfg = base_config(1, 1, 2);
    cfg.inclusion = TierInclusion::Inclusive;
    let mut cache = TieredKvCache::new(cfg).expect("new");

    // Round 1: A -> HBM, B -> HBM (A demotes to DRAM).
    cache.apply(&admit("a1", vec![1, 2, 3, 4]), false).unwrap();
    cache.apply(&release("a1"), false).unwrap();
    cache.apply(&admit("b1", vec![5, 6, 7, 8]), false).unwrap();
    cache.apply(&release("b1"), false).unwrap();
    cache.check_invariants().expect("inv r1");

    // Round 2: Re-admit A -> promotes from DRAM (Inclusive keeps A in DRAM!), evicts B -> DRAM
    // (evicting A from DRAM -> cascades A to NVMe!).
    cache.apply(&admit("a2", vec![1, 2, 3, 4]), false).unwrap();
    cache.apply(&release("a2"), false).unwrap();
    cache.check_invariants().expect("inv r2");
    assert_eq!(cache.stats().dram_promotions, 1);
    assert_eq!(cache.stats().dram_promotion_refreshes, 1);
    assert_eq!(cache.stats().nvme_inserts, 1);

    // Round 3: Re-admit B -> promotes from DRAM (keeps B in DRAM), evicts A -> DRAM (evicts B -> NVMe).
    cache.apply(&admit("b2", vec![5, 6, 7, 8]), false).unwrap();
    cache.apply(&release("b2"), false).unwrap();
    cache.check_invariants().expect("inv r3");

    // Now DRAM holds A, NVMe holds {A, B}!
    // Round 4: Re-admit A (hits DRAM, keeps A in DRAM), evicts B -> DRAM (cascades A to NVMe -> NVMe REFRESH!).
    cache.apply(&admit("a3", vec![1, 2, 3, 4]), false).unwrap();
    cache.apply(&release("a3"), false).unwrap();
    cache.check_invariants().expect("inv r4");
    assert!(
        cache.stats().nvme_refreshes >= 1,
        "expected NVMe refresh on Inclusive cascade"
    );

    // Now DRAM holds B, HBM holds A. Make DRAM hold A and HBM hold A to trigger DRAM refresh on HBM eviction!
    // Admit C -> evicts A to DRAM (cascades B to NVMe refresh).
    // Then re-admit A (promotes from DRAM, keeps A in DRAM, evicts C -> DRAM, cascades A -> NVMe refresh).
    // Even simpler: with DRAM=2, HBM=1, both A and B stay in DRAM so re-evicting A refreshes DRAM directly!
    let mut cfg2 = base_config(1, 2, 2);
    cfg2.inclusion = TierInclusion::Inclusive;
    let mut cache2 = TieredKvCache::new(cfg2).expect("new 2");
    cache2.apply(&admit("a1", vec![1, 2, 3, 4]), false).unwrap();
    cache2.apply(&release("a1"), false).unwrap();
    cache2.apply(&admit("b1", vec![5, 6, 7, 8]), false).unwrap();
    cache2.apply(&release("b1"), false).unwrap();
    // Re-admit A (Inclusive promotes from DRAM while keeping A in DRAM; evicts B to DRAM).
    cache2.apply(&admit("a2", vec![1, 2, 3, 4]), false).unwrap();
    cache2.apply(&release("a2"), false).unwrap();
    // Re-admit B (evicts A from HBM -> DRAM already holds A -> DRAM REFRESH!).
    cache2.apply(&admit("b2", vec![5, 6, 7, 8]), false).unwrap();
    cache2.check_invariants().expect("inv dram refresh");
    assert!(
        cache2.stats().dram_refreshes >= 1,
        "expected DRAM refresh on Inclusive re-eviction"
    );
    assert!(cache2.stats().hbm_demoted_refresh_dram >= 1);
}

#[test]
fn selective_prefix_depth_offloads_shared_roots_and_drops_deep_ephemeral_leaves() {
    let mut cfg = base_config(3, 4, 4);
    cfg.offload_policy = OffloadPolicy::SelectivePrefixDepth {
        min_depth: 1,
        max_depth: 1,
    };
    let mut cache = TieredKvCache::new(cfg).expect("new");

    // Admit 3-block deep sequence (depths 1, 2, 3) and release.
    cache
        .apply(
            &admit("s1", vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
            false,
        )
        .unwrap();
    cache.apply(&release("s1"), false).unwrap();

    // Evict all 3 blocks by admitting 3 distinct blocks.
    cache
        .apply(
            &admit("s2", vec![21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32]),
            false,
        )
        .unwrap();
    cache.check_invariants().expect("inv selective");

    // Only depth-1 root is offloaded to DRAM; depths 2 and 3 are policy-dropped!
    assert_eq!(cache.stats().hbm_demoted_new_to_dram, 1);
    assert_eq!(cache.stats().hbm_policy_drops, 2);
    assert_eq!(cache.dram_len(), 1);
}

#[test]
fn write_through_requires_inclusive_and_dram_ge_1_and_conserves_blocks() {
    // Exclusive + WriteThrough must fail closed.
    let mut bad_excl = base_config(2, 2, 2);
    bad_excl.offload_policy = OffloadPolicy::WriteThrough;
    bad_excl.inclusion = TierInclusion::Exclusive;
    assert_eq!(
        TieredKvCache::new(bad_excl).err().unwrap().code,
        ErrorCode::ErrInvalidTierConfig
    );

    // Inclusive + WriteThrough + dram_capacity == 0 must fail closed.
    let mut bad_dram0 = base_config(2, 0, 2);
    bad_dram0.offload_policy = OffloadPolicy::WriteThrough;
    bad_dram0.inclusion = TierInclusion::Inclusive;
    assert_eq!(
        TieredKvCache::new(bad_dram0).err().unwrap().code,
        ErrorCode::ErrInvalidTierConfig
    );

    // Valid Inclusive + WriteThrough + dram_capacity >= 1 + nvme_capacity >= 1.
    let mut good = base_config(2, 2, 4);
    good.offload_policy = OffloadPolicy::WriteThrough;
    good.inclusion = TierInclusion::Inclusive;
    let mut cache = TieredKvCache::new(good).expect("valid write-through");

    for i in 0..6u32 {
        let base = i * 10;
        cache
            .apply(
                &admit(&format!("s{i}"), vec![base, base + 1, base + 2, base + 3]),
                false,
            )
            .unwrap();
        cache.apply(&release(&format!("s{i}")), false).unwrap();
        cache.check_invariants().expect("inv wt");
    }
    assert!(cache.stats().dram_inserts >= 6);
    assert!(cache.stats().dram_evictions_to_nvme >= 4);
}

#[test]
fn write_through_with_zero_nvme_capacity_drops_cleanly_and_preserves_invariants() {
    // Valid WriteThrough configuration with dram_capacity >= 1 and nvme_capacity == 0.
    // Once DRAM overflows, victims must be counted as dram_drops without violating nvme len <= 0!
    let mut cfg = base_config(2, 2, 0);
    cfg.offload_policy = OffloadPolicy::WriteThrough;
    cfg.inclusion = TierInclusion::Inclusive;
    let mut cache = TieredKvCache::new(cfg).expect("wt nvme=0");

    for i in 0..6u32 {
        let base = i * 10;
        cache
            .apply(
                &admit(&format!("s{i}"), vec![base, base + 1, base + 2, base + 3]),
                false,
            )
            .unwrap();
        cache.apply(&release(&format!("s{i}")), false).unwrap();
        cache.check_invariants().expect("inv wt nvme=0");
    }
    assert_eq!(cache.nvme_len(), 0);
    assert_eq!(cache.stats().nvme_inserts, 0);
    assert_eq!(cache.stats().dram_evictions_to_nvme, 0);
    assert!(cache.stats().dram_drops >= 4);
}

#[test]
fn causal_isolation_prevents_false_dram_promotion_under_distinct_parent() {
    // Two sequences end with the exact same 4 tokens [99, 99, 99, 99] under different parents.
    // Demoting [A, X] into DRAM must NEVER cause a false DRAM promotion when admitting [B, X]!
    let mut cache = TieredKvCache::new(base_config(2, 4, 4)).expect("new");

    cache
        .apply(&admit("s1", vec![1, 2, 3, 4, 99, 99, 99, 99]), false)
        .unwrap();
    cache.apply(&release("s1"), false).unwrap();

    // Evict [A, X] to DRAM by admitting [C, D].
    cache
        .apply(&admit("s2", vec![10, 11, 12, 13, 14, 15, 16, 17]), false)
        .unwrap();
    cache.apply(&release("s2"), false).unwrap();
    assert_eq!(cache.dram_len(), 2);

    // Admit [B, X] with distinct parent B = [20, 21, 22, 23] and identical leaf tokens X.
    cache
        .apply(&admit("s3", vec![20, 21, 22, 23, 99, 99, 99, 99]), false)
        .unwrap();
    cache.check_invariants().expect("inv causal");
    assert_eq!(
        cache.stats().dram_promotions,
        0,
        "distinct parent must never falsely promote from DRAM"
    );
    assert_eq!(cache.stats().cold_recomputes, 6);
}

#[test]
fn oom_rollback_strict_leaves_all_stats_unchanged_and_refusal_increments_oom_refusals_by_1() {
    // HBM=2, DRAM=4, NVMe=4. Pin 2 blocks so any new allocation triggers OOM.
    let mut cache = TieredKvCache::new(base_config(2, 4, 4)).expect("new");
    cache
        .apply(&admit("pinned", vec![1, 2, 3, 4, 5, 6, 7, 8]), false)
        .unwrap();
    cache.check_invariants().expect("inv pinned");

    let stats_before_strict = cache.stats().clone();
    let hbm_before_strict = cache.hbm().snapshot();
    let err = cache
        .apply(&admit("oom_strict", vec![9, 10, 11, 12]), false)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ErrOomAllPinned);
    assert_eq!(cache.stats(), &stats_before_strict);
    assert_eq!(cache.hbm().snapshot(), hbm_before_strict);
    assert_eq!(cache.dram_len(), 0);
    cache.check_invariants().expect("inv after strict oom");

    // With allow_oom_refusal = true: returns committed = false, increments BOTH
    // tiered.stats().oom_refusals AND hbm.stats().oom_refusals by exact +1, and leaves DRAM/NVMe untouched!
    let prev_tiered_oom = cache.stats().oom_refusals;
    let prev_hbm_oom = cache.hbm().stats().oom_refusals;
    let outcome = cache
        .apply(&admit("oom_refuse", vec![9, 10, 11, 12]), true)
        .expect("refusal ok");
    assert!(!outcome.committed);
    assert_eq!(cache.stats().oom_refusals, prev_tiered_oom + 1);
    assert_eq!(cache.hbm().stats().oom_refusals, prev_hbm_oom + 1);
    assert_eq!(cache.dram_len(), 0);
    assert_eq!(cache.nvme_len(), 0);
    cache.check_invariants().expect("inv after oom refusal");
}
