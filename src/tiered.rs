//! Multi-tier `HBM -> DRAM -> NVMe` KV-cache eviction and offload simulator.
//!
//! Composes directly atop [`Scheduler::apply_with_trace`] with zero duplicated ingest logic,
//! idempotent cold-tier upserts, zero-capacity cold-tier safety, exact integer latency and
//! bandwidth accounting, and 3-tier block conservation verification.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{ErrorCode, InvariantError, SchedError};
use crate::grammar::{Command, MAX_BLOCK_SIZE, MAX_CAPACITY};
use crate::model::{ChainHash, Policy, StepOutcome, TokenId};
use crate::scheduler::{EvictedBlock, InvariantWork, Scheduler, SealedEvent, SealedEventKind};

pub const MAX_COLD_TIER_CAPACITY: usize = 65_536;
pub const MAX_LATENCY_PARAM: u64 = 1_000_000_000;

fn overflow_err(ctx: &str) -> SchedError {
    SchedError::new(
        ErrorCode::ErrArithOverflow,
        format!("arithmetic overflow: {ctx}"),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffloadPolicy {
    DemoteOnEvict,
    SelectivePrefixDepth { min_depth: u32, max_depth: u32 },
    WriteThrough,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TierInclusion {
    Exclusive,
    Inclusive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColdTierEviction {
    Lru,
    PrefixDepthLru,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TierLatencyModel {
    pub hbm_hit_us: u64,
    pub dram_promote_us: u64,
    pub nvme_promote_us: u64,
    pub recompute_block_us: u64,
    pub hbm_to_dram_us: u64,
    pub dram_to_nvme_us: u64,
    pub bytes_per_token_kv: u64,
}

impl Default for TierLatencyModel {
    fn default() -> Self {
        Self {
            hbm_hit_us: 10,
            dram_promote_us: 100,
            nvme_promote_us: 1_000,
            recompute_block_us: 5_000,
            hbm_to_dram_us: 80,
            dram_to_nvme_us: 500,
            bytes_per_token_kv: 131_072,
        }
    }
}

impl TierLatencyModel {
    fn validate(&self) -> Result<(), SchedError> {
        let fields = [
            ("hbm_hit_us", self.hbm_hit_us),
            ("dram_promote_us", self.dram_promote_us),
            ("nvme_promote_us", self.nvme_promote_us),
            ("recompute_block_us", self.recompute_block_us),
            ("hbm_to_dram_us", self.hbm_to_dram_us),
            ("dram_to_nvme_us", self.dram_to_nvme_us),
            ("bytes_per_token_kv", self.bytes_per_token_kv),
        ];
        for (name, val) in fields {
            if val > MAX_LATENCY_PARAM {
                return Err(SchedError::new(
                    ErrorCode::ErrInvalidTierConfig,
                    format!("{name} ({val}) exceeds MAX_LATENCY_PARAM ({MAX_LATENCY_PARAM})"),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredConfig {
    pub hbm_capacity: u32,
    pub block_size: u32,
    pub hbm_policy: Policy,
    pub dram_capacity: usize,
    pub nvme_capacity: usize,
    pub offload_policy: OffloadPolicy,
    pub inclusion: TierInclusion,
    pub cold_eviction: ColdTierEviction,
    pub latency: TierLatencyModel,
}

impl TieredConfig {
    pub fn validate(&self) -> Result<(), SchedError> {
        if !(1..=MAX_CAPACITY).contains(&self.hbm_capacity) {
            return Err(SchedError::new(
                ErrorCode::ErrLimitCapacity,
                format!(
                    "hbm_capacity {} outside 1..={MAX_CAPACITY}",
                    self.hbm_capacity
                ),
            ));
        }
        if !(1..=MAX_BLOCK_SIZE).contains(&self.block_size) {
            return Err(SchedError::new(
                ErrorCode::ErrLimitBlockSize,
                format!(
                    "block_size {} outside 1..={MAX_BLOCK_SIZE}",
                    self.block_size
                ),
            ));
        }
        if self.dram_capacity > MAX_COLD_TIER_CAPACITY {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTierConfig,
                format!(
                    "dram_capacity {} exceeds MAX_COLD_TIER_CAPACITY ({MAX_COLD_TIER_CAPACITY})",
                    self.dram_capacity
                ),
            ));
        }
        if self.nvme_capacity > MAX_COLD_TIER_CAPACITY {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTierConfig,
                format!(
                    "nvme_capacity {} exceeds MAX_COLD_TIER_CAPACITY ({MAX_COLD_TIER_CAPACITY})",
                    self.nvme_capacity
                ),
            ));
        }
        match self.offload_policy {
            OffloadPolicy::DemoteOnEvict => {}
            OffloadPolicy::SelectivePrefixDepth {
                min_depth,
                max_depth,
            } => {
                if min_depth < 1 || min_depth > max_depth {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvalidTierConfig,
                        format!(
                            "SelectivePrefixDepth requires 1 <= min_depth ({min_depth}) <= max_depth ({max_depth})"
                        ),
                    ));
                }
            }
            OffloadPolicy::WriteThrough => {
                if self.inclusion != TierInclusion::Inclusive || self.dram_capacity < 1 {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvalidTierConfig,
                        "WriteThrough requires inclusion=Inclusive and dram_capacity >= 1",
                    ));
                }
            }
        }
        self.latency.validate()?;
        Ok(())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TieredStats {
    pub oom_refusals: u64,
    pub hbm_hits: u64,
    pub dram_promotions: u64,
    pub dram_promotions_removed: u64,
    pub dram_promotion_refreshes: u64,
    pub nvme_promotions: u64,
    pub nvme_promotions_removed: u64,
    pub nvme_promotion_refreshes: u64,
    pub cold_recomputes: u64,
    pub hbm_demoted_new_to_dram: u64,
    pub hbm_demoted_refresh_dram: u64,
    pub hbm_duplicate_orphan_drops: u64,
    pub hbm_policy_drops: u64,
    pub hbm_capacity_drops: u64,
    pub dram_inserts: u64,
    pub dram_refreshes: u64,
    pub dram_evictions_to_nvme: u64,
    pub dram_drops: u64,
    pub nvme_inserts: u64,
    pub nvme_refreshes: u64,
    pub nvme_drops: u64,
    pub simulated_total_us: u64,
    pub no_offload_baseline_us: u64,
    pub bytes_hbm_to_dram: u64,
    pub bytes_dram_to_hbm: u64,
    pub bytes_dram_to_nvme: u64,
    pub bytes_nvme_to_hbm: u64,
}

impl TieredStats {
    pub fn latency_saved_us(&self) -> i128 {
        i128::from(self.no_offload_baseline_us) - i128::from(self.simulated_total_us)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ColdBlockData {
    chain_hash: ChainHash,
    parent_hash: ChainHash,
    tokens: Vec<TokenId>,
    depth: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ColdEntry {
    chain_hash: ChainHash,
    parent_hash: ChainHash,
    tokens: Vec<TokenId>,
    depth: u32,
    last_access_clock: u64,
    insert_seq: u64,
}

impl ColdEntry {
    fn into_block_data(self) -> ColdBlockData {
        ColdBlockData {
            chain_hash: self.chain_hash,
            parent_hash: self.parent_hash,
            tokens: self.tokens,
            depth: self.depth,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum ColdEvictKey {
    Lru(u64, u64, ChainHash),
    PrefixDepthLru(u64, Reverse<u32>, u64, ChainHash),
}

impl ColdEvictKey {
    fn make(policy: ColdTierEviction, entry: &ColdEntry) -> Self {
        match policy {
            ColdTierEviction::Lru => {
                Self::Lru(entry.last_access_clock, entry.insert_seq, entry.chain_hash)
            }
            ColdTierEviction::PrefixDepthLru => Self::PrefixDepthLru(
                entry.last_access_clock,
                Reverse(entry.depth),
                entry.insert_seq,
                entry.chain_hash,
            ),
        }
    }

    fn chain_hash(self) -> ChainHash {
        match self {
            Self::Lru(_, _, h) | Self::PrefixDepthLru(_, _, _, h) => h,
        }
    }
}

enum UpsertOutcome {
    DroppedZeroCapacity,
    Refreshed,
    Inserted { evicted: Option<ColdEntry> },
}

struct ColdTier {
    capacity: usize,
    policy: ColdTierEviction,
    entries: BTreeMap<ChainHash, ColdEntry>,
    eviction_index: BTreeSet<ColdEvictKey>,
    next_insert_seq: u64,
}

impl ColdTier {
    fn new(capacity: usize, policy: ColdTierEviction) -> Self {
        Self {
            capacity,
            policy,
            entries: BTreeMap::new(),
            eviction_index: BTreeSet::new(),
            next_insert_seq: 1,
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    fn contains(&self, hash: &ChainHash) -> bool {
        self.entries.contains_key(hash)
    }

    fn matches_causal(&self, ev: &SealedEvent) -> bool {
        self.entries
            .get(&ev.chain_hash)
            .is_some_and(|e| e.parent_hash == ev.parent_hash && e.tokens == ev.tokens)
    }

    fn remove(&mut self, hash: &ChainHash) -> Option<ColdEntry> {
        let entry = self.entries.remove(hash)?;
        let key = ColdEvictKey::make(self.policy, &entry);
        self.eviction_index.remove(&key);
        Some(entry)
    }

    fn refresh_existing(&mut self, hash: &ChainHash, clock: u64) -> bool {
        let Some(entry) = self.entries.get_mut(hash) else {
            return false;
        };
        let old_key = ColdEvictKey::make(self.policy, entry);
        self.eviction_index.remove(&old_key);
        entry.last_access_clock = clock;
        let new_key = ColdEvictKey::make(self.policy, entry);
        self.eviction_index.insert(new_key);
        true
    }

    /// Idempotent insert-or-refresh into the cold tier.
    ///
    /// On a zero-capacity tier (`capacity == 0`), drops cleanly without inserting.
    /// If `block.chain_hash` is already resident, refreshes its eviction key without
    /// evicting any victim or increasing `entries.len()`.
    fn upsert(&mut self, block: ColdBlockData, clock: u64) -> Result<UpsertOutcome, SchedError> {
        if self.capacity == 0 {
            return Ok(UpsertOutcome::DroppedZeroCapacity);
        }
        if self.refresh_existing(&block.chain_hash, clock) {
            return Ok(UpsertOutcome::Refreshed);
        }

        let mut evicted = None;
        if self.entries.len() == self.capacity {
            if let Some(&min_key) = self.eviction_index.iter().next() {
                self.eviction_index.remove(&min_key);
                evicted = self.entries.remove(&min_key.chain_hash());
            }
        }

        let seq = self.next_insert_seq;
        self.next_insert_seq = seq
            .checked_add(1)
            .ok_or_else(|| overflow_err("cold_tier.next_insert_seq"))?;
        let entry = ColdEntry {
            chain_hash: block.chain_hash,
            parent_hash: block.parent_hash,
            tokens: block.tokens,
            depth: block.depth,
            last_access_clock: clock,
            insert_seq: seq,
        };
        let key = ColdEvictKey::make(self.policy, &entry);
        self.eviction_index.insert(key);
        self.entries.insert(block.chain_hash, entry);
        Ok(UpsertOutcome::Inserted { evicted })
    }

    fn check_invariants(&self, name: &str) -> Result<(), InvariantError> {
        if self.entries.len() > self.capacity {
            return Err(InvariantError::new(format!(
                "{name}: entries.len() ({}) > capacity ({})",
                self.entries.len(),
                self.capacity
            )));
        }
        if self.entries.len() != self.eviction_index.len() {
            return Err(InvariantError::new(format!(
                "{name}: entries.len() != eviction_index.len()"
            )));
        }
        for (hash, entry) in &self.entries {
            if entry.chain_hash != *hash {
                return Err(InvariantError::new(format!(
                    "{name}: entry chain_hash key mismatch"
                )));
            }
            let expected_key = ColdEvictKey::make(self.policy, entry);
            if !self.eviction_index.contains(&expected_key) {
                return Err(InvariantError::new(format!(
                    "{name}: missing eviction_index entry for resident block"
                )));
            }
        }
        Ok(())
    }
}

pub struct TieredKvCache {
    config: TieredConfig,
    hbm: Scheduler,
    dram: ColdTier,
    nvme: ColdTier,
    #[cfg(any(test, feature = "mutants"))]
    exclusive_orphan_guard_enabled: bool,
    stats: TieredStats,
}

impl TieredKvCache {
    pub fn new(config: TieredConfig) -> Result<Self, SchedError> {
        config.validate()?;
        let hbm = Scheduler::new(config.hbm_capacity, config.block_size, config.hbm_policy)?;
        let dram = ColdTier::new(config.dram_capacity, config.cold_eviction);
        let nvme = ColdTier::new(config.nvme_capacity, config.cold_eviction);
        Ok(Self {
            config,
            hbm,
            dram,
            nvme,
            #[cfg(any(test, feature = "mutants"))]
            exclusive_orphan_guard_enabled: true,
            stats: TieredStats::default(),
        })
    }

    /// Enables or disables the Exclusive-mode duplicate-orphan presence guard (enabled by default;
    /// disabling is intended solely for negative-control invariant testing).
    #[doc(hidden)]
    #[cfg(feature = "mutants")]
    pub fn set_exclusive_orphan_guard_enabled(&mut self, enabled: bool) {
        self.exclusive_orphan_guard_enabled = enabled;
    }

    pub fn config(&self) -> &TieredConfig {
        &self.config
    }

    pub fn hbm(&self) -> &Scheduler {
        &self.hbm
    }

    pub fn stats(&self) -> &TieredStats {
        &self.stats
    }

    pub fn dram_len(&self) -> usize {
        self.dram.len()
    }

    pub fn nvme_len(&self) -> usize {
        self.nvme.len()
    }

    pub fn dram_contains(&self, hash: &ChainHash) -> bool {
        self.dram.contains(hash)
    }

    pub fn nvme_contains(&self, hash: &ChainHash) -> bool {
        self.nvme.contains(hash)
    }

    pub fn apply(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
    ) -> Result<StepOutcome, SchedError> {
        // Step 1: Execute against HBM via unified transactional trace path.
        let (outcome, sealed_events, evicted_blocks) =
            self.hbm.apply_with_trace(cmd, allow_oom_refusal)?;
        if !outcome.committed {
            self.stats.oom_refusals = self
                .stats
                .oom_refusals
                .checked_add(1)
                .ok_or_else(|| overflow_err("tiered.oom_refusals"))?;
            return Ok(outcome);
        }

        let tick = outcome.clock;
        let block_bytes = u64::from(self.config.block_size)
            .checked_mul(self.config.latency.bytes_per_token_kv)
            .ok_or_else(|| overflow_err("block_bytes"))?;

        // Step 2: Classify committed sealed events against cold tiers in causal order.
        for ev in &sealed_events {
            match ev.kind {
                SealedEventKind::PrefixHit | SealedEventKind::SealDedupMerge => {
                    self.stats.hbm_hits = self
                        .stats
                        .hbm_hits
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("hbm_hits"))?;
                    self.stats.simulated_total_us = self
                        .stats
                        .simulated_total_us
                        .checked_add(self.config.latency.hbm_hit_us)
                        .ok_or_else(|| overflow_err("simulated_total_us"))?;
                    self.stats.no_offload_baseline_us = self
                        .stats
                        .no_offload_baseline_us
                        .checked_add(self.config.latency.hbm_hit_us)
                        .ok_or_else(|| overflow_err("no_offload_baseline_us"))?;
                }
                SealedEventKind::MissAllocated | SealedEventKind::InPlacePromoted => {
                    self.stats.no_offload_baseline_us = self
                        .stats
                        .no_offload_baseline_us
                        .checked_add(self.config.latency.recompute_block_us)
                        .ok_or_else(|| overflow_err("no_offload_baseline_us"))?;

                    if self.dram.matches_causal(ev) {
                        self.stats.dram_promotions = self
                            .stats
                            .dram_promotions
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("dram_promotions"))?;
                        self.stats.simulated_total_us = self
                            .stats
                            .simulated_total_us
                            .checked_add(self.config.latency.dram_promote_us)
                            .ok_or_else(|| overflow_err("simulated_total_us"))?;
                        self.stats.bytes_dram_to_hbm = self
                            .stats
                            .bytes_dram_to_hbm
                            .checked_add(block_bytes)
                            .ok_or_else(|| overflow_err("bytes_dram_to_hbm"))?;
                        match self.config.inclusion {
                            TierInclusion::Exclusive => {
                                self.dram.remove(&ev.chain_hash);
                                self.stats.dram_promotions_removed = self
                                    .stats
                                    .dram_promotions_removed
                                    .checked_add(1)
                                    .ok_or_else(|| overflow_err("dram_promotions_removed"))?;
                            }
                            TierInclusion::Inclusive => {
                                self.dram.refresh_existing(&ev.chain_hash, tick);
                                self.stats.dram_promotion_refreshes = self
                                    .stats
                                    .dram_promotion_refreshes
                                    .checked_add(1)
                                    .ok_or_else(|| overflow_err("dram_promotion_refreshes"))?;
                            }
                        }
                    } else if self.nvme.matches_causal(ev) {
                        self.stats.nvme_promotions = self
                            .stats
                            .nvme_promotions
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("nvme_promotions"))?;
                        self.stats.simulated_total_us = self
                            .stats
                            .simulated_total_us
                            .checked_add(self.config.latency.nvme_promote_us)
                            .ok_or_else(|| overflow_err("simulated_total_us"))?;
                        self.stats.bytes_nvme_to_hbm = self
                            .stats
                            .bytes_nvme_to_hbm
                            .checked_add(block_bytes)
                            .ok_or_else(|| overflow_err("bytes_nvme_to_hbm"))?;
                        match self.config.inclusion {
                            TierInclusion::Exclusive => {
                                self.nvme.remove(&ev.chain_hash);
                                self.stats.nvme_promotions_removed = self
                                    .stats
                                    .nvme_promotions_removed
                                    .checked_add(1)
                                    .ok_or_else(|| overflow_err("nvme_promotions_removed"))?;
                            }
                            TierInclusion::Inclusive => {
                                self.nvme.refresh_existing(&ev.chain_hash, tick);
                                self.stats.nvme_promotion_refreshes = self
                                    .stats
                                    .nvme_promotion_refreshes
                                    .checked_add(1)
                                    .ok_or_else(|| overflow_err("nvme_promotion_refreshes"))?;
                            }
                        }
                    } else {
                        self.stats.cold_recomputes = self
                            .stats
                            .cold_recomputes
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("cold_recomputes"))?;
                        self.stats.simulated_total_us = self
                            .stats
                            .simulated_total_us
                            .checked_add(self.config.latency.recompute_block_us)
                            .ok_or_else(|| overflow_err("simulated_total_us"))?;
                    }

                    if self.config.offload_policy == OffloadPolicy::WriteThrough {
                        let wt_block = ColdBlockData {
                            chain_hash: ev.chain_hash,
                            parent_hash: ev.parent_hash,
                            tokens: ev.tokens.clone(),
                            depth: ev.depth,
                        };
                        self.upsert_dram_and_cascade(wt_block, tick, block_bytes, false)?;
                    }
                }
            }
        }

        // Step 3: Process HBM-evicted blocks in exact eviction order.
        for e in evicted_blocks {
            if self.should_drop_exclusive_duplicate(&e) {
                self.stats.hbm_duplicate_orphan_drops = self
                    .stats
                    .hbm_duplicate_orphan_drops
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("hbm_duplicate_orphan_drops"))?;
                continue;
            }
            if let OffloadPolicy::SelectivePrefixDepth {
                min_depth,
                max_depth,
            } = self.config.offload_policy
            {
                if !(min_depth..=max_depth).contains(&e.depth) {
                    self.stats.hbm_policy_drops = self
                        .stats
                        .hbm_policy_drops
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("hbm_policy_drops"))?;
                    continue;
                }
            }
            if self.config.dram_capacity == 0 {
                self.stats.hbm_capacity_drops = self
                    .stats
                    .hbm_capacity_drops
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("hbm_capacity_drops"))?;
                continue;
            }

            let ev_block = ColdBlockData {
                chain_hash: e.chain_hash,
                parent_hash: e.parent_hash,
                tokens: e.tokens,
                depth: e.depth,
            };
            self.upsert_dram_and_cascade(ev_block, tick, block_bytes, true)?;
        }

        Ok(outcome)
    }

    fn should_drop_exclusive_duplicate(&self, e: &EvictedBlock) -> bool {
        #[cfg(any(test, feature = "mutants"))]
        if !self.exclusive_orphan_guard_enabled {
            return false;
        }
        self.config.inclusion == TierInclusion::Exclusive
            && (self.hbm.contains_reachable_hash(e.chain_hash)
                || self.dram.contains(&e.chain_hash)
                || self.nvme.contains(&e.chain_hash))
    }

    fn upsert_dram_and_cascade(
        &mut self,
        block: ColdBlockData,
        tick: u64,
        block_bytes: u64,
        from_hbm_eviction: bool,
    ) -> Result<(), SchedError> {
        match self.dram.upsert(block, tick)? {
            UpsertOutcome::DroppedZeroCapacity => {
                if from_hbm_eviction {
                    self.stats.hbm_capacity_drops = self
                        .stats
                        .hbm_capacity_drops
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("hbm_capacity_drops"))?;
                }
            }
            UpsertOutcome::Refreshed => {
                self.stats.dram_refreshes = self
                    .stats
                    .dram_refreshes
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("dram_refreshes"))?;
                if from_hbm_eviction {
                    self.stats.hbm_demoted_refresh_dram = self
                        .stats
                        .hbm_demoted_refresh_dram
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("hbm_demoted_refresh_dram"))?;
                }
            }
            UpsertOutcome::Inserted { evicted } => {
                self.stats.dram_inserts = self
                    .stats
                    .dram_inserts
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("dram_inserts"))?;
                if from_hbm_eviction {
                    self.stats.hbm_demoted_new_to_dram = self
                        .stats
                        .hbm_demoted_new_to_dram
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("hbm_demoted_new_to_dram"))?;
                }
                self.stats.simulated_total_us = self
                    .stats
                    .simulated_total_us
                    .checked_add(self.config.latency.hbm_to_dram_us)
                    .ok_or_else(|| overflow_err("simulated_total_us"))?;
                self.stats.bytes_hbm_to_dram = self
                    .stats
                    .bytes_hbm_to_dram
                    .checked_add(block_bytes)
                    .ok_or_else(|| overflow_err("bytes_hbm_to_dram"))?;

                if let Some(victim) = evicted {
                    match self.nvme.upsert(victim.into_block_data(), tick)? {
                        UpsertOutcome::DroppedZeroCapacity => {
                            self.stats.dram_drops = self
                                .stats
                                .dram_drops
                                .checked_add(1)
                                .ok_or_else(|| overflow_err("dram_drops"))?;
                        }
                        UpsertOutcome::Refreshed => {
                            self.stats.dram_evictions_to_nvme = self
                                .stats
                                .dram_evictions_to_nvme
                                .checked_add(1)
                                .ok_or_else(|| overflow_err("dram_evictions_to_nvme"))?;
                            self.stats.nvme_refreshes = self
                                .stats
                                .nvme_refreshes
                                .checked_add(1)
                                .ok_or_else(|| overflow_err("nvme_refreshes"))?;
                        }
                        UpsertOutcome::Inserted { evicted: nv_vic } => {
                            self.stats.dram_evictions_to_nvme = self
                                .stats
                                .dram_evictions_to_nvme
                                .checked_add(1)
                                .ok_or_else(|| overflow_err("dram_evictions_to_nvme"))?;
                            self.stats.nvme_inserts = self
                                .stats
                                .nvme_inserts
                                .checked_add(1)
                                .ok_or_else(|| overflow_err("nvme_inserts"))?;
                            self.stats.simulated_total_us = self
                                .stats
                                .simulated_total_us
                                .checked_add(self.config.latency.dram_to_nvme_us)
                                .ok_or_else(|| overflow_err("simulated_total_us"))?;
                            self.stats.bytes_dram_to_nvme = self
                                .stats
                                .bytes_dram_to_nvme
                                .checked_add(block_bytes)
                                .ok_or_else(|| overflow_err("bytes_dram_to_nvme"))?;
                            if nv_vic.is_some() {
                                self.stats.nvme_drops = self
                                    .stats
                                    .nvme_drops
                                    .checked_add(1)
                                    .ok_or_else(|| overflow_err("nvme_drops"))?;
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Verifies HBM invariants, cold-tier index/capacity invariants, Exclusive pairwise
    /// disjointness, and exact 3-tier block conservation equations.
    pub fn check_invariants(&self) -> Result<(), InvariantError> {
        self.check_invariants_with_work().map(|_| ())
    }

    /// Same as [`TieredKvCache::check_invariants`], returning deterministic work counters from
    /// the HBM [`Scheduler`] scan.
    pub fn check_invariants_with_work(&self) -> Result<InvariantWork, InvariantError> {
        let work = self.hbm.check_invariants_with_work()?;
        self.dram.check_invariants("DRAM")?;
        self.nvme.check_invariants("NVMe")?;

        if self.config.inclusion == TierInclusion::Exclusive {
            for hash in self.dram.entries.keys() {
                if self.hbm.contains_reachable_hash(*hash) {
                    return Err(InvariantError::new(
                        "Exclusive violation: hash resident in both HBM (reachable) and DRAM",
                    ));
                }
                if self.nvme.contains(hash) {
                    return Err(InvariantError::new(
                        "Exclusive violation: hash resident in both DRAM and NVMe",
                    ));
                }
            }
            for hash in self.nvme.entries.keys() {
                if self.hbm.contains_reachable_hash(*hash) {
                    return Err(InvariantError::new(
                        "Exclusive violation: hash resident in both HBM (reachable) and NVMe",
                    ));
                }
            }
        }

        // HBM Eviction Conservation.
        let hbm_evict_sum = self
            .stats
            .hbm_demoted_new_to_dram
            .checked_add(self.stats.hbm_demoted_refresh_dram)
            .and_then(|v| v.checked_add(self.stats.hbm_duplicate_orphan_drops))
            .and_then(|v| v.checked_add(self.stats.hbm_policy_drops))
            .and_then(|v| v.checked_add(self.stats.hbm_capacity_drops))
            .ok_or_else(|| InvariantError::new("HBM eviction conservation sum overflow"))?;
        if hbm_evict_sum != self.hbm.stats().evictions {
            return Err(InvariantError::new(format!(
                "HBM eviction conservation mismatch: sum={hbm_evict_sum} != hbm.evictions={}",
                self.hbm.stats().evictions
            )));
        }

        // DRAM Conservation.
        let dram_rhs = (self.dram.len() as u64)
            .checked_add(self.stats.dram_promotions_removed)
            .and_then(|v| v.checked_add(self.stats.dram_evictions_to_nvme))
            .and_then(|v| v.checked_add(self.stats.dram_drops))
            .ok_or_else(|| InvariantError::new("DRAM conservation sum overflow"))?;
        if self.stats.dram_inserts != dram_rhs {
            return Err(InvariantError::new(format!(
                "DRAM conservation mismatch: inserts={} != rhs={dram_rhs}",
                self.stats.dram_inserts
            )));
        }

        // NVMe Conservation.
        let nvme_rhs = (self.nvme.len() as u64)
            .checked_add(self.stats.nvme_promotions_removed)
            .and_then(|v| v.checked_add(self.stats.nvme_drops))
            .ok_or_else(|| InvariantError::new("NVMe conservation sum overflow"))?;
        if self.stats.nvme_inserts != nvme_rhs {
            return Err(InvariantError::new(format!(
                "NVMe conservation mismatch: inserts={} != rhs={nvme_rhs}",
                self.stats.nvme_inserts
            )));
        }

        Ok(work)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_exclusive_orphan_guard_trips_invariants_while_enabled_guard_holds() {
        let cfg = TieredConfig {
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
        let cmds = [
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

        let mut disabled = TieredKvCache::new(cfg.clone()).expect("disabled");
        disabled.exclusive_orphan_guard_enabled = false;
        for cmd in &cmds {
            disabled.apply(cmd, false).unwrap();
        }
        let inv_err = disabled
            .check_invariants()
            .expect_err("disabling Exclusive orphan guard must trip invariants");
        assert_eq!(inv_err.code, ErrorCode::ErrInvariantViolation);

        let mut enabled = TieredKvCache::new(cfg).expect("enabled");
        for cmd in &cmds {
            enabled.apply(cmd, false).unwrap();
        }
        assert!(enabled.stats().hbm_duplicate_orphan_drops >= 1);
        enabled.check_invariants().expect("inv");
    }
}
