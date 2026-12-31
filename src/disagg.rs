//! Disaggregated Prefill/Decode (P/D) chunked scheduler and prefix-hit-aware router.
//!
//! Models a pool of independent prefill workers and decode workers, each backed by a
//! deterministic [`Scheduler`]. Features two-band starvation-free prefill aging, skew-capped
//! prefix-affinity routing, missing-block delta KV-transfer accounting with decode worker
//! re-selection, collision-free request-unique synthetic decode tokens, unified static-importance
//! recompute preemption with unconditional immunity for the globally oldest incomplete request,
//! O(1) idle event fast-forward, and exact integer TTFT/TPOT percentile statistics.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

use crate::error::{ErrorCode, InvariantError, SchedError};
use crate::grammar::{
    is_valid_id, Command, MAX_ACTIVE_SEQS, MAX_BLOCK_SIZE, MAX_CAPACITY, MAX_TOKENS_PER_CMD,
};
use crate::model::{Policy, TokenId};
use crate::scheduler::{InvariantWork, Scheduler};
use crate::tenant::{MAX_AGING_INTERVAL, MAX_PRIORITY, MAX_SIM_TICKS, MAX_STARVATION_TICKS};

pub const MAX_PREFILL_WORKERS: usize = 64;
pub const MAX_DECODE_WORKERS: usize = 64;
/// Upper bound on total simulated physical KV slots across all prefill and decode workers
/// (`prefill_workers * prefill_capacity + decode_workers * decode_capacity`).
pub const MAX_DISAGG_TOTAL_SLOTS: usize = 262_144;
pub const MAX_CLUSTER_REQUESTS: usize = 16_384;
pub const MAX_ARRIVAL_TICK: u64 = 100_000;
pub const MAX_DECODE_TOKENS_PER_REQ: u32 = 4_096;
pub const MAX_TOTAL_DECODE_TOKENS: u64 = 65_536;
pub const MAX_CHUNK_TOKEN_BUDGET: u32 = 65_536;
pub const MAX_DECODE_BATCH: usize = 1_024;
pub const MAX_CONCURRENT_PREFILLS_PER_WORKER: usize = 64;
pub const MAX_KV_TRANSFER_BASE_TICKS: u64 = 1_000;
pub const MAX_KV_TRANSFER_TICKS_PER_BLOCK: u64 = 100;
pub const MAX_HIT_WEIGHT_BPS: u64 = 100_000;
pub const MAX_LOAD_PENALTY_BPS: u64 = 100_000;
pub const MAX_LOAD_SKEW_TOKENS: u64 = 1_048_576;

/// Reserved base for request-unique synthetic decode tokens (`[0x8000_0000, 0xC000_0000)`).
/// All submitted prompt tokens must be strictly below `DECODE_TOKEN_BASE`.
pub const DECODE_TOKEN_BASE: u32 = 0x8000_0000;
pub const DECODE_TOKEN_STRIDE: u32 = 65_536;

fn overflow_err(ctx: &str) -> SchedError {
    SchedError::new(
        ErrorCode::ErrArithOverflow,
        format!("arithmetic overflow: {ctx}"),
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingStrategy {
    RoundRobin,
    LeastLoaded,
    PrefixAffinity {
        hit_weight_bps: u64,
        load_penalty_bps: u64,
        max_load_skew_tokens: u64,
    },
}

impl RoutingStrategy {
    pub fn name(&self) -> &'static str {
        match self {
            Self::RoundRobin => "round_robin",
            Self::LeastLoaded => "least_loaded",
            Self::PrefixAffinity { .. } => "prefix_affinity",
        }
    }

    fn validate(&self) -> Result<(), SchedError> {
        if let Self::PrefixAffinity {
            hit_weight_bps,
            load_penalty_bps,
            max_load_skew_tokens,
        } = *self
        {
            if hit_weight_bps > MAX_HIT_WEIGHT_BPS {
                return Err(SchedError::new(
                    ErrorCode::ErrInvalidDisaggConfig,
                    format!("hit_weight_bps {hit_weight_bps} exceeds {MAX_HIT_WEIGHT_BPS}"),
                ));
            }
            if load_penalty_bps > MAX_LOAD_PENALTY_BPS {
                return Err(SchedError::new(
                    ErrorCode::ErrInvalidDisaggConfig,
                    format!("load_penalty_bps {load_penalty_bps} exceeds {MAX_LOAD_PENALTY_BPS}"),
                ));
            }
            if max_load_skew_tokens > MAX_LOAD_SKEW_TOKENS {
                return Err(SchedError::new(
                    ErrorCode::ErrInvalidDisaggConfig,
                    format!(
                        "max_load_skew_tokens {max_load_skew_tokens} exceeds {MAX_LOAD_SKEW_TOKENS}"
                    ),
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisaggConfig {
    pub prefill_workers: usize,
    pub decode_workers: usize,
    pub prefill_capacity: u32,
    pub decode_capacity: u32,
    pub block_size: u32,
    pub policy: Policy,
    pub chunk_token_budget: u32,
    pub max_decode_batch: usize,
    pub max_concurrent_prefills_per_worker: usize,
    pub kv_transfer_base_ticks: u64,
    pub kv_transfer_ticks_per_block: u64,
    pub prefill_aging_interval: u64,
    pub prefill_max_starvation_ticks: u64,
    pub routing: RoutingStrategy,
}

impl DisaggConfig {
    pub fn validate(&self) -> Result<(), SchedError> {
        if !(1..=MAX_PREFILL_WORKERS).contains(&self.prefill_workers) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prefill_workers {} outside 1..={MAX_PREFILL_WORKERS}",
                    self.prefill_workers
                ),
            ));
        }
        if !(1..=MAX_DECODE_WORKERS).contains(&self.decode_workers) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "decode_workers {} outside 1..={MAX_DECODE_WORKERS}",
                    self.decode_workers
                ),
            ));
        }
        if !(1..=MAX_CAPACITY).contains(&self.prefill_capacity) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prefill_capacity {} outside 1..={MAX_CAPACITY}",
                    self.prefill_capacity
                ),
            ));
        }
        if !(1..=MAX_CAPACITY).contains(&self.decode_capacity) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "decode_capacity {} outside 1..={MAX_CAPACITY}",
                    self.decode_capacity
                ),
            ));
        }
        let prefill_slots = self
            .prefill_workers
            .checked_mul(self.prefill_capacity as usize)
            .ok_or_else(|| {
                SchedError::new(
                    ErrorCode::ErrInvalidDisaggConfig,
                    "prefill_workers * prefill_capacity overflow",
                )
            })?;
        let decode_slots = self
            .decode_workers
            .checked_mul(self.decode_capacity as usize)
            .ok_or_else(|| {
                SchedError::new(
                    ErrorCode::ErrInvalidDisaggConfig,
                    "decode_workers * decode_capacity overflow",
                )
            })?;
        let total_slots = prefill_slots.checked_add(decode_slots).ok_or_else(|| {
            SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                "total cluster slots overflow",
            )
        })?;
        if total_slots > MAX_DISAGG_TOTAL_SLOTS {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "total cluster slots {total_slots} exceeds MAX_DISAGG_TOTAL_SLOTS ({MAX_DISAGG_TOTAL_SLOTS})"
                ),
            ));
        }
        if !(1..=MAX_BLOCK_SIZE).contains(&self.block_size) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "block_size {} outside 1..={MAX_BLOCK_SIZE}",
                    self.block_size
                ),
            ));
        }
        if !(self.block_size..=MAX_CHUNK_TOKEN_BUDGET).contains(&self.chunk_token_budget) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "chunk_token_budget {} outside {}..={MAX_CHUNK_TOKEN_BUDGET}",
                    self.chunk_token_budget, self.block_size
                ),
            ));
        }
        if !(1..=MAX_DECODE_BATCH).contains(&self.max_decode_batch) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "max_decode_batch {} outside 1..={MAX_DECODE_BATCH}",
                    self.max_decode_batch
                ),
            ));
        }
        if !(1..=MAX_CONCURRENT_PREFILLS_PER_WORKER)
            .contains(&self.max_concurrent_prefills_per_worker)
        {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "max_concurrent_prefills_per_worker {} outside 1..={MAX_CONCURRENT_PREFILLS_PER_WORKER}",
                    self.max_concurrent_prefills_per_worker
                ),
            ));
        }
        if self.kv_transfer_base_ticks > MAX_KV_TRANSFER_BASE_TICKS {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "kv_transfer_base_ticks {} exceeds {MAX_KV_TRANSFER_BASE_TICKS}",
                    self.kv_transfer_base_ticks
                ),
            ));
        }
        if self.kv_transfer_ticks_per_block > MAX_KV_TRANSFER_TICKS_PER_BLOCK {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "kv_transfer_ticks_per_block {} exceeds {MAX_KV_TRANSFER_TICKS_PER_BLOCK}",
                    self.kv_transfer_ticks_per_block
                ),
            ));
        }
        if !(1..=MAX_AGING_INTERVAL).contains(&self.prefill_aging_interval) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prefill_aging_interval {} outside 1..={MAX_AGING_INTERVAL}",
                    self.prefill_aging_interval
                ),
            ));
        }
        if !(self.prefill_aging_interval..=MAX_STARVATION_TICKS)
            .contains(&self.prefill_max_starvation_ticks)
        {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prefill_max_starvation_ticks {} outside {}..={MAX_STARVATION_TICKS}",
                    self.prefill_max_starvation_ticks, self.prefill_aging_interval
                ),
            ));
        }
        self.routing.validate()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClusterRequest {
    pub request_id: String,
    pub tenant_id: String,
    pub arrival_tick: u64,
    pub priority: u8,
    pub prompt_tokens: Vec<TokenId>,
    pub max_decode_tokens: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisaggStats {
    pub sim_steps: u64,
    pub final_tick: u64,
    pub idle_fast_forwards: u64,
    pub requests_submitted: u64,
    pub requests_completed: u64,
    pub prefill_block_hits: u64,
    pub prefill_block_misses: u64,
    pub prefill_hit_rate_bps: u64,
    pub prefill_tokens_processed: u64,
    pub decode_tokens_generated: u64,
    pub kv_blocks_transferred: u64,
    pub decode_worker_reselections: u64,
    pub prefill_oom_deferrals: u64,
    pub handoff_oom_deferrals: u64,
    pub decode_oom_deferrals: u64,
    pub prefill_preemptions: u64,
    pub decode_preemptions: u64,
    pub p50_ttft_ticks: u64,
    pub p95_ttft_ticks: u64,
    pub p99_ttft_ticks: u64,
    pub p50_tpot_ticks: u64,
    pub p95_tpot_ticks: u64,
    pub p99_tpot_ticks: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestSummary {
    pub request_id: String,
    pub tenant_id: String,
    pub arrival_tick: u64,
    pub priority: u8,
    pub ttft_ticks: Option<u64>,
    pub completed_tick: Option<u64>,
    pub decoded_tokens: u32,
    pub decode_stalls: u64,
    pub preemptions: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ReqState {
    PendingArrival,
    NeedsRouting,
    QueuedPrefill {
        worker: usize,
        enqueued_prefill_tick: u64,
    },
    Prefilling {
        worker: usize,
        enqueued_prefill_tick: u64,
        prefilled_tokens: usize,
    },
    Transferring {
        src_prefill_worker: usize,
        dst_decode_worker: usize,
        ready_tick: u64,
    },
    Decoding {
        worker: usize,
        ready_for_decode_tick: u64,
    },
    Completed {
        completed_tick: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ImportanceKey {
    priority: u8,
    rev_arrival: Reverse<u64>,
    rev_submit_seq: Reverse<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PrefillRankKey {
    band: u8,
    eff_prio: Reverse<u8>,
    arrival_tick: u64,
    submit_seq: u32,
}

struct RequestEntry {
    request_id: String,
    tenant_id: String,
    submit_seq: u32,
    arrival_tick: u64,
    priority: u8,
    prompt_len: usize,
    active_tokens: Vec<TokenId>,
    max_decode_tokens: u32,
    decoded_tokens: u32,
    state: ReqState,
    first_ttft: Option<u64>,
    prev_decode_tick: Option<u64>,
    decode_stalls: u64,
    preemptions: u64,
}

impl RequestEntry {
    fn importance(&self) -> ImportanceKey {
        ImportanceKey {
            priority: self.priority,
            rev_arrival: Reverse(self.arrival_tick),
            rev_submit_seq: Reverse(self.submit_seq),
        }
    }

    fn next_decode_token(&self) -> Result<TokenId, SchedError> {
        let offset = self
            .submit_seq
            .checked_mul(DECODE_TOKEN_STRIDE)
            .and_then(|v| v.checked_add(self.decoded_tokens))
            .ok_or_else(|| overflow_err("synthetic decode token offset"))?;
        DECODE_TOKEN_BASE
            .checked_add(offset)
            .ok_or_else(|| overflow_err("synthetic decode token"))
    }
}

fn nearest_rank_percentile(sorted: &[u64], pct: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = (sorted.len() * pct)
        .div_ceil(100)
        .saturating_sub(1)
        .min(sorted.len() - 1);
    sorted[idx]
}

pub struct DisaggCluster {
    config: DisaggConfig,
    prefill_workers: Vec<Scheduler>,
    decode_workers: Vec<Scheduler>,
    requests: Vec<RequestEntry>,
    request_ids: BTreeSet<String>,
    total_decode_tokens_submitted: u64,
    current_tick: u64,
    sim_steps: u64,
    idle_fast_forwards: u64,
    rr_cursor: usize,
    requests_completed: u64,
    prefill_block_hits: u64,
    prefill_block_misses: u64,
    prefill_tokens_processed: u64,
    decode_tokens_generated: u64,
    kv_blocks_transferred: u64,
    decode_worker_reselections: u64,
    prefill_oom_deferrals: u64,
    handoff_oom_deferrals: u64,
    decode_oom_deferrals: u64,
    prefill_preemptions: u64,
    decode_preemptions: u64,
    #[cfg(any(test, feature = "mutants"))]
    preemption_enabled: bool,
    pending_arrivals: BTreeSet<(u64, u32, usize)>,
    needs_routing: BTreeSet<(u64, u32, usize)>,
    active_by_age: BTreeSet<(u64, u32, usize)>,
    prefill_queue_by_worker: Vec<BTreeSet<usize>>,
    prefilling_only_by_worker: Vec<BTreeSet<(ImportanceKey, usize)>>,
    prefill_active_by_worker: Vec<BTreeSet<(ImportanceKey, usize)>>,
    transferring: BTreeSet<(Reverse<ImportanceKey>, usize)>,
    transferring_by_ready: BTreeSet<(u64, usize)>,
    transferring_blocks_by_decode: Vec<u64>,
    decoding_by_worker: Vec<BTreeSet<(ImportanceKey, usize)>>,
    ttft_samples: Vec<u64>,
    tpot_samples: Vec<u64>,
}

impl DisaggCluster {
    pub fn new(config: DisaggConfig) -> Result<Self, SchedError> {
        config.validate()?;
        let num_prefill = config.prefill_workers;
        let num_decode = config.decode_workers;
        let mut prefill_workers = Vec::with_capacity(num_prefill);
        for _ in 0..num_prefill {
            prefill_workers.push(Scheduler::new(
                config.prefill_capacity,
                config.block_size,
                config.policy,
            )?);
        }
        let mut decode_workers = Vec::with_capacity(num_decode);
        for _ in 0..num_decode {
            decode_workers.push(Scheduler::new(
                config.decode_capacity,
                config.block_size,
                config.policy,
            )?);
        }
        Ok(Self {
            config,
            prefill_workers,
            decode_workers,
            requests: Vec::new(),
            request_ids: BTreeSet::new(),
            total_decode_tokens_submitted: 0,
            current_tick: 0,
            sim_steps: 0,
            idle_fast_forwards: 0,
            rr_cursor: 0,
            requests_completed: 0,
            prefill_block_hits: 0,
            prefill_block_misses: 0,
            prefill_tokens_processed: 0,
            decode_tokens_generated: 0,
            kv_blocks_transferred: 0,
            decode_worker_reselections: 0,
            prefill_oom_deferrals: 0,
            handoff_oom_deferrals: 0,
            decode_oom_deferrals: 0,
            prefill_preemptions: 0,
            decode_preemptions: 0,
            #[cfg(any(test, feature = "mutants"))]
            preemption_enabled: true,
            pending_arrivals: BTreeSet::new(),
            needs_routing: BTreeSet::new(),
            active_by_age: BTreeSet::new(),
            prefill_queue_by_worker: vec![BTreeSet::new(); num_prefill],
            prefilling_only_by_worker: vec![BTreeSet::new(); num_prefill],
            prefill_active_by_worker: vec![BTreeSet::new(); num_prefill],
            transferring: BTreeSet::new(),
            transferring_by_ready: BTreeSet::new(),
            transferring_blocks_by_decode: vec![0u64; num_decode],
            decoding_by_worker: vec![BTreeSet::new(); num_decode],
            ttft_samples: Vec::new(),
            tpot_samples: Vec::new(),
        })
    }

    /// Enables or disables recompute preemption across prefill and decode workers (enabled by
    /// default; disabling is intended solely for negative-control deadlock testing).
    #[doc(hidden)]
    #[cfg(feature = "mutants")]
    pub fn set_preemption_enabled(&mut self, enabled: bool) {
        self.preemption_enabled = enabled;
    }

    fn is_preemption_enabled(&self) -> bool {
        #[cfg(any(test, feature = "mutants"))]
        {
            self.preemption_enabled
        }
        #[cfg(not(any(test, feature = "mutants")))]
        {
            true
        }
    }

    fn set_request_state(&mut self, idx: usize, new_state: ReqState) {
        let bs = self.config.block_size as usize;
        let (age_key, imp, blocks) = {
            let r = &self.requests[idx];
            (
                (r.arrival_tick, r.submit_seq, idx),
                r.importance(),
                r.active_tokens.len().div_ceil(bs) as u64,
            )
        };
        let old_state = std::mem::replace(&mut self.requests[idx].state, new_state);

        let was_active = !matches!(
            old_state,
            ReqState::PendingArrival | ReqState::Completed { .. }
        );
        match old_state {
            ReqState::PendingArrival => {
                self.pending_arrivals.remove(&age_key);
            }
            ReqState::NeedsRouting => {
                self.needs_routing.remove(&age_key);
            }
            ReqState::QueuedPrefill { worker, .. } => {
                self.prefill_queue_by_worker[worker].remove(&idx);
            }
            ReqState::Prefilling { worker, .. } => {
                self.prefill_queue_by_worker[worker].remove(&idx);
                self.prefilling_only_by_worker[worker].remove(&(imp, idx));
                self.prefill_active_by_worker[worker].remove(&(imp, idx));
            }
            ReqState::Transferring {
                src_prefill_worker,
                dst_decode_worker,
                ready_tick,
            } => {
                self.prefill_active_by_worker[src_prefill_worker].remove(&(imp, idx));
                self.transferring.remove(&(Reverse(imp), idx));
                self.transferring_by_ready.remove(&(ready_tick, idx));
                self.transferring_blocks_by_decode[dst_decode_worker] =
                    self.transferring_blocks_by_decode[dst_decode_worker].saturating_sub(blocks);
            }
            ReqState::Decoding { worker, .. } => {
                self.decoding_by_worker[worker].remove(&(imp, idx));
            }
            ReqState::Completed { .. } => {}
        }

        let is_active = !matches!(
            self.requests[idx].state,
            ReqState::PendingArrival | ReqState::Completed { .. }
        );
        match self.requests[idx].state {
            ReqState::PendingArrival => {
                self.pending_arrivals.insert(age_key);
            }
            ReqState::NeedsRouting => {
                self.needs_routing.insert(age_key);
            }
            ReqState::QueuedPrefill { worker, .. } => {
                self.prefill_queue_by_worker[worker].insert(idx);
            }
            ReqState::Prefilling { worker, .. } => {
                self.prefill_queue_by_worker[worker].insert(idx);
                self.prefilling_only_by_worker[worker].insert((imp, idx));
                self.prefill_active_by_worker[worker].insert((imp, idx));
            }
            ReqState::Transferring {
                src_prefill_worker,
                dst_decode_worker,
                ready_tick,
            } => {
                self.prefill_active_by_worker[src_prefill_worker].insert((imp, idx));
                self.transferring.insert((Reverse(imp), idx));
                self.transferring_by_ready.insert((ready_tick, idx));
                self.transferring_blocks_by_decode[dst_decode_worker] =
                    self.transferring_blocks_by_decode[dst_decode_worker].saturating_add(blocks);
            }
            ReqState::Decoding { worker, .. } => {
                self.decoding_by_worker[worker].insert((imp, idx));
            }
            ReqState::Completed { .. } => {}
        }

        if was_active && !is_active {
            self.active_by_age.remove(&age_key);
        } else if !was_active && is_active {
            self.active_by_age.insert(age_key);
        }
    }

    pub fn config(&self) -> &DisaggConfig {
        &self.config
    }

    pub fn current_tick(&self) -> u64 {
        self.current_tick
    }

    pub fn sim_steps(&self) -> u64 {
        self.sim_steps
    }

    pub fn prefill_worker(&self, idx: usize) -> Option<&Scheduler> {
        self.prefill_workers.get(idx)
    }

    pub fn decode_worker(&self, idx: usize) -> Option<&Scheduler> {
        self.decode_workers.get(idx)
    }

    pub fn is_complete(&self) -> bool {
        self.requests_completed as usize == self.requests.len()
    }

    pub fn submit(&mut self, req: ClusterRequest) -> Result<(), SchedError> {
        if !is_valid_id(&req.request_id) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!("invalid request_id {:?}", req.request_id),
            ));
        }
        if !is_valid_id(&req.tenant_id) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!("invalid tenant_id {:?}", req.tenant_id),
            ));
        }
        if self.request_ids.contains(&req.request_id) {
            return Err(SchedError::new(
                ErrorCode::ErrDuplicateRequest,
                format!("duplicate request_id {}", req.request_id),
            ));
        }
        if self.requests.len() >= MAX_CLUSTER_REQUESTS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitRequests,
                format!("submitted requests reached MAX_CLUSTER_REQUESTS ({MAX_CLUSTER_REQUESTS})"),
            ));
        }
        if req.arrival_tick > MAX_ARRIVAL_TICK {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "arrival_tick {} exceeds MAX_ARRIVAL_TICK ({MAX_ARRIVAL_TICK})",
                    req.arrival_tick
                ),
            ));
        }
        if req.priority > MAX_PRIORITY {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "priority {} exceeds MAX_PRIORITY ({MAX_PRIORITY})",
                    req.priority
                ),
            ));
        }
        if req.prompt_tokens.is_empty() || req.prompt_tokens.len() > MAX_TOKENS_PER_CMD {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prompt_tokens length {} outside 1..={MAX_TOKENS_PER_CMD}",
                    req.prompt_tokens.len()
                ),
            ));
        }
        if req
            .prompt_tokens
            .iter()
            .any(|&tok| tok >= DECODE_TOKEN_BASE)
        {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "prompt token >= DECODE_TOKEN_BASE ({DECODE_TOKEN_BASE:#x}) is reserved for synthetic decode tokens"
                ),
            ));
        }
        if req.max_decode_tokens > MAX_DECODE_TOKENS_PER_REQ {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidDisaggConfig,
                format!(
                    "max_decode_tokens {} exceeds MAX_DECODE_TOKENS_PER_REQ ({MAX_DECODE_TOKENS_PER_REQ})",
                    req.max_decode_tokens
                ),
            ));
        }
        let next_total_decode = self
            .total_decode_tokens_submitted
            .checked_add(u64::from(req.max_decode_tokens))
            .ok_or_else(|| overflow_err("total_decode_tokens_submitted"))?;
        if next_total_decode > MAX_TOTAL_DECODE_TOKENS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitRequests,
                format!(
                    "cumulative max_decode_tokens {next_total_decode} exceeds MAX_TOTAL_DECODE_TOKENS ({MAX_TOTAL_DECODE_TOKENS})"
                ),
            ));
        }

        // Feasibility check: full request (prompt + all generated tokens) must fit on any
        // prefill worker (for re-prefill after preemption) and any decode worker.
        let total_tokens = req
            .prompt_tokens
            .len()
            .checked_add(req.max_decode_tokens as usize)
            .ok_or_else(|| overflow_err("request total_tokens"))?;
        let required_blocks = total_tokens.div_ceil(self.config.block_size as usize);
        let min_worker_cap = self
            .config
            .prefill_capacity
            .min(self.config.decode_capacity) as usize;
        if required_blocks > min_worker_cap {
            return Err(SchedError::new(
                ErrorCode::ErrRequestExceedsCapacity,
                format!(
                    "request {} needs {required_blocks} blocks, exceeding min(prefill_capacity, decode_capacity) = {min_worker_cap}",
                    req.request_id
                ),
            ));
        }

        let submit_seq =
            u32::try_from(self.requests.len()).map_err(|_| overflow_err("request submit_seq"))?;
        let req_idx = self.requests.len();
        let arrival_tick = req.arrival_tick;
        let prompt_len = req.prompt_tokens.len();
        self.request_ids.insert(req.request_id.clone());
        self.total_decode_tokens_submitted = next_total_decode;
        self.requests.push(RequestEntry {
            request_id: req.request_id,
            tenant_id: req.tenant_id,
            submit_seq,
            arrival_tick,
            priority: req.priority,
            prompt_len,
            active_tokens: req.prompt_tokens,
            max_decode_tokens: req.max_decode_tokens,
            decoded_tokens: 0,
            state: ReqState::PendingArrival,
            first_ttft: None,
            prev_decode_tick: None,
            decode_stalls: 0,
            preemptions: 0,
        });
        self.pending_arrivals
            .insert((arrival_tick, submit_seq, req_idx));
        Ok(())
    }

    /// Runs the simulation until all submitted requests complete, fast-forwarding idle gaps in
    /// `O(1)` and enforcing `MAX_SIM_TICKS` on active simulation steps.
    pub fn run_until_complete(&mut self) -> Result<DisaggStats, SchedError> {
        while !self.is_complete() {
            if self.is_cluster_idle_at_current_tick() {
                if let Some(next_tick) = self.next_pending_event_tick() {
                    if next_tick > self.current_tick {
                        self.current_tick = next_tick;
                        self.idle_fast_forwards = self
                            .idle_fast_forwards
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("idle_fast_forwards"))?;
                    }
                }
            }
            self.step_tick()?;
        }
        Ok(self.stats())
    }

    /// Executes exactly `count` simulation ticks (capped by `MAX_SIM_TICKS`).
    pub fn run_ticks(&mut self, count: u64) -> Result<(), SchedError> {
        for _ in 0..count {
            self.step_tick()?;
        }
        Ok(())
    }

    /// Executes one deterministic cluster tick across Steps A (routing), B (KV handoff),
    /// C (chunked prefill), and D (batched decode).
    pub fn step_tick(&mut self) -> Result<(), SchedError> {
        let next_steps = self
            .sim_steps
            .checked_add(1)
            .ok_or_else(|| overflow_err("sim_steps"))?;
        if next_steps > MAX_SIM_TICKS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitSimTicks,
                format!("simulation steps {next_steps} exceeds MAX_SIM_TICKS ({MAX_SIM_TICKS})"),
            ));
        }
        self.sim_steps = next_steps;

        let tick = self.current_tick;

        // Step A: Route newly arrived and preempted requests to prefill workers.
        self.step_a_route_arrivals(tick)?;

        // Step B: Commit ready KV transfers from prefill workers to decode workers.
        self.step_b_handoffs(tick)?;

        // Step C: Run chunked prefill across all prefill workers under token budget.
        self.step_c_prefill(tick)?;

        // Step D: Run batched decode across all decode workers with recompute preemption.
        self.step_d_decode(tick)?;

        self.current_tick = self
            .current_tick
            .checked_add(1)
            .ok_or_else(|| overflow_err("current_tick"))?;
        Ok(())
    }

    fn is_cluster_idle_at_current_tick(&self) -> bool {
        if self
            .pending_arrivals
            .first()
            .is_some_and(|&(arr, _, _)| arr <= self.current_tick)
        {
            return false;
        }
        if !self.needs_routing.is_empty() {
            return false;
        }
        if self.prefill_queue_by_worker.iter().any(|q| !q.is_empty()) {
            return false;
        }
        if self.decoding_by_worker.iter().any(|d| !d.is_empty()) {
            return false;
        }
        if self
            .transferring_by_ready
            .first()
            .is_some_and(|&(rt, _)| rt <= self.current_tick)
        {
            return false;
        }
        true
    }

    fn next_pending_event_tick(&self) -> Option<u64> {
        let next_arrival = self.pending_arrivals.first().map(|&(arr, _, _)| arr);
        let next_transfer = self.transferring_by_ready.first().map(|&(rt, _)| rt);
        match (next_arrival, next_transfer) {
            (Some(a), Some(t)) => Some(a.min(t)),
            (Some(a), None) => Some(a),
            (None, Some(t)) => Some(t),
            (None, None) => None,
        }
    }

    /// Returns the index of `r*`, the unique incomplete request across the cluster with
    /// global minimum `(arrival_tick, submit_seq)` (unconditionally immune from preemption).
    fn global_oldest_incomplete(&self) -> Option<usize> {
        self.active_by_age.first().map(|&(_, _, idx)| idx)
    }

    fn compute_prefill_worker_loads(&self) -> Vec<u64> {
        let mut loads = vec![0u64; self.prefill_workers.len()];
        for (w, queue) in self.prefill_queue_by_worker.iter().enumerate() {
            for &idx in queue {
                let r = &self.requests[idx];
                match r.state {
                    ReqState::QueuedPrefill { .. } => {
                        loads[w] = loads[w].saturating_add(r.active_tokens.len() as u64);
                    }
                    ReqState::Prefilling {
                        prefilled_tokens, ..
                    } => {
                        loads[w] = loads[w].saturating_add(
                            r.active_tokens.len().saturating_sub(prefilled_tokens) as u64,
                        );
                    }
                    _ => {}
                }
            }
        }
        loads
    }

    fn compute_decode_worker_loads(&self) -> Vec<u64> {
        self.decode_workers
            .iter()
            .enumerate()
            .map(|(d, w)| {
                u64::from(w.pinned_block_count())
                    .saturating_add(self.transferring_blocks_by_decode[d])
            })
            .collect()
    }

    fn select_prefill_worker(&mut self, tokens: &[TokenId], loads: &[u64]) -> usize {
        let n = self.prefill_workers.len();
        match self.config.routing {
            RoutingStrategy::RoundRobin => {
                let w = self.rr_cursor % n;
                self.rr_cursor = (self.rr_cursor + 1) % n;
                w
            }
            RoutingStrategy::LeastLoaded => (0..n).min_by_key(|&w| (loads[w], w)).unwrap_or(0),
            RoutingStrategy::PrefixAffinity {
                hit_weight_bps,
                load_penalty_bps,
                max_load_skew_tokens,
            } => {
                let min_load = loads.iter().copied().min().unwrap_or(0);
                let mut best_worker = 0usize;
                let mut best_score = i128::MIN;
                let bs = i128::from(self.config.block_size);
                let hw = i128::from(hit_weight_bps);
                let lp = i128::from(load_penalty_bps);

                for (w, &load) in loads.iter().enumerate() {
                    if max_load_skew_tokens > 0
                        && load > min_load.saturating_add(max_load_skew_tokens)
                    {
                        continue;
                    }
                    let hits = i128::from(self.prefill_workers[w].probe_prefix_hit_blocks(tokens));
                    let score = hits * bs * hw - i128::from(load) * lp;
                    if score > best_score {
                        best_score = score;
                        best_worker = w;
                    }
                }
                best_worker
            }
        }
    }

    fn select_decode_worker(&self) -> usize {
        if self.decode_workers.len() == 1 {
            return 0;
        }
        let loads = self.compute_decode_worker_loads();
        (0..loads.len()).min_by_key(|&d| (loads[d], d)).unwrap_or(0)
    }

    fn step_a_route_arrivals(&mut self, tick: u64) -> Result<(), SchedError> {
        let has_arrivals = self
            .pending_arrivals
            .first()
            .is_some_and(|&(arr, _, _)| arr <= tick);
        if !has_arrivals && self.needs_routing.is_empty() {
            return Ok(());
        }
        let mut to_route: Vec<(u64, u32, usize)> = Vec::new();
        for &(arr, seq, idx) in &self.pending_arrivals {
            if arr > tick {
                break;
            }
            to_route.push((arr, seq, idx));
        }
        for &(arr, seq, idx) in &self.needs_routing {
            to_route.push((arr, seq, idx));
        }
        to_route.sort();

        let mut loads = self.compute_prefill_worker_loads();
        for (_, _, idx) in to_route {
            let tokens = self.requests[idx].active_tokens.clone();
            let worker = self.select_prefill_worker(&tokens, &loads);
            loads[worker] = loads[worker].saturating_add(tokens.len() as u64);
            self.set_request_state(
                idx,
                ReqState::QueuedPrefill {
                    worker,
                    enqueued_prefill_tick: tick,
                },
            );
        }
        Ok(())
    }

    /// Step B: Handoff ready transfers from prefill worker `p` to decode worker `d` (or fallback
    /// `d'` in lowest-load order).
    ///
    /// Note on fallback re-selection: when target decode worker `d` refuses admission on OOM or
    /// active-sequence backpressure and an alternate ready decode worker `d'` accepts immediately,
    /// the transfer uses the already elapsed transfer window without charging a second transfer
    /// delay while recording the exact missing delta blocks transferred to `d'` in
    /// `kv_blocks_transferred`.
    fn step_b_handoffs(&mut self, tick: u64) -> Result<(), SchedError> {
        if self
            .transferring_by_ready
            .first()
            .is_none_or(|&(rt, _)| rt > tick)
        {
            return Ok(());
        }
        let ready: Vec<usize> = self
            .transferring
            .iter()
            .filter_map(|&(_, idx)| match self.requests[idx].state {
                ReqState::Transferring { ready_tick, .. } if ready_tick <= tick => Some(idx),
                _ => None,
            })
            .collect();

        let r_star = self.global_oldest_incomplete();
        let bs = self.config.block_size as usize;

        for idx in ready {
            let (src_p, dst_d) = match self.requests[idx].state {
                ReqState::Transferring {
                    src_prefill_worker,
                    dst_decode_worker,
                    ..
                } => (src_prefill_worker, dst_decode_worker),
                _ => continue,
            };

            if self.requests[idx].max_decode_tokens == 0 {
                let req_id = self.requests[idx].request_id.clone();
                self.prefill_workers[src_p].apply(&Command::Release { seq_id: req_id }, false)?;
                self.record_first_ttft(idx, tick)?;
                self.set_request_state(
                    idx,
                    ReqState::Completed {
                        completed_tick: tick,
                    },
                );
                self.requests_completed = self
                    .requests_completed
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("requests_completed"))?;
                continue;
            }

            let total_blocks = self.requests[idx].active_tokens.len().div_ceil(bs) as u32;

            // 1. Try primary target decode worker `dst_d`.
            if self.try_commit_handoff(idx, src_p, dst_d, total_blocks, tick, false)? {
                continue;
            }

            // 2. Try alternate decode workers `d' != dst_d` in lowest-load order.
            let mut alternates: Vec<(u64, usize)> = if self.decode_workers.len() > 1 {
                let decode_loads = self.compute_decode_worker_loads();
                let mut alts: Vec<(u64, usize)> = (0..self.decode_workers.len())
                    .filter(|&d| d != dst_d)
                    .map(|d| (decode_loads[d], d))
                    .collect();
                alts.sort();
                alts
            } else {
                Vec::new()
            };

            let mut committed = false;
            for &(_, alt_d) in &alternates {
                if self.try_commit_handoff(idx, src_p, alt_d, total_blocks, tick, true)? {
                    committed = true;
                    break;
                }
            }
            if committed {
                continue;
            }

            // 3. All decode workers refused: record deferral and apply unified preemption rule.
            self.handoff_oom_deferrals = self
                .handoff_oom_deferrals
                .checked_add(1)
                .ok_or_else(|| overflow_err("handoff_oom_deferrals"))?;

            let mut candidate_workers = Vec::with_capacity(self.decode_workers.len());
            candidate_workers.push(dst_d);
            for (_, alt_d) in alternates.drain(..) {
                candidate_workers.push(alt_d);
            }

            for w in candidate_workers {
                let is_reselect = w != dst_d;
                let max_victims = self.decode_workers[w].active_seq_count();
                for _ in 0..max_victims {
                    let Some(victim_idx) = self.select_decode_victim(w, idx, r_star) else {
                        break;
                    };
                    self.preempt_decode_victim(w, victim_idx)?;
                    if self.try_commit_handoff(idx, src_p, w, total_blocks, tick, is_reselect)? {
                        committed = true;
                        break;
                    }
                }
                if committed {
                    break;
                }
            }
        }
        Ok(())
    }

    fn try_commit_handoff(
        &mut self,
        idx: usize,
        src_p: usize,
        dst_d: usize,
        total_blocks: u32,
        tick: u64,
        is_reselect: bool,
    ) -> Result<bool, SchedError> {
        // Treat per-worker active-sequence saturation as admission backpressure (never aborting
        // with ERR_LIMIT_ACTIVE_SEQS).
        if self.decode_workers[dst_d].active_seq_count() >= MAX_ACTIVE_SEQS {
            return Ok(false);
        }
        let hits =
            self.decode_workers[dst_d].probe_prefix_hit_blocks(&self.requests[idx].active_tokens);
        let delta_blocks = total_blocks.saturating_sub(hits);
        let req_id = self.requests[idx].request_id.clone();
        let active_tokens = self.requests[idx].active_tokens.clone();
        let outcome = self.decode_workers[dst_d].apply(
            &Command::Admit {
                seq_id: req_id.clone(),
                tokens: active_tokens,
            },
            true,
        )?;
        if !outcome.committed {
            return Ok(false);
        }

        // Release handle on source prefill worker (sealed prefix stays cached in p's trie).
        self.prefill_workers[src_p].apply(&Command::Release { seq_id: req_id }, false)?;

        self.kv_blocks_transferred = self
            .kv_blocks_transferred
            .checked_add(u64::from(delta_blocks))
            .ok_or_else(|| overflow_err("kv_blocks_transferred"))?;
        if is_reselect {
            self.decode_worker_reselections = self
                .decode_worker_reselections
                .checked_add(1)
                .ok_or_else(|| overflow_err("decode_worker_reselections"))?;
        }
        self.record_first_ttft(idx, tick)?;
        if self.requests[idx].prev_decode_tick.is_none() {
            self.requests[idx].prev_decode_tick = Some(tick);
        }
        let next_decode_tick = tick
            .checked_add(1)
            .ok_or_else(|| overflow_err("ready_for_decode_tick"))?;
        self.set_request_state(
            idx,
            ReqState::Decoding {
                worker: dst_d,
                ready_for_decode_tick: next_decode_tick,
            },
        );
        Ok(true)
    }

    fn try_prefill_apply(
        &mut self,
        p: usize,
        is_new_prefill: bool,
        cmd: &Command,
    ) -> Result<bool, SchedError> {
        if is_new_prefill && self.prefill_workers[p].active_seq_count() >= MAX_ACTIVE_SEQS {
            return Ok(false);
        }
        let outcome = self.prefill_workers[p].apply(cmd, true)?;
        Ok(outcome.committed)
    }

    fn record_first_ttft(&mut self, idx: usize, tick: u64) -> Result<(), SchedError> {
        if self.requests[idx].first_ttft.is_none() {
            let ttft = tick
                .checked_sub(self.requests[idx].arrival_tick)
                .ok_or_else(|| overflow_err("ttft"))?;
            self.requests[idx].first_ttft = Some(ttft);
            self.ttft_samples.push(ttft);
        }
        Ok(())
    }

    fn step_c_prefill(&mut self, tick: u64) -> Result<(), SchedError> {
        let r_star = self.global_oldest_incomplete();
        let num_prefill = self.prefill_workers.len();
        let bs = self.config.block_size as usize;

        for p in 0..num_prefill {
            if self.prefill_queue_by_worker[p].is_empty() {
                continue;
            }
            let mut candidates: Vec<Reverse<(PrefillRankKey, usize)>> =
                Vec::with_capacity(self.prefill_queue_by_worker[p].len());
            for &idx in &self.prefill_queue_by_worker[p] {
                let r = &self.requests[idx];
                let enq_tick = match r.state {
                    ReqState::QueuedPrefill {
                        enqueued_prefill_tick,
                        ..
                    }
                    | ReqState::Prefilling {
                        enqueued_prefill_tick,
                        ..
                    } => enqueued_prefill_tick,
                    _ => continue,
                };
                let key = self.prefill_rank_key(r, enq_tick, tick)?;
                candidates.push(Reverse((key, idx)));
            }
            let mut heap = BinaryHeap::from(candidates);
            let mut remaining_budget = self.config.chunk_token_budget;
            let mut active_prefills = self.prefilling_only_by_worker[p].len();

            while let Some(Reverse((_, idx))) = heap.pop() {
                if remaining_budget == 0 {
                    break;
                }
                let (enq_tick, start_offset, is_new_prefill) = match self.requests[idx].state {
                    ReqState::QueuedPrefill {
                        worker,
                        enqueued_prefill_tick,
                    } if worker == p => {
                        if active_prefills >= self.config.max_concurrent_prefills_per_worker {
                            // Guarantee r* cannot stall behind lower-importance active prefills.
                            if r_star == Some(idx) {
                                if let Some(victim_idx) =
                                    self.select_active_prefilling_victim(p, idx, r_star)
                                {
                                    self.preempt_prefill_victim(p, victim_idx)?;
                                    active_prefills = active_prefills.saturating_sub(1);
                                } else {
                                    continue;
                                }
                            } else {
                                continue;
                            }
                        }
                        (enqueued_prefill_tick, 0usize, true)
                    }
                    ReqState::Prefilling {
                        worker,
                        enqueued_prefill_tick,
                        prefilled_tokens,
                    } if worker == p => (enqueued_prefill_tick, prefilled_tokens, false),
                    _ => continue,
                };

                if is_new_prefill
                    && self.prefill_workers[p].active_seq_count() >= MAX_ACTIVE_SEQS
                    && self.select_prefill_victim(p, idx, r_star).is_none()
                {
                    self.prefill_oom_deferrals = self
                        .prefill_oom_deferrals
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("prefill_oom_deferrals"))?;
                    continue;
                }

                let total_len = self.requests[idx].active_tokens.len();
                let take = (total_len - start_offset).min(remaining_budget as usize);
                let chunk =
                    self.requests[idx].active_tokens[start_offset..start_offset + take].to_vec();
                let req_id = self.requests[idx].request_id.clone();
                let cmd = if start_offset == 0 {
                    Command::Admit {
                        seq_id: req_id.clone(),
                        tokens: chunk,
                    }
                } else {
                    Command::Append {
                        seq_id: req_id.clone(),
                        tokens: chunk,
                    }
                };

                let prev_hits = self.prefill_workers[p].stats().block_hits;
                let prev_misses = self.prefill_workers[p].stats().block_misses;
                let mut committed = self.try_prefill_apply(p, is_new_prefill, &cmd)?;

                if !committed {
                    self.prefill_oom_deferrals = self
                        .prefill_oom_deferrals
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("prefill_oom_deferrals"))?;

                    let max_victims = self.prefill_workers[p].active_seq_count();
                    for _ in 0..max_victims {
                        let Some(victim_idx) = self.select_prefill_victim(p, idx, r_star) else {
                            break;
                        };
                        let was_prefilling =
                            matches!(self.requests[victim_idx].state, ReqState::Prefilling { .. });
                        self.preempt_prefill_victim(p, victim_idx)?;
                        if was_prefilling {
                            active_prefills = active_prefills.saturating_sub(1);
                        }
                        committed = self.try_prefill_apply(p, is_new_prefill, &cmd)?;
                        if committed {
                            break;
                        }
                    }
                }

                if !committed {
                    continue;
                }

                if is_new_prefill {
                    active_prefills += 1;
                }
                remaining_budget -= take as u32;

                let delta_hits = self.prefill_workers[p].stats().block_hits - prev_hits;
                let delta_misses = self.prefill_workers[p].stats().block_misses - prev_misses;
                self.prefill_block_hits = self
                    .prefill_block_hits
                    .checked_add(delta_hits)
                    .ok_or_else(|| overflow_err("prefill_block_hits"))?;
                self.prefill_block_misses = self
                    .prefill_block_misses
                    .checked_add(delta_misses)
                    .ok_or_else(|| overflow_err("prefill_block_misses"))?;
                self.prefill_tokens_processed = self
                    .prefill_tokens_processed
                    .checked_add(take as u64)
                    .ok_or_else(|| overflow_err("prefill_tokens_processed"))?;

                let new_offset = start_offset + take;
                if new_offset == total_len {
                    active_prefills = active_prefills.saturating_sub(1);
                    let dst_d = self.select_decode_worker();
                    let hits_on_d = self.decode_workers[dst_d]
                        .probe_prefix_hit_blocks(&self.requests[idx].active_tokens);
                    let total_blocks = total_len.div_ceil(bs) as u32;
                    let transfer_blocks = total_blocks.saturating_sub(hits_on_d);
                    let transfer_var = self
                        .config
                        .kv_transfer_ticks_per_block
                        .checked_mul(u64::from(transfer_blocks))
                        .ok_or_else(|| overflow_err("kv_transfer_ticks"))?;
                    let ready_tick = tick
                        .checked_add(self.config.kv_transfer_base_ticks)
                        .and_then(|v| v.checked_add(transfer_var))
                        .ok_or_else(|| overflow_err("transfer ready_tick"))?;
                    self.set_request_state(
                        idx,
                        ReqState::Transferring {
                            src_prefill_worker: p,
                            dst_decode_worker: dst_d,
                            ready_tick,
                        },
                    );
                } else if is_new_prefill {
                    self.set_request_state(
                        idx,
                        ReqState::Prefilling {
                            worker: p,
                            enqueued_prefill_tick: enq_tick,
                            prefilled_tokens: new_offset,
                        },
                    );
                } else {
                    self.requests[idx].state = ReqState::Prefilling {
                        worker: p,
                        enqueued_prefill_tick: enq_tick,
                        prefilled_tokens: new_offset,
                    };
                }
            }
        }
        Ok(())
    }

    fn prefill_rank_key(
        &self,
        r: &RequestEntry,
        enqueued_prefill_tick: u64,
        tick: u64,
    ) -> Result<PrefillRankKey, SchedError> {
        let wait = tick
            .checked_sub(enqueued_prefill_tick)
            .ok_or_else(|| overflow_err("prefill wait"))?;
        if wait >= self.config.prefill_max_starvation_ticks {
            Ok(PrefillRankKey {
                band: 0,
                eff_prio: Reverse(0),
                arrival_tick: r.arrival_tick,
                submit_seq: r.submit_seq,
            })
        } else {
            let boost = (wait / self.config.prefill_aging_interval).min(255) as u16;
            let eff = (u16::from(r.priority) + boost).min(255) as u8;
            Ok(PrefillRankKey {
                band: 1,
                eff_prio: Reverse(eff),
                arrival_tick: r.arrival_tick,
                submit_seq: r.submit_seq,
            })
        }
    }

    fn step_d_decode(&mut self, tick: u64) -> Result<(), SchedError> {
        let r_star = self.global_oldest_incomplete();
        let num_decode = self.decode_workers.len();

        for d in 0..num_decode {
            if self.decoding_by_worker[d].is_empty() {
                continue;
            }
            // Select up to max_decode_batch highest-importance ready requests in O(max_decode_batch);
            // if r* is ready on this worker beyond the batch cutoff, guarantee r* a slot so the
            // oldest request never batch-starves.
            let mut batch: Vec<usize> = Vec::with_capacity(
                self.config
                    .max_decode_batch
                    .min(self.decoding_by_worker[d].len()),
            );
            for &(_, idx) in self.decoding_by_worker[d].iter().rev() {
                if let ReqState::Decoding {
                    ready_for_decode_tick,
                    ..
                } = self.requests[idx].state
                {
                    if ready_for_decode_tick <= tick {
                        batch.push(idx);
                        if batch.len() == self.config.max_decode_batch {
                            break;
                        }
                    }
                }
            }
            if batch.is_empty() {
                continue;
            }
            if let Some(star) = r_star {
                let star_ready_on_d = matches!(
                    self.requests[star].state,
                    ReqState::Decoding {
                        worker,
                        ready_for_decode_tick,
                    } if worker == d && ready_for_decode_tick <= tick
                );
                if star_ready_on_d && !batch.contains(&star) {
                    if let Some(last) = batch.last_mut() {
                        *last = star;
                    }
                }
            }

            for idx in batch {
                // Skip if preempted earlier in this same Step D loop.
                if !matches!(self.requests[idx].state, ReqState::Decoding { worker, .. } if worker == d)
                {
                    continue;
                }

                let decode_tok = self.requests[idx].next_decode_token()?;
                let req_id = self.requests[idx].request_id.clone();
                let cmd = Command::Append {
                    seq_id: req_id.clone(),
                    tokens: vec![decode_tok],
                };

                let mut outcome = self.decode_workers[d].apply(&cmd, true)?;
                if !outcome.committed {
                    self.decode_oom_deferrals = self
                        .decode_oom_deferrals
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("decode_oom_deferrals"))?;
                    self.requests[idx].decode_stalls = self.requests[idx]
                        .decode_stalls
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("req.decode_stalls"))?;

                    let max_victims = self.decode_workers[d].active_seq_count();
                    for _ in 0..max_victims {
                        let Some(victim_idx) = self.select_decode_victim(d, idx, r_star) else {
                            break;
                        };
                        self.preempt_decode_victim(d, victim_idx)?;
                        outcome = self.decode_workers[d].apply(&cmd, true)?;
                        if outcome.committed {
                            break;
                        }
                    }
                }

                if !outcome.committed {
                    continue;
                }

                // Committed decode token.
                let prev = self.requests[idx].prev_decode_tick.unwrap_or(tick);
                let tpot = tick.checked_sub(prev).ok_or_else(|| overflow_err("tpot"))?;
                self.tpot_samples.push(tpot);
                self.requests[idx].prev_decode_tick = Some(tick);
                self.requests[idx].active_tokens.push(decode_tok);
                self.requests[idx].decoded_tokens = self.requests[idx]
                    .decoded_tokens
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("decoded_tokens"))?;
                self.decode_tokens_generated = self
                    .decode_tokens_generated
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("decode_tokens_generated"))?;

                if self.requests[idx].decoded_tokens == self.requests[idx].max_decode_tokens {
                    self.decode_workers[d].apply(&Command::Release { seq_id: req_id }, false)?;
                    self.set_request_state(
                        idx,
                        ReqState::Completed {
                            completed_tick: tick,
                        },
                    );
                    self.requests_completed = self
                        .requests_completed
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("requests_completed"))?;
                }
            }
        }
        Ok(())
    }

    fn select_min_victim_from_set(
        &self,
        candidates: &BTreeSet<(ImportanceKey, usize)>,
        requester_idx: usize,
        r_star: Option<usize>,
    ) -> Option<usize> {
        if !self.is_preemption_enabled() {
            return None;
        }
        let req_imp = self.requests[requester_idx].importance();
        let requester_is_star = r_star == Some(requester_idx);

        for &(imp, v_idx) in candidates {
            if v_idx == requester_idx || r_star == Some(v_idx) {
                continue;
            }
            if requester_is_star || imp < req_imp {
                return Some(v_idx);
            }
            // Candidates are ordered ascending by ImportanceKey, so no later entry has smaller key.
            return None;
        }
        None
    }

    /// Unified preemption victim selector on decode worker `d`:
    /// refused request `r` preempts the minimum-importance non-`r*` active decode victim `V != r`
    /// if and only if `importance(V) < importance(r)` or `r == r*`.
    fn select_decode_victim(
        &self,
        worker: usize,
        requester_idx: usize,
        r_star: Option<usize>,
    ) -> Option<usize> {
        self.select_min_victim_from_set(&self.decoding_by_worker[worker], requester_idx, r_star)
    }

    fn select_active_prefilling_victim(
        &self,
        worker: usize,
        requester_idx: usize,
        r_star: Option<usize>,
    ) -> Option<usize> {
        self.select_min_victim_from_set(
            &self.prefilling_only_by_worker[worker],
            requester_idx,
            r_star,
        )
    }

    /// Unified preemption victim selector on prefill worker `p`:
    /// considers any active handle on `p` (`Prefilling` or `Transferring`) using the exact same
    /// rule: minimum-importance `V != r` with `V != r*` and (`importance(V) < importance(r)` or
    /// `r == r*`).
    fn select_prefill_victim(
        &self,
        worker: usize,
        requester_idx: usize,
        r_star: Option<usize>,
    ) -> Option<usize> {
        self.select_min_victim_from_set(
            &self.prefill_active_by_worker[worker],
            requester_idx,
            r_star,
        )
    }

    fn preempt_decode_victim(
        &mut self,
        worker: usize,
        victim_idx: usize,
    ) -> Result<(), SchedError> {
        let victim_id = self.requests[victim_idx].request_id.clone();
        self.decode_workers[worker].apply(&Command::Release { seq_id: victim_id }, false)?;
        self.set_request_state(victim_idx, ReqState::NeedsRouting);
        self.requests[victim_idx].preemptions = self.requests[victim_idx]
            .preemptions
            .checked_add(1)
            .ok_or_else(|| overflow_err("req.preemptions"))?;
        self.decode_preemptions = self
            .decode_preemptions
            .checked_add(1)
            .ok_or_else(|| overflow_err("decode_preemptions"))?;
        Ok(())
    }

    fn preempt_prefill_victim(
        &mut self,
        worker: usize,
        victim_idx: usize,
    ) -> Result<(), SchedError> {
        let victim_id = self.requests[victim_idx].request_id.clone();
        self.prefill_workers[worker].apply(&Command::Release { seq_id: victim_id }, false)?;
        self.set_request_state(victim_idx, ReqState::NeedsRouting);
        self.requests[victim_idx].preemptions = self.requests[victim_idx]
            .preemptions
            .checked_add(1)
            .ok_or_else(|| overflow_err("req.preemptions"))?;
        self.prefill_preemptions = self
            .prefill_preemptions
            .checked_add(1)
            .ok_or_else(|| overflow_err("prefill_preemptions"))?;
        Ok(())
    }

    pub fn stats(&self) -> DisaggStats {
        let total_prefill_blocks = self
            .prefill_block_hits
            .saturating_add(self.prefill_block_misses);
        let prefill_hit_rate_bps = if total_prefill_blocks == 0 {
            0
        } else {
            self.prefill_block_hits
                .checked_mul(10_000)
                .map_or(0, |num| num / total_prefill_blocks)
        };

        let mut ttft = self.ttft_samples.clone();
        ttft.sort_unstable();
        let mut tpot = self.tpot_samples.clone();
        tpot.sort_unstable();

        DisaggStats {
            sim_steps: self.sim_steps,
            final_tick: self.current_tick,
            idle_fast_forwards: self.idle_fast_forwards,
            requests_submitted: self.requests.len() as u64,
            requests_completed: self.requests_completed,
            prefill_block_hits: self.prefill_block_hits,
            prefill_block_misses: self.prefill_block_misses,
            prefill_hit_rate_bps,
            prefill_tokens_processed: self.prefill_tokens_processed,
            decode_tokens_generated: self.decode_tokens_generated,
            kv_blocks_transferred: self.kv_blocks_transferred,
            decode_worker_reselections: self.decode_worker_reselections,
            prefill_oom_deferrals: self.prefill_oom_deferrals,
            handoff_oom_deferrals: self.handoff_oom_deferrals,
            decode_oom_deferrals: self.decode_oom_deferrals,
            prefill_preemptions: self.prefill_preemptions,
            decode_preemptions: self.decode_preemptions,
            p50_ttft_ticks: nearest_rank_percentile(&ttft, 50),
            p95_ttft_ticks: nearest_rank_percentile(&ttft, 95),
            p99_ttft_ticks: nearest_rank_percentile(&ttft, 99),
            p50_tpot_ticks: nearest_rank_percentile(&tpot, 50),
            p95_tpot_ticks: nearest_rank_percentile(&tpot, 95),
            p99_tpot_ticks: nearest_rank_percentile(&tpot, 99),
        }
    }

    pub fn request_summaries(&self) -> Vec<RequestSummary> {
        self.requests
            .iter()
            .map(|r| RequestSummary {
                request_id: r.request_id.clone(),
                tenant_id: r.tenant_id.clone(),
                arrival_tick: r.arrival_tick,
                priority: r.priority,
                ttft_ticks: r.first_ttft,
                completed_tick: match r.state {
                    ReqState::Completed { completed_tick } => Some(completed_tick),
                    _ => None,
                },
                decoded_tokens: r.decoded_tokens,
                decode_stalls: r.decode_stalls,
                preemptions: r.preemptions,
            })
            .collect()
    }

    /// Verifies formal invariants across all `P + D` worker [`Scheduler`] instances,
    /// request-count conservation, active token lengths, and exact 1-to-1 handle bijections.
    pub fn check_invariants(&self) -> Result<(), InvariantError> {
        self.check_invariants_with_work().map(|_| ())
    }

    /// Same as [`DisaggCluster::check_invariants`], summing deterministic work counters across
    /// all prefill and decode worker schedulers.
    pub fn check_invariants_with_work(&self) -> Result<InvariantWork, InvariantError> {
        let mut total_work = InvariantWork::default();
        for (p, sched) in self.prefill_workers.iter().enumerate() {
            let w = sched.check_invariants_with_work().map_err(|e| {
                InvariantError::new(format!(
                    "prefill worker {p} invariant failure: {}",
                    e.message
                ))
            })?;
            total_work.slots_visited = total_work.slots_visited.saturating_add(w.slots_visited);
            total_work.chain_hashes_verified = total_work
                .chain_hashes_verified
                .saturating_add(w.chain_hashes_verified);
            if sched.active_lease_count() != 0 {
                return Err(InvariantError::new(format!(
                    "prefill worker {p} has unexpected active leases"
                )));
            }
        }
        for (d, sched) in self.decode_workers.iter().enumerate() {
            let w = sched.check_invariants_with_work().map_err(|e| {
                InvariantError::new(format!(
                    "decode worker {d} invariant failure: {}",
                    e.message
                ))
            })?;
            total_work.slots_visited = total_work.slots_visited.saturating_add(w.slots_visited);
            total_work.chain_hashes_verified = total_work
                .chain_hashes_verified
                .saturating_add(w.chain_hashes_verified);
            if sched.active_lease_count() != 0 {
                return Err(InvariantError::new(format!(
                    "decode worker {d} has unexpected active leases"
                )));
            }
        }

        let mut expected_prefill: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        let mut expected_decode: BTreeMap<usize, BTreeSet<String>> = BTreeMap::new();
        let mut expected_pending: BTreeSet<(u64, u32, usize)> = BTreeSet::new();
        let mut expected_needs_routing: BTreeSet<(u64, u32, usize)> = BTreeSet::new();
        let mut expected_active_by_age: BTreeSet<(u64, u32, usize)> = BTreeSet::new();
        let mut expected_prefill_queue: Vec<BTreeSet<usize>> =
            vec![BTreeSet::new(); self.prefill_workers.len()];
        let mut expected_prefilling_only: Vec<BTreeSet<(ImportanceKey, usize)>> =
            vec![BTreeSet::new(); self.prefill_workers.len()];
        let mut expected_prefill_active: Vec<BTreeSet<(ImportanceKey, usize)>> =
            vec![BTreeSet::new(); self.prefill_workers.len()];
        let mut expected_transferring: BTreeSet<(Reverse<ImportanceKey>, usize)> = BTreeSet::new();
        let mut expected_transferring_by_ready: BTreeSet<(u64, usize)> = BTreeSet::new();
        let mut expected_transferring_blocks: Vec<u64> = vec![0u64; self.decode_workers.len()];
        let mut expected_decoding_idx: Vec<BTreeSet<(ImportanceKey, usize)>> =
            vec![BTreeSet::new(); self.decode_workers.len()];
        let mut completed_count: u64 = 0;
        let bs = self.config.block_size as usize;

        for (idx, r) in self.requests.iter().enumerate() {
            if r.decoded_tokens > r.max_decode_tokens {
                return Err(InvariantError::new(
                    "request decoded_tokens exceeds max_decode_tokens",
                ));
            }
            if r.active_tokens.len() != r.prompt_len + r.decoded_tokens as usize {
                return Err(InvariantError::new(
                    "request active_tokens length mismatch against prompt_len + decoded_tokens",
                ));
            }
            let age_key = (r.arrival_tick, r.submit_seq, idx);
            let imp = r.importance();
            match r.state {
                ReqState::PendingArrival => {
                    expected_pending.insert(age_key);
                }
                ReqState::NeedsRouting => {
                    expected_needs_routing.insert(age_key);
                    expected_active_by_age.insert(age_key);
                }
                ReqState::QueuedPrefill { worker, .. } => {
                    if worker >= self.prefill_workers.len() {
                        return Err(InvariantError::new("invalid queued prefill worker index"));
                    }
                    expected_active_by_age.insert(age_key);
                    expected_prefill_queue[worker].insert(idx);
                }
                ReqState::Prefilling {
                    worker,
                    prefilled_tokens,
                    ..
                } => {
                    if worker >= self.prefill_workers.len()
                        || prefilled_tokens == 0
                        || prefilled_tokens >= r.active_tokens.len()
                    {
                        return Err(InvariantError::new("invalid Prefilling state"));
                    }
                    expected_active_by_age.insert(age_key);
                    expected_prefill_queue[worker].insert(idx);
                    expected_prefilling_only[worker].insert((imp, idx));
                    expected_prefill_active[worker].insert((imp, idx));
                    expected_prefill
                        .entry(worker)
                        .or_default()
                        .insert(r.request_id.clone());
                }
                ReqState::Transferring {
                    src_prefill_worker,
                    dst_decode_worker,
                    ready_tick,
                } => {
                    if src_prefill_worker >= self.prefill_workers.len()
                        || dst_decode_worker >= self.decode_workers.len()
                    {
                        return Err(InvariantError::new("invalid Transferring worker index"));
                    }
                    let blocks = r.active_tokens.len().div_ceil(bs) as u64;
                    expected_active_by_age.insert(age_key);
                    expected_prefill_active[src_prefill_worker].insert((imp, idx));
                    expected_transferring.insert((Reverse(imp), idx));
                    expected_transferring_by_ready.insert((ready_tick, idx));
                    expected_transferring_blocks[dst_decode_worker] =
                        expected_transferring_blocks[dst_decode_worker].saturating_add(blocks);
                    expected_prefill
                        .entry(src_prefill_worker)
                        .or_default()
                        .insert(r.request_id.clone());
                }
                ReqState::Decoding { worker, .. } => {
                    if worker >= self.decode_workers.len() {
                        return Err(InvariantError::new("invalid Decoding worker index"));
                    }
                    expected_active_by_age.insert(age_key);
                    expected_decoding_idx[worker].insert((imp, idx));
                    expected_decode
                        .entry(worker)
                        .or_default()
                        .insert(r.request_id.clone());
                }
                ReqState::Completed { .. } => {
                    if r.decoded_tokens != r.max_decode_tokens {
                        return Err(InvariantError::new(
                            "Completed request has decoded_tokens != max_decode_tokens",
                        ));
                    }
                    completed_count += 1;
                }
            }
        }

        if expected_pending != self.pending_arrivals
            || expected_needs_routing != self.needs_routing
            || expected_active_by_age != self.active_by_age
            || expected_prefill_queue != self.prefill_queue_by_worker
            || expected_prefilling_only != self.prefilling_only_by_worker
            || expected_prefill_active != self.prefill_active_by_worker
            || expected_transferring != self.transferring
            || expected_transferring_by_ready != self.transferring_by_ready
            || expected_transferring_blocks != self.transferring_blocks_by_decode
            || expected_decoding_idx != self.decoding_by_worker
        {
            return Err(InvariantError::new(
                "disaggregated cluster state index diverged from request states",
            ));
        }

        if completed_count != self.requests_completed {
            return Err(InvariantError::new(
                "requests_completed counter diverged from Completed request states",
            ));
        }

        for (p, sched) in self.prefill_workers.iter().enumerate() {
            let actual: BTreeSet<String> =
                sched.seq_ids().into_iter().map(str::to_string).collect();
            let expected = expected_prefill.remove(&p).unwrap_or_default();
            if actual != expected {
                return Err(InvariantError::new(format!(
                    "prefill worker {p} handle bijection mismatch: actual={actual:?} expected={expected:?}"
                )));
            }
        }

        for (d, sched) in self.decode_workers.iter().enumerate() {
            let actual: BTreeSet<String> =
                sched.seq_ids().into_iter().map(str::to_string).collect();
            let expected = expected_decode.remove(&d).unwrap_or_default();
            if actual != expected {
                return Err(InvariantError::new(format!(
                    "decode worker {d} handle bijection mismatch: actual={actual:?} expected={expected:?}"
                )));
            }
        }

        Ok(total_work)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_preemption_deadlocks_four_slot_two_request_decode_workload() {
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
            prefill_aging_interval: 4,
            prefill_max_starvation_ticks: 12,
            routing: RoutingStrategy::RoundRobin,
        };
        let reqs = [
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

        let mut no_preempt = DisaggCluster::new(cfg.clone()).expect("no_preempt");
        no_preempt.preemption_enabled = false;
        for r in &reqs {
            no_preempt.submit(r.clone()).unwrap();
        }
        no_preempt.run_ticks(50).expect("50 ticks bounded");
        assert!(!no_preempt.is_complete());
        let np_stats = no_preempt.stats();
        assert_eq!(np_stats.decode_preemptions, 0);
        assert_eq!(np_stats.decode_tokens_generated, 0);
        assert!(np_stats.decode_oom_deferrals >= 50);

        let mut with_preempt = DisaggCluster::new(cfg).expect("with_preempt");
        for r in &reqs {
            with_preempt.submit(r.clone()).unwrap();
        }
        let wp_stats = with_preempt
            .run_until_complete()
            .expect("with preemption must complete");
        assert_eq!(wp_stats.requests_completed, 2);
        assert!(wp_stats.decode_preemptions >= 1);
        with_preempt.check_invariants().expect("inv");
    }
}
