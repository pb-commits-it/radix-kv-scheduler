//! Multi-tenant fair-share KV quota and starvation-free priority scheduler.
//!
//! Layers per-tenant namespace isolation, full-charge hard quotas, exact integer proportional
//! soft/fair-share attribution, two-band priority-aging with least-recently-served guarded
//! fairness, weighted Deficit Round Robin (DRR), OOM capacity reservation, dependency-safe
//! `Release`/`Unpin` bypass, and state-versioned blocked-head memoization atop [`Scheduler`].

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::{ErrorCode, InvariantError, SchedError};
use crate::grammar::{is_valid_id, Command, MAX_TOKENS_PER_CMD, MAX_TOTAL_TOKENS};
use crate::model::{BlockId, ChainHash, Policy, StepOutcome};
use crate::scheduler::{InvariantWork, Scheduler, TrialIngestInfo};

pub const MAX_TENANTS: usize = 256;
pub const MAX_QUEUED_REQUESTS: usize = 4_096;
pub const MAX_TENANT_WEIGHT: u32 = 1_000;
pub const MAX_PRIORITY: u8 = 7;
pub const MAX_AGING_INTERVAL: u64 = 10_000;
pub const MAX_STARVATION_TICKS: u64 = 50_000;
pub const MAX_DRR_QUANTUM_TOKENS: u64 = 65_536;
pub const MAX_SIM_TICKS: u64 = 200_000;
/// Deterministic per-replay Stage-7 ceiling on total tokens walked by tenant trial ingests
/// (`16 * MAX_TOTAL_TOKENS = 16_777_216`).
pub const MAX_TRIAL_WALKED_TOKENS: u64 = 16 * (MAX_TOTAL_TOKENS as u64);

fn overflow_err(ctx: &str) -> SchedError {
    SchedError::new(
        ErrorCode::ErrArithOverflow,
        format!("arithmetic overflow: {ctx}"),
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantConfig {
    pub tenant_id: String,
    pub weight: u32,
    pub hard_quota_blocks: u32,
    pub soft_quota_blocks: u32,
    pub base_priority: u8,
}

impl TenantConfig {
    fn validate(&self, capacity: u32, drr_quantum_tokens: u64) -> Result<(), SchedError> {
        if !is_valid_id(&self.tenant_id) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!("invalid tenant_id {:?}", self.tenant_id),
            ));
        }
        if !(1..=MAX_TENANT_WEIGHT).contains(&self.weight) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "tenant {} weight {} outside 1..={MAX_TENANT_WEIGHT}",
                    self.tenant_id, self.weight
                ),
            ));
        }
        if !(1..=capacity).contains(&self.hard_quota_blocks) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "tenant {} hard_quota_blocks {} outside 1..={capacity}",
                    self.tenant_id, self.hard_quota_blocks
                ),
            ));
        }
        if self.soft_quota_blocks > self.hard_quota_blocks {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "tenant {} soft_quota_blocks {} exceeds hard_quota_blocks {}",
                    self.tenant_id, self.soft_quota_blocks, self.hard_quota_blocks
                ),
            ));
        }
        if self.base_priority > MAX_PRIORITY {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "tenant {} base_priority {} exceeds MAX_PRIORITY ({MAX_PRIORITY})",
                    self.tenant_id, self.base_priority
                ),
            ));
        }
        drr_quantum_tokens
            .checked_mul(u64::from(self.weight))
            .and_then(|v| v.checked_mul(4))
            .ok_or_else(|| overflow_err("deficit_cap"))?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FairShareConfig {
    pub aging_interval: u64,
    pub max_starvation_ticks: u64,
    pub drr_quantum_tokens: u64,
}

impl Default for FairShareConfig {
    fn default() -> Self {
        Self {
            aging_interval: 8,
            max_starvation_ticks: 32,
            drr_quantum_tokens: 16,
        }
    }
}

impl FairShareConfig {
    pub fn validate(&self) -> Result<(), SchedError> {
        if !(1..=MAX_AGING_INTERVAL).contains(&self.aging_interval) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "aging_interval {} outside 1..={MAX_AGING_INTERVAL}",
                    self.aging_interval
                ),
            ));
        }
        if !(self.aging_interval..=MAX_STARVATION_TICKS).contains(&self.max_starvation_ticks) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "max_starvation_ticks {} outside {}..={MAX_STARVATION_TICKS}",
                    self.max_starvation_ticks, self.aging_interval
                ),
            ));
        }
        if !(1..=MAX_DRR_QUANTUM_TOKENS).contains(&self.drr_quantum_tokens) {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!(
                    "drr_quantum_tokens {} outside 1..={MAX_DRR_QUANTUM_TOKENS}",
                    self.drr_quantum_tokens
                ),
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockedCache {
    Quota {
        tenant_version: u64,
        slots_needed_at_fail: u64,
        max_slots_needed: u64,
        pin_dep: Option<(BlockId, ChainHash)>,
    },
    Oom {
        tenant_version: u64,
        fail_seq: u64,
        fail_total_unpins: u64,
        shortfall: u64,
    },
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TrialFailureMeta {
    slots_or_shortfall: u64,
    deepest_pinned: Option<(BlockId, ChainHash)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct QueuedRequest {
    request_id: u64,
    priority: u8,
    enqueued_tick: u64,
    cost_tokens: u64,
    command: Command,
    blocked: Option<BlockedCache>,
    source_line: Option<u32>,
    source_cmd_index: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct NormalRankKey {
    eff_prio: Reverse<u8>,
    under_soft_quota: Reverse<bool>,
    deficit_ready: Reverse<bool>,
    deficit: Reverse<u64>,
    enqueued_tick: u64,
    request_id: u64,
    tenant_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedRequest {
    pub request_id: u64,
    pub tenant_id: String,
    pub enqueued_tick: u64,
    pub served_tick: u64,
    pub wait_ticks: u64,
    pub guarded: bool,
    pub bypassed: bool,
    pub cost_tokens: u64,
    pub step: StepOutcome,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    pub tick: u64,
    pub served: Option<ServedRequest>,
    pub oom_reservation_active: bool,
    pub reservation_deferrals: u64,
    pub quota_deferrals: u64,
    pub oom_deferrals: u64,
    pub stalled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DrainStatus {
    Completed {
        ticks_elapsed: u64,
        requests_served: u64,
    },
    TickBudgetExhausted {
        ticks_elapsed: u64,
        remaining_queued: usize,
    },
    Stalled {
        ticks_elapsed: u64,
        remaining_queued: usize,
        quota_blocked: usize,
        oom_blocked: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantUsage {
    pub tenant_id: String,
    pub weight: u32,
    pub base_priority: u8,
    pub hard_quota_blocks: u32,
    pub soft_quota_blocks: u32,
    pub attributed_blocks: u32,
    pub exclusive_blocks: u32,
    pub shared_blocks: u32,
    pub fair_share_milli: u64,
    pub active_seqs: u32,
    pub active_leases: u32,
    pub queued_requests: u32,
    pub requests_enqueued: u64,
    pub requests_served: u64,
    pub tokens_served: u64,
    pub max_wait_ticks: u64,
    pub quota_deferrals: u64,
    pub oom_deferrals: u64,
    pub reservation_deferrals: u64,
    pub bypassed_releases: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TenantSchedulerStats {
    pub ticks_executed: u64,
    pub requests_enqueued: u64,
    pub requests_served: u64,
    pub guarded_serves: u64,
    pub bypassed_releases: u64,
    pub quota_deferrals: u64,
    pub oom_deferrals: u64,
    pub reservation_deferrals: u64,
    pub max_wait_ticks: u64,
    pub trial_ingests: u64,
    pub trial_walked_tokens: u64,
    pub memoized_skips: u64,
}

struct TenantState {
    config: TenantConfig,
    active_seqs: BTreeSet<String>,
    active_leases: BTreeMap<String, BlockId>,
    pinned_blocks: BTreeSet<BlockId>,
    queue: VecDeque<QueuedRequest>,
    deficit: u64,
    last_served_tick: u64,
    quota_version: u64,
    requests_enqueued: u64,
    requests_served: u64,
    tokens_served: u64,
    max_wait_ticks: u64,
    quota_deferrals: u64,
    oom_deferrals: u64,
    reservation_deferrals: u64,
    bypassed_releases: u64,
}

impl TenantState {
    fn new(config: TenantConfig) -> Self {
        Self {
            config,
            active_seqs: BTreeSet::new(),
            active_leases: BTreeMap::new(),
            pinned_blocks: BTreeSet::new(),
            queue: VecDeque::new(),
            deficit: 0,
            last_served_tick: 0,
            quota_version: 0,
            requests_enqueued: 0,
            requests_served: 0,
            tokens_served: 0,
            max_wait_ticks: 0,
            quota_deferrals: 0,
            oom_deferrals: 0,
            reservation_deferrals: 0,
            bypassed_releases: 0,
        }
    }
}

fn namespaced_id(tenant_id: &str, local_id: &str) -> String {
    let mut s = String::with_capacity(tenant_id.len() + 1 + local_id.len());
    s.push_str(tenant_id);
    s.push('/');
    s.push_str(local_id);
    s
}

fn namespaced_command(tenant_id: &str, cmd: &Command) -> Command {
    match cmd {
        Command::Admit { seq_id, tokens } => Command::Admit {
            seq_id: namespaced_id(tenant_id, seq_id),
            tokens: tokens.clone(),
        },
        Command::Append { seq_id, tokens } => Command::Append {
            seq_id: namespaced_id(tenant_id, seq_id),
            tokens: tokens.clone(),
        },
        Command::Fork {
            src_seq_id,
            dst_seq_id,
        } => Command::Fork {
            src_seq_id: namespaced_id(tenant_id, src_seq_id),
            dst_seq_id: namespaced_id(tenant_id, dst_seq_id),
        },
        Command::Pin { lease_id, seq_id } => Command::Pin {
            lease_id: namespaced_id(tenant_id, lease_id),
            seq_id: namespaced_id(tenant_id, seq_id),
        },
        Command::Unpin { lease_id } => Command::Unpin {
            lease_id: namespaced_id(tenant_id, lease_id),
        },
        Command::Release { seq_id } => Command::Release {
            seq_id: namespaced_id(tenant_id, seq_id),
        },
    }
}

fn command_cost_tokens(cmd: &Command) -> u64 {
    match cmd {
        Command::Admit { tokens, .. } | Command::Append { tokens, .. } => tokens.len() as u64,
        Command::Fork { .. }
        | Command::Pin { .. }
        | Command::Unpin { .. }
        | Command::Release { .. } => 1,
    }
}

fn is_allocating_command(cmd: &Command) -> bool {
    matches!(cmd, Command::Admit { .. } | Command::Append { .. })
}

fn is_freeing_command(cmd: &Command) -> bool {
    matches!(cmd, Command::Release { .. } | Command::Unpin { .. })
}

fn sanitize_tenant_error(tid: &str, mut err: SchedError) -> SchedError {
    let prefix = format!("{tid}/");
    if err.message.contains(&prefix) {
        let stripped = err.message.replace(&prefix, "");
        if stripped.starts_with("tenant ") {
            err.message = stripped;
        } else {
            err.message = format!("tenant {tid}: {stripped}");
        }
    }
    err
}

fn validate_command_ids_and_tokens(cmd: &Command) -> Result<(), SchedError> {
    let check_id = |id: &str| -> Result<(), SchedError> {
        if !is_valid_id(id) {
            return Err(SchedError::new(
                ErrorCode::ErrParseInvalidId,
                format!("invalid local identifier {id:?}"),
            ));
        }
        Ok(())
    };
    match cmd {
        Command::Admit { seq_id, tokens } | Command::Append { seq_id, tokens } => {
            check_id(seq_id)?;
            if tokens.is_empty() {
                return Err(SchedError::new(
                    ErrorCode::ErrParseArity,
                    "ADMIT/APPEND requires at least one token",
                ));
            }
            if tokens.len() > MAX_TOKENS_PER_CMD {
                return Err(SchedError::new(
                    ErrorCode::ErrLimitTokensPerCmd,
                    format!("token count {} exceeds MAX_TOKENS_PER_CMD", tokens.len()),
                ));
            }
        }
        Command::Fork {
            src_seq_id,
            dst_seq_id,
        } => {
            check_id(src_seq_id)?;
            check_id(dst_seq_id)?;
        }
        Command::Pin { lease_id, seq_id } => {
            check_id(lease_id)?;
            check_id(seq_id)?;
        }
        Command::Unpin { lease_id } => check_id(lease_id)?,
        Command::Release { seq_id } => check_id(seq_id)?,
    }
    Ok(())
}

fn command_references_seq(cmd: &Command, target_seq: &str) -> bool {
    match cmd {
        Command::Admit { seq_id, .. }
        | Command::Append { seq_id, .. }
        | Command::Pin { seq_id, .. }
        | Command::Release { seq_id } => seq_id == target_seq,
        Command::Fork {
            src_seq_id,
            dst_seq_id,
        } => src_seq_id == target_seq || dst_seq_id == target_seq,
        Command::Unpin { .. } => false,
    }
}

fn command_references_lease(cmd: &Command, target_lease: &str) -> bool {
    match cmd {
        Command::Pin { lease_id, .. } | Command::Unpin { lease_id } => lease_id == target_lease,
        _ => false,
    }
}

fn adjust_block_fair_share(
    holders: &BTreeSet<String>,
    fair_share_milli: &mut BTreeMap<String, u64>,
    add: bool,
) -> Result<(), SchedError> {
    let k = holders.len() as u64;
    if k == 0 {
        return Ok(());
    }
    let base = 1_000u64 / k;
    let rem = (1_000u64 % k) as usize;
    for (idx, tid) in holders.iter().enumerate() {
        let share = if idx < rem { base + 1 } else { base };
        let entry = fair_share_milli.entry(tid.clone()).or_insert(0);
        if add {
            *entry = entry
                .checked_add(share)
                .ok_or_else(|| overflow_err("fair_share_milli"))?;
        } else {
            *entry = entry
                .checked_sub(share)
                .ok_or_else(|| overflow_err("fair_share_milli underflow"))?;
        }
    }
    Ok(())
}

pub struct TenantScheduler {
    scheduler: Scheduler,
    fair_share: FairShareConfig,
    tenants: BTreeMap<String, TenantState>,
    block_holders: BTreeMap<BlockId, BTreeSet<String>>,
    block_pin_seq: BTreeMap<BlockId, u64>,
    fair_share_milli: BTreeMap<String, u64>,
    tick: u64,
    next_request_id: u64,
    total_queued: usize,
    oom_event_seq: u64,
    max_oom_fail_seq: u64,
    total_unpins: u64,
    unpin_min_stack: Vec<(u64, u64)>,
    last_error_source: (Option<u32>, Option<u32>),
    stats: TenantSchedulerStats,
    #[cfg(test)]
    memoization_enabled: bool,
}

impl TenantScheduler {
    pub fn new(
        capacity: u32,
        block_size: u32,
        policy: Policy,
        fair_share: FairShareConfig,
    ) -> Result<Self, SchedError> {
        fair_share.validate()?;
        let scheduler = Scheduler::new(capacity, block_size, policy)?;
        Ok(Self {
            scheduler,
            fair_share,
            tenants: BTreeMap::new(),
            block_holders: BTreeMap::new(),
            block_pin_seq: BTreeMap::new(),
            fair_share_milli: BTreeMap::new(),
            tick: 0,
            next_request_id: 1,
            total_queued: 0,
            oom_event_seq: 0,
            max_oom_fail_seq: 0,
            total_unpins: 0,
            unpin_min_stack: Vec::new(),
            last_error_source: (None, None),
            stats: TenantSchedulerStats::default(),
            #[cfg(test)]
            memoization_enabled: true,
        })
    }

    #[cfg(test)]
    fn set_memoization_enabled(&mut self, enabled: bool) {
        self.memoization_enabled = enabled;
    }

    pub fn scheduler(&self) -> &Scheduler {
        &self.scheduler
    }

    pub fn fair_share_config(&self) -> &FairShareConfig {
        &self.fair_share
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn total_queued(&self) -> usize {
        self.total_queued
    }

    pub fn tenant_count(&self) -> usize {
        self.tenants.len()
    }

    pub fn stats(&self) -> &TenantSchedulerStats {
        &self.stats
    }

    pub fn unique_pinned_blocks(&self) -> usize {
        self.block_holders.len()
    }

    /// Returns `(source_line, source_cmd_index)` for the most recent unrecoverable execution error.
    pub fn last_error_source(&self) -> (Option<u32>, Option<u32>) {
        self.last_error_source
    }

    /// Returns `(source_line, source_cmd_index)` for the oldest remaining queued head.
    pub fn oldest_blocked_head_source(&self) -> (Option<u32>, Option<u32>) {
        self.tenants
            .values()
            .filter_map(|t| t.queue.front())
            .min_by_key(|req| (req.enqueued_tick, req.request_id))
            .map_or((None, None), |req| (req.source_line, req.source_cmd_index))
    }

    fn next_oom_event_seq(&mut self) -> Result<u64, SchedError> {
        let next = self
            .oom_event_seq
            .checked_add(1)
            .ok_or_else(|| overflow_err("oom_event_seq"))?;
        self.oom_event_seq = next;
        Ok(next)
    }

    fn no_pre_fail_unpins_since(&self, fail_seq: u64) -> bool {
        let idx = self
            .unpin_min_stack
            .partition_point(|&(unpin_seq, _)| unpin_seq <= fail_seq);
        if idx == self.unpin_min_stack.len() {
            return true;
        }
        self.unpin_min_stack[idx].1 >= fail_seq
    }

    fn max_slots_needed_for_command(&self, tid: &str, cmd: &Command) -> u64 {
        let bs = self.scheduler.block_size() as usize;
        match cmd {
            Command::Admit { tokens, .. } => tokens.len().div_ceil(bs) as u64,
            Command::Append { seq_id, tokens } => {
                let ns_seq = namespaced_id(tid, seq_id);
                if let Some((existing, cow_refs)) = self.scheduler.seq_tail_info(&ns_seq) {
                    if existing + tokens.len() < bs {
                        u64::from(cow_refs > 1)
                    } else {
                        let need = bs - existing;
                        let rem = tokens.len() - need;
                        let seal_slots = u64::from(cow_refs > 1);
                        seal_slots.saturating_add(rem.div_ceil(bs) as u64)
                    }
                } else {
                    tokens.len().div_ceil(bs) as u64
                }
            }
            _ => 0,
        }
    }

    fn is_quota_cache_still_valid(
        &self,
        tenant_qver: u64,
        cached_tv: u64,
        slots_needed_at_fail: u64,
        max_slots_needed: u64,
        pin_dep: Option<(BlockId, ChainHash)>,
    ) -> bool {
        if cached_tv != tenant_qver {
            return false;
        }
        let avail = u64::from(self.scheduler.unpinned_slot_count());
        if avail >= max_slots_needed {
            return true;
        }
        avail >= slots_needed_at_fail
            && pin_dep.is_none_or(|(b, h)| self.scheduler.is_pinned_sealed_with_hash(b, h))
    }

    fn is_oom_cache_still_valid(
        &self,
        tenant_qver: u64,
        cached_tv: u64,
        fail_seq: u64,
        fail_total_unpins: u64,
        shortfall: u64,
    ) -> bool {
        if cached_tv != tenant_qver {
            return false;
        }
        if self.total_unpins.saturating_sub(fail_total_unpins) < shortfall {
            return true;
        }
        self.no_pre_fail_unpins_since(fail_seq)
    }

    pub fn register_tenant(&mut self, config: TenantConfig) -> Result<(), SchedError> {
        config.validate(
            self.scheduler.capacity(),
            self.fair_share.drr_quantum_tokens,
        )?;
        if self.tenants.contains_key(&config.tenant_id) {
            return Err(SchedError::new(
                ErrorCode::ErrDuplicateTenant,
                format!("tenant {} is already registered", config.tenant_id),
            ));
        }
        if self.tenants.len() >= MAX_TENANTS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitTenants,
                format!("registered tenants reached MAX_TENANTS ({MAX_TENANTS})"),
            ));
        }
        let tid = config.tenant_id.clone();
        self.tenants.insert(tid.clone(), TenantState::new(config));
        self.fair_share_milli.insert(tid, 0);
        Ok(())
    }

    /// Enqueues a request into `tenant_id`'s local FIFO queue.
    ///
    /// Rejects requests whose token footprint can never fit `tenant_id`'s hard quota
    /// (`ceil(tokens.len() / block_size) > hard_quota_blocks`) immediately with
    /// `ERR_QUOTA_EXCEEDED`, and enforces `MAX_QUEUED_REQUESTS` with `ERR_LIMIT_QUEUE_FULL`,
    /// leaving all scheduler state untouched on error.
    pub fn enqueue(
        &mut self,
        tenant_id: &str,
        command: Command,
        priority: Option<u8>,
    ) -> Result<u64, SchedError> {
        self.enqueue_with_source(tenant_id, command, priority, None, None)
    }

    /// Enqueues a request into `tenant_id`'s local FIFO queue while retaining optional trace
    /// source metadata (`source_line`, `source_cmd_index`) for structured error reporting.
    pub fn enqueue_with_source(
        &mut self,
        tenant_id: &str,
        command: Command,
        priority: Option<u8>,
        source_line: Option<u32>,
        source_cmd_index: Option<u32>,
    ) -> Result<u64, SchedError> {
        let Some(tenant) = self.tenants.get(tenant_id) else {
            return Err(SchedError::new(
                ErrorCode::ErrUnknownTenant,
                format!("unknown tenant {tenant_id}"),
            ));
        };
        let prio = priority.unwrap_or(tenant.config.base_priority);
        if prio > MAX_PRIORITY {
            return Err(SchedError::new(
                ErrorCode::ErrInvalidTenantConfig,
                format!("request priority {prio} exceeds MAX_PRIORITY ({MAX_PRIORITY})"),
            ));
        }
        validate_command_ids_and_tokens(&command)?;

        // Fail-fast hard-quota check for commands that can never fit even on an empty tenant.
        if let Command::Admit { tokens, .. } | Command::Append { tokens, .. } = &command {
            let bs = self.scheduler.block_size() as usize;
            let min_blocks = tokens.len().div_ceil(bs);
            if min_blocks > tenant.config.hard_quota_blocks as usize {
                return Err(SchedError::new(
                    ErrorCode::ErrQuotaExceeded,
                    format!(
                        "tenant {tenant_id} command needs at least {min_blocks} blocks, exceeding hard_quota_blocks {}",
                        tenant.config.hard_quota_blocks
                    ),
                ));
            }
        }

        if self.total_queued >= MAX_QUEUED_REQUESTS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitQueueFull,
                format!(
                    "total queued requests reached MAX_QUEUED_REQUESTS ({MAX_QUEUED_REQUESTS})"
                ),
            ));
        }

        let req_id = self.next_request_id;
        let next_req_id = req_id
            .checked_add(1)
            .ok_or_else(|| overflow_err("next_request_id"))?;
        let next_total_enq = self
            .stats
            .requests_enqueued
            .checked_add(1)
            .ok_or_else(|| overflow_err("stats.requests_enqueued"))?;
        let next_tenant_enq = tenant
            .requests_enqueued
            .checked_add(1)
            .ok_or_else(|| overflow_err("tenant.requests_enqueued"))?;
        let cost_tokens = command_cost_tokens(&command);

        self.next_request_id = next_req_id;
        self.total_queued += 1;
        self.stats.requests_enqueued = next_total_enq;
        let tenant_mut = self.tenants.get_mut(tenant_id).expect("checked tenant");
        tenant_mut.requests_enqueued = next_tenant_enq;
        tenant_mut.queue.push_back(QueuedRequest {
            request_id: req_id,
            priority: prio,
            enqueued_tick: self.tick,
            cost_tokens,
            command,
            blocked: None,
            source_line,
            source_cmd_index,
        });
        Ok(req_id)
    }

    /// Computes exact integer Jain's fairness index in basis points (`0..=10_000`) over all
    /// tenants with demand (`requests_enqueued > 0`), including starved tenants with zero
    /// served tokens.
    ///
    /// Convention: returns `10_000` when no tenant has demand or when every demanding tenant
    /// has `tokens_served == 0` (e.g., before any tick has served tokens).
    pub fn fairness_index_bps(&self) -> Result<u64, SchedError> {
        let mut xs: Vec<u128> = Vec::new();
        for tenant in self.tenants.values() {
            if tenant.requests_enqueued > 0 {
                let scaled = u128::from(tenant.tokens_served)
                    .checked_mul(1_000_000)
                    .ok_or_else(|| overflow_err("jain x_t scale"))?;
                let x_t = scaled / u128::from(tenant.config.weight);
                xs.push(x_t);
            }
        }
        if xs.is_empty() {
            return Ok(10_000);
        }
        let mut sum_x: u128 = 0;
        let mut sum_x_sq: u128 = 0;
        for &x in &xs {
            sum_x = sum_x
                .checked_add(x)
                .ok_or_else(|| overflow_err("jain sum_x"))?;
            let x_sq = x.checked_mul(x).ok_or_else(|| overflow_err("jain x_t^2"))?;
            sum_x_sq = sum_x_sq
                .checked_add(x_sq)
                .ok_or_else(|| overflow_err("jain sum_x_sq"))?;
        }
        if sum_x == 0 {
            return Ok(10_000);
        }
        let num = sum_x
            .checked_mul(sum_x)
            .and_then(|v| v.checked_mul(10_000))
            .ok_or_else(|| overflow_err("jain numerator"))?;
        let den = (xs.len() as u128)
            .checked_mul(sum_x_sq)
            .ok_or_else(|| overflow_err("jain denominator"))?;
        Ok((num / den) as u64)
    }

    pub fn tenant_usage(&self, tenant_id: &str) -> Option<TenantUsage> {
        let t = self.tenants.get(tenant_id)?;
        let mut exclusive_blocks: u32 = 0;
        let mut shared_blocks: u32 = 0;
        for bid in &t.pinned_blocks {
            if let Some(holders) = self.block_holders.get(bid) {
                if holders.len() <= 1 {
                    exclusive_blocks += 1;
                } else {
                    shared_blocks += 1;
                }
            }
        }
        let fair_share_milli = self.fair_share_milli.get(tenant_id).copied().unwrap_or(0);
        Some(TenantUsage {
            tenant_id: t.config.tenant_id.clone(),
            weight: t.config.weight,
            base_priority: t.config.base_priority,
            hard_quota_blocks: t.config.hard_quota_blocks,
            soft_quota_blocks: t.config.soft_quota_blocks,
            attributed_blocks: u32::try_from(t.pinned_blocks.len()).unwrap_or(u32::MAX),
            exclusive_blocks,
            shared_blocks,
            fair_share_milli,
            active_seqs: u32::try_from(t.active_seqs.len()).unwrap_or(u32::MAX),
            active_leases: u32::try_from(t.active_leases.len()).unwrap_or(u32::MAX),
            queued_requests: u32::try_from(t.queue.len()).unwrap_or(u32::MAX),
            requests_enqueued: t.requests_enqueued,
            requests_served: t.requests_served,
            tokens_served: t.tokens_served,
            max_wait_ticks: t.max_wait_ticks,
            quota_deferrals: t.quota_deferrals,
            oom_deferrals: t.oom_deferrals,
            reservation_deferrals: t.reservation_deferrals,
            bypassed_releases: t.bypassed_releases,
        })
    }

    pub fn all_tenant_usages(&self) -> Vec<TenantUsage> {
        self.tenants
            .keys()
            .filter_map(|tid| self.tenant_usage(tid))
            .collect()
    }

    /// Executes one deterministic scheduling tick, serving at most one request.
    ///
    /// Ranking uses two bands:
    /// - Guarded band (`wait >= max_starvation_ticks`): ordered by least-recently-served tenant
    ///   `(last_served_tick ASC, enqueued_tick ASC, request_id ASC, tenant_id ASC)` so each other
    ///   tenant receives at most one guarded turn ahead of a waiting head. When all queued heads
    ///   are feasible without capacity contention, head wait is bounded by
    ///   `max_starvation_ticks + (tenant_count - 1)` ticks (plus any freeing/bypass ticks under
    ///   OOM reservation contention).
    /// - Normal band (`wait < max_starvation_ticks`): priority-aged effective priority, soft-quota
    ///   headroom, DRR deficit readiness and balance, then age and deterministic IDs.
    ///
    /// Priority strictly dominates DRR; proportional weighted DRR fair share applies among
    /// competing tenants within the same effective-priority band.
    pub fn schedule_tick(&mut self) -> Result<TickOutcome, SchedError> {
        self.last_error_source = (None, None);
        let next_tick = self
            .tick
            .checked_add(1)
            .ok_or_else(|| overflow_err("tenant tick"))?;
        if next_tick > MAX_SIM_TICKS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitSimTicks,
                format!("simulation tick {next_tick} exceeds MAX_SIM_TICKS ({MAX_SIM_TICKS})"),
            ));
        }
        let next_ticks_exec = self
            .stats
            .ticks_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("ticks_executed"))?;
        self.tick = next_tick;
        self.stats.ticks_executed = next_ticks_exec;

        if self.total_queued == 0 {
            return Ok(TickOutcome {
                tick: self.tick,
                served: None,
                oom_reservation_active: false,
                reservation_deferrals: 0,
                quota_deferrals: 0,
                oom_deferrals: 0,
                stalled: false,
            });
        }

        // Partition non-empty tenants into guarded (Band 1) and normal (Band 2).
        let mut guarded: Vec<(u64, u64, u64, String)> = Vec::new();
        let mut normal_meta: Vec<(String, u8, u64, u64, u64)> = Vec::new();

        for (tid, t) in &self.tenants {
            let Some(head) = t.queue.front() else {
                continue;
            };
            let wait = self
                .tick
                .checked_sub(head.enqueued_tick)
                .ok_or_else(|| overflow_err("wait_ticks"))?;
            if wait >= self.fair_share.max_starvation_ticks {
                guarded.push((
                    t.last_served_tick,
                    head.enqueued_tick,
                    head.request_id,
                    tid.clone(),
                ));
            } else {
                let age_boost = (wait / self.fair_share.aging_interval).min(255) as u16;
                let eff_prio = (u16::from(head.priority) + age_boost).min(255) as u8;
                normal_meta.push((
                    tid.clone(),
                    eff_prio,
                    head.enqueued_tick,
                    head.request_id,
                    head.cost_tokens,
                ));
            }
        }

        guarded.sort();

        // Top guarded tenant (activates OOM reservation when OOM-deferred).
        let top_guarded_tid = guarded.first().map(|k| k.3.clone());

        let mut oom_reservation_active = false;
        let mut tick_res_def: u64 = 0;
        let mut tick_quota_def: u64 = 0;
        let mut tick_oom_def: u64 = 0;
        let mut reservation_skipped: Vec<(String, bool)> = Vec::new();

        // Pass 1: Evaluate Band 1 (guarded) candidates in strict least-recently-served + age order.
        for (_, _, _, tid) in &guarded {
            let is_top_guarded = top_guarded_tid.as_deref() == Some(tid.as_str());
            let prev_res_def = tick_res_def;
            if let Some(served) = self.evaluate_candidate(
                tid,
                true,
                is_top_guarded,
                &mut oom_reservation_active,
                &mut tick_res_def,
                &mut tick_quota_def,
                &mut tick_oom_def,
            )? {
                return Ok(TickOutcome {
                    tick: self.tick,
                    served: Some(served),
                    oom_reservation_active,
                    reservation_deferrals: tick_res_def,
                    quota_deferrals: tick_quota_def,
                    oom_deferrals: tick_oom_def,
                    stalled: false,
                });
            }
            if tick_res_def > prev_res_def {
                reservation_skipped.push((tid.clone(), true));
            }
        }

        // Pass 2: Evaluate Band 2 (normal) candidates with lazy DRR replenishment on top eff_prio.
        if !normal_meta.is_empty() {
            let max_eff_prio = normal_meta.iter().map(|m| m.1).max().unwrap_or(0);
            let any_ready_in_top_band = normal_meta.iter().any(|(tid, eff_prio, _, _, cost)| {
                *eff_prio == max_eff_prio
                    && self.tenants.get(tid).is_some_and(|t| t.deficit >= *cost)
            });
            if !any_ready_in_top_band {
                self.replenish_all_non_empty()?;
            }

            let mut normal_ranked: Vec<NormalRankKey> = Vec::with_capacity(normal_meta.len());

            for (tid, eff_prio, enq_tick, req_id, cost) in normal_meta {
                let t = &self.tenants[&tid];
                let soft_limit_milli = u64::from(t.config.soft_quota_blocks)
                    .checked_mul(1_000)
                    .ok_or_else(|| overflow_err("soft_quota_milli"))?;
                let fsm = self.fair_share_milli.get(&tid).copied().unwrap_or(0);
                let under_soft_quota = fsm < soft_limit_milli;
                let deficit_ready = t.deficit >= cost;
                normal_ranked.push(NormalRankKey {
                    eff_prio: Reverse(eff_prio),
                    under_soft_quota: Reverse(under_soft_quota),
                    deficit_ready: Reverse(deficit_ready),
                    deficit: Reverse(t.deficit),
                    enqueued_tick: enq_tick,
                    request_id: req_id,
                    tenant_id: tid,
                });
            }
            normal_ranked.sort();

            for key in &normal_ranked {
                let prev_res_def = tick_res_def;
                if let Some(served) = self.evaluate_candidate(
                    &key.tenant_id,
                    false,
                    false,
                    &mut oom_reservation_active,
                    &mut tick_res_def,
                    &mut tick_quota_def,
                    &mut tick_oom_def,
                )? {
                    return Ok(TickOutcome {
                        tick: self.tick,
                        served: Some(served),
                        oom_reservation_active,
                        reservation_deferrals: tick_res_def,
                        quota_deferrals: tick_quota_def,
                        oom_deferrals: tick_oom_def,
                        stalled: false,
                    });
                }
                if tick_res_def > prev_res_def {
                    reservation_skipped.push((key.tenant_id.clone(), false));
                }
            }
        }

        // Zero-progress fallback under OOM reservation: if no non-allocating command or
        // dependency-safe Release/Unpin bypass could run, relax the reservation for one pass over
        // the skipped allocating heads (prioritizing tenants that have a queued Release/Unpin
        // depending on their head, such as `[APPEND s, RELEASE s]`) so completable workloads can
        // advance and free blocks instead of stalling.
        if oom_reservation_active && !reservation_skipped.is_empty() {
            let mut with_queued_free: Vec<(String, bool)> = Vec::new();
            let mut without_queued_free: Vec<(String, bool)> = Vec::new();
            for (tid, is_guarded) in reservation_skipped {
                let has_free = self.tenants.get(&tid).is_some_and(|t| {
                    t.queue
                        .iter()
                        .skip(1)
                        .any(|r| is_freeing_command(&r.command))
                });
                if has_free {
                    with_queued_free.push((tid, is_guarded));
                } else {
                    without_queued_free.push((tid, is_guarded));
                }
            }
            for (tid, is_guarded) in with_queued_free.into_iter().chain(without_queued_free) {
                let mut relaxed_res = false;
                if let Some(served) = self.evaluate_candidate(
                    &tid,
                    is_guarded,
                    false,
                    &mut relaxed_res,
                    &mut tick_res_def,
                    &mut tick_quota_def,
                    &mut tick_oom_def,
                )? {
                    return Ok(TickOutcome {
                        tick: self.tick,
                        served: Some(served),
                        oom_reservation_active: true,
                        reservation_deferrals: tick_res_def,
                        quota_deferrals: tick_quota_def,
                        oom_deferrals: tick_oom_def,
                        stalled: false,
                    });
                }
            }
        }

        let stalled = self.total_queued > 0;

        Ok(TickOutcome {
            tick: self.tick,
            served: None,
            oom_reservation_active,
            reservation_deferrals: tick_res_def,
            quota_deferrals: tick_quota_def,
            oom_deferrals: tick_oom_def,
            stalled,
        })
    }

    /// Runs up to `max_ticks` ticks until all queued requests complete, an irrecoverable stall
    /// is detected, `max_ticks` is exhausted, or `MAX_SIM_TICKS` is exceeded.
    pub fn drain(&mut self, max_ticks: u64) -> Result<DrainStatus, SchedError> {
        let mut ticks_elapsed: u64 = 0;
        let mut requests_served: u64 = 0;

        if self.total_queued == 0 {
            return Ok(DrainStatus::Completed {
                ticks_elapsed: 0,
                requests_served: 0,
            });
        }

        while ticks_elapsed < max_ticks && self.total_queued > 0 {
            let outcome = self.schedule_tick()?;
            ticks_elapsed = ticks_elapsed
                .checked_add(1)
                .ok_or_else(|| overflow_err("drain ticks_elapsed"))?;
            if outcome.served.is_some() {
                requests_served = requests_served
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("drain requests_served"))?;
            }
            if outcome.stalled {
                let (quota_blocked, oom_blocked) = self.count_blocked_heads();
                return Ok(DrainStatus::Stalled {
                    ticks_elapsed,
                    remaining_queued: self.total_queued,
                    quota_blocked,
                    oom_blocked,
                });
            }
        }

        if self.total_queued == 0 {
            Ok(DrainStatus::Completed {
                ticks_elapsed,
                requests_served,
            })
        } else {
            Ok(DrainStatus::TickBudgetExhausted {
                ticks_elapsed,
                remaining_queued: self.total_queued,
            })
        }
    }

    fn count_blocked_heads(&self) -> (usize, usize) {
        let mut quota_blocked = 0usize;
        let mut oom_blocked = 0usize;
        for t in self.tenants.values() {
            if let Some(head) = t.queue.front() {
                match head.blocked {
                    Some(BlockedCache::Quota { .. }) => quota_blocked += 1,
                    Some(BlockedCache::Oom { .. }) | None => oom_blocked += 1,
                }
            }
        }
        (quota_blocked, oom_blocked)
    }

    fn replenish_all_non_empty(&mut self) -> Result<(), SchedError> {
        let quantum = self.fair_share.drr_quantum_tokens;
        for t in self.tenants.values_mut() {
            if t.queue.is_empty() {
                continue;
            }
            let add = quantum
                .checked_mul(u64::from(t.config.weight))
                .ok_or_else(|| overflow_err("drr replenish quantum * weight"))?;
            let cap = add
                .checked_mul(4)
                .ok_or_else(|| overflow_err("drr deficit_cap"))?;
            let next = t
                .deficit
                .checked_add(add)
                .ok_or_else(|| overflow_err("drr deficit replenish"))?;
            t.deficit = next.min(cap);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_candidate(
        &mut self,
        tid: &str,
        is_guarded: bool,
        is_top_guarded: bool,
        oom_reservation_active: &mut bool,
        tick_res_def: &mut u64,
        tick_quota_def: &mut u64,
        tick_oom_def: &mut u64,
    ) -> Result<Option<ServedRequest>, SchedError> {
        let (is_allocating, cached_block, tenant_qver) = {
            let t = &self.tenants[tid];
            let Some(head) = t.queue.front() else {
                return Ok(None);
            };
            (
                is_allocating_command(&head.command),
                head.blocked,
                t.quota_version,
            )
        };

        // OOM capacity reservation skips lower-ranked allocating heads during the primary pass
        // and attempts dependency-safe Release/Unpin bypasses first. If no freeing command or
        // bypass commits on the tick, `schedule_tick` runs one relaxed fallback pass over the
        // skipped allocating heads so dependent sequences like `[APPEND s, RELEASE s]` can make
        // progress instead of falsely stalling.
        if *oom_reservation_active && is_allocating {
            *tick_res_def = tick_res_def
                .checked_add(1)
                .ok_or_else(|| overflow_err("tick_res_def"))?;
            self.stats.reservation_deferrals = self
                .stats
                .reservation_deferrals
                .checked_add(1)
                .ok_or_else(|| overflow_err("stats.reservation_deferrals"))?;
            if let Some(t) = self.tenants.get_mut(tid) {
                t.reservation_deferrals = t
                    .reservation_deferrals
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("tenant.reservation_deferrals"))?;
            }
            return self.try_dependency_safe_bypass(tid, is_guarded);
        }

        // Memoized blocked-head short-circuit: skips redundant trial ingests while cached
        // quota or capacity preconditions remain valid.
        #[cfg(test)]
        let use_memo = self.memoization_enabled;
        #[cfg(not(test))]
        let use_memo = true;
        if use_memo {
            match cached_block {
                Some(BlockedCache::Quota {
                    tenant_version,
                    slots_needed_at_fail,
                    max_slots_needed,
                    pin_dep,
                }) if self.is_quota_cache_still_valid(
                    tenant_qver,
                    tenant_version,
                    slots_needed_at_fail,
                    max_slots_needed,
                    pin_dep,
                ) =>
                {
                    self.stats.memoized_skips = self
                        .stats
                        .memoized_skips
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("memoized_skips"))?;
                    self.record_quota_deferral(tid, tick_quota_def)?;
                    return self.try_dependency_safe_bypass(tid, is_guarded);
                }
                Some(BlockedCache::Oom {
                    tenant_version,
                    fail_seq,
                    fail_total_unpins,
                    shortfall,
                }) if self.is_oom_cache_still_valid(
                    tenant_qver,
                    tenant_version,
                    fail_seq,
                    fail_total_unpins,
                    shortfall,
                ) =>
                {
                    self.stats.memoized_skips = self
                        .stats
                        .memoized_skips
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("memoized_skips"))?;
                    self.record_oom_deferral(tid, tick_oom_def)?;
                    if is_top_guarded {
                        *oom_reservation_active = true;
                    }
                    return self.try_dependency_safe_bypass(tid, is_guarded);
                }
                _ => {}
            }
        }

        let (cmd, src_line, src_cmd_idx) = {
            let head = self.tenants[tid].queue.front().expect("head");
            (
                head.command.clone(),
                head.source_line,
                head.source_cmd_index,
            )
        };
        if is_allocating {
            self.stats.trial_ingests = self
                .stats
                .trial_ingests
                .checked_add(1)
                .ok_or_else(|| overflow_err("trial_ingests"))?;
        }

        match self.try_execute_command(tid, &cmd) {
            Ok(step) => {
                let served = self.finalize_served(tid, 0, is_guarded, false, step)?;
                Ok(Some(served))
            }
            Err((err, meta)) if err.code == ErrorCode::ErrQuotaExceeded => {
                let max_slots_needed = self.max_slots_needed_for_command(tid, &cmd);
                if let Some(head) = self.tenants.get_mut(tid).and_then(|t| t.queue.front_mut()) {
                    head.blocked = Some(BlockedCache::Quota {
                        tenant_version: tenant_qver,
                        slots_needed_at_fail: meta.slots_or_shortfall,
                        max_slots_needed,
                        pin_dep: meta.deepest_pinned,
                    });
                }
                self.record_quota_deferral(tid, tick_quota_def)?;
                self.try_dependency_safe_bypass(tid, is_guarded)
            }
            Err((err, meta)) if err.code == ErrorCode::ErrOomAllPinned => {
                let fail_seq = self.next_oom_event_seq()?;
                if fail_seq > self.max_oom_fail_seq {
                    self.max_oom_fail_seq = fail_seq;
                }
                let fail_total_unpins = self.total_unpins;
                if let Some(head) = self.tenants.get_mut(tid).and_then(|t| t.queue.front_mut()) {
                    head.blocked = Some(BlockedCache::Oom {
                        tenant_version: tenant_qver,
                        fail_seq,
                        fail_total_unpins,
                        shortfall: meta.slots_or_shortfall.max(1),
                    });
                }
                self.record_oom_deferral(tid, tick_oom_def)?;
                if is_top_guarded {
                    *oom_reservation_active = true;
                }
                self.try_dependency_safe_bypass(tid, is_guarded)
            }
            Err((err, _)) => {
                self.last_error_source = (src_line, src_cmd_idx);
                Err(err)
            }
        }
    }

    fn record_quota_deferral(
        &mut self,
        tid: &str,
        tick_quota_def: &mut u64,
    ) -> Result<(), SchedError> {
        *tick_quota_def = tick_quota_def
            .checked_add(1)
            .ok_or_else(|| overflow_err("tick_quota_def"))?;
        self.stats.quota_deferrals = self
            .stats
            .quota_deferrals
            .checked_add(1)
            .ok_or_else(|| overflow_err("stats.quota_deferrals"))?;
        if let Some(t) = self.tenants.get_mut(tid) {
            t.quota_deferrals = t
                .quota_deferrals
                .checked_add(1)
                .ok_or_else(|| overflow_err("tenant.quota_deferrals"))?;
        }
        Ok(())
    }

    fn record_oom_deferral(&mut self, tid: &str, tick_oom_def: &mut u64) -> Result<(), SchedError> {
        *tick_oom_def = tick_oom_def
            .checked_add(1)
            .ok_or_else(|| overflow_err("tick_oom_def"))?;
        self.stats.oom_deferrals = self
            .stats
            .oom_deferrals
            .checked_add(1)
            .ok_or_else(|| overflow_err("stats.oom_deferrals"))?;
        if let Some(t) = self.tenants.get_mut(tid) {
            t.oom_deferrals = t
                .oom_deferrals
                .checked_add(1)
                .ok_or_else(|| overflow_err("tenant.oom_deferrals"))?;
        }
        Ok(())
    }

    /// Scans `queue[1..]` for the earliest `Release` or `Unpin` whose target handle is currently
    /// active for `tid` and is not referenced by any earlier queued command `queue[0..k]`.
    fn find_dependency_safe_bypass_index(&self, tid: &str) -> Option<usize> {
        let t = self.tenants.get(tid)?;
        if t.queue.len() <= 1 {
            return None;
        }
        for k in 1..t.queue.len() {
            match &t.queue[k].command {
                Command::Release { seq_id } => {
                    if !t.active_seqs.contains(seq_id) {
                        continue;
                    }
                    let conflicted =
                        (0..k).any(|j| command_references_seq(&t.queue[j].command, seq_id));
                    if !conflicted {
                        return Some(k);
                    }
                }
                Command::Unpin { lease_id } => {
                    if !t.active_leases.contains_key(lease_id) {
                        continue;
                    }
                    let conflicted =
                        (0..k).any(|j| command_references_lease(&t.queue[j].command, lease_id));
                    if !conflicted {
                        return Some(k);
                    }
                }
                _ => {}
            }
        }
        None
    }

    fn try_dependency_safe_bypass(
        &mut self,
        tid: &str,
        is_guarded: bool,
    ) -> Result<Option<ServedRequest>, SchedError> {
        let Some(idx) = self.find_dependency_safe_bypass_index(tid) else {
            return Ok(None);
        };
        let (cmd, src_line, src_cmd_idx) = {
            let req = &self.tenants[tid].queue[idx];
            (req.command.clone(), req.source_line, req.source_cmd_index)
        };
        let step = match self.try_execute_command(tid, &cmd) {
            Ok(s) => s,
            Err((err, _)) => {
                self.last_error_source = (src_line, src_cmd_idx);
                return Err(err);
            }
        };
        let served = self.finalize_served(tid, idx, is_guarded, true, step)?;
        Ok(Some(served))
    }

    /// Executes `cmd` for `tid` against the underlying [`Scheduler`] using `apply_checked`
    /// (zero duplicated ingest logic; full transactional rollback on quota failure, OOM, or
    /// trial-work budget exhaustion).
    fn try_execute_command(
        &mut self,
        tid: &str,
        cmd: &Command,
    ) -> Result<StepOutcome, (SchedError, TrialFailureMeta)> {
        // Enforce explicit lease ownership on UNPIN prior to invoking Scheduler.
        if let Command::Unpin { lease_id } = cmd {
            if !self.tenants[tid].active_leases.contains_key(lease_id) {
                return Err((
                    SchedError::new(
                        ErrorCode::ErrUnknownLease,
                        format!("tenant {tid} does not own active lease {lease_id}"),
                    ),
                    TrialFailureMeta::default(),
                ));
            }
        }

        let ns_cmd = namespaced_command(tid, cmd);
        let hard_quota = self.tenants[tid].config.hard_quota_blocks as usize;
        let unpinned_before = u64::from(self.scheduler.unpinned_slot_count());
        let mut quota_slots_consumed: u64 = 0;

        let step = match cmd {
            Command::Admit { seq_id, .. } => {
                let ns_seq = namespaced_id(tid, seq_id);
                let mut trial_info =
                    TrialIngestInfo::new(self.stats.trial_walked_tokens, MAX_TRIAL_WALKED_TOKENS);
                let existing_pinned = &self.tenants[tid].pinned_blocks;
                let res = self.scheduler.apply_checked_with_trial_info(
                    &ns_cmd,
                    false,
                    &mut trial_info,
                    |sched| {
                        let extra =
                            sched.count_seq_newly_pinned(&ns_seq, existing_pinned, None, None);
                        let total = existing_pinned.len() + extra;
                        if total > hard_quota {
                            let unpinned_after = u64::from(sched.unpinned_slot_count());
                            quota_slots_consumed = unpinned_before.saturating_sub(unpinned_after);
                            return Err(SchedError::new(
                                ErrorCode::ErrQuotaExceeded,
                                format!(
                                    "tenant {tid} hard quota exceeded ({total} > {hard_quota} blocks)"
                                ),
                            ));
                        }
                        Ok(())
                    },
                );
                self.stats.trial_walked_tokens = self
                    .stats
                    .trial_walked_tokens
                    .checked_add(trial_info.walked_tokens)
                    .ok_or_else(|| {
                        (
                            overflow_err("trial_walked_tokens"),
                            TrialFailureMeta::default(),
                        )
                    })?;
                res.map_err(|e| {
                    let slots_or_shortfall = if e.code == ErrorCode::ErrQuotaExceeded {
                        quota_slots_consumed
                    } else {
                        trial_info.oom_shortfall
                    };
                    (
                        sanitize_tenant_error(tid, e),
                        TrialFailureMeta {
                            slots_or_shortfall,
                            deepest_pinned: trial_info.deepest_pinned,
                        },
                    )
                })?
            }
            Command::Append { seq_id, .. } => {
                let ns_seq = namespaced_id(tid, seq_id);
                let (old_tip, excluded_old_tail) =
                    self.scheduler.seq_tip_and_exclusive_tail(&ns_seq);
                let mut trial_info =
                    TrialIngestInfo::new(self.stats.trial_walked_tokens, MAX_TRIAL_WALKED_TOKENS);
                let existing_pinned = &self.tenants[tid].pinned_blocks;
                let base_len = existing_pinned
                    .len()
                    .saturating_sub(usize::from(excluded_old_tail.is_some()));
                let res = self.scheduler.apply_checked_with_trial_info(
                    &ns_cmd,
                    false,
                    &mut trial_info,
                    |sched| {
                        let extra = sched.count_seq_newly_pinned(
                            &ns_seq,
                            existing_pinned,
                            old_tip,
                            excluded_old_tail,
                        );
                        let total = base_len + extra;
                        if total > hard_quota {
                            let unpinned_after = u64::from(sched.unpinned_slot_count());
                            quota_slots_consumed = unpinned_before.saturating_sub(unpinned_after);
                            return Err(SchedError::new(
                                ErrorCode::ErrQuotaExceeded,
                                format!(
                                    "tenant {tid} hard quota exceeded ({total} > {hard_quota} blocks)"
                                ),
                            ));
                        }
                        Ok(())
                    },
                );
                self.stats.trial_walked_tokens = self
                    .stats
                    .trial_walked_tokens
                    .checked_add(trial_info.walked_tokens)
                    .ok_or_else(|| {
                        (
                            overflow_err("trial_walked_tokens"),
                            TrialFailureMeta::default(),
                        )
                    })?;
                res.map_err(|e| {
                    let slots_or_shortfall = if e.code == ErrorCode::ErrQuotaExceeded {
                        quota_slots_consumed
                    } else {
                        trial_info.oom_shortfall
                    };
                    (
                        sanitize_tenant_error(tid, e),
                        TrialFailureMeta {
                            slots_or_shortfall,
                            deepest_pinned: trial_info.deepest_pinned,
                        },
                    )
                })?
            }
            Command::Fork { .. }
            | Command::Pin { .. }
            | Command::Unpin { .. }
            | Command::Release { .. } => self
                .scheduler
                .apply(&ns_cmd, false)
                .map_err(|e| (sanitize_tenant_error(tid, e), TrialFailureMeta::default()))?,
        };

        // Update tenant active handles and incremental block attribution after commit.
        {
            let t = self.tenants.get_mut(tid).expect("tenant exists");
            match cmd {
                Command::Admit { seq_id, .. } => {
                    t.active_seqs.insert(seq_id.clone());
                }
                Command::Append { .. } => {}
                Command::Fork { dst_seq_id, .. } => {
                    t.active_seqs.insert(dst_seq_id.clone());
                }
                Command::Pin { lease_id, .. } => {
                    let ns_lease = namespaced_id(tid, lease_id);
                    if let Some(tip) = self.scheduler.lease_tip(&ns_lease) {
                        t.active_leases.insert(lease_id.clone(), tip);
                    }
                }
                Command::Unpin { lease_id } => {
                    t.active_leases.remove(lease_id);
                }
                Command::Release { seq_id } => {
                    t.active_seqs.remove(seq_id);
                }
            }
            t.quota_version = t.quota_version.checked_add(1).ok_or_else(|| {
                (
                    overflow_err("tenant.quota_version"),
                    TrialFailureMeta::default(),
                )
            })?;
        }

        self.refresh_tenant_attribution(tid)
            .map_err(|e| (e, TrialFailureMeta::default()))?;

        Ok(step)
    }

    fn refresh_tenant_attribution(&mut self, tid: &str) -> Result<(), SchedError> {
        let mut new_pinned = BTreeSet::new();
        {
            let t = &self.tenants[tid];
            for local_s in &t.active_seqs {
                let ns_s = namespaced_id(tid, local_s);
                self.scheduler
                    .collect_seq_pinned_into(&ns_s, &mut new_pinned);
            }
            for &tip in t.active_leases.values() {
                self.scheduler
                    .collect_ancestor_chain_into(tip, &mut new_pinned);
            }
        }

        let old_pinned = std::mem::replace(
            &mut self.tenants.get_mut(tid).expect("tenant").pinned_blocks,
            new_pinned.clone(),
        );

        // Remove blocks no longer pinned by `tid`.
        for bid in old_pinned.difference(&new_pinned) {
            let mut became_unpinned = false;
            if let Some(holders) = self.block_holders.get_mut(bid) {
                adjust_block_fair_share(holders, &mut self.fair_share_milli, false)?;
                holders.remove(tid);
                if holders.is_empty() {
                    self.block_holders.remove(bid);
                    became_unpinned = true;
                } else {
                    adjust_block_fair_share(holders, &mut self.fair_share_milli, true)?;
                }
            }
            if became_unpinned {
                self.total_unpins = self
                    .total_unpins
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("total_unpins"))?;
                let origin_seq = self.block_pin_seq.remove(bid).unwrap_or(0);
                // Only record unpins whose pin predated at least one cached OOM failure;
                // post-failure churn cannot invalidate any current or future OOM cache entry.
                if origin_seq < self.max_oom_fail_seq {
                    let unpin_seq = self.next_oom_event_seq()?;
                    while let Some(&(_, last_origin)) = self.unpin_min_stack.last() {
                        if last_origin >= origin_seq {
                            self.unpin_min_stack.pop();
                        } else {
                            break;
                        }
                    }
                    self.unpin_min_stack.push((unpin_seq, origin_seq));
                }
            }
        }

        // Add newly pinned blocks for `tid`.
        for bid in new_pinned.difference(&old_pinned) {
            let mut became_pinned = false;
            {
                let holders = self.block_holders.entry(*bid).or_default();
                if holders.is_empty() {
                    became_pinned = true;
                } else {
                    adjust_block_fair_share(holders, &mut self.fair_share_milli, false)?;
                }
                holders.insert(tid.to_string());
                adjust_block_fair_share(holders, &mut self.fair_share_milli, true)?;
            }
            if became_pinned {
                let pin_seq = self.next_oom_event_seq()?;
                self.block_pin_seq.insert(*bid, pin_seq);
            }
        }

        Ok(())
    }

    fn finalize_served(
        &mut self,
        tid: &str,
        queue_idx: usize,
        is_guarded: bool,
        bypassed: bool,
        step: StepOutcome,
    ) -> Result<ServedRequest, SchedError> {
        let req = self
            .tenants
            .get_mut(tid)
            .expect("tenant")
            .queue
            .remove(queue_idx)
            .expect("valid queue index");
        self.total_queued -= 1;

        let wait_ticks = self
            .tick
            .checked_sub(req.enqueued_tick)
            .ok_or_else(|| overflow_err("wait_ticks"))?;

        let next_global_served = self
            .stats
            .requests_served
            .checked_add(1)
            .ok_or_else(|| overflow_err("stats.requests_served"))?;
        let next_guarded = if is_guarded {
            self.stats
                .guarded_serves
                .checked_add(1)
                .ok_or_else(|| overflow_err("stats.guarded_serves"))?
        } else {
            self.stats.guarded_serves
        };
        let next_bypassed = if bypassed {
            self.stats
                .bypassed_releases
                .checked_add(1)
                .ok_or_else(|| overflow_err("stats.bypassed_releases"))?
        } else {
            self.stats.bypassed_releases
        };

        let t = self.tenants.get_mut(tid).expect("tenant");
        let next_t_served = t
            .requests_served
            .checked_add(1)
            .ok_or_else(|| overflow_err("tenant.requests_served"))?;
        let next_t_tokens = t
            .tokens_served
            .checked_add(req.cost_tokens)
            .ok_or_else(|| overflow_err("tenant.tokens_served"))?;
        let next_t_bypassed = if bypassed {
            t.bypassed_releases
                .checked_add(1)
                .ok_or_else(|| overflow_err("tenant.bypassed_releases"))?
        } else {
            t.bypassed_releases
        };

        // Saturating DRR deficit debit: guarded-band requests and normal-band requests served
        // after an insufficient replenish may legally have `deficit < cost_tokens`.
        t.deficit = t.deficit.saturating_sub(req.cost_tokens);
        if t.queue.is_empty() {
            t.deficit = 0;
        }
        if !bypassed {
            t.last_served_tick = self.tick;
        }
        t.requests_served = next_t_served;
        t.tokens_served = next_t_tokens;
        t.bypassed_releases = next_t_bypassed;
        if wait_ticks > t.max_wait_ticks {
            t.max_wait_ticks = wait_ticks;
        }

        self.stats.requests_served = next_global_served;
        self.stats.guarded_serves = next_guarded;
        self.stats.bypassed_releases = next_bypassed;
        if wait_ticks > self.stats.max_wait_ticks {
            self.stats.max_wait_ticks = wait_ticks;
        }

        Ok(ServedRequest {
            request_id: req.request_id,
            tenant_id: tid.to_string(),
            enqueued_tick: req.enqueued_tick,
            served_tick: self.tick,
            wait_ticks,
            guarded: is_guarded,
            bypassed,
            cost_tokens: req.cost_tokens,
            step,
        })
    }

    /// Verifies all underlying [`Scheduler`] invariants (`I1..I6`) plus multi-tenant handle
    /// bijections, complete pin attribution (both sequences and leases), hard-quota compliance,
    /// and exact integer proportional fair-share conservation.
    pub fn check_invariants(&self) -> Result<(), InvariantError> {
        self.check_invariants_with_work().map(|_| ())
    }

    /// Same as [`TenantScheduler::check_invariants`], returning deterministic work counters from
    /// the underlying [`Scheduler`] scan.
    pub fn check_invariants_with_work(&self) -> Result<InvariantWork, InvariantError> {
        let work = self.scheduler.check_invariants_with_work()?;

        if self.tenants.len() > MAX_TENANTS {
            return Err(InvariantError::new("tenant count exceeds MAX_TENANTS"));
        }

        // Exact sequence and lease ownership bijections.
        let mut expected_seqs: BTreeSet<String> = BTreeSet::new();
        let mut expected_leases: BTreeMap<String, BlockId> = BTreeMap::new();
        let mut expected_holders: BTreeMap<BlockId, BTreeSet<String>> = BTreeMap::new();
        let mut queued_sum = 0usize;

        for (tid, t) in &self.tenants {
            queued_sum = queued_sum
                .checked_add(t.queue.len())
                .ok_or_else(|| InvariantError::new("queued_sum overflow"))?;

            let mut recomputed_pinned = BTreeSet::new();
            for local_s in &t.active_seqs {
                let ns_s = namespaced_id(tid, local_s);
                if !expected_seqs.insert(ns_s.clone()) {
                    return Err(InvariantError::new(
                        "duplicate namespaced sequence across tenants",
                    ));
                }
                if !self
                    .scheduler
                    .collect_seq_pinned_into(&ns_s, &mut recomputed_pinned)
                {
                    return Err(InvariantError::new(
                        "tenant active_seq missing from underlying Scheduler",
                    ));
                }
            }
            for (local_l, &tip) in &t.active_leases {
                let ns_l = namespaced_id(tid, local_l);
                if expected_leases.insert(ns_l.clone(), tip).is_some() {
                    return Err(InvariantError::new(
                        "duplicate namespaced lease across tenants",
                    ));
                }
                if self.scheduler.lease_tip(&ns_l) != Some(tip) {
                    return Err(InvariantError::new(
                        "tenant active_lease tip mismatch against underlying Scheduler",
                    ));
                }
                self.scheduler
                    .collect_ancestor_chain_into(tip, &mut recomputed_pinned);
            }

            if recomputed_pinned != t.pinned_blocks {
                return Err(InvariantError::new(
                    "cached tenant pinned_blocks diverged from Scheduler",
                ));
            }
            if t.pinned_blocks.len() > t.config.hard_quota_blocks as usize {
                return Err(InvariantError::new(
                    "tenant attributed_blocks exceeds hard_quota_blocks",
                ));
            }
            for &bid in &recomputed_pinned {
                expected_holders.entry(bid).or_default().insert(tid.clone());
            }
        }

        let actual_seqs: BTreeSet<String> = self
            .scheduler
            .seq_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        if actual_seqs != expected_seqs {
            return Err(InvariantError::new(
                "bijection violation between Scheduler active sequences and tenant ownership",
            ));
        }

        let actual_leases: BTreeSet<String> = self
            .scheduler
            .lease_ids()
            .into_iter()
            .map(str::to_string)
            .collect();
        let expected_lease_keys: BTreeSet<String> = expected_leases.keys().cloned().collect();
        if actual_leases != expected_lease_keys {
            return Err(InvariantError::new(
                "bijection violation between Scheduler active leases and tenant ownership",
            ));
        }

        if expected_holders != self.block_holders {
            return Err(InvariantError::new(
                "cached block_holders diverged from fresh recomputation",
            ));
        }

        // Every physical pinned block in Scheduler (sequence-pinned or lease-pinned) must be
        // attributed to at least one tenant, with zero unattributed pinned blocks.
        let all_pinned = self.scheduler.all_pinned_block_ids();
        let holder_keys: BTreeSet<BlockId> = self.block_holders.keys().copied().collect();
        if all_pinned != holder_keys {
            return Err(InvariantError::new(
                "unattributed or stale pinned block between Scheduler and block_holders",
            ));
        }

        // Exact proportional fair_share_milli recomputation & conservation invariant.
        let mut expected_fair_share: BTreeMap<String, u64> =
            self.tenants.keys().map(|k| (k.clone(), 0u64)).collect();
        for holders in expected_holders.values() {
            adjust_block_fair_share(holders, &mut expected_fair_share, true)
                .map_err(|_| InvariantError::new("fair_share_milli overflow in invariant check"))?;
        }
        for tid in self.tenants.keys() {
            let got = self.fair_share_milli.get(tid).copied().unwrap_or(0);
            let exp = expected_fair_share.get(tid).copied().unwrap_or(0);
            if got != exp {
                return Err(InvariantError::new(
                    "cached fair_share_milli diverged from fresh recomputation",
                ));
            }
        }
        let sum_milli: u64 = expected_fair_share
            .values()
            .try_fold(0u64, |acc, &v| acc.checked_add(v))
            .ok_or_else(|| InvariantError::new("sum_milli overflow"))?;
        let expected_sum = (self.block_holders.len() as u64)
            .checked_mul(1_000)
            .ok_or_else(|| InvariantError::new("expected_sum overflow"))?;
        if sum_milli != expected_sum {
            return Err(InvariantError::new(
                "fair_share_milli conservation violation: sum != 1_000 * unique_pinned_blocks",
            ));
        }

        // Verify exclusive + shared == attributed for every tenant.
        for usage in self.all_tenant_usages() {
            if usage.exclusive_blocks + usage.shared_blocks != usage.attributed_blocks {
                return Err(InvariantError::new(
                    "exclusive_blocks + shared_blocks != attributed_blocks",
                ));
            }
        }

        if queued_sum != self.total_queued || queued_sum > MAX_QUEUED_REQUESTS {
            return Err(InvariantError::new(
                "total_queued mismatch or exceeds MAX_QUEUED_REQUESTS",
            ));
        }

        Ok(work)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workload::SplitMix64;

    fn next_usize(rng: &mut SplitMix64, bound: usize) -> usize {
        rng.gen_range(bound as u64) as usize
    }

    fn assert_non_memo_stats_eq(memo: &TenantSchedulerStats, unmemo: &TenantSchedulerStats) {
        assert_eq!(memo.ticks_executed, unmemo.ticks_executed);
        assert_eq!(memo.requests_enqueued, unmemo.requests_enqueued);
        assert_eq!(memo.requests_served, unmemo.requests_served);
        assert_eq!(memo.guarded_serves, unmemo.guarded_serves);
        assert_eq!(memo.bypassed_releases, unmemo.bypassed_releases);
        assert_eq!(memo.quota_deferrals, unmemo.quota_deferrals);
        assert_eq!(memo.oom_deferrals, unmemo.oom_deferrals);
        assert_eq!(memo.reservation_deferrals, unmemo.reservation_deferrals);
        assert_eq!(memo.max_wait_ticks, unmemo.max_wait_ticks);
    }

    #[test]
    fn quota_memo_invalidates_when_shared_pinned_prefix_is_unpinned_and_evicted() {
        let cfg = FairShareConfig {
            aging_interval: 2,
            max_starvation_ticks: 4,
            drr_quantum_tokens: 4,
        };
        let mut memo = TenantScheduler::new(4, 1, Policy::PrefixLru, cfg.clone()).unwrap();
        let mut unmemo = TenantScheduler::new(4, 1, Policy::PrefixLru, cfg).unwrap();
        unmemo.set_memoization_enabled(false);

        for ts in [&mut memo, &mut unmemo] {
            ts.register_tenant(TenantConfig {
                tenant_id: "a".to_string(),
                weight: 1,
                hard_quota_blocks: 3,
                soft_quota_blocks: 0,
                base_priority: 3,
            })
            .unwrap();
            ts.register_tenant(TenantConfig {
                tenant_id: "b".to_string(),
                weight: 1,
                hard_quota_blocks: 4,
                soft_quota_blocks: 0,
                base_priority: 7,
            })
            .unwrap();

            // `a` pins [1] (1 block), `b` pins [2, 3] (2 blocks); 1 free slot remains.
            ts.enqueue(
                "a",
                Command::Admit {
                    seq_id: "a1".to_string(),
                    tokens: vec![1],
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "b",
                Command::Admit {
                    seq_id: "b1".to_string(),
                    tokens: vec![2, 3],
                },
                None,
            )
            .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                memo.schedule_tick().unwrap(),
                unmemo.schedule_tick().unwrap()
            );
        }

        // `a` queues [2, 3, 4]: hits `b`'s pinned [2, 3] and consumes 1 free slot -> fails Quota.
        for ts in [&mut memo, &mut unmemo] {
            ts.enqueue(
                "a",
                Command::Admit {
                    seq_id: "a2".to_string(),
                    tokens: vec![2, 3, 4],
                },
                None,
            )
            .unwrap();
        }
        let t_quota_m = memo.schedule_tick().unwrap();
        let t_quota_u = unmemo.schedule_tick().unwrap();
        assert_eq!(t_quota_m, t_quota_u);
        assert_eq!(t_quota_m.quota_deferrals, 1);
        assert_eq!(t_quota_m.oom_deferrals, 0);

        // `b` releases [2, 3] and admits [8, 9]: unpinned slot count is still 1,
        // yet [3] was evicted so `a2` now needs 3 unpinned slots and MUST classify as OOM.
        for ts in [&mut memo, &mut unmemo] {
            ts.enqueue(
                "b",
                Command::Release {
                    seq_id: "b1".to_string(),
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "b",
                Command::Admit {
                    seq_id: "b2".to_string(),
                    tokens: vec![8, 9],
                },
                None,
            )
            .unwrap();
        }
        for _ in 0..2 {
            assert_eq!(
                memo.schedule_tick().unwrap(),
                unmemo.schedule_tick().unwrap()
            );
        }
        assert_eq!(memo.scheduler().unpinned_slot_count(), 1);

        let d_m = memo.drain(8).unwrap();
        let d_u = unmemo.drain(8).unwrap();
        assert_eq!(d_m, d_u);
        assert!(matches!(
            d_m,
            DrainStatus::Stalled {
                quota_blocked: 0,
                oom_blocked: 1,
                ..
            }
        ));
        assert_non_memo_stats_eq(memo.stats(), unmemo.stats());
        assert_eq!(memo.all_tenant_usages(), unmemo.all_tenant_usages());
        memo.check_invariants().unwrap();
        unmemo.check_invariants().unwrap();
    }

    #[test]
    fn quota_memo_preserves_bounded_trials_under_pinned_prefix_churn() {
        let mut ts = TenantScheduler::new(
            1_022,
            1,
            Policy::PrefixLru,
            FairShareConfig {
                aging_interval: 10_000,
                max_starvation_ticks: 50_000,
                drr_quantum_tokens: 1,
            },
        )
        .unwrap();
        ts.register_tenant(TenantConfig {
            tenant_id: "h".to_string(),
            weight: 1,
            hard_quota_blocks: 1_000,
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
        for i in 0..20u32 {
            ts.register_tenant(TenantConfig {
                tenant_id: format!("q{i}"),
                weight: 1,
                hard_quota_blocks: 1_000,
                soft_quota_blocks: 0,
                base_priority: 7,
            })
            .unwrap();
        }
        ts.enqueue(
            "h",
            Command::Admit {
                seq_id: "h1".to_string(),
                tokens: vec![0; 1_000],
            },
            None,
        )
        .unwrap();
        for i in 0..20u32 {
            ts.enqueue(
                &format!("q{i}"),
                Command::Admit {
                    seq_id: "hold".to_string(),
                    tokens: vec![100 + i],
                },
                None,
            )
            .unwrap();
        }
        for _ in 0..21 {
            ts.schedule_tick().unwrap();
        }
        assert_eq!(ts.scheduler().unpinned_slot_count(), 2);

        let mut shared_q = vec![0u32; 999];
        shared_q.push(1);
        for i in 0..20u32 {
            ts.enqueue(
                &format!("q{i}"),
                Command::Admit {
                    seq_id: "x".to_string(),
                    tokens: shared_q.clone(),
                },
                None,
            )
            .unwrap();
        }
        for k in 0..200u32 {
            ts.enqueue(
                "c",
                Command::Admit {
                    seq_id: format!("c{k}"),
                    tokens: vec![5],
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "c",
                Command::Release {
                    seq_id: format!("c{k}"),
                },
                None,
            )
            .unwrap();
        }
        let status = ts.drain(500).unwrap();
        assert!(matches!(
            status,
            DrainStatus::Stalled {
                remaining_queued: 20,
                quota_blocked: 20,
                oom_blocked: 0,
                ..
            }
        ));
        // 1 (h) + 20 (q hold admits) + 20 (q0..q19 tried once) + 200 (c admits) = 241 exact trials.
        assert_eq!(ts.stats().trial_ingests, 1 + 20 + 20 + 200);
        assert!(ts.stats().memoized_skips >= 20 * 400);
        ts.check_invariants().unwrap();
    }

    #[test]
    fn quota_memo_survives_overlapping_unrelated_admit_then_release_churn() {
        let cfg = FairShareConfig {
            aging_interval: 10_000,
            max_starvation_ticks: 50_000,
            drr_quantum_tokens: 1,
        };
        let mut memo = TenantScheduler::new(1_010, 1, Policy::PrefixLru, cfg.clone()).unwrap();
        let mut unmemo = TenantScheduler::new(1_010, 1, Policy::PrefixLru, cfg).unwrap();
        unmemo.set_memoization_enabled(false);

        for ts in [&mut memo, &mut unmemo] {
            ts.register_tenant(TenantConfig {
                tenant_id: "h".to_string(),
                weight: 1,
                hard_quota_blocks: 999,
                soft_quota_blocks: 0,
                base_priority: 7,
            })
            .unwrap();
            ts.register_tenant(TenantConfig {
                tenant_id: "c".to_string(),
                weight: 1,
                hard_quota_blocks: 3,
                soft_quota_blocks: 0,
                base_priority: 0,
            })
            .unwrap();
            for i in 0..4u32 {
                ts.register_tenant(TenantConfig {
                    tenant_id: format!("x{i}"),
                    weight: 1,
                    hard_quota_blocks: 1_000,
                    soft_quota_blocks: 0,
                    base_priority: 7,
                })
                .unwrap();
            }
            ts.enqueue(
                "h",
                Command::Admit {
                    seq_id: "h".to_string(),
                    tokens: vec![0; 999],
                },
                None,
            )
            .unwrap();
            for i in 0..4u32 {
                ts.enqueue(
                    &format!("x{i}"),
                    Command::Admit {
                        seq_id: "o".to_string(),
                        tokens: vec![100_000 + i],
                    },
                    None,
                )
                .unwrap();
            }
            ts.enqueue(
                "c",
                Command::Admit {
                    seq_id: "k0".to_string(),
                    tokens: vec![7],
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "c",
                Command::Admit {
                    seq_id: "k1".to_string(),
                    tokens: vec![8],
                },
                None,
            )
            .unwrap();
        }
        for _ in 0..7 {
            assert_eq!(
                memo.schedule_tick().unwrap(),
                unmemo.schedule_tick().unwrap()
            );
        }

        let mut shared_q = vec![0u32; 999];
        shared_q.push(1);
        for ts in [&mut memo, &mut unmemo] {
            for i in 0..4u32 {
                ts.enqueue(
                    &format!("x{i}"),
                    Command::Admit {
                        seq_id: "x".to_string(),
                        tokens: shared_q.clone(),
                    },
                    None,
                )
                .unwrap();
            }
        }
        assert_eq!(
            memo.schedule_tick().unwrap(),
            unmemo.schedule_tick().unwrap()
        );

        // Overlapping churn: tenant `c` admits k(i+1) before releasing k(i) so every release
        // unpins a block pinned prior to the quota-blocked heads' trial.
        for i in 1..=60u32 {
            for ts in [&mut memo, &mut unmemo] {
                ts.enqueue(
                    "c",
                    Command::Admit {
                        seq_id: format!("k{}", i + 1),
                        tokens: vec![1_000 + i],
                    },
                    None,
                )
                .unwrap();
                ts.enqueue(
                    "c",
                    Command::Release {
                        seq_id: format!("k{i}"),
                    },
                    None,
                )
                .unwrap();
            }
        }

        let dm = memo.drain(200).unwrap();
        let du = unmemo.drain(200).unwrap();
        assert_eq!(dm, du);
        assert!(matches!(
            dm,
            DrainStatus::Stalled {
                remaining_queued: 4,
                quota_blocked: 4,
                oom_blocked: 0,
                ..
            }
        ));
        assert_non_memo_stats_eq(memo.stats(), unmemo.stats());
        assert_eq!(memo.all_tenant_usages(), unmemo.all_tenant_usages());
        assert_eq!(memo.scheduler().snapshot(), unmemo.scheduler().snapshot());
        // Exact trial count: 1 (h) + 4 (x0..x3 holds) + 2 (k0, k1) + 4 (blocked heads once) + 60 (c admits).
        assert_eq!(memo.stats().trial_ingests, 3 + 2 * 4 + 60);
        assert!(memo.stats().memoized_skips >= 4 * 120);
        memo.check_invariants().unwrap();
        unmemo.check_invariants().unwrap();
    }

    #[test]
    fn randomized_memoized_vs_unmemoized_differential_zero_mismatches() {
        let mut total_memo_skips: u64 = 0;
        let mut total_quota_defs: u64 = 0;
        let mut total_oom_defs: u64 = 0;
        let mut total_res_activations: u64 = 0;
        let mut total_stalled_runs: u64 = 0;
        let mut total_quota_to_oom_same_head: u64 = 0;

        for seed in 0..800u64 {
            let mut rng = SplitMix64::new(0x5A17_9C31_0000_0000u64 ^ seed);
            let policy = if seed % 2 == 0 {
                Policy::PrefixLru
            } else {
                Policy::FlatLru
            };
            let capacity = (next_usize(&mut rng, 13) + 2) as u32; // 2..=14
            let block_size = (next_usize(&mut rng, 4) + 1) as u32; // 1..=4
            let aging_interval = (next_usize(&mut rng, 4) + 1) as u64; // 1..=4
            let max_starvation_ticks = aging_interval + (next_usize(&mut rng, 6) as u64);
            let drr_quantum_tokens = (next_usize(&mut rng, 8) + 1) as u64;
            let fair_share = FairShareConfig {
                aging_interval,
                max_starvation_ticks,
                drr_quantum_tokens,
            };

            let mut memo =
                TenantScheduler::new(capacity, block_size, policy, fair_share.clone()).unwrap();
            let mut unmemo =
                TenantScheduler::new(capacity, block_size, policy, fair_share).unwrap();
            unmemo.set_memoization_enabled(false);

            let num_tenants = next_usize(&mut rng, 4) + 2; // 2..=5
            let mut tenant_ids = Vec::with_capacity(num_tenants);
            let mut tenant_hard = Vec::with_capacity(num_tenants);
            for t_idx in 0..num_tenants {
                let tid = format!("t{t_idx}");
                let hard = (next_usize(&mut rng, capacity as usize) + 1) as u32;
                let soft = next_usize(&mut rng, hard as usize + 1) as u32;
                let weight = (next_usize(&mut rng, 4) + 1) as u32;
                let base_priority = next_usize(&mut rng, 8) as u8;
                let cfg = TenantConfig {
                    tenant_id: tid.clone(),
                    weight,
                    hard_quota_blocks: hard,
                    soft_quota_blocks: soft,
                    base_priority,
                };
                memo.register_tenant(cfg.clone()).unwrap();
                unmemo.register_tenant(cfg).unwrap();
                tenant_ids.push(tid);
                tenant_hard.push(hard);
            }

            let mut known_seqs: Vec<Vec<String>> = vec![Vec::new(); num_tenants];
            let mut known_leases: Vec<Vec<String>> = vec![Vec::new(); num_tenants];
            let mut prev_tenant_state: Vec<(u64, u64, u64)> = vec![(0, 0, 0); num_tenants];
            let mut seq_counter: u32 = 0;
            let mut lease_counter: u32 = 0;
            let num_steps = next_usize(&mut rng, 35) + 15;

            let mut observe_transitions = |ts: &TenantScheduler| {
                for (i, tid) in tenant_ids.iter().enumerate() {
                    let u = ts.tenant_usage(tid).unwrap();
                    let (prev_served, prev_q, prev_o) = prev_tenant_state[i];
                    if u.requests_served == prev_served && prev_q > 0 && u.oom_deferrals > prev_o {
                        total_quota_to_oom_same_head += 1;
                    }
                    prev_tenant_state[i] = (u.requests_served, u.quota_deferrals, u.oom_deferrals);
                }
            };

            for _ in 0..num_steps {
                let action = next_usize(&mut rng, 10);
                if action < 3 {
                    // Advance 1..=3 ticks.
                    let ticks = next_usize(&mut rng, 3) + 1;
                    for _ in 0..ticks {
                        let rm = memo.schedule_tick();
                        let ru = unmemo.schedule_tick();
                        match (rm, ru) {
                            (Ok(om), Ok(ou)) => {
                                assert_eq!(
                                    om, ou,
                                    "seed={seed} tick={} TickOutcome mismatch",
                                    om.tick
                                );
                                if om.oom_reservation_active {
                                    total_res_activations += 1;
                                }
                                observe_transitions(&memo);
                            }
                            (Err(em), Err(eu)) => {
                                assert_eq!(
                                    em.code, eu.code,
                                    "seed={seed} tick error code mismatch"
                                );
                            }
                            (lm, lu) => panic!(
                                "seed={seed} tick result kind mismatch: memo={lm:?} unmemo={lu:?}"
                            ),
                        }
                    }
                    continue;
                }

                let t_idx = next_usize(&mut rng, num_tenants);
                let tid = &tenant_ids[t_idx];
                let hard = tenant_hard[t_idx] as usize;
                let max_toks = (hard * block_size as usize).max(1);
                let prio = if next_usize(&mut rng, 3) == 0 {
                    Some(next_usize(&mut rng, 8) as u8)
                } else {
                    None
                };

                let cmd = match next_usize(&mut rng, 10) {
                    0..=3 => {
                        // Admit with small shared token alphabet to exercise prefix hits & evictions.
                        seq_counter += 1;
                        let sname = format!("s{seq_counter}");
                        let len = (next_usize(&mut rng, max_toks.min(12)) + 1).min(max_toks);
                        let mut toks = Vec::with_capacity(len);
                        for pos in 0..len {
                            let tok = if pos < 2 && next_usize(&mut rng, 2) == 0 {
                                (next_usize(&mut rng, 3) + 1) as u32
                            } else {
                                (next_usize(&mut rng, 8) + 1) as u32
                            };
                            toks.push(tok);
                        }
                        known_seqs[t_idx].push(sname.clone());
                        Command::Admit {
                            seq_id: sname,
                            tokens: toks,
                        }
                    }
                    4..=5 if !known_seqs[t_idx].is_empty() => {
                        // Append to an existing sequence (may exercise partial tails and CoW splits).
                        let s_idx = next_usize(&mut rng, known_seqs[t_idx].len());
                        let sname = known_seqs[t_idx][s_idx].clone();
                        let len = (next_usize(&mut rng, max_toks.min(6)) + 1).min(max_toks);
                        let toks: Vec<u32> = (0..len)
                            .map(|_| (next_usize(&mut rng, 8) + 1) as u32)
                            .collect();
                        Command::Append {
                            seq_id: sname,
                            tokens: toks,
                        }
                    }
                    6 if !known_seqs[t_idx].is_empty() => {
                        let s_idx = next_usize(&mut rng, known_seqs[t_idx].len());
                        let src = known_seqs[t_idx][s_idx].clone();
                        seq_counter += 1;
                        let dst = format!("f{seq_counter}");
                        known_seqs[t_idx].push(dst.clone());
                        Command::Fork {
                            src_seq_id: src,
                            dst_seq_id: dst,
                        }
                    }
                    7 if !known_seqs[t_idx].is_empty() => {
                        let s_idx = next_usize(&mut rng, known_seqs[t_idx].len());
                        let src = known_seqs[t_idx][s_idx].clone();
                        lease_counter += 1;
                        let lid = format!("l{lease_counter}");
                        known_leases[t_idx].push(lid.clone());
                        Command::Pin {
                            lease_id: lid,
                            seq_id: src,
                        }
                    }
                    8 if !known_leases[t_idx].is_empty() => {
                        let l_idx = next_usize(&mut rng, known_leases[t_idx].len());
                        let lid = known_leases[t_idx].remove(l_idx);
                        Command::Unpin { lease_id: lid }
                    }
                    _ if !known_seqs[t_idx].is_empty() => {
                        let s_idx = next_usize(&mut rng, known_seqs[t_idx].len());
                        let sname = known_seqs[t_idx].remove(s_idx);
                        Command::Release { seq_id: sname }
                    }
                    _ => {
                        seq_counter += 1;
                        let sname = format!("s{seq_counter}");
                        let tok = (next_usize(&mut rng, 6) + 1) as u32;
                        known_seqs[t_idx].push(sname.clone());
                        Command::Admit {
                            seq_id: sname,
                            tokens: vec![tok],
                        }
                    }
                };

                let em = memo.enqueue(tid, cmd.clone(), prio);
                let eu = unmemo.enqueue(tid, cmd, prio);
                assert_eq!(
                    em.as_ref().map_err(|e| e.code),
                    eu.as_ref().map_err(|e| e.code),
                    "seed={seed} enqueue mismatch"
                );
            }

            let dm = memo.drain(200);
            let du = unmemo.drain(200);
            match (&dm, &du) {
                (Ok(sm), Ok(su)) => {
                    assert_eq!(sm, su, "seed={seed} DrainStatus mismatch");
                    if matches!(sm, DrainStatus::Stalled { .. }) {
                        total_stalled_runs += 1;
                    }
                }
                (Err(em), Err(eu)) => {
                    assert_eq!(em.code, eu.code, "seed={seed} drain error code mismatch");
                }
                _ => panic!("seed={seed} drain result mismatch: memo={dm:?} unmemo={du:?}"),
            }

            assert_non_memo_stats_eq(memo.stats(), unmemo.stats());
            assert!(
                memo.stats().trial_walked_tokens <= unmemo.stats().trial_walked_tokens,
                "seed={seed} memoized walked tokens {} exceeded unmemoized {}",
                memo.stats().trial_walked_tokens,
                unmemo.stats().trial_walked_tokens
            );
            assert!(memo.stats().trial_walked_tokens <= MAX_TRIAL_WALKED_TOKENS);
            assert_eq!(
                memo.all_tenant_usages(),
                unmemo.all_tenant_usages(),
                "seed={seed} tenant usages mismatch"
            );
            assert_eq!(
                memo.scheduler().snapshot(),
                unmemo.scheduler().snapshot(),
                "seed={seed} scheduler snapshot mismatch"
            );
            assert_eq!(
                memo.fairness_index_bps().unwrap(),
                unmemo.fairness_index_bps().unwrap(),
                "seed={seed} fairness_index_bps mismatch"
            );
            memo.check_invariants().unwrap();
            unmemo.check_invariants().unwrap();

            total_memo_skips += memo.stats().memoized_skips;
            total_quota_defs += memo.stats().quota_deferrals;
            total_oom_defs += memo.stats().oom_deferrals;
            observe_transitions(&memo);
        }

        assert!(
            total_memo_skips > 0,
            "differential suite must exercise memoized skips"
        );
        assert!(
            total_quota_defs > 0 && total_oom_defs > 0,
            "differential suite must exercise both quota and OOM deferrals"
        );
        assert!(
            total_res_activations > 0 && total_stalled_runs > 0,
            "differential suite must exercise OOM reservation activation and stalled runs"
        );
        assert!(
            total_quota_to_oom_same_head > 0,
            "differential suite must exercise same-head quota-to-OOM transitions"
        );
    }

    #[test]
    fn quota_memo_reuses_repinned_prefix_block_with_same_chain_hash() {
        let cfg = FairShareConfig {
            aging_interval: 10_000,
            max_starvation_ticks: 50_000,
            drr_quantum_tokens: 1,
        };
        let mut memo = TenantScheduler::new(1_010, 1, Policy::PrefixLru, cfg.clone()).unwrap();
        let mut unmemo = TenantScheduler::new(1_010, 1, Policy::PrefixLru, cfg).unwrap();
        unmemo.set_memoization_enabled(false);

        for ts in [&mut memo, &mut unmemo] {
            ts.register_tenant(TenantConfig {
                tenant_id: "c".to_string(),
                weight: 1,
                hard_quota_blocks: 1_000,
                soft_quota_blocks: 0,
                base_priority: 7,
            })
            .unwrap();
            for i in 0..4u32 {
                ts.register_tenant(TenantConfig {
                    tenant_id: format!("x{i}"),
                    weight: 1,
                    hard_quota_blocks: 1_000,
                    soft_quota_blocks: 0,
                    base_priority: 0,
                })
                .unwrap();
            }
            ts.enqueue(
                "c",
                Command::Admit {
                    seq_id: "base".to_string(),
                    tokens: vec![0; 998],
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "c",
                Command::Fork {
                    src_seq_id: "base".to_string(),
                    dst_seq_id: "s".to_string(),
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "c",
                Command::Append {
                    seq_id: "s".to_string(),
                    tokens: vec![1],
                },
                None,
            )
            .unwrap();
            for i in 0..4u32 {
                ts.enqueue(
                    &format!("x{i}"),
                    Command::Admit {
                        seq_id: "o".to_string(),
                        tokens: vec![100_000 + i],
                    },
                    None,
                )
                .unwrap();
            }
        }
        for _ in 0..7 {
            assert_eq!(
                memo.schedule_tick().unwrap(),
                unmemo.schedule_tick().unwrap()
            );
        }

        let mut shared = vec![0u32; 998];
        shared.push(1);
        shared.push(2);
        for ts in [&mut memo, &mut unmemo] {
            for i in 0..4u32 {
                ts.enqueue(
                    &format!("x{i}"),
                    Command::Admit {
                        seq_id: "x".to_string(),
                        tokens: shared.clone(),
                    },
                    None,
                )
                .unwrap();
            }
        }
        assert_eq!(
            memo.schedule_tick().unwrap(),
            unmemo.schedule_tick().unwrap()
        );

        // Flap the deepest shared prefix block [0..0, 1] between evaluations: `c` releases and
        // re-pins the exact same block (new pin episode, same chain hash) before `x0..x3` run.
        for _ in 0..30 {
            for ts in [&mut memo, &mut unmemo] {
                ts.enqueue(
                    "c",
                    Command::Release {
                        seq_id: "s".to_string(),
                    },
                    None,
                )
                .unwrap();
                ts.enqueue(
                    "c",
                    Command::Fork {
                        src_seq_id: "base".to_string(),
                        dst_seq_id: "s".to_string(),
                    },
                    None,
                )
                .unwrap();
                ts.enqueue(
                    "c",
                    Command::Append {
                        seq_id: "s".to_string(),
                        tokens: vec![1],
                    },
                    None,
                )
                .unwrap();
            }
            for _ in 0..4 {
                assert_eq!(
                    memo.schedule_tick().unwrap(),
                    unmemo.schedule_tick().unwrap()
                );
            }
        }

        assert_non_memo_stats_eq(memo.stats(), unmemo.stats());
        assert_eq!(memo.all_tenant_usages(), unmemo.all_tenant_usages());
        assert_eq!(memo.scheduler().snapshot(), unmemo.scheduler().snapshot());
        // 1 (base) + 1 (initial append) + 4 (x holds) + 4 (blocked heads once) + 30 (1-tok appends).
        assert_eq!(memo.stats().trial_ingests, 2 + 2 * 4 + 30);
        assert!(memo.stats().memoized_skips >= 4 * 30);
        assert!(memo.stats().trial_walked_tokens < 10_000);
        memo.check_invariants().unwrap();
        unmemo.check_invariants().unwrap();
    }

    #[test]
    fn trial_walked_tokens_budget_fails_closed_mid_ingest_preserving_invariants() {
        assert_eq!(MAX_TRIAL_WALKED_TOKENS, 16 * (MAX_TOTAL_TOKENS as u64));
        assert_eq!(MAX_TRIAL_WALKED_TOKENS, 16_777_216);

        let mut ts =
            TenantScheduler::new(16, 2, Policy::PrefixLru, FairShareConfig::default()).unwrap();
        ts.register_tenant(TenantConfig {
            tenant_id: "a".to_string(),
            weight: 1,
            hard_quota_blocks: 8,
            soft_quota_blocks: 0,
            base_priority: 1,
        })
        .unwrap();

        // Prime near the ceiling: 5 tokens remaining, so a 10-token ADMIT (bs=2) can walk at
        // most 2 chunks (4 tokens) and must fail closed on chunk 3 before walking token 6.
        ts.stats.trial_walked_tokens = MAX_TRIAL_WALKED_TOKENS - 5;
        ts.enqueue_with_source(
            "a",
            Command::Admit {
                seq_id: "s1".to_string(),
                tokens: vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            },
            None,
            Some(99),
            Some(12),
        )
        .unwrap();

        let err = ts.schedule_tick().unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrLimitTrialWork);
        assert_eq!(err.code.stage(), 7);
        assert_eq!(err.code.exit_code(), 3);
        assert_eq!(ts.last_error_source(), (Some(99), Some(12)));
        assert_eq!(ts.stats().trial_walked_tokens, MAX_TRIAL_WALKED_TOKENS - 1);
        assert_eq!(ts.total_queued(), 1);
        assert_eq!(ts.scheduler().active_seq_count(), 0);
        ts.check_invariants().unwrap();
    }

    #[test]
    fn append_quota_post_check_handles_freed_and_recycled_exclusive_partial_tail() {
        let cfg = FairShareConfig::default();
        let mut memo = TenantScheduler::new(4, 2, Policy::PrefixLru, cfg.clone()).unwrap();
        let mut unmemo = TenantScheduler::new(4, 2, Policy::PrefixLru, cfg).unwrap();
        unmemo.set_memoization_enabled(false);

        for ts in [&mut memo, &mut unmemo] {
            ts.register_tenant(TenantConfig {
                tenant_id: "a".to_string(),
                weight: 1,
                hard_quota_blocks: 3,
                soft_quota_blocks: 0,
                base_priority: 5,
            })
            .unwrap();
            ts.register_tenant(TenantConfig {
                tenant_id: "b".to_string(),
                weight: 1,
                hard_quota_blocks: 4,
                soft_quota_blocks: 0,
                base_priority: 7,
            })
            .unwrap();

            // `b` pins sealed block [1, 2] at slot 0.
            ts.enqueue(
                "b",
                Command::Admit {
                    seq_id: "b1".to_string(),
                    tokens: vec![1, 2],
                },
                None,
            )
            .unwrap();
            // `a` pins exclusive partial tail [1] at slot 1 and sealed [9, 9] at slot 2.
            ts.enqueue(
                "a",
                Command::Admit {
                    seq_id: "a1".to_string(),
                    tokens: vec![1],
                },
                None,
            )
            .unwrap();
            ts.enqueue(
                "a",
                Command::Admit {
                    seq_id: "a2".to_string(),
                    tokens: vec![9, 9],
                },
                None,
            )
            .unwrap();
        }
        for _ in 0..3 {
            assert_eq!(
                memo.schedule_tick().unwrap(),
                unmemo.schedule_tick().unwrap()
            );
        }

        // Appending [2, 3, 4, 5, 6] to a1 merges [1, 2] into slot 0, frees exclusive tail slot 1,
        // and immediately recycles slot 1 for [3, 4] plus slot 3 for [5, 6] -> 4 blocks > quota 3.
        for ts in [&mut memo, &mut unmemo] {
            ts.enqueue(
                "a",
                Command::Append {
                    seq_id: "a1".to_string(),
                    tokens: vec![2, 3, 4, 5, 6],
                },
                None,
            )
            .unwrap();
        }
        let tm = memo.schedule_tick().unwrap();
        let tu = unmemo.schedule_tick().unwrap();
        assert_eq!(tm, tu);
        assert!(tm.served.is_none());
        assert_eq!(tm.quota_deferrals, 1);

        // Releasing a2 drops `a`'s pinned count to 1, allowing the recycled-tail append (3 blocks <= 3).
        for ts in [&mut memo, &mut unmemo] {
            ts.enqueue(
                "a",
                Command::Release {
                    seq_id: "a2".to_string(),
                },
                None,
            )
            .unwrap();
        }
        let dm = memo.drain(8).unwrap();
        let du = unmemo.drain(8).unwrap();
        assert_eq!(dm, du);
        assert!(matches!(dm, DrainStatus::Completed { .. }));
        assert_eq!(memo.tenant_usage("a").unwrap().attributed_blocks, 3);
        assert_eq!(memo.all_tenant_usages(), unmemo.all_tenant_usages());
        assert_eq!(memo.scheduler().snapshot(), unmemo.scheduler().snapshot());
        memo.check_invariants().unwrap();
        unmemo.check_invariants().unwrap();
    }
}
