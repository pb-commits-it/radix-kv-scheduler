//! O(1) CoW radix-trie KV-block pool, deterministic eviction policies, and bounded LIFO UndoLog.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use crate::error::{ErrorCode, InvariantError, SchedError};
use crate::grammar::{Command, MAX_ACTIVE_LEASES, MAX_ACTIVE_SEQS, MAX_BLOCK_SIZE, MAX_CAPACITY};
use crate::model::{
    BlockId, ChainHash, PartialTailBlock, Policy, SchedulerSnapshot, SealedBlock, SeqHandle, Slot,
    SlotSnapshot, StateSummary, Stats, StepOutcome, TokenId,
};
use crate::sha256::{chain_hash, GENESIS_HASH};

#[cfg(any(
    feature = "mutants",
    feature = "mutant-d1",
    feature = "mutant-d2",
    feature = "mutant-d3",
    feature = "mutant-d4",
    feature = "mutant-d5",
    feature = "mutant-d6",
    feature = "mutant-d7"
))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mutant {
    D1FlatEvictionInPrefixLru,
    D2UnchainedBlockLookup,
    D3NoUndoRollback,
    D4BoolPinFlag,
    D5SharedMutableTail,
    D6EagerFullPoolOomCheck,
    D7AncestorWalkOnFork,
}

#[cfg(any(
    feature = "mutants",
    feature = "mutant-d1",
    feature = "mutant-d2",
    feature = "mutant-d3",
    feature = "mutant-d4",
    feature = "mutant-d5",
    feature = "mutant-d6",
    feature = "mutant-d7"
))]
#[allow(unreachable_code)]
fn compile_time_mutant() -> Option<Mutant> {
    #[cfg(feature = "mutant-d1")]
    return Some(Mutant::D1FlatEvictionInPrefixLru);
    #[cfg(feature = "mutant-d2")]
    return Some(Mutant::D2UnchainedBlockLookup);
    #[cfg(feature = "mutant-d3")]
    return Some(Mutant::D3NoUndoRollback);
    #[cfg(feature = "mutant-d4")]
    return Some(Mutant::D4BoolPinFlag);
    #[cfg(feature = "mutant-d5")]
    return Some(Mutant::D5SharedMutableTail);
    #[cfg(feature = "mutant-d6")]
    return Some(Mutant::D6EagerFullPoolOomCheck);
    #[cfg(feature = "mutant-d7")]
    return Some(Mutant::D7AncestorWalkOnFork);
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedEventKind {
    PrefixHit,
    SealDedupMerge,
    MissAllocated,
    InPlacePromoted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedEvent {
    pub kind: SealedEventKind,
    pub chain_hash: ChainHash,
    pub parent_hash: ChainHash,
    pub tokens: Vec<TokenId>,
    pub depth: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvictedBlock {
    pub chain_hash: ChainHash,
    pub parent_hash: ChainHash,
    pub tokens: Vec<TokenId>,
    pub depth: u32,
    pub lru_clock: u64,
    pub orphaned: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvariantWork {
    pub slots_visited: u64,
    pub chain_hashes_verified: u64,
}

/// Deterministic per-trial ingest telemetry and walked-token budget tracker used by
/// [`crate::tenant::TenantScheduler`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrialIngestInfo {
    pub oom_shortfall: u64,
    pub walked_tokens: u64,
    pub deepest_pinned: Option<(BlockId, ChainHash)>,
    prior_walked_tokens: u64,
    max_walked_tokens: u64,
}

impl TrialIngestInfo {
    pub(crate) fn new(prior_walked_tokens: u64, max_walked_tokens: u64) -> Self {
        Self {
            oom_shortfall: 1,
            walked_tokens: 0,
            deepest_pinned: None,
            prior_walked_tokens,
            max_walked_tokens,
        }
    }

    fn charge_walked(&mut self, tokens: u64) -> Result<(), SchedError> {
        let next_local = self
            .walked_tokens
            .checked_add(tokens)
            .ok_or_else(|| overflow_err("trial_walked_tokens"))?;
        let next_total = self
            .prior_walked_tokens
            .checked_add(next_local)
            .ok_or_else(|| overflow_err("trial_walked_tokens"))?;
        if next_total > self.max_walked_tokens {
            return Err(SchedError::new(
                ErrorCode::ErrLimitTrialWork,
                format!(
                    "trial ingest walked tokens {next_total} exceeds MAX_TRIAL_WALKED_TOKENS ({})",
                    self.max_walked_tokens
                ),
            ));
        }
        self.walked_tokens = next_local;
        Ok(())
    }
}

#[derive(Default)]
struct CommitTrace {
    sealed_events: Vec<SealedEvent>,
    evicted_blocks: Vec<EvictedBlock>,
}

enum UndoAction {
    RestoreSeq {
        seq_id: String,
        prev: Option<SeqHandle>,
    },
    InsertFree(BlockId),
    RemoveFree(BlockId),
    InsertRootChild(ChainHash, BlockId),
    RemoveRootChild(ChainHash, BlockId),
    InsertFlatCandidate(u64, BlockId),
    RemoveFlatCandidate(u64, BlockId),
    InsertPrefixCandidate(u64, Reverse<u32>, BlockId),
    RemovePrefixCandidate(u64, Reverse<u32>, BlockId),
    RestoreSlot {
        block_id: BlockId,
        prev: Slot,
    },
    RestorePartialTokens {
        block_id: BlockId,
        prev_len: usize,
    },
    RestoreCowRefs {
        block_id: BlockId,
        prev: u32,
    },
    RestoreSealedDirectPins {
        block_id: BlockId,
        prev: u32,
    },
    RestoreSealedPinnedChildren {
        block_id: BlockId,
        prev: u32,
    },
    RestoreSealedLruClock {
        block_id: BlockId,
        prev: u64,
    },
    InsertParentChildEdge {
        parent_id: BlockId,
        child_id: BlockId,
        child_hash: ChainHash,
    },
    RemoveParentChildEdge {
        parent_id: BlockId,
        child_id: BlockId,
        child_hash: ChainHash,
    },
    /// Compact structural orphan delta for FlatLru rollback (never clones `Vec<TokenId>`).
    RestoreOrphanedNode {
        block_id: BlockId,
        prev_parent_id: Option<BlockId>,
        prev_children: Vec<(ChainHash, BlockId)>,
    },
    IncReachableHash(ChainHash),
    DecReachableHash(ChainHash),
}

fn overflow_err(ctx: &str) -> SchedError {
    SchedError::new(
        ErrorCode::ErrArithOverflow,
        format!("arithmetic overflow: {ctx}"),
    )
}

pub struct Scheduler {
    capacity: u32,
    block_size: u32,
    policy: Policy,
    slots: Vec<Slot>,
    free_blocks: BTreeSet<BlockId>,
    root_children: BTreeSet<(ChainHash, BlockId)>,
    reachable_hash_counts: BTreeMap<ChainHash, u32>,
    flat_candidates: BTreeSet<(u64, BlockId)>,
    prefix_candidates: BTreeSet<(u64, Reverse<u32>, BlockId)>,
    seqs: BTreeMap<String, SeqHandle>,
    leases: BTreeMap<String, BlockId>,
    clock: u64,
    alloc_seq: u64,
    committed_input_tokens: u64,
    stats: Stats,
    #[cfg(any(
        feature = "mutants",
        feature = "mutant-d1",
        feature = "mutant-d2",
        feature = "mutant-d3",
        feature = "mutant-d4",
        feature = "mutant-d5",
        feature = "mutant-d6",
        feature = "mutant-d7"
    ))]
    mutant: Option<Mutant>,
}

impl Scheduler {
    pub fn new(capacity: u32, block_size: u32, policy: Policy) -> Result<Self, SchedError> {
        if !(1..=MAX_CAPACITY).contains(&capacity) {
            return Err(SchedError::new(
                ErrorCode::ErrLimitCapacity,
                format!("capacity {capacity} outside 1..={MAX_CAPACITY}"),
            ));
        }
        if !(1..=MAX_BLOCK_SIZE).contains(&block_size) {
            return Err(SchedError::new(
                ErrorCode::ErrLimitBlockSize,
                format!("block_size {block_size} outside 1..={MAX_BLOCK_SIZE}"),
            ));
        }
        let slots = vec![Slot::Free; capacity as usize];
        let free_blocks: BTreeSet<BlockId> = (0..capacity).collect();
        Ok(Self {
            capacity,
            block_size,
            policy,
            slots,
            free_blocks,
            root_children: BTreeSet::new(),
            reachable_hash_counts: BTreeMap::new(),
            flat_candidates: BTreeSet::new(),
            prefix_candidates: BTreeSet::new(),
            seqs: BTreeMap::new(),
            leases: BTreeMap::new(),
            clock: 0,
            alloc_seq: 0,
            committed_input_tokens: 0,
            stats: Stats::default(),
            #[cfg(any(
                feature = "mutants",
                feature = "mutant-d1",
                feature = "mutant-d2",
                feature = "mutant-d3",
                feature = "mutant-d4",
                feature = "mutant-d5",
                feature = "mutant-d6",
                feature = "mutant-d7"
            ))]
            mutant: compile_time_mutant(),
        })
    }

    #[cfg(feature = "mutants")]
    pub fn new_with_mutant(
        capacity: u32,
        block_size: u32,
        policy: Policy,
        mutant: Mutant,
    ) -> Result<Self, SchedError> {
        let mut s = Self::new(capacity, block_size, policy)?;
        s.mutant = Some(mutant);
        Ok(s)
    }

    #[cfg(any(
        feature = "mutants",
        feature = "mutant-d1",
        feature = "mutant-d2",
        feature = "mutant-d3",
        feature = "mutant-d4",
        feature = "mutant-d5",
        feature = "mutant-d6",
        feature = "mutant-d7"
    ))]
    fn is_mutant(&self, m: Mutant) -> bool {
        self.mutant == Some(m)
    }

    pub fn capacity(&self) -> u32 {
        self.capacity
    }

    pub fn block_size(&self) -> u32 {
        self.block_size
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    pub fn clock(&self) -> u64 {
        self.clock
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    pub fn free_block_count(&self) -> u32 {
        u32::try_from(self.free_blocks.len()).unwrap_or(u32::MAX)
    }

    pub fn active_seq_count(&self) -> usize {
        self.seqs.len()
    }

    pub fn active_lease_count(&self) -> usize {
        self.leases.len()
    }

    pub fn seq_ids(&self) -> Vec<&str> {
        self.seqs.keys().map(String::as_str).collect()
    }

    pub fn lease_ids(&self) -> Vec<&str> {
        self.leases.keys().map(String::as_str).collect()
    }

    pub fn lease_tip(&self, lease_id: &str) -> Option<BlockId> {
        self.leases.get(lease_id).copied()
    }

    /// Iteratively walks `tip -> parent_id -> ... -> None` without recursion.
    pub fn block_ancestor_chain(&self, tip: BlockId) -> Vec<BlockId> {
        let mut chain = Vec::new();
        let mut cur = Some(tip);
        let limit = self.slots.len();
        while let Some(id) = cur {
            if chain.len() >= limit {
                break;
            }
            match self.slots.get(id as usize) {
                Some(Slot::Sealed(b)) => {
                    chain.push(id);
                    cur = b.parent_id;
                }
                _ => break,
            }
        }
        chain
    }

    /// Iteratively inserts `tip` and all its ancestors into `out`, stopping early upon hitting
    /// an already-present ancestor (whose ancestors are already in `out`).
    pub fn collect_ancestor_chain_into(&self, tip: BlockId, out: &mut BTreeSet<BlockId>) {
        let mut cur = Some(tip);
        let mut steps = 0usize;
        let limit = self.slots.len();
        while let Some(id) = cur {
            if steps >= limit || !out.insert(id) {
                break;
            }
            steps += 1;
            cur = match self.slots.get(id as usize) {
                Some(Slot::Sealed(b)) => b.parent_id,
                _ => None,
            };
        }
    }

    /// Returns all physical blocks pinned by `seq_id` (sealed ancestor chain + optional partial tail).
    pub fn seq_pinned_blocks(&self, seq_id: &str) -> Option<Vec<BlockId>> {
        let handle = self.seqs.get(seq_id)?;
        let mut blocks = match handle.tip {
            Some(tip) => self.block_ancestor_chain(tip),
            None => Vec::new(),
        };
        if let Some(tail) = handle.tail {
            blocks.push(tail);
        }
        Some(blocks)
    }

    /// Inserts all physical blocks pinned by `seq_id` into `out`, short-circuiting shared ancestors.
    pub fn collect_seq_pinned_into(&self, seq_id: &str, out: &mut BTreeSet<BlockId>) -> bool {
        let Some(handle) = self.seqs.get(seq_id) else {
            return false;
        };
        if let Some(tip) = handle.tip {
            self.collect_ancestor_chain_into(tip, out);
        }
        if let Some(tail) = handle.tail {
            out.insert(tail);
        }
        true
    }

    /// Returns the exact set of all currently pinned physical blocks (sealed pinned + all partial tails).
    pub fn all_pinned_block_ids(&self) -> BTreeSet<BlockId> {
        let mut out = BTreeSet::new();
        for (i, slot) in self.slots.iter().enumerate() {
            let bid = u32::try_from(i).unwrap_or(u32::MAX);
            match slot {
                Slot::Sealed(b) if b.is_pinned() => {
                    out.insert(bid);
                }
                Slot::Partial(_) => {
                    out.insert(bid);
                }
                _ => {}
            }
        }
        out
    }

    /// Returns true if any non-orphaned sealed block currently carries `hash`.
    pub fn contains_reachable_hash(&self, hash: ChainHash) -> bool {
        self.reachable_hash_counts.contains_key(&hash)
    }

    /// Strictly iterative read-only aligned prefix walk returning the number of matching
    /// consecutive full blocks cached from the trie root (zero state mutation).
    pub fn probe_prefix_hit_blocks(&self, tokens: &[TokenId]) -> u32 {
        let bs = self.block_size as usize;
        let mut cursor = 0usize;
        let mut cur_tip: Option<BlockId> = None;
        let mut parent_hash = GENESIS_HASH;
        let mut hits: u32 = 0;

        while tokens.len().saturating_sub(cursor) >= bs {
            let chunk = &tokens[cursor..cursor + bs];
            let target_hash = chain_hash(&parent_hash, self.block_size, chunk);
            let Some(cid) = self.find_reachable_child(cur_tip, target_hash, chunk) else {
                break;
            };
            hits = hits.saturating_add(1);
            cur_tip = Some(cid);
            parent_hash = target_hash;
            cursor += bs;
        }
        hits
    }

    /// Returns the exact count of currently pinned physical blocks (pinned sealed + partial tails)
    /// in `O(1)` time using the slot partition `capacity == free + unpinned_sealed + pinned`.
    pub fn pinned_block_count(&self) -> u32 {
        let free = u32::try_from(self.free_blocks.len()).unwrap_or(u32::MAX);
        let unpinned = u32::try_from(self.flat_candidates.len()).unwrap_or(u32::MAX);
        self.capacity.saturating_sub(free).saturating_sub(unpinned)
    }

    /// Returns the exact count of currently free or unpinned sealed slots in `O(1)` time.
    pub fn unpinned_slot_count(&self) -> u32 {
        let free = u32::try_from(self.free_blocks.len()).unwrap_or(u32::MAX);
        let unpinned = u32::try_from(self.flat_candidates.len()).unwrap_or(u32::MAX);
        free.saturating_add(unpinned)
    }

    /// Returns `(tokens_len, cow_refs)` for `seq_id`'s current partial tail block, if present.
    pub(crate) fn seq_tail_info(&self, seq_id: &str) -> Option<(usize, u32)> {
        let tid = self.seqs.get(seq_id)?.tail?;
        match self.slots.get(tid as usize)? {
            Slot::Partial(p) => Some((p.tokens.len(), p.cow_refs)),
            _ => None,
        }
    }

    /// Returns true if `bid` currently holds a reachable (non-orphaned), pinned sealed block
    /// carrying `expected_hash`.
    pub(crate) fn is_pinned_sealed_with_hash(
        &self,
        bid: BlockId,
        expected_hash: ChainHash,
    ) -> bool {
        matches!(
            self.slots.get(bid as usize),
            Some(Slot::Sealed(b)) if !b.orphaned && b.is_pinned() && b.chain_hash == expected_hash
        )
    }

    /// Returns `(tip, exclusive_tail_block_id)` for `seq_id`, where `exclusive_tail_block_id` is
    /// `Some(tid)` iff `seq_id` currently owns a partial tail with `cow_refs == 1`.
    pub(crate) fn seq_tip_and_exclusive_tail(
        &self,
        seq_id: &str,
    ) -> (Option<BlockId>, Option<BlockId>) {
        let Some(h) = self.seqs.get(seq_id) else {
            return (None, None);
        };
        let exclusive_tail = h.tail.filter(|&tid| {
            matches!(self.slots.get(tid as usize), Some(Slot::Partial(p)) if p.cow_refs == 1)
        });
        (h.tip, exclusive_tail)
    }

    /// Counts distinct blocks newly pinned by `seq_id` outside `existing_pinned` (treating
    /// `excluded_old_tail` as absent from `existing_pinned` when an exclusive partial tail may
    /// have been promoted, freed, or recycled during `Append`), in `O(newly_added_blocks)` time.
    pub(crate) fn count_seq_newly_pinned(
        &self,
        seq_id: &str,
        existing_pinned: &BTreeSet<BlockId>,
        stop_tip: Option<BlockId>,
        excluded_old_tail: Option<BlockId>,
    ) -> usize {
        let Some(handle) = self.seqs.get(seq_id) else {
            return 0;
        };
        let in_base =
            |bid: BlockId| excluded_old_tail != Some(bid) && existing_pinned.contains(&bid);
        let mut added = 0usize;
        let mut cur = handle.tip;
        while let Some(bid) = cur {
            if Some(bid) == stop_tip || in_base(bid) {
                break;
            }
            added += 1;
            cur = match self.slots.get(bid as usize) {
                Some(Slot::Sealed(b)) => b.parent_id,
                _ => None,
            };
        }
        if let Some(tid) = handle.tail {
            if !in_base(tid) {
                added += 1;
            }
        }
        added
    }

    fn inc_reachable_hash(&mut self, hash: ChainHash) {
        let count = self.reachable_hash_counts.entry(hash).or_insert(0);
        *count += 1;
    }

    fn dec_reachable_hash(&mut self, hash: ChainHash) {
        if let Some(count) = self.reachable_hash_counts.get_mut(&hash) {
            if *count <= 1 {
                self.reachable_hash_counts.remove(&hash);
            } else {
                *count -= 1;
            }
        }
    }

    pub fn apply(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
    ) -> Result<StepOutcome, SchedError> {
        self.apply_checked(cmd, allow_oom_refusal, |_| Ok(()))
    }

    /// Executes `cmd` through the unified transaction path and returns post-commit
    /// sealed-block and eviction trace events. On `Err` or uncommitted OOM refusal,
    /// trace vectors are empty (zero leaked events on rollback).
    pub fn apply_with_trace(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
    ) -> Result<(StepOutcome, Vec<SealedEvent>, Vec<EvictedBlock>), SchedError> {
        let mut trace = CommitTrace::default();
        let outcome =
            self.apply_internal(cmd, allow_oom_refusal, |_| Ok(()), Some(&mut trace), None)?;
        if !outcome.committed {
            return Ok((outcome, Vec::new(), Vec::new()));
        }
        Ok((outcome, trace.sealed_events, trace.evicted_blocks))
    }

    /// Executes `cmd` through the unified transaction path and invokes `post_check(self)`
    /// immediately before commit. If `post_check` returns `Err(e)`, rolls back all mutations
    /// atomically with zero side effects.
    pub fn apply_checked<F>(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
        post_check: F,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        self.apply_internal(cmd, allow_oom_refusal, post_check, None, None)
    }

    pub(crate) fn apply_checked_with_trial_info<F>(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
        trial_info: &mut TrialIngestInfo,
        post_check: F,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        self.apply_internal(cmd, allow_oom_refusal, post_check, None, Some(trial_info))
    }

    fn apply_internal<F>(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
        post_check: F,
        trace: Option<&mut CommitTrace>,
        trial_info: Option<&mut TrialIngestInfo>,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        match cmd {
            Command::Admit { seq_id, tokens } => self.apply_admit(
                seq_id,
                tokens,
                allow_oom_refusal,
                post_check,
                trace,
                trial_info,
            ),
            Command::Append { seq_id, tokens } => self.apply_append(
                seq_id,
                tokens,
                allow_oom_refusal,
                post_check,
                trace,
                trial_info,
            ),
            Command::Fork {
                src_seq_id,
                dst_seq_id,
            } => self.apply_fork(src_seq_id, dst_seq_id, post_check),
            Command::Pin { lease_id, seq_id } => self.apply_pin(lease_id, seq_id, post_check),
            Command::Unpin { lease_id } => {
                post_check(self)?;
                self.apply_unpin(lease_id)
            }
            Command::Release { seq_id } => {
                post_check(self)?;
                self.apply_release(seq_id)
            }
        }
    }

    fn apply_admit<F>(
        &mut self,
        seq_id: &str,
        tokens: &[TokenId],
        allow_oom_refusal: bool,
        post_check: F,
        trace: Option<&mut CommitTrace>,
        trial_info: Option<&mut TrialIngestInfo>,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        // Precheck (1): duplicate active seq_id.
        if self.seqs.contains_key(seq_id) {
            return Err(SchedError::new(
                ErrorCode::ErrDuplicateSeq,
                format!("sequence {seq_id} is already active"),
            ));
        }
        // Precheck (2): active sequence cap.
        if self.seqs.len() >= MAX_ACTIVE_SEQS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitActiveSeqs,
                format!("active sequences reached MAX_ACTIVE_SEQS ({MAX_ACTIVE_SEQS})"),
            ));
        }

        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;
        let tok_len_u64 = u64::try_from(tokens.len()).map_err(|_| overflow_err("tokens.len"))?;
        let next_committed = self
            .committed_input_tokens
            .checked_add(tok_len_u64)
            .ok_or_else(|| overflow_err("committed_input_tokens"))?;

        let saved_stats = self.stats.clone();
        let saved_clock = self.clock;
        let saved_alloc_seq = self.alloc_seq;
        let saved_committed = self.committed_input_tokens;

        let mut undo = Vec::new();
        undo.push(UndoAction::RestoreSeq {
            seq_id: seq_id.to_string(),
            prev: None,
        });
        self.seqs.insert(
            seq_id.to_string(),
            SeqHandle {
                tip: None,
                tail: None,
                total_tokens: 0,
            },
        );

        match self.ingest_tokens(seq_id, tokens, next_tick, &mut undo, trace, trial_info) {
            Ok(()) => {
                if let Err(err) = post_check(self) {
                    self.rollback_transaction(
                        undo,
                        saved_stats,
                        saved_clock,
                        saved_alloc_seq,
                        saved_committed,
                    );
                    return Err(err);
                }
                self.clock = next_tick;
                self.committed_input_tokens = next_committed;
                self.stats.commands_executed = next_cmds;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops: 0,
                })
            }
            Err(err) => {
                self.rollback_transaction(
                    undo,
                    saved_stats,
                    saved_clock,
                    saved_alloc_seq,
                    saved_committed,
                );
                if err.code == ErrorCode::ErrOomAllPinned && allow_oom_refusal {
                    self.stats.oom_refusals = self
                        .stats
                        .oom_refusals
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("oom_refusals"))?;
                    return Ok(StepOutcome {
                        committed: false,
                        clock: self.clock,
                        fork_pin_ops: 0,
                    });
                }
                Err(err)
            }
        }
    }

    fn apply_append<F>(
        &mut self,
        seq_id: &str,
        tokens: &[TokenId],
        allow_oom_refusal: bool,
        post_check: F,
        trace: Option<&mut CommitTrace>,
        trial_info: Option<&mut TrialIngestInfo>,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        // Precheck (1): unknown seq_id.
        let prev_handle = match self.seqs.get(seq_id) {
            Some(h) => h.clone(),
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrUnknownSeq,
                    format!("unknown sequence {seq_id}"),
                ));
            }
        };
        // Precheck (2): total_tokens overflow.
        let tok_len_u64 = u64::try_from(tokens.len()).map_err(|_| overflow_err("tokens.len"))?;
        prev_handle
            .total_tokens
            .checked_add(tok_len_u64)
            .ok_or_else(|| overflow_err("seq.total_tokens"))?;

        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;
        let next_committed = self
            .committed_input_tokens
            .checked_add(tok_len_u64)
            .ok_or_else(|| overflow_err("committed_input_tokens"))?;

        let saved_stats = self.stats.clone();
        let saved_clock = self.clock;
        let saved_alloc_seq = self.alloc_seq;
        let saved_committed = self.committed_input_tokens;

        let mut undo = Vec::new();
        undo.push(UndoAction::RestoreSeq {
            seq_id: seq_id.to_string(),
            prev: Some(prev_handle),
        });

        match self.ingest_tokens(seq_id, tokens, next_tick, &mut undo, trace, trial_info) {
            Ok(()) => {
                if let Err(err) = post_check(self) {
                    self.rollback_transaction(
                        undo,
                        saved_stats,
                        saved_clock,
                        saved_alloc_seq,
                        saved_committed,
                    );
                    return Err(err);
                }
                self.clock = next_tick;
                self.committed_input_tokens = next_committed;
                self.stats.commands_executed = next_cmds;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops: 0,
                })
            }
            Err(err) => {
                self.rollback_transaction(
                    undo,
                    saved_stats,
                    saved_clock,
                    saved_alloc_seq,
                    saved_committed,
                );
                if err.code == ErrorCode::ErrOomAllPinned && allow_oom_refusal {
                    self.stats.oom_refusals = self
                        .stats
                        .oom_refusals
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("oom_refusals"))?;
                    return Ok(StepOutcome {
                        committed: false,
                        clock: self.clock,
                        fork_pin_ops: 0,
                    });
                }
                Err(err)
            }
        }
    }

    fn apply_fork<F>(
        &mut self,
        src_seq_id: &str,
        dst_seq_id: &str,
        post_check: F,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        // Precheck (1): unknown src_seq_id.
        let src = match self.seqs.get(src_seq_id) {
            Some(h) => h.clone(),
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrUnknownSeq,
                    format!("unknown source sequence {src_seq_id}"),
                ));
            }
        };
        // Precheck (2): duplicate dst_seq_id (including src == dst).
        if self.seqs.contains_key(dst_seq_id) {
            return Err(SchedError::new(
                ErrorCode::ErrDuplicateSeq,
                format!("destination sequence {dst_seq_id} is already active"),
            ));
        }
        // Precheck (3): MAX_ACTIVE_SEQS.
        if self.seqs.len() >= MAX_ACTIVE_SEQS {
            return Err(SchedError::new(
                ErrorCode::ErrLimitActiveSeqs,
                format!("active sequences reached MAX_ACTIVE_SEQS ({MAX_ACTIVE_SEQS})"),
            ));
        }
        // Precheck (4): checked direct_pins + 1 and cow_refs + 1.
        let new_tip_pins = if let Some(tip_id) = src.tip {
            match &self.slots[tip_id as usize] {
                Slot::Sealed(b) => Some((
                    tip_id,
                    b.direct_pins
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("direct_pins"))?,
                )),
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "corrupt tip slot",
                    ));
                }
            }
        } else {
            None
        };
        let new_tail_refs = if let Some(tail_id) = src.tail {
            match &self.slots[tail_id as usize] {
                Slot::Partial(p) => Some((
                    tail_id,
                    p.cow_refs
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("cow_refs"))?,
                )),
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "corrupt tail slot",
                    ));
                }
            }
        } else {
            None
        };

        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;
        let next_forks = self
            .stats
            .forks
            .checked_add(1)
            .ok_or_else(|| overflow_err("forks"))?;

        // Commit O(1): zero ancestor walks, zero allocations, does not alter lru_clock.
        let mut fork_pin_ops: u64 = 0;
        if let Some((tip_id, pins)) = new_tip_pins {
            if let Slot::Sealed(b) = &mut self.slots[tip_id as usize] {
                b.direct_pins = pins;
            }
            #[cfg(any(
                feature = "mutants",
                feature = "mutant-d1",
                feature = "mutant-d2",
                feature = "mutant-d3",
                feature = "mutant-d4",
                feature = "mutant-d5",
                feature = "mutant-d6",
                feature = "mutant-d7"
            ))]
            if self.is_mutant(Mutant::D7AncestorWalkOnFork) {
                let mut cur = Some(tip_id);
                while let Some(id) = cur {
                    fork_pin_ops += 1;
                    cur = match &self.slots[id as usize] {
                        Slot::Sealed(b) => b.parent_id,
                        _ => None,
                    };
                }
            } else {
                fork_pin_ops += 1;
            }
            #[cfg(not(any(
                feature = "mutants",
                feature = "mutant-d1",
                feature = "mutant-d2",
                feature = "mutant-d3",
                feature = "mutant-d4",
                feature = "mutant-d5",
                feature = "mutant-d6",
                feature = "mutant-d7"
            )))]
            {
                fork_pin_ops += 1;
            }
        }
        if let Some((tail_id, refs)) = new_tail_refs {
            if let Slot::Partial(p) = &mut self.slots[tail_id as usize] {
                p.cow_refs = refs;
            }
            fork_pin_ops += 1;
        }
        self.seqs.insert(dst_seq_id.to_string(), src);
        if let Err(err) = post_check(self) {
            self.seqs.remove(dst_seq_id);
            if let Some((tip_id, pins)) = new_tip_pins {
                if let Slot::Sealed(b) = &mut self.slots[tip_id as usize] {
                    b.direct_pins = pins.saturating_sub(1);
                }
            }
            if let Some((tail_id, refs)) = new_tail_refs {
                if let Slot::Partial(p) = &mut self.slots[tail_id as usize] {
                    p.cow_refs = refs.saturating_sub(1);
                }
            }
            return Err(err);
        }
        self.clock = next_tick;
        self.stats.commands_executed = next_cmds;
        self.stats.forks = next_forks;

        Ok(StepOutcome {
            committed: true,
            clock: self.clock,
            fork_pin_ops,
        })
    }

    fn apply_pin<F>(
        &mut self,
        lease_id: &str,
        seq_id: &str,
        post_check: F,
    ) -> Result<StepOutcome, SchedError>
    where
        F: FnOnce(&Scheduler) -> Result<(), SchedError>,
    {
        // Precheck (1): duplicate lease_id.
        if self.leases.contains_key(lease_id) {
            return Err(SchedError::new(
                ErrorCode::ErrDuplicateLease,
                format!("lease {lease_id} is already active"),
            ));
        }
        // Precheck (2): unknown seq_id.
        let seq = match self.seqs.get(seq_id) {
            Some(h) => h,
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrUnknownSeq,
                    format!("unknown sequence {seq_id}"),
                ));
            }
        };
        // Precheck (3): MAX_ACTIVE_LEASES.
        if self.leases.len() >= MAX_ACTIVE_LEASES {
            return Err(SchedError::new(
                ErrorCode::ErrLimitActiveLeases,
                format!("active leases reached MAX_ACTIVE_LEASES ({MAX_ACTIVE_LEASES})"),
            ));
        }
        // Precheck (4): seq.tip.is_none() -> ERR_NO_SEALED_PREFIX.
        let tip_id = match seq.tip {
            Some(id) => id,
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrNoSealedPrefix,
                    format!("sequence {seq_id} has no sealed prefix block to pin"),
                ));
            }
        };
        // Precheck (5): checked direct_pins + 1.
        let new_pins = match &self.slots[tip_id as usize] {
            Slot::Sealed(b) => b
                .direct_pins
                .checked_add(1)
                .ok_or_else(|| overflow_err("direct_pins"))?,
            _ => {
                return Err(SchedError::new(
                    ErrorCode::ErrInvariantViolation,
                    "corrupt tip slot",
                ));
            }
        };

        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;

        // Commit O(1): tip already pinned by seq, zero ancestor walk.
        if let Slot::Sealed(b) = &mut self.slots[tip_id as usize] {
            b.direct_pins = new_pins;
        }
        self.leases.insert(lease_id.to_string(), tip_id);
        if let Err(err) = post_check(self) {
            self.leases.remove(lease_id);
            if let Slot::Sealed(b) = &mut self.slots[tip_id as usize] {
                b.direct_pins = new_pins.saturating_sub(1);
            }
            return Err(err);
        }
        self.clock = next_tick;
        self.stats.commands_executed = next_cmds;

        Ok(StepOutcome {
            committed: true,
            clock: self.clock,
            fork_pin_ops: 0,
        })
    }

    fn apply_unpin(&mut self, lease_id: &str) -> Result<StepOutcome, SchedError> {
        let Some(&bid) = self.leases.get(lease_id) else {
            return Err(SchedError::new(
                ErrorCode::ErrUnknownLease,
                format!("unknown lease {lease_id}"),
            ));
        };
        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;

        self.leases.remove(lease_id);
        #[cfg(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        ))]
        if self.is_mutant(Mutant::D4BoolPinFlag) {
            self.unpin_block_d4_bool(bid);
        } else {
            self.unpin_block(bid, None);
        }
        #[cfg(not(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        )))]
        {
            self.unpin_block(bid, None);
        }

        self.clock = next_tick;
        self.stats.commands_executed = next_cmds;

        Ok(StepOutcome {
            committed: true,
            clock: self.clock,
            fork_pin_ops: 0,
        })
    }

    fn apply_release(&mut self, seq_id: &str) -> Result<StepOutcome, SchedError> {
        let Some(handle) = self.seqs.get(seq_id).cloned() else {
            return Err(SchedError::new(
                ErrorCode::ErrUnknownSeq,
                format!("unknown sequence {seq_id}"),
            ));
        };
        let next_tick = self
            .clock
            .checked_add(1)
            .ok_or_else(|| overflow_err("clock"))?;
        let next_cmds = self
            .stats
            .commands_executed
            .checked_add(1)
            .ok_or_else(|| overflow_err("commands_executed"))?;

        let will_free_tail = if let Some(tid) = handle.tail {
            matches!(&self.slots[tid as usize], Slot::Partial(p) if p.cow_refs == 1)
        } else {
            false
        };
        let next_freed = if will_free_tail {
            self.stats
                .blocks_freed
                .checked_add(1)
                .ok_or_else(|| overflow_err("blocks_freed"))?
        } else {
            self.stats.blocks_freed
        };

        self.seqs.remove(seq_id);
        if let Some(tid) = handle.tail {
            let zero_refs = match &mut self.slots[tid as usize] {
                Slot::Partial(p) => {
                    p.cow_refs = p.cow_refs.saturating_sub(1);
                    p.cow_refs == 0
                }
                _ => false,
            };
            if zero_refs {
                self.slots[tid as usize] = Slot::Free;
                self.free_blocks.insert(tid);
            }
        }
        if let Some(bid) = handle.tip {
            self.unpin_block(bid, None);
        }

        self.clock = next_tick;
        self.stats.commands_executed = next_cmds;
        self.stats.blocks_freed = next_freed;

        Ok(StepOutcome {
            committed: true,
            clock: self.clock,
            fork_pin_ops: 0,
        })
    }

    fn ingest_tokens(
        &mut self,
        seq_id: &str,
        tokens: &[TokenId],
        tick: u64,
        undo: &mut Vec<UndoAction>,
        mut trace: Option<&mut CommitTrace>,
        mut trial_info: Option<&mut TrialIngestInfo>,
    ) -> Result<(), SchedError> {
        let bs = self.block_size as usize;
        let mut cursor: usize = 0;
        let mut hit_pinned_prefix = true;

        // Step A: existing unsealed partial tail block.
        let initial_tail = self.seqs.get(seq_id).and_then(|s| s.tail);
        if let Some(tid) = initial_tail {
            let (existing, cow_refs, parent_tip) = match &self.slots[tid as usize] {
                Slot::Partial(p) => (p.tokens.len(), p.cow_refs, p.parent_tip),
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "expected Partial slot for seq.tail",
                    ));
                }
            };

            if existing + tokens.len() < bs {
                #[cfg(any(
                    feature = "mutants",
                    feature = "mutant-d1",
                    feature = "mutant-d2",
                    feature = "mutant-d3",
                    feature = "mutant-d4",
                    feature = "mutant-d5",
                    feature = "mutant-d6",
                    feature = "mutant-d7"
                ))]
                let skip_cow_split = self.is_mutant(Mutant::D5SharedMutableTail);
                #[cfg(not(any(
                    feature = "mutants",
                    feature = "mutant-d1",
                    feature = "mutant-d2",
                    feature = "mutant-d3",
                    feature = "mutant-d4",
                    feature = "mutant-d5",
                    feature = "mutant-d6",
                    feature = "mutant-d7"
                )))]
                let skip_cow_split = false;

                if let Some(ti) = trial_info.as_deref_mut() {
                    let walked = if cow_refs == 1 || skip_cow_split {
                        tokens.len() as u64
                    } else {
                        (existing + tokens.len()) as u64
                    };
                    ti.charge_walked(walked)?;
                }

                if cow_refs == 1 || skip_cow_split {
                    undo.push(UndoAction::RestorePartialTokens {
                        block_id: tid,
                        prev_len: existing,
                    });
                    if let Slot::Partial(p) = &mut self.slots[tid as usize] {
                        p.tokens.extend_from_slice(tokens);
                    }
                    self.stats.tokens_computed = self
                        .stats
                        .tokens_computed
                        .checked_add(tokens.len() as u64)
                        .ok_or_else(|| overflow_err("tokens_computed"))?;
                } else {
                    // CoW split into a freshly allocated PartialTailBlock.
                    let new_tid = match self.alloc_physical_block(undo, trace.as_deref_mut()) {
                        Ok(id) => id,
                        Err(err) => {
                            if err.code == ErrorCode::ErrOomAllPinned {
                                if let Some(ti) = trial_info.as_deref_mut() {
                                    ti.oom_shortfall = 1;
                                }
                            }
                            return Err(err);
                        }
                    };
                    let mut combined = match &self.slots[tid as usize] {
                        Slot::Partial(p) => {
                            let mut v = Vec::with_capacity(existing + tokens.len());
                            v.extend_from_slice(&p.tokens);
                            v
                        }
                        _ => unreachable!(),
                    };
                    combined.extend_from_slice(tokens);

                    let prev_new_slot = std::mem::replace(
                        &mut self.slots[new_tid as usize],
                        Slot::Partial(PartialTailBlock {
                            block_id: new_tid,
                            parent_tip,
                            tokens: combined,
                            cow_refs: 1,
                            alloc_seq: self.alloc_seq,
                        }),
                    );
                    undo.push(UndoAction::RestoreSlot {
                        block_id: new_tid,
                        prev: prev_new_slot,
                    });

                    undo.push(UndoAction::RestoreCowRefs {
                        block_id: tid,
                        prev: cow_refs,
                    });
                    if let Slot::Partial(p) = &mut self.slots[tid as usize] {
                        p.cow_refs = cow_refs - 1;
                    }
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.tail = Some(new_tid);
                    }

                    self.stats.blocks_allocated = self
                        .stats
                        .blocks_allocated
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("blocks_allocated"))?;
                    self.stats.cow_splits = self
                        .stats
                        .cow_splits
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("cow_splits"))?;
                    self.stats.cow_copied_tokens = self
                        .stats
                        .cow_copied_tokens
                        .checked_add(existing as u64)
                        .ok_or_else(|| overflow_err("cow_copied_tokens"))?;
                    self.stats.tokens_computed = self
                        .stats
                        .tokens_computed
                        .checked_add(tokens.len() as u64)
                        .ok_or_else(|| overflow_err("tokens_computed"))?;
                }

                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.total_tokens = s
                        .total_tokens
                        .checked_add(tokens.len() as u64)
                        .ok_or_else(|| overflow_err("seq.total_tokens"))?;
                }
                return Ok(());
            } else {
                // Seal partial tail with `need = B - existing` tokens.
                #[cfg(any(
                    feature = "mutants",
                    feature = "mutant-d1",
                    feature = "mutant-d2",
                    feature = "mutant-d3",
                    feature = "mutant-d4",
                    feature = "mutant-d5",
                    feature = "mutant-d6",
                    feature = "mutant-d7"
                ))]
                if self.is_mutant(Mutant::D6EagerFullPoolOomCheck)
                    && self.free_blocks.is_empty()
                    && self.evictable_count() == 0
                {
                    return Err(SchedError::new(
                        ErrorCode::ErrOomAllPinned,
                        "eager full-pool OOM mutant (D6)",
                    ));
                }

                if let Some(ti) = trial_info.as_deref_mut() {
                    ti.charge_walked(bs as u64)?;
                }

                let need = bs - existing;
                let mut full_toks = Vec::with_capacity(bs);
                if let Slot::Partial(p) = &self.slots[tid as usize] {
                    full_toks.extend_from_slice(&p.tokens);
                }
                full_toks.extend_from_slice(&tokens[..need]);

                self.stats.tokens_computed = self
                    .stats
                    .tokens_computed
                    .checked_add(need as u64)
                    .ok_or_else(|| overflow_err("tokens_computed"))?;

                let cur_tip = self.seqs.get(seq_id).and_then(|s| s.tip);
                let (parent_hash, depth) = self.parent_hash_and_depth(cur_tip)?;
                let target_hash = chain_hash(&parent_hash, self.block_size, &full_toks);
                let found = self.find_reachable_child(cur_tip, target_hash, &full_toks);
                if let Some(ti) = trial_info.as_deref_mut() {
                    if let Some(c) = found {
                        if matches!(&self.slots[c as usize], Slot::Sealed(b) if b.is_pinned()) {
                            ti.deepest_pinned = Some((c, target_hash));
                        } else {
                            hit_pinned_prefix = false;
                        }
                    } else {
                        hit_pinned_prefix = false;
                    }
                }

                if let Some(c) = found {
                    // Seal-dedup merge into existing trie block `c`.
                    self.pin_block(c, undo)?;
                    self.set_sealed_lru_clock(c, tick, undo);
                    if let Some(old_tip) = cur_tip {
                        self.unpin_block(old_tip, Some(undo));
                    }
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.tip = Some(c);
                        s.tail = None;
                    }
                    if cow_refs == 1 {
                        let prev_slot =
                            std::mem::replace(&mut self.slots[tid as usize], Slot::Free);
                        undo.push(UndoAction::RestoreSlot {
                            block_id: tid,
                            prev: prev_slot,
                        });
                        self.free_blocks.insert(tid);
                        undo.push(UndoAction::RemoveFree(tid));
                        self.stats.blocks_freed = self
                            .stats
                            .blocks_freed
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("blocks_freed"))?;
                    } else {
                        undo.push(UndoAction::RestoreCowRefs {
                            block_id: tid,
                            prev: cow_refs,
                        });
                        if let Slot::Partial(p) = &mut self.slots[tid as usize] {
                            p.cow_refs = cow_refs - 1;
                        }
                    }
                    self.stats.seal_dedup_merges = self
                        .stats
                        .seal_dedup_merges
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("seal_dedup_merges"))?;
                    if let Some(tr) = trace.as_deref_mut() {
                        tr.sealed_events.push(SealedEvent {
                            kind: SealedEventKind::SealDedupMerge,
                            chain_hash: target_hash,
                            parent_hash,
                            tokens: full_toks,
                            depth,
                        });
                    }
                } else if cow_refs == 1 {
                    // In-place promotion (0 allocations).
                    let old_alloc_seq = match &self.slots[tid as usize] {
                        Slot::Partial(p) => p.alloc_seq,
                        _ => unreachable!(),
                    };
                    if let Some(tr) = trace.as_deref_mut() {
                        tr.sealed_events.push(SealedEvent {
                            kind: SealedEventKind::InPlacePromoted,
                            chain_hash: target_hash,
                            parent_hash,
                            tokens: full_toks.clone(),
                            depth,
                        });
                    }
                    let new_sealed = SealedBlock {
                        block_id: tid,
                        parent_id: cur_tip,
                        parent_hash,
                        chain_hash: target_hash,
                        tokens: full_toks,
                        depth,
                        lru_clock: tick,
                        direct_pins: 1,
                        pinned_children: 0,
                        children: BTreeSet::new(),
                        children_by_hash: BTreeSet::new(),
                        orphaned: false,
                        alloc_seq: old_alloc_seq,
                    };
                    let prev_slot =
                        std::mem::replace(&mut self.slots[tid as usize], Slot::Sealed(new_sealed));
                    undo.push(UndoAction::RestoreSlot {
                        block_id: tid,
                        prev: prev_slot,
                    });
                    self.attach_new_pinned_sealed(cur_tip, tid, target_hash, undo)?;
                    if let Some(old_tip) = cur_tip {
                        self.unpin_block(old_tip, Some(undo));
                    }
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.tip = Some(tid);
                        s.tail = None;
                    }
                    self.stats.block_misses = self
                        .stats
                        .block_misses
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("block_misses"))?;
                } else {
                    // CoW seal (cow_refs > 1): allocate new physical block for sealed page.
                    let new_bid = match self.alloc_physical_block(undo, trace.as_deref_mut()) {
                        Ok(id) => id,
                        Err(err) => {
                            if err.code == ErrorCode::ErrOomAllPinned {
                                if let Some(ti) = trial_info.as_deref_mut() {
                                    let rem_blocks = (tokens.len() - need).div_ceil(bs) as u64;
                                    ti.oom_shortfall = 1u64.saturating_add(rem_blocks);
                                }
                            }
                            return Err(err);
                        }
                    };
                    if let Some(tr) = trace.as_deref_mut() {
                        tr.sealed_events.push(SealedEvent {
                            kind: SealedEventKind::MissAllocated,
                            chain_hash: target_hash,
                            parent_hash,
                            tokens: full_toks.clone(),
                            depth,
                        });
                    }
                    let new_sealed = SealedBlock {
                        block_id: new_bid,
                        parent_id: cur_tip,
                        parent_hash,
                        chain_hash: target_hash,
                        tokens: full_toks,
                        depth,
                        lru_clock: tick,
                        direct_pins: 1,
                        pinned_children: 0,
                        children: BTreeSet::new(),
                        children_by_hash: BTreeSet::new(),
                        orphaned: false,
                        alloc_seq: self.alloc_seq,
                    };
                    let prev_slot = std::mem::replace(
                        &mut self.slots[new_bid as usize],
                        Slot::Sealed(new_sealed),
                    );
                    undo.push(UndoAction::RestoreSlot {
                        block_id: new_bid,
                        prev: prev_slot,
                    });
                    self.attach_new_pinned_sealed(cur_tip, new_bid, target_hash, undo)?;
                    if let Some(old_tip) = cur_tip {
                        self.unpin_block(old_tip, Some(undo));
                    }
                    undo.push(UndoAction::RestoreCowRefs {
                        block_id: tid,
                        prev: cow_refs,
                    });
                    if let Slot::Partial(p) = &mut self.slots[tid as usize] {
                        p.cow_refs = cow_refs - 1;
                    }
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.tip = Some(new_bid);
                        s.tail = None;
                    }
                    self.stats.blocks_allocated = self
                        .stats
                        .blocks_allocated
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("blocks_allocated"))?;
                    self.stats.cow_splits = self
                        .stats
                        .cow_splits
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("cow_splits"))?;
                    self.stats.cow_copied_tokens = self
                        .stats
                        .cow_copied_tokens
                        .checked_add(existing as u64)
                        .ok_or_else(|| overflow_err("cow_copied_tokens"))?;
                    self.stats.block_misses = self
                        .stats
                        .block_misses
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("block_misses"))?;
                }

                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.total_tokens = s
                        .total_tokens
                        .checked_add(need as u64)
                        .ok_or_else(|| overflow_err("seq.total_tokens"))?;
                }
                cursor += need;
            }
        }

        // Step B: aligned full B-token chunks while remaining >= B.
        while tokens.len() - cursor >= bs {
            if let Some(ti) = trial_info.as_deref_mut() {
                ti.charge_walked(bs as u64)?;
            }
            let chunk = &tokens[cursor..cursor + bs];
            let cur_tip = self.seqs.get(seq_id).and_then(|s| s.tip);
            let (parent_hash, depth) = self.parent_hash_and_depth(cur_tip)?;
            let target_hash = chain_hash(&parent_hash, self.block_size, chunk);
            let found = self.find_reachable_child(cur_tip, target_hash, chunk);
            if hit_pinned_prefix {
                if let Some(ti) = trial_info.as_deref_mut() {
                    if let Some(c) = found {
                        if matches!(&self.slots[c as usize], Slot::Sealed(b) if b.is_pinned()) {
                            ti.deepest_pinned = Some((c, target_hash));
                        } else {
                            hit_pinned_prefix = false;
                        }
                    } else {
                        hit_pinned_prefix = false;
                    }
                }
            }

            if let Some(c) = found {
                // Prefix hit.
                self.pin_block(c, undo)?;
                self.set_sealed_lru_clock(c, tick, undo);
                if let Some(old_tip) = cur_tip {
                    self.unpin_block(old_tip, Some(undo));
                }
                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.tip = Some(c);
                }
                self.stats.block_hits = self
                    .stats
                    .block_hits
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("block_hits"))?;
                self.stats.tokens_hit = self
                    .stats
                    .tokens_hit
                    .checked_add(bs as u64)
                    .ok_or_else(|| overflow_err("tokens_hit"))?;
                if let Some(tr) = trace.as_deref_mut() {
                    tr.sealed_events.push(SealedEvent {
                        kind: SealedEventKind::PrefixHit,
                        chain_hash: target_hash,
                        parent_hash,
                        tokens: chunk.to_vec(),
                        depth,
                    });
                }
            } else {
                // Prefix miss: allocate and seal new trie block.
                let new_bid = match self.alloc_physical_block(undo, trace.as_deref_mut()) {
                    Ok(id) => id,
                    Err(err) => {
                        if err.code == ErrorCode::ErrOomAllPinned {
                            if let Some(ti) = trial_info.as_deref_mut() {
                                ti.oom_shortfall =
                                    ((tokens.len() - cursor).div_ceil(bs) as u64).max(1);
                            }
                        }
                        return Err(err);
                    }
                };
                if let Some(tr) = trace.as_deref_mut() {
                    tr.sealed_events.push(SealedEvent {
                        kind: SealedEventKind::MissAllocated,
                        chain_hash: target_hash,
                        parent_hash,
                        tokens: chunk.to_vec(),
                        depth,
                    });
                }
                let new_sealed = SealedBlock {
                    block_id: new_bid,
                    parent_id: cur_tip,
                    parent_hash,
                    chain_hash: target_hash,
                    tokens: chunk.to_vec(),
                    depth,
                    lru_clock: tick,
                    direct_pins: 1,
                    pinned_children: 0,
                    children: BTreeSet::new(),
                    children_by_hash: BTreeSet::new(),
                    orphaned: false,
                    alloc_seq: self.alloc_seq,
                };
                let prev_slot =
                    std::mem::replace(&mut self.slots[new_bid as usize], Slot::Sealed(new_sealed));
                undo.push(UndoAction::RestoreSlot {
                    block_id: new_bid,
                    prev: prev_slot,
                });
                self.attach_new_pinned_sealed(cur_tip, new_bid, target_hash, undo)?;
                if let Some(old_tip) = cur_tip {
                    self.unpin_block(old_tip, Some(undo));
                }
                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.tip = Some(new_bid);
                }
                self.stats.blocks_allocated = self
                    .stats
                    .blocks_allocated
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("blocks_allocated"))?;
                self.stats.block_misses = self
                    .stats
                    .block_misses
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("block_misses"))?;
                self.stats.tokens_computed = self
                    .stats
                    .tokens_computed
                    .checked_add(bs as u64)
                    .ok_or_else(|| overflow_err("tokens_computed"))?;
            }

            if let Some(s) = self.seqs.get_mut(seq_id) {
                s.total_tokens = s
                    .total_tokens
                    .checked_add(bs as u64)
                    .ok_or_else(|| overflow_err("seq.total_tokens"))?;
            }
            cursor += bs;
        }

        // Step C: trailing 1..B tokens into a fresh PartialTailBlock.
        if cursor < tokens.len() {
            let rem = &tokens[cursor..];
            if let Some(ti) = trial_info.as_deref_mut() {
                ti.charge_walked(rem.len() as u64)?;
            }
            let cur_tip = self.seqs.get(seq_id).and_then(|s| s.tip);
            let new_tid = match self.alloc_physical_block(undo, trace) {
                Ok(id) => id,
                Err(err) => {
                    if err.code == ErrorCode::ErrOomAllPinned {
                        if let Some(ti) = trial_info {
                            ti.oom_shortfall = 1;
                        }
                    }
                    return Err(err);
                }
            };
            let prev_slot = std::mem::replace(
                &mut self.slots[new_tid as usize],
                Slot::Partial(PartialTailBlock {
                    block_id: new_tid,
                    parent_tip: cur_tip,
                    tokens: rem.to_vec(),
                    cow_refs: 1,
                    alloc_seq: self.alloc_seq,
                }),
            );
            undo.push(UndoAction::RestoreSlot {
                block_id: new_tid,
                prev: prev_slot,
            });
            if let Some(s) = self.seqs.get_mut(seq_id) {
                s.tail = Some(new_tid);
                s.total_tokens = s
                    .total_tokens
                    .checked_add(rem.len() as u64)
                    .ok_or_else(|| overflow_err("seq.total_tokens"))?;
            }
            self.stats.blocks_allocated = self
                .stats
                .blocks_allocated
                .checked_add(1)
                .ok_or_else(|| overflow_err("blocks_allocated"))?;
            self.stats.tokens_computed = self
                .stats
                .tokens_computed
                .checked_add(rem.len() as u64)
                .ok_or_else(|| overflow_err("tokens_computed"))?;
        }

        Ok(())
    }

    fn parent_hash_and_depth(
        &self,
        parent: Option<BlockId>,
    ) -> Result<(ChainHash, u32), SchedError> {
        match parent {
            None => Ok((GENESIS_HASH, 1)),
            Some(pid) => match &self.slots[pid as usize] {
                Slot::Sealed(b) => {
                    let depth = b
                        .depth
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("block depth"))?;
                    Ok((b.chain_hash, depth))
                }
                _ => Err(SchedError::new(
                    ErrorCode::ErrInvariantViolation,
                    "parent slot is not Sealed",
                )),
            },
        }
    }

    fn find_reachable_child(
        &self,
        parent: Option<BlockId>,
        target_hash: ChainHash,
        target_tokens: &[TokenId],
    ) -> Option<BlockId> {
        #[cfg(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        ))]
        if self.is_mutant(Mutant::D2UnchainedBlockLookup) {
            for slot in &self.slots {
                if let Slot::Sealed(b) = slot {
                    if !b.orphaned && b.tokens.as_slice() == target_tokens {
                        return Some(b.block_id);
                    }
                }
            }
            return None;
        }

        let range_start = (target_hash, 0u32);
        let range_end = (target_hash, u32::MAX);
        let index: &BTreeSet<(ChainHash, BlockId)> = match parent {
            None => &self.root_children,
            Some(pid) => match &self.slots[pid as usize] {
                Slot::Sealed(b) => &b.children_by_hash,
                _ => return None,
            },
        };
        for &(h, cid) in index.range(range_start..=range_end) {
            if let Slot::Sealed(child) = &self.slots[cid as usize] {
                if !child.orphaned
                    && child.chain_hash == h
                    && child.tokens.as_slice() == target_tokens
                {
                    return Some(cid);
                }
            }
        }
        None
    }

    fn attach_new_pinned_sealed(
        &mut self,
        parent: Option<BlockId>,
        child_id: BlockId,
        child_hash: ChainHash,
        undo: &mut Vec<UndoAction>,
    ) -> Result<(), SchedError> {
        self.inc_reachable_hash(child_hash);
        undo.push(UndoAction::DecReachableHash(child_hash));
        match parent {
            None => {
                self.root_children.insert((child_hash, child_id));
                undo.push(UndoAction::RemoveRootChild(child_hash, child_id));
                Ok(())
            }
            Some(pid) => {
                // Insert edge on parent and increment parent's pinned_children (child is born pinned).
                let (
                    was_pinned,
                    old_pc,
                    old_clock,
                    was_leaf,
                    parent_depth,
                    parent_orphaned,
                    next_parent,
                ) = match &mut self.slots[pid as usize] {
                    Slot::Sealed(p) => {
                        let wp = p.is_pinned();
                        let wl = p.children.is_empty();
                        let opc = p.pinned_children;
                        let npc = opc
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("pinned_children"))?;
                        p.children.insert(child_id);
                        p.children_by_hash.insert((child_hash, child_id));
                        p.pinned_children = npc;
                        (wp, opc, p.lru_clock, wl, p.depth, p.orphaned, p.parent_id)
                    }
                    _ => {
                        return Err(SchedError::new(
                            ErrorCode::ErrInvariantViolation,
                            "parent slot is not Sealed",
                        ));
                    }
                };
                undo.push(UndoAction::RemoveParentChildEdge {
                    parent_id: pid,
                    child_id,
                    child_hash,
                });
                undo.push(UndoAction::RestoreSealedPinnedChildren {
                    block_id: pid,
                    prev: old_pc,
                });
                if !was_pinned {
                    if self.flat_candidates.remove(&(old_clock, pid)) {
                        undo.push(UndoAction::InsertFlatCandidate(old_clock, pid));
                    }
                    if !parent_orphaned
                        && was_leaf
                        && self
                            .prefix_candidates
                            .remove(&(old_clock, Reverse(parent_depth), pid))
                    {
                        undo.push(UndoAction::InsertPrefixCandidate(
                            old_clock,
                            Reverse(parent_depth),
                            pid,
                        ));
                    }
                    self.propagate_pin_upward(next_parent, undo)?;
                }
                Ok(())
            }
        }
    }

    fn pin_block(&mut self, bid: BlockId, undo: &mut Vec<UndoAction>) -> Result<(), SchedError> {
        let (was_pinned, old_direct, clk, depth, orphaned, is_leaf, parent_id) =
            match &mut self.slots[bid as usize] {
                Slot::Sealed(b) => {
                    let wp = b.is_pinned();
                    let od = b.direct_pins;
                    let nd = od
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("direct_pins"))?;
                    b.direct_pins = nd;
                    (
                        wp,
                        od,
                        b.lru_clock,
                        b.depth,
                        b.orphaned,
                        b.children.is_empty(),
                        b.parent_id,
                    )
                }
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "pin_block on non-Sealed slot",
                    ));
                }
            };
        undo.push(UndoAction::RestoreSealedDirectPins {
            block_id: bid,
            prev: old_direct,
        });
        if !was_pinned {
            if self.flat_candidates.remove(&(clk, bid)) {
                undo.push(UndoAction::InsertFlatCandidate(clk, bid));
            }
            if !orphaned && is_leaf && self.prefix_candidates.remove(&(clk, Reverse(depth), bid)) {
                undo.push(UndoAction::InsertPrefixCandidate(clk, Reverse(depth), bid));
            }
            self.propagate_pin_upward(parent_id, undo)?;
        }
        Ok(())
    }

    /// Strictly iterative upward pin propagation (`O(depth)` worst-case, `O(1)` amortized).
    fn propagate_pin_upward(
        &mut self,
        mut cur_opt: Option<BlockId>,
        undo: &mut Vec<UndoAction>,
    ) -> Result<(), SchedError> {
        while let Some(cur) = cur_opt {
            let (cur_was_pinned, old_pc, clk, next_parent) = match &mut self.slots[cur as usize] {
                Slot::Sealed(cblk) => {
                    let wp = cblk.is_pinned();
                    let opc = cblk.pinned_children;
                    let npc = opc
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("pinned_children"))?;
                    cblk.pinned_children = npc;
                    (wp, opc, cblk.lru_clock, cblk.parent_id)
                }
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "ancestor slot is not Sealed",
                    ));
                }
            };
            undo.push(UndoAction::RestoreSealedPinnedChildren {
                block_id: cur,
                prev: old_pc,
            });
            if cur_was_pinned {
                break;
            }
            if self.flat_candidates.remove(&(clk, cur)) {
                undo.push(UndoAction::InsertFlatCandidate(clk, cur));
            }
            cur_opt = next_parent;
        }
        Ok(())
    }

    /// Strictly iterative downward/upward unpin propagation.
    fn unpin_block(&mut self, bid: BlockId, mut undo: Option<&mut Vec<UndoAction>>) {
        let (now_unpinned, old_direct, clk, depth, orphaned, is_leaf, parent_id) =
            match &mut self.slots[bid as usize] {
                Slot::Sealed(b) => {
                    let od = b.direct_pins;
                    b.direct_pins = od.saturating_sub(1);
                    (
                        !b.is_pinned(),
                        od,
                        b.lru_clock,
                        b.depth,
                        b.orphaned,
                        b.children.is_empty(),
                        b.parent_id,
                    )
                }
                _ => return,
            };
        if let Some(ref mut u) = undo {
            u.push(UndoAction::RestoreSealedDirectPins {
                block_id: bid,
                prev: old_direct,
            });
        }
        if !now_unpinned {
            return;
        }
        if self.flat_candidates.insert((clk, bid)) {
            if let Some(ref mut u) = undo {
                u.push(UndoAction::RemoveFlatCandidate(clk, bid));
            }
        }
        if !orphaned && is_leaf && self.prefix_candidates.insert((clk, Reverse(depth), bid)) {
            if let Some(ref mut u) = undo {
                u.push(UndoAction::RemovePrefixCandidate(clk, Reverse(depth), bid));
            }
        }

        let mut cur_opt = parent_id;
        while let Some(cur) = cur_opt {
            let (still_pinned, old_pc, cur_clk, next_parent) = match &mut self.slots[cur as usize] {
                Slot::Sealed(cblk) => {
                    let opc = cblk.pinned_children;
                    cblk.pinned_children = opc.saturating_sub(1);
                    (cblk.is_pinned(), opc, cblk.lru_clock, cblk.parent_id)
                }
                _ => break,
            };
            if let Some(ref mut u) = undo {
                u.push(UndoAction::RestoreSealedPinnedChildren {
                    block_id: cur,
                    prev: old_pc,
                });
            }
            if still_pinned {
                break;
            }
            if self.flat_candidates.insert((cur_clk, cur)) {
                if let Some(ref mut u) = undo {
                    u.push(UndoAction::RemoveFlatCandidate(cur_clk, cur));
                }
            }
            cur_opt = next_parent;
        }
    }

    #[cfg(any(
        feature = "mutants",
        feature = "mutant-d1",
        feature = "mutant-d2",
        feature = "mutant-d3",
        feature = "mutant-d4",
        feature = "mutant-d5",
        feature = "mutant-d6",
        feature = "mutant-d7"
    ))]
    fn unpin_block_d4_bool(&mut self, bid: BlockId) {
        let (was_pinned, now_unpinned, clk, depth, orphaned, is_leaf, parent_id) =
            match &mut self.slots[bid as usize] {
                Slot::Sealed(b) => {
                    let wp = b.is_pinned();
                    b.direct_pins = 0;
                    (
                        wp,
                        !b.is_pinned(),
                        b.lru_clock,
                        b.depth,
                        b.orphaned,
                        b.children.is_empty(),
                        b.parent_id,
                    )
                }
                _ => return,
            };
        if !was_pinned || !now_unpinned {
            return;
        }
        self.flat_candidates.insert((clk, bid));
        if !orphaned && is_leaf {
            self.prefix_candidates.insert((clk, Reverse(depth), bid));
        }
        let mut cur_opt = parent_id;
        while let Some(cur) = cur_opt {
            let (still_pinned, cur_clk, next_parent) = match &mut self.slots[cur as usize] {
                Slot::Sealed(cblk) => {
                    cblk.pinned_children = cblk.pinned_children.saturating_sub(1);
                    (cblk.is_pinned(), cblk.lru_clock, cblk.parent_id)
                }
                _ => break,
            };
            if still_pinned {
                break;
            }
            self.flat_candidates.insert((cur_clk, cur));
            cur_opt = next_parent;
        }
    }

    fn set_sealed_lru_clock(&mut self, bid: BlockId, tick: u64, undo: &mut Vec<UndoAction>) {
        if let Slot::Sealed(b) = &mut self.slots[bid as usize] {
            let old = b.lru_clock;
            if old != tick {
                b.lru_clock = tick;
                undo.push(UndoAction::RestoreSealedLruClock {
                    block_id: bid,
                    prev: old,
                });
            }
        }
    }

    #[cfg(any(
        feature = "mutants",
        feature = "mutant-d1",
        feature = "mutant-d2",
        feature = "mutant-d3",
        feature = "mutant-d4",
        feature = "mutant-d5",
        feature = "mutant-d6",
        feature = "mutant-d7"
    ))]
    fn evictable_count(&self) -> usize {
        match self.policy {
            Policy::FlatLru => self.flat_candidates.len(),
            Policy::PrefixLru => {
                if self.is_mutant(Mutant::D1FlatEvictionInPrefixLru) {
                    self.flat_candidates.len()
                } else {
                    self.prefix_candidates.len()
                }
            }
        }
    }

    fn alloc_physical_block(
        &mut self,
        undo: &mut Vec<UndoAction>,
        trace: Option<&mut CommitTrace>,
    ) -> Result<BlockId, SchedError> {
        if let Some(&bid) = self.free_blocks.iter().next() {
            let next_alloc = self
                .alloc_seq
                .checked_add(1)
                .ok_or_else(|| overflow_err("alloc_seq"))?;
            self.free_blocks.remove(&bid);
            undo.push(UndoAction::InsertFree(bid));
            self.alloc_seq = next_alloc;
            return Ok(bid);
        }

        // Select eviction victim according to Policy (I6).
        #[cfg(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        ))]
        let effective_policy = if self.is_mutant(Mutant::D1FlatEvictionInPrefixLru) {
            Policy::FlatLru
        } else {
            self.policy
        };
        #[cfg(not(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        )))]
        let effective_policy = self.policy;

        let victim = match effective_policy {
            Policy::FlatLru => self.flat_candidates.iter().next().map(|&(_, bid)| bid),
            Policy::PrefixLru => self.prefix_candidates.iter().next().map(|&(_, _, bid)| bid),
        };
        let v = match victim {
            Some(bid) => bid,
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrOomAllPinned,
                    "all physical blocks are pinned; no eviction victim available",
                ));
            }
        };

        let next_evictions = self
            .stats
            .evictions
            .checked_add(1)
            .ok_or_else(|| overflow_err("evictions"))?;
        let next_alloc = self
            .alloc_seq
            .checked_add(1)
            .ok_or_else(|| overflow_err("alloc_seq"))?;

        let (v_clk, v_depth, v_orphaned, v_parent, v_hash, v_children): (
            u64,
            u32,
            bool,
            Option<BlockId>,
            ChainHash,
            Vec<BlockId>,
        ) = match &self.slots[v as usize] {
            Slot::Sealed(b) => (
                b.lru_clock,
                b.depth,
                b.orphaned,
                b.parent_id,
                b.chain_hash,
                b.children.iter().copied().collect(),
            ),
            _ => {
                return Err(SchedError::new(
                    ErrorCode::ErrInvariantViolation,
                    "eviction victim is not Sealed",
                ));
            }
        };

        // Remove victim from candidate indices.
        if self.flat_candidates.remove(&(v_clk, v)) {
            undo.push(UndoAction::InsertFlatCandidate(v_clk, v));
        }
        if !v_orphaned
            && v_children.is_empty()
            && self.prefix_candidates.remove(&(v_clk, Reverse(v_depth), v))
        {
            undo.push(UndoAction::InsertPrefixCandidate(
                v_clk,
                Reverse(v_depth),
                v,
            ));
        }

        // Detach victim from parent / root_children if reachable.
        if !v_orphaned {
            self.dec_reachable_hash(v_hash);
            undo.push(UndoAction::IncReachableHash(v_hash));
            match v_parent {
                None => {
                    if self.root_children.remove(&(v_hash, v)) {
                        undo.push(UndoAction::InsertRootChild(v_hash, v));
                    }
                }
                Some(pid) => {
                    let parent_became_leaf_candidate = match &mut self.slots[pid as usize] {
                        Slot::Sealed(p) => {
                            p.children.remove(&v);
                            p.children_by_hash.remove(&(v_hash, v));
                            if !p.orphaned && !p.is_pinned() && p.children.is_empty() {
                                Some((p.lru_clock, Reverse(p.depth), pid))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    undo.push(UndoAction::InsertParentChildEdge {
                        parent_id: pid,
                        child_id: v,
                        child_hash: v_hash,
                    });
                    if let Some((pclk, pdepth, pid_val)) = parent_became_leaf_candidate {
                        if self.prefix_candidates.insert((pclk, pdepth, pid_val)) {
                            undo.push(UndoAction::RemovePrefixCandidate(pclk, pdepth, pid_val));
                        }
                    }
                }
            }
        }

        // If victim has children (FlatLru internal eviction), iteratively detach all descendants
        // via explicit stack, logging compact structural deltas without cloning token Vecs.
        if !v_children.is_empty() {
            let mut stack = v_children;
            let mut detached_count: u64 = 0;
            while let Some(d) = stack.pop() {
                let (d_clk, d_depth, d_hash, was_leaf_cand, prev_parent_id, prev_children) =
                    match &mut self.slots[d as usize] {
                        Slot::Sealed(dblk) => {
                            for &ch in &dblk.children {
                                stack.push(ch);
                            }
                            let wlc =
                                !dblk.orphaned && !dblk.is_pinned() && dblk.children.is_empty();
                            let pp = dblk.parent_id;
                            let pc: Vec<(ChainHash, BlockId)> =
                                dblk.children_by_hash.iter().copied().collect();
                            let dh = dblk.chain_hash;
                            dblk.parent_id = None;
                            dblk.children.clear();
                            dblk.children_by_hash.clear();
                            dblk.orphaned = true;
                            (dblk.lru_clock, dblk.depth, dh, wlc, pp, pc)
                        }
                        _ => continue,
                    };
                self.dec_reachable_hash(d_hash);
                undo.push(UndoAction::IncReachableHash(d_hash));
                if was_leaf_cand && self.prefix_candidates.remove(&(d_clk, Reverse(d_depth), d)) {
                    undo.push(UndoAction::InsertPrefixCandidate(
                        d_clk,
                        Reverse(d_depth),
                        d,
                    ));
                }
                undo.push(UndoAction::RestoreOrphanedNode {
                    block_id: d,
                    prev_parent_id,
                    prev_children,
                });
                detached_count = detached_count
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("blocks_orphaned"))?;
            }
            self.stats.prefix_breaks = self
                .stats
                .prefix_breaks
                .checked_add(1)
                .ok_or_else(|| overflow_err("prefix_breaks"))?;
            self.stats.blocks_orphaned = self
                .stats
                .blocks_orphaned
                .checked_add(detached_count)
                .ok_or_else(|| overflow_err("blocks_orphaned"))?;
        }

        // Record evicted block for post-commit trace before moving slot into UndoAction.
        if let Some(tr) = trace {
            if let Slot::Sealed(b) = &self.slots[v as usize] {
                tr.evicted_blocks.push(EvictedBlock {
                    chain_hash: b.chain_hash,
                    parent_hash: b.parent_hash,
                    tokens: b.tokens.clone(),
                    depth: b.depth,
                    lru_clock: b.lru_clock,
                    orphaned: b.orphaned,
                });
            }
        }

        // Replace victim slot with Free (preserving victim's original children inside UndoAction).
        let prev_v = std::mem::replace(&mut self.slots[v as usize], Slot::Free);
        undo.push(UndoAction::RestoreSlot {
            block_id: v,
            prev: prev_v,
        });

        self.stats.evictions = next_evictions;
        self.alloc_seq = next_alloc;
        Ok(v)
    }

    fn rollback_transaction(
        &mut self,
        mut undo: Vec<UndoAction>,
        saved_stats: Stats,
        saved_clock: u64,
        saved_alloc_seq: u64,
        saved_committed: u64,
    ) {
        #[cfg(any(
            feature = "mutants",
            feature = "mutant-d1",
            feature = "mutant-d2",
            feature = "mutant-d3",
            feature = "mutant-d4",
            feature = "mutant-d5",
            feature = "mutant-d6",
            feature = "mutant-d7"
        ))]
        if self.is_mutant(Mutant::D3NoUndoRollback) {
            return;
        }

        while let Some(action) = undo.pop() {
            match action {
                UndoAction::RestoreSeq { seq_id, prev } => match prev {
                    Some(h) => {
                        self.seqs.insert(seq_id, h);
                    }
                    None => {
                        self.seqs.remove(&seq_id);
                    }
                },
                UndoAction::InsertFree(bid) => {
                    self.free_blocks.insert(bid);
                }
                UndoAction::RemoveFree(bid) => {
                    self.free_blocks.remove(&bid);
                }
                UndoAction::InsertRootChild(h, bid) => {
                    self.root_children.insert((h, bid));
                }
                UndoAction::RemoveRootChild(h, bid) => {
                    self.root_children.remove(&(h, bid));
                }
                UndoAction::InsertFlatCandidate(clk, bid) => {
                    self.flat_candidates.insert((clk, bid));
                }
                UndoAction::RemoveFlatCandidate(clk, bid) => {
                    self.flat_candidates.remove(&(clk, bid));
                }
                UndoAction::InsertPrefixCandidate(clk, rdepth, bid) => {
                    self.prefix_candidates.insert((clk, rdepth, bid));
                }
                UndoAction::RemovePrefixCandidate(clk, rdepth, bid) => {
                    self.prefix_candidates.remove(&(clk, rdepth, bid));
                }
                UndoAction::RestoreSlot { block_id, prev } => {
                    self.slots[block_id as usize] = prev;
                }
                UndoAction::RestorePartialTokens { block_id, prev_len } => {
                    if let Slot::Partial(p) = &mut self.slots[block_id as usize] {
                        p.tokens.truncate(prev_len);
                    }
                }
                UndoAction::RestoreCowRefs { block_id, prev } => {
                    if let Slot::Partial(p) = &mut self.slots[block_id as usize] {
                        p.cow_refs = prev;
                    }
                }
                UndoAction::RestoreSealedDirectPins { block_id, prev } => {
                    if let Slot::Sealed(b) = &mut self.slots[block_id as usize] {
                        b.direct_pins = prev;
                    }
                }
                UndoAction::RestoreSealedPinnedChildren { block_id, prev } => {
                    if let Slot::Sealed(b) = &mut self.slots[block_id as usize] {
                        b.pinned_children = prev;
                    }
                }
                UndoAction::RestoreSealedLruClock { block_id, prev } => {
                    if let Slot::Sealed(b) = &mut self.slots[block_id as usize] {
                        b.lru_clock = prev;
                    }
                }
                UndoAction::InsertParentChildEdge {
                    parent_id,
                    child_id,
                    child_hash,
                } => {
                    if let Slot::Sealed(p) = &mut self.slots[parent_id as usize] {
                        p.children.insert(child_id);
                        p.children_by_hash.insert((child_hash, child_id));
                    }
                }
                UndoAction::RemoveParentChildEdge {
                    parent_id,
                    child_id,
                    child_hash,
                } => {
                    if let Slot::Sealed(p) = &mut self.slots[parent_id as usize] {
                        p.children.remove(&child_id);
                        p.children_by_hash.remove(&(child_hash, child_id));
                    }
                }
                UndoAction::RestoreOrphanedNode {
                    block_id,
                    prev_parent_id,
                    prev_children,
                } => {
                    if let Slot::Sealed(b) = &mut self.slots[block_id as usize] {
                        b.orphaned = false;
                        b.parent_id = prev_parent_id;
                        b.children.clear();
                        b.children_by_hash.clear();
                        for (h, cid) in prev_children {
                            b.children.insert(cid);
                            b.children_by_hash.insert((h, cid));
                        }
                    }
                }
                UndoAction::IncReachableHash(h) => {
                    self.inc_reachable_hash(h);
                }
                UndoAction::DecReachableHash(h) => {
                    self.dec_reachable_hash(h);
                }
            }
        }
        self.stats = saved_stats;
        self.clock = saved_clock;
        self.alloc_seq = saved_alloc_seq;
        self.committed_input_tokens = saved_committed;
    }

    pub fn snapshot(&self) -> SchedulerSnapshot {
        let mut live_sealed_reachable: u32 = 0;
        let mut live_sealed_orphaned: u32 = 0;
        let mut live_partial_tail: u32 = 0;
        let mut free: u32 = 0;
        let mut slot_snaps = Vec::with_capacity(self.slots.len());

        for (i, slot) in self.slots.iter().enumerate() {
            let block_id = u32::try_from(i).unwrap_or(u32::MAX);
            match slot {
                Slot::Free => {
                    free += 1;
                    slot_snaps.push(SlotSnapshot::Free { block_id });
                }
                Slot::Sealed(b) => {
                    if b.orphaned {
                        live_sealed_orphaned += 1;
                    } else {
                        live_sealed_reachable += 1;
                    }
                    slot_snaps.push(SlotSnapshot::Sealed {
                        block_id: b.block_id,
                        orphaned: b.orphaned,
                        depth: b.depth,
                        lru_clock: b.lru_clock,
                        pinned: b.is_pinned(),
                        chain_hash: b.chain_hash,
                        tokens: b.tokens.clone(),
                    });
                }
                Slot::Partial(p) => {
                    live_partial_tail += 1;
                    slot_snaps.push(SlotSnapshot::Partial {
                        block_id: p.block_id,
                        tokens: p.tokens.clone(),
                        cow_refs: p.cow_refs,
                    });
                }
            }
        }

        let live_blocks = live_sealed_reachable + live_sealed_orphaned + live_partial_tail;
        let accounted = self
            .stats
            .blocks_freed
            .checked_add(self.stats.evictions)
            .and_then(|fe| self.stats.blocks_allocated.checked_sub(fe));
        let tokens_ok = self
            .stats
            .tokens_hit
            .checked_add(self.stats.tokens_computed)
            == Some(self.committed_input_tokens);
        let conservation_ok = live_blocks + free == self.capacity
            && self.free_blocks.len() == free as usize
            && accounted == Some(u64::from(live_blocks))
            && tokens_ok;

        SchedulerSnapshot {
            capacity: self.capacity,
            block_size: self.block_size,
            policy: self.policy,
            state: StateSummary {
                clock: self.clock,
                live_blocks,
                free_blocks: free,
                live_sealed_reachable,
                live_sealed_orphaned,
                live_partial_tail,
                conservation_ok,
                active_seqs: u32::try_from(self.seqs.len()).unwrap_or(u32::MAX),
                active_leases: u32::try_from(self.leases.len()).unwrap_or(u32::MAX),
            },
            summary: self.stats.clone(),
            hit_rate_bps: self.stats.hit_rate_bps().unwrap_or(0),
            slots: slot_snaps,
        }
    }

    /// Verifies all six formal invariants (I1–I6) iteratively with zero recursion.
    pub fn check_invariants(&self) -> Result<(), InvariantError> {
        self.check_invariants_with_work().map(|_| ())
    }

    /// Verifies all six formal invariants (I1–I6) iteratively and returns deterministic
    /// work counters (slots visited and SHA-256 chain hashes verified).
    pub fn check_invariants_with_work(&self) -> Result<InvariantWork, InvariantError> {
        if self.slots.len() != self.capacity as usize {
            return Err(InvariantError::new("I1: slots.len() != capacity"));
        }

        // I1: Block conservation & token accounting.
        let mut live_sealed_reachable: u32 = 0;
        let mut live_sealed_orphaned: u32 = 0;
        let mut live_partial_tail: u32 = 0;
        let mut free_count: usize = 0;
        let mut chain_hashes_verified: u64 = 0;
        let mut expected_flat = BTreeSet::new();
        let mut expected_prefix = BTreeSet::new();
        let mut expected_root = BTreeSet::new();
        let mut expected_reachable_hashes: BTreeMap<ChainHash, u32> = BTreeMap::new();
        let mut reachable_sealed: Vec<(u32, BlockId)> = Vec::new();

        for (i, slot) in self.slots.iter().enumerate() {
            let bid = u32::try_from(i).map_err(|_| InvariantError::new("I1: slot idx overflow"))?;
            match slot {
                Slot::Free => {
                    free_count += 1;
                }
                Slot::Sealed(b) => {
                    if b.block_id != bid {
                        return Err(InvariantError::new("I3: Sealed.block_id mismatch"));
                    }
                    if b.tokens.len() != self.block_size as usize {
                        return Err(InvariantError::new("I3: Sealed.tokens.len() != block_size"));
                    }
                    if b.depth < 1 {
                        return Err(InvariantError::new("I3: Sealed.depth < 1"));
                    }
                    if b.orphaned {
                        // Orphaned blocks are verified here once; reachable blocks are verified
                        // once in the top-down ancestor-chain pass below.
                        chain_hashes_verified += 1;
                        if b.chain_hash != chain_hash(&b.parent_hash, self.block_size, &b.tokens) {
                            return Err(InvariantError::new(
                                "I5: Sealed.chain_hash != chain_hash(parent_hash, tokens)",
                            ));
                        }
                        live_sealed_orphaned += 1;
                        if b.parent_id.is_some()
                            || !b.children.is_empty()
                            || !b.children_by_hash.is_empty()
                            || b.direct_pins != 0
                            || b.pinned_children != 0
                        {
                            return Err(InvariantError::new(
                                "I3: orphaned block retains parent/children/pins",
                            ));
                        }
                    } else {
                        live_sealed_reachable += 1;
                        *expected_reachable_hashes.entry(b.chain_hash).or_insert(0) += 1;
                        reachable_sealed.push((b.depth, bid));
                        if b.parent_id.is_none() {
                            if b.depth != 1 {
                                return Err(InvariantError::new("I3: root child depth != 1"));
                            }
                            expected_root.insert((b.chain_hash, bid));
                        }
                    }
                    if !b.is_pinned() {
                        expected_flat.insert((b.lru_clock, bid));
                        if !b.orphaned && b.children.is_empty() {
                            expected_prefix.insert((b.lru_clock, Reverse(b.depth), bid));
                        }
                    }
                }
                Slot::Partial(p) => {
                    live_partial_tail += 1;
                    if p.block_id != bid {
                        return Err(InvariantError::new("I3: Partial.block_id mismatch"));
                    }
                    if p.tokens.is_empty() || p.tokens.len() >= self.block_size as usize {
                        return Err(InvariantError::new("I3: Partial.tokens.len() out of range"));
                    }
                    if p.cow_refs == 0 {
                        return Err(InvariantError::new("I2: Partial.cow_refs == 0"));
                    }
                    if let Some(pt) = p.parent_tip {
                        match self.slots.get(pt as usize) {
                            Some(Slot::Sealed(b)) if !b.orphaned && b.is_pinned() => {}
                            _ => {
                                return Err(InvariantError::new(
                                    "I2: Partial.parent_tip does not point to pinned reachable Sealed",
                                ));
                            }
                        }
                    }
                }
            }
        }

        let live_blocks = live_sealed_reachable + live_sealed_orphaned + live_partial_tail;
        let free = u32::try_from(free_count)
            .map_err(|_| InvariantError::new("I1: free count overflow"))?;
        if live_blocks + free != self.capacity {
            return Err(InvariantError::new("I1: live_blocks + free != capacity"));
        }
        if self.free_blocks.len() != free_count
            || !self
                .free_blocks
                .iter()
                .all(|&bid| matches!(self.slots.get(bid as usize), Some(Slot::Free)))
        {
            return Err(InvariantError::new("I1: free_blocks index mismatch"));
        }
        let fe = self
            .stats
            .blocks_freed
            .checked_add(self.stats.evictions)
            .ok_or_else(|| InvariantError::new("I1: freed+evictions overflow"))?;
        let net_alloc = self
            .stats
            .blocks_allocated
            .checked_sub(fe)
            .ok_or_else(|| InvariantError::new("I1: blocks_allocated < freed+evictions"))?;
        if net_alloc != u64::from(live_blocks) {
            return Err(InvariantError::new(
                "I1: live_blocks != allocated - freed - evictions",
            ));
        }
        if self
            .stats
            .tokens_hit
            .checked_add(self.stats.tokens_computed)
            != Some(self.committed_input_tokens)
        {
            return Err(InvariantError::new(
                "I1: tokens_hit + tokens_computed != committed_input_tokens",
            ));
        }

        // I4: Strict Prefix-Tree Connectivity under PrefixLru.
        if self.policy == Policy::PrefixLru
            && (live_sealed_orphaned != 0
                || self.stats.prefix_breaks != 0
                || self.stats.blocks_orphaned != 0)
        {
            return Err(InvariantError::new(
                "I4: PrefixLru has orphaned blocks or prefix_breaks",
            ));
        }

        // I2: Exact direct_pins and cow_refs counts from seqs and leases.
        let mut expected_direct_pins = vec![0u32; self.slots.len()];
        let mut expected_cow_refs = vec![0u32; self.slots.len()];

        for seq in self.seqs.values() {
            let tip_depth: u64 = if let Some(tid) = seq.tip {
                match self.slots.get(tid as usize) {
                    Some(Slot::Sealed(b)) if !b.orphaned => {
                        expected_direct_pins[tid as usize] = expected_direct_pins[tid as usize]
                            .checked_add(1)
                            .ok_or_else(|| InvariantError::new("I2: direct_pins overflow"))?;
                        u64::from(b.depth)
                    }
                    _ => {
                        return Err(InvariantError::new(
                            "I2: seq.tip does not point to live reachable Sealed",
                        ));
                    }
                }
            } else {
                0
            };
            let tail_len: u64 = if let Some(tail_id) = seq.tail {
                match self.slots.get(tail_id as usize) {
                    Some(Slot::Partial(p)) if p.parent_tip == seq.tip => {
                        expected_cow_refs[tail_id as usize] = expected_cow_refs[tail_id as usize]
                            .checked_add(1)
                            .ok_or_else(|| InvariantError::new("I2: cow_refs overflow"))?;
                        p.tokens.len() as u64
                    }
                    _ => {
                        return Err(InvariantError::new(
                            "I2: seq.tail does not point to matching Partial block",
                        ));
                    }
                }
            } else {
                0
            };
            let expected_total = tip_depth
                .checked_mul(u64::from(self.block_size))
                .and_then(|v| v.checked_add(tail_len))
                .ok_or_else(|| InvariantError::new("I2: seq.total_tokens overflow"))?;
            if seq.total_tokens != expected_total {
                return Err(InvariantError::new("I2: seq.total_tokens mismatch"));
            }
        }

        for &bid in self.leases.values() {
            match self.slots.get(bid as usize) {
                Some(Slot::Sealed(b)) if !b.orphaned => {
                    expected_direct_pins[bid as usize] = expected_direct_pins[bid as usize]
                        .checked_add(1)
                        .ok_or_else(|| InvariantError::new("I2: lease direct_pins overflow"))?;
                }
                _ => {
                    return Err(InvariantError::new(
                        "I2: lease does not point to live reachable Sealed",
                    ));
                }
            }
        }

        for (i, slot) in self.slots.iter().enumerate() {
            match slot {
                Slot::Sealed(b) => {
                    if b.direct_pins != expected_direct_pins[i] {
                        return Err(InvariantError::new("I2: direct_pins count mismatch"));
                    }
                    let mut actual_pc: u32 = 0;
                    if b.children.len() != b.children_by_hash.len() {
                        return Err(InvariantError::new(
                            "I3: children and children_by_hash length mismatch",
                        ));
                    }
                    for &cid in &b.children {
                        match self.slots.get(cid as usize) {
                            Some(Slot::Sealed(c))
                                if !c.orphaned
                                    && c.parent_id == Some(b.block_id)
                                    && c.depth == b.depth + 1
                                    && b.children_by_hash.contains(&(c.chain_hash, cid)) =>
                            {
                                if c.is_pinned() {
                                    actual_pc += 1;
                                }
                            }
                            _ => {
                                return Err(InvariantError::new(
                                    "I3: invalid parent->child edge or depth",
                                ));
                            }
                        }
                    }
                    if b.pinned_children != actual_pc {
                        return Err(InvariantError::new("I2: pinned_children count mismatch"));
                    }
                    if let Some(pid) = b.parent_id {
                        match self.slots.get(pid as usize) {
                            Some(Slot::Sealed(p))
                                if !p.orphaned
                                    && p.children.contains(&b.block_id)
                                    && b.depth == p.depth + 1 => {}
                            _ => {
                                return Err(InvariantError::new("I3: invalid child->parent link"));
                            }
                        }
                    }
                }
                Slot::Partial(p) => {
                    if p.cow_refs != expected_cow_refs[i] {
                        return Err(InvariantError::new("I2: cow_refs count mismatch"));
                    }
                }
                Slot::Free => {}
            }
        }

        // I3 + I5: root_children index, pairwise distinct tokens per parent, and SHA-256 chain.
        if expected_root != self.root_children {
            return Err(InvariantError::new("I3: root_children index mismatch"));
        }
        if expected_reachable_hashes != self.reachable_hash_counts {
            return Err(InvariantError::new(
                "I3: reachable_hash_counts index mismatch",
            ));
        }
        {
            let mut seen_root_toks: BTreeSet<&[TokenId]> = BTreeSet::new();
            for &(_, cid) in &self.root_children {
                if let Slot::Sealed(b) = &self.slots[cid as usize] {
                    if !seen_root_toks.insert(b.tokens.as_slice()) {
                        return Err(InvariantError::new("I5: duplicate root child tokens"));
                    }
                }
            }
        }

        // Top-down by depth ASC: verify acyclicity, pairwise child token uniqueness, and chain_hash.
        reachable_sealed.sort_unstable();
        for &(_, bid) in &reachable_sealed {
            let Slot::Sealed(b) = &self.slots[bid as usize] else {
                continue;
            };
            let parent_hash = match b.parent_id {
                None => GENESIS_HASH,
                Some(pid) => match &self.slots[pid as usize] {
                    Slot::Sealed(p) if !p.orphaned && p.depth + 1 == b.depth => p.chain_hash,
                    _ => return Err(InvariantError::new("I3: broken ancestor chain")),
                },
            };
            if b.parent_hash != parent_hash {
                return Err(InvariantError::new("I5: Sealed.parent_hash mismatch"));
            }
            chain_hashes_verified += 1;
            let expected_hash = chain_hash(&parent_hash, self.block_size, &b.tokens);
            if b.chain_hash != expected_hash {
                return Err(InvariantError::new("I5: chain_hash integrity failure"));
            }
            if b.children.len() > 1 {
                let mut seen: BTreeSet<&[TokenId]> = BTreeSet::new();
                for &cid in &b.children {
                    if let Slot::Sealed(c) = &self.slots[cid as usize] {
                        if !seen.insert(c.tokens.as_slice()) {
                            return Err(InvariantError::new("I5: duplicate sibling tokens"));
                        }
                    }
                }
            }
        }

        // I2 inductive subtree equivalence (bottom-up by depth DESC, O(capacity) iterative).
        let mut has_pinned_desc = vec![false; self.slots.len()];
        for &(_, bid) in reachable_sealed.iter().rev() {
            let Slot::Sealed(b) = &self.slots[bid as usize] else {
                continue;
            };
            let mut sub = b.direct_pins > 0;
            for &cid in &b.children {
                if has_pinned_desc[cid as usize] {
                    sub = true;
                }
            }
            has_pinned_desc[bid as usize] = sub;
            if b.is_pinned() != sub {
                return Err(InvariantError::new(
                    "I2: inductive subtree pin equivalence violated",
                ));
            }
        }

        // I6: Candidate indices exact match.
        if expected_flat != self.flat_candidates {
            return Err(InvariantError::new("I6: flat_candidates index mismatch"));
        }
        if expected_prefix != self.prefix_candidates {
            return Err(InvariantError::new("I6: prefix_candidates index mismatch"));
        }

        Ok(InvariantWork {
            slots_visited: self.slots.len() as u64,
            chain_hashes_verified,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_arith_overflow_on_injected_counters() {
        // 1. clock == u64::MAX
        let mut s = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s.clock = u64::MAX;
        let err = s
            .apply(
                &Command::Admit {
                    seq_id: "s1".to_string(),
                    tokens: vec![1, 2, 3, 4],
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrArithOverflow);
        s.check_invariants()
            .expect("state preserved on clock overflow");

        // 2. seq.total_tokens == u64::MAX on APPEND
        let mut s2 = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s2.apply(
            &Command::Admit {
                seq_id: "s1".to_string(),
                tokens: vec![1, 2, 3, 4],
            },
            false,
        )
        .expect("admit");
        s2.seqs.get_mut("s1").unwrap().total_tokens = u64::MAX;
        let err2 = s2
            .apply(
                &Command::Append {
                    seq_id: "s1".to_string(),
                    tokens: vec![5],
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err2.code, ErrorCode::ErrArithOverflow);

        // 3. direct_pins == u32::MAX on FORK and PIN
        let mut s3 = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s3.apply(
            &Command::Admit {
                seq_id: "s1".to_string(),
                tokens: vec![1, 2, 3, 4],
            },
            false,
        )
        .expect("admit");
        if let Slot::Sealed(b) = &mut s3.slots[0] {
            b.direct_pins = u32::MAX;
        }
        let err3a = s3
            .apply(
                &Command::Fork {
                    src_seq_id: "s1".to_string(),
                    dst_seq_id: "s2".to_string(),
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err3a.code, ErrorCode::ErrArithOverflow);
        let err3b = s3
            .apply(
                &Command::Pin {
                    lease_id: "l1".to_string(),
                    seq_id: "s1".to_string(),
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err3b.code, ErrorCode::ErrArithOverflow);

        // 4. cow_refs == u32::MAX on FORK
        let mut s4 = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s4.apply(
            &Command::Admit {
                seq_id: "s1".to_string(),
                tokens: vec![1, 2],
            },
            false,
        )
        .expect("admit partial");
        if let Slot::Partial(p) = &mut s4.slots[0] {
            p.cow_refs = u32::MAX;
        }
        let err4 = s4
            .apply(
                &Command::Fork {
                    src_seq_id: "s1".to_string(),
                    dst_seq_id: "s2".to_string(),
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err4.code, ErrorCode::ErrArithOverflow);

        // 5. alloc_seq == u64::MAX on ADMIT allocation
        let mut s5 = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s5.alloc_seq = u64::MAX;
        let err5 = s5
            .apply(
                &Command::Admit {
                    seq_id: "s1".to_string(),
                    tokens: vec![1, 2, 3, 4],
                },
                false,
            )
            .unwrap_err();
        assert_eq!(err5.code, ErrorCode::ErrArithOverflow);
        s5.check_invariants()
            .expect("atomic rollback on alloc_seq overflow");
    }

    #[test]
    fn err_invariant_violation_detected_on_fault_injection() {
        let mut s = Scheduler::new(4, 4, Policy::PrefixLru).expect("new");
        s.apply(
            &Command::Admit {
                seq_id: "s1".to_string(),
                tokens: vec![1, 2, 3, 4],
            },
            false,
        )
        .expect("admit");
        s.check_invariants().expect("healthy");
        if let Slot::Sealed(b) = &mut s.slots[0] {
            b.direct_pins = 99;
        }
        let err = s.check_invariants().unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrInvariantViolation);
    }
}
