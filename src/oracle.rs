//! Independent pointer-free flat-table conservation & prefix-hit reference oracle.
//!
//! Shares zero tree-pointer, child-set, or pin-propagation code with `src/scheduler.rs`.
//! Static Stage-6 bounds (`check_oracle_bounds`) cap live prefix storage at `<= 256 KiB`
//! (`<= 512 KiB` with rollback clone, `< 1 MiB` total), cumulative rollback-clone copies at
//! `<= k * (c + h) * L <= 16_777_216` `u32`s, bounded SHA-256 chain-hash recomputation, and
//! worst-case token comparisons at `<= 3_775_004_672` per policy.

use std::cmp::Reverse;
use std::collections::BTreeMap;

use crate::error::{ErrorCode, OracleMismatch, SchedError};
use crate::grammar::{Command, MAX_ACTIVE_LEASES, MAX_ACTIVE_SEQS, MAX_BLOCK_SIZE, MAX_CAPACITY};
use crate::model::{ChainHash, Policy, SlotSnapshot, Stats, StepOutcome, TokenId};
use crate::scheduler::Scheduler;
use crate::sha256::{chain_hash, GENESIS_HASH};

#[derive(Clone, Debug, PartialEq, Eq)]
enum OracleSlot {
    Free,
    Sealed {
        full_prefix: Vec<TokenId>,
        chain_hash: ChainHash,
        lru_clock: u64,
        reachable: bool,
    },
    Partial {
        sealed_prefix: Vec<TokenId>,
        tail_tokens: Vec<TokenId>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct OracleSeq {
    sealed_prefix: Vec<TokenId>,
    tail_slot: Option<usize>,
}

fn overflow_err(ctx: &str) -> SchedError {
    SchedError::new(
        ErrorCode::ErrArithOverflow,
        format!("oracle arithmetic overflow: {ctx}"),
    )
}

fn checked_inc(target: &mut u64, delta: u64, ctx: &str) -> Result<(), SchedError> {
    *target = target.checked_add(delta).ok_or_else(|| overflow_err(ctx))?;
    Ok(())
}

#[derive(Clone, Debug)]
pub struct FlatOracle {
    capacity: u32,
    block_size: u32,
    policy: Policy,
    slots: Vec<OracleSlot>,
    seqs: BTreeMap<String, OracleSeq>,
    leases: BTreeMap<String, Vec<TokenId>>,
    clock: u64,
    committed_input_tokens: u64,
    stats: Stats,
}

impl FlatOracle {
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
        Ok(Self {
            capacity,
            block_size,
            policy,
            slots: vec![OracleSlot::Free; capacity as usize],
            seqs: BTreeMap::new(),
            leases: BTreeMap::new(),
            clock: 0,
            committed_input_tokens: 0,
            stats: Stats::default(),
        })
    }

    /// Brute-force pin predicate with zero incremental caching.
    fn oracle_is_pinned(&self, idx: usize) -> bool {
        match &self.slots[idx] {
            OracleSlot::Free => false,
            OracleSlot::Partial { .. } => self.seqs.values().any(|s| s.tail_slot == Some(idx)),
            OracleSlot::Sealed {
                full_prefix,
                reachable,
                ..
            } => {
                *reachable
                    && (self
                        .seqs
                        .values()
                        .any(|s| s.sealed_prefix.starts_with(full_prefix))
                        || self.leases.values().any(|l| l.starts_with(full_prefix)))
            }
        }
    }

    /// Brute-force leaf predicate for reachable `Sealed` slots.
    fn oracle_is_leaf(&self, idx: usize) -> bool {
        let bs = self.block_size as usize;
        let OracleSlot::Sealed {
            full_prefix,
            reachable: true,
            ..
        } = &self.slots[idx]
        else {
            return false;
        };
        let child_len = full_prefix.len() + bs;
        !self.slots.iter().enumerate().any(|(j, slot)| {
            j != idx
                && matches!(
                    slot,
                    OracleSlot::Sealed {
                        full_prefix: other,
                        reachable: true,
                        ..
                    } if other.len() == child_len && other.starts_with(full_prefix)
                )
        })
    }

    fn recompute_prefix_chain_hash(&self, full_prefix: &[TokenId]) -> ChainHash {
        let bs = self.block_size as usize;
        let mut h = GENESIS_HASH;
        for chunk in full_prefix.chunks_exact(bs) {
            h = chain_hash(&h, self.block_size, chunk);
        }
        h
    }

    /// Brute-force linear scan verifying uniqueness and recomputed chain hash from `GENESIS_HASH`.
    fn oracle_find_sealed(&self, prefix: &[TokenId]) -> Result<Option<usize>, SchedError> {
        let mut found: Option<usize> = None;
        for (i, slot) in self.slots.iter().enumerate() {
            if let OracleSlot::Sealed {
                full_prefix,
                chain_hash: stored,
                reachable: true,
                ..
            } = slot
            {
                if full_prefix.as_slice() == prefix {
                    if found.is_some() {
                        return Err(SchedError::new(
                            ErrorCode::ErrInvariantViolation,
                            "oracle found duplicate reachable sealed prefix",
                        ));
                    }
                    let expected = self.recompute_prefix_chain_hash(full_prefix);
                    if *stored != expected {
                        return Err(SchedError::new(
                            ErrorCode::ErrInvariantViolation,
                            "oracle chain_hash mismatch",
                        ));
                    }
                    found = Some(i);
                }
            }
        }
        Ok(found)
    }

    fn oracle_cow_refs(&self, tail_slot: usize) -> u32 {
        let count = self
            .seqs
            .values()
            .filter(|s| s.tail_slot == Some(tail_slot))
            .count();
        u32::try_from(count).unwrap_or(u32::MAX)
    }

    fn oracle_direct_pins(&self, prefix: &[TokenId]) -> u32 {
        let seq_pins = self
            .seqs
            .values()
            .filter(|s| s.sealed_prefix.as_slice() == prefix)
            .count();
        let lease_pins = self
            .leases
            .values()
            .filter(|l| l.as_slice() == prefix)
            .count();
        u32::try_from(seq_pins + lease_pins).unwrap_or(u32::MAX)
    }

    fn oracle_alloc(&mut self) -> Result<usize, SchedError> {
        if let Some(idx) = self
            .slots
            .iter()
            .position(|s| matches!(s, OracleSlot::Free))
        {
            return Ok(idx);
        }
        self.oracle_evict()
    }

    fn oracle_evict(&mut self) -> Result<usize, SchedError> {
        let bs = self.block_size as usize;
        let victim: Option<usize> = match self.policy {
            Policy::FlatLru => {
                let mut best: Option<(u64, usize)> = None;
                for (i, slot) in self.slots.iter().enumerate() {
                    if let OracleSlot::Sealed { lru_clock, .. } = slot {
                        if !self.oracle_is_pinned(i) {
                            let key = (*lru_clock, i);
                            if best.is_none_or(|b| key < b) {
                                best = Some(key);
                            }
                        }
                    }
                }
                best.map(|(_, i)| i)
            }
            Policy::PrefixLru => {
                let mut best: Option<(u64, Reverse<u32>, usize)> = None;
                for (i, slot) in self.slots.iter().enumerate() {
                    if let OracleSlot::Sealed {
                        full_prefix,
                        lru_clock,
                        reachable: true,
                        ..
                    } = slot
                    {
                        if !self.oracle_is_pinned(i) && self.oracle_is_leaf(i) {
                            let depth = u32::try_from(full_prefix.len() / bs).unwrap_or(u32::MAX);
                            let key = (*lru_clock, Reverse(depth), i);
                            if best.is_none_or(|b| key < b) {
                                best = Some(key);
                            }
                        }
                    }
                }
                best.map(|(_, _, i)| i)
            }
        };

        let v = match victim {
            Some(i) => i,
            None => {
                return Err(SchedError::new(
                    ErrorCode::ErrOomAllPinned,
                    "oracle: all physical blocks pinned",
                ));
            }
        };

        if self.policy == Policy::FlatLru {
            let victim_prefix: Option<Vec<TokenId>> = match &self.slots[v] {
                OracleSlot::Sealed {
                    full_prefix,
                    reachable: true,
                    ..
                } => Some(full_prefix.clone()),
                _ => None,
            };
            if let Some(vp) = victim_prefix {
                let mut orphaned_count: u64 = 0;
                for (j, slot) in self.slots.iter_mut().enumerate() {
                    if j == v {
                        continue;
                    }
                    if let OracleSlot::Sealed {
                        full_prefix,
                        reachable,
                        ..
                    } = slot
                    {
                        if *reachable
                            && full_prefix.len() > vp.len()
                            && full_prefix.starts_with(&vp)
                        {
                            *reachable = false;
                            orphaned_count += 1;
                        }
                    }
                }
                if orphaned_count > 0 {
                    self.stats.prefix_breaks = self
                        .stats
                        .prefix_breaks
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("prefix_breaks"))?;
                    self.stats.blocks_orphaned = self
                        .stats
                        .blocks_orphaned
                        .checked_add(orphaned_count)
                        .ok_or_else(|| overflow_err("blocks_orphaned"))?;
                }
            }
        }

        self.slots[v] = OracleSlot::Free;
        self.stats.evictions = self
            .stats
            .evictions
            .checked_add(1)
            .ok_or_else(|| overflow_err("evictions"))?;
        Ok(v)
    }

    pub fn apply(
        &mut self,
        cmd: &Command,
        allow_oom_refusal: bool,
    ) -> Result<StepOutcome, SchedError> {
        match cmd {
            Command::Admit { seq_id, tokens } => {
                if self.seqs.contains_key(seq_id) {
                    return Err(SchedError::new(
                        ErrorCode::ErrDuplicateSeq,
                        format!("oracle: duplicate seq {seq_id}"),
                    ));
                }
                if self.seqs.len() >= MAX_ACTIVE_SEQS {
                    return Err(SchedError::new(
                        ErrorCode::ErrLimitActiveSeqs,
                        "oracle: active seq limit",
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
                let tok_len =
                    u64::try_from(tokens.len()).map_err(|_| overflow_err("tokens.len"))?;
                let next_committed = self
                    .committed_input_tokens
                    .checked_add(tok_len)
                    .ok_or_else(|| overflow_err("committed_input_tokens"))?;

                let backup = self.clone();
                self.seqs.insert(
                    seq_id.clone(),
                    OracleSeq {
                        sealed_prefix: Vec::new(),
                        tail_slot: None,
                    },
                );
                match self.oracle_ingest(seq_id, tokens, next_tick) {
                    Ok(()) => {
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
                        *self = backup;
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
            Command::Append { seq_id, tokens } => {
                let Some(seq) = self.seqs.get(seq_id) else {
                    return Err(SchedError::new(
                        ErrorCode::ErrUnknownSeq,
                        format!("oracle: unknown seq {seq_id}"),
                    ));
                };
                let cur_tail_len = seq
                    .tail_slot
                    .map(|idx| match &self.slots[idx] {
                        OracleSlot::Partial { tail_tokens, .. } => tail_tokens.len() as u64,
                        _ => 0,
                    })
                    .unwrap_or(0);
                let cur_total = (seq.sealed_prefix.len() as u64)
                    .checked_add(cur_tail_len)
                    .ok_or_else(|| overflow_err("total_tokens"))?;
                let tok_len =
                    u64::try_from(tokens.len()).map_err(|_| overflow_err("tokens.len"))?;
                cur_total
                    .checked_add(tok_len)
                    .ok_or_else(|| overflow_err("total_tokens"))?;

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
                    .checked_add(tok_len)
                    .ok_or_else(|| overflow_err("committed_input_tokens"))?;

                let backup = self.clone();
                match self.oracle_ingest(seq_id, tokens, next_tick) {
                    Ok(()) => {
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
                        *self = backup;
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
            Command::Fork {
                src_seq_id,
                dst_seq_id,
            } => {
                let Some(src) = self.seqs.get(src_seq_id).cloned() else {
                    return Err(SchedError::new(
                        ErrorCode::ErrUnknownSeq,
                        format!("oracle: unknown src seq {src_seq_id}"),
                    ));
                };
                if self.seqs.contains_key(dst_seq_id) {
                    return Err(SchedError::new(
                        ErrorCode::ErrDuplicateSeq,
                        format!("oracle: duplicate dst seq {dst_seq_id}"),
                    ));
                }
                if self.seqs.len() >= MAX_ACTIVE_SEQS {
                    return Err(SchedError::new(
                        ErrorCode::ErrLimitActiveSeqs,
                        "oracle: active seq limit",
                    ));
                }
                let mut fork_pin_ops: u64 = 0;
                if !src.sealed_prefix.is_empty() {
                    self.oracle_direct_pins(&src.sealed_prefix)
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("direct_pins"))?;
                    fork_pin_ops += 1;
                }
                if let Some(tid) = src.tail_slot {
                    self.oracle_cow_refs(tid)
                        .checked_add(1)
                        .ok_or_else(|| overflow_err("cow_refs"))?;
                    fork_pin_ops += 1;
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
                let next_forks = self
                    .stats
                    .forks
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("forks"))?;

                self.seqs.insert(dst_seq_id.clone(), src);
                self.clock = next_tick;
                self.stats.commands_executed = next_cmds;
                self.stats.forks = next_forks;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops,
                })
            }
            Command::Pin { lease_id, seq_id } => {
                if self.leases.contains_key(lease_id) {
                    return Err(SchedError::new(
                        ErrorCode::ErrDuplicateLease,
                        format!("oracle: duplicate lease {lease_id}"),
                    ));
                }
                let Some(seq) = self.seqs.get(seq_id) else {
                    return Err(SchedError::new(
                        ErrorCode::ErrUnknownSeq,
                        format!("oracle: unknown seq {seq_id}"),
                    ));
                };
                if self.leases.len() >= MAX_ACTIVE_LEASES {
                    return Err(SchedError::new(
                        ErrorCode::ErrLimitActiveLeases,
                        "oracle: active lease limit",
                    ));
                }
                if seq.sealed_prefix.is_empty() {
                    return Err(SchedError::new(
                        ErrorCode::ErrNoSealedPrefix,
                        format!("oracle: seq {seq_id} has no sealed prefix"),
                    ));
                }
                let prefix = seq.sealed_prefix.clone();
                self.oracle_direct_pins(&prefix)
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("direct_pins"))?;
                let next_tick = self
                    .clock
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("clock"))?;
                let next_cmds = self
                    .stats
                    .commands_executed
                    .checked_add(1)
                    .ok_or_else(|| overflow_err("commands_executed"))?;

                self.leases.insert(lease_id.clone(), prefix);
                self.clock = next_tick;
                self.stats.commands_executed = next_cmds;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops: 0,
                })
            }
            Command::Unpin { lease_id } => {
                if !self.leases.contains_key(lease_id) {
                    return Err(SchedError::new(
                        ErrorCode::ErrUnknownLease,
                        format!("oracle: unknown lease {lease_id}"),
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

                self.leases.remove(lease_id);
                self.clock = next_tick;
                self.stats.commands_executed = next_cmds;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops: 0,
                })
            }
            Command::Release { seq_id } => {
                let Some(seq) = self.seqs.get(seq_id).cloned() else {
                    return Err(SchedError::new(
                        ErrorCode::ErrUnknownSeq,
                        format!("oracle: unknown seq {seq_id}"),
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

                self.seqs.remove(seq_id);
                if let Some(tid) = seq.tail_slot {
                    if self.oracle_cow_refs(tid) == 0 {
                        self.slots[tid] = OracleSlot::Free;
                        self.stats.blocks_freed = self
                            .stats
                            .blocks_freed
                            .checked_add(1)
                            .ok_or_else(|| overflow_err("blocks_freed"))?;
                    }
                }
                self.clock = next_tick;
                self.stats.commands_executed = next_cmds;
                Ok(StepOutcome {
                    committed: true,
                    clock: self.clock,
                    fork_pin_ops: 0,
                })
            }
        }
    }

    fn oracle_ingest(
        &mut self,
        seq_id: &str,
        tokens: &[TokenId],
        tick: u64,
    ) -> Result<(), SchedError> {
        let bs = self.block_size as usize;
        let mut cursor = 0usize;

        // Step A: existing partial tail.
        let init_tail = self.seqs.get(seq_id).and_then(|s| s.tail_slot);
        if let Some(tid) = init_tail {
            let cow_refs = self.oracle_cow_refs(tid);
            let (existing_len, sealed_prefix, existing_toks) = match &self.slots[tid] {
                OracleSlot::Partial {
                    sealed_prefix,
                    tail_tokens,
                } => (
                    tail_tokens.len(),
                    sealed_prefix.clone(),
                    tail_tokens.clone(),
                ),
                _ => {
                    return Err(SchedError::new(
                        ErrorCode::ErrInvariantViolation,
                        "oracle tail not Partial",
                    ));
                }
            };

            if existing_len + tokens.len() < bs {
                if cow_refs == 1 {
                    if let OracleSlot::Partial { tail_tokens, .. } = &mut self.slots[tid] {
                        tail_tokens.extend_from_slice(tokens);
                    }
                    self.stats.tokens_computed = self
                        .stats
                        .tokens_computed
                        .checked_add(tokens.len() as u64)
                        .ok_or_else(|| overflow_err("tokens_computed"))?;
                } else {
                    let new_tid = self.oracle_alloc()?;
                    let mut combined = existing_toks;
                    combined.extend_from_slice(tokens);
                    self.slots[new_tid] = OracleSlot::Partial {
                        sealed_prefix,
                        tail_tokens: combined,
                    };
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.tail_slot = Some(new_tid);
                    }
                    checked_inc(&mut self.stats.blocks_allocated, 1, "blocks_allocated")?;
                    checked_inc(&mut self.stats.cow_splits, 1, "cow_splits")?;
                    checked_inc(
                        &mut self.stats.cow_copied_tokens,
                        existing_len as u64,
                        "cow_copied_tokens",
                    )?;
                    checked_inc(
                        &mut self.stats.tokens_computed,
                        tokens.len() as u64,
                        "tokens_computed",
                    )?;
                }
                return Ok(());
            } else {
                let need = bs - existing_len;
                let mut full_prefix = sealed_prefix;
                full_prefix.extend_from_slice(&existing_toks);
                full_prefix.extend_from_slice(&tokens[..need]);
                let hash = self.recompute_prefix_chain_hash(&full_prefix);
                checked_inc(
                    &mut self.stats.tokens_computed,
                    need as u64,
                    "tokens_computed",
                )?;

                if let Some(found_idx) = self.oracle_find_sealed(&full_prefix)? {
                    // Seal-dedup merge.
                    if let OracleSlot::Sealed { lru_clock, .. } = &mut self.slots[found_idx] {
                        *lru_clock = tick;
                    }
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.sealed_prefix = full_prefix;
                        s.tail_slot = None;
                    }
                    if self.oracle_cow_refs(tid) == 0 {
                        self.slots[tid] = OracleSlot::Free;
                        checked_inc(&mut self.stats.blocks_freed, 1, "blocks_freed")?;
                    }
                    checked_inc(&mut self.stats.seal_dedup_merges, 1, "seal_dedup_merges")?;
                } else if cow_refs == 1 {
                    // In-place promote.
                    self.slots[tid] = OracleSlot::Sealed {
                        full_prefix: full_prefix.clone(),
                        chain_hash: hash,
                        lru_clock: tick,
                        reachable: true,
                    };
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.sealed_prefix = full_prefix;
                        s.tail_slot = None;
                    }
                    checked_inc(&mut self.stats.block_misses, 1, "block_misses")?;
                } else {
                    // CoW seal.
                    let new_bid = self.oracle_alloc()?;
                    self.slots[new_bid] = OracleSlot::Sealed {
                        full_prefix: full_prefix.clone(),
                        chain_hash: hash,
                        lru_clock: tick,
                        reachable: true,
                    };
                    if let Some(s) = self.seqs.get_mut(seq_id) {
                        s.sealed_prefix = full_prefix;
                        s.tail_slot = None;
                    }
                    checked_inc(&mut self.stats.blocks_allocated, 1, "blocks_allocated")?;
                    checked_inc(&mut self.stats.cow_splits, 1, "cow_splits")?;
                    checked_inc(
                        &mut self.stats.cow_copied_tokens,
                        existing_len as u64,
                        "cow_copied_tokens",
                    )?;
                    checked_inc(&mut self.stats.block_misses, 1, "block_misses")?;
                }
                cursor += need;
            }
        }

        // Step B: aligned full B-token chunks.
        while tokens.len() - cursor >= bs {
            let chunk = &tokens[cursor..cursor + bs];
            let mut next_prefix = self
                .seqs
                .get(seq_id)
                .map(|s| s.sealed_prefix.clone())
                .unwrap_or_default();
            next_prefix.extend_from_slice(chunk);

            if let Some(found_idx) = self.oracle_find_sealed(&next_prefix)? {
                if let OracleSlot::Sealed { lru_clock, .. } = &mut self.slots[found_idx] {
                    *lru_clock = tick;
                }
                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.sealed_prefix = next_prefix;
                }
                checked_inc(&mut self.stats.block_hits, 1, "block_hits")?;
                checked_inc(&mut self.stats.tokens_hit, bs as u64, "tokens_hit")?;
            } else {
                let new_bid = self.oracle_alloc()?;
                let hash = self.recompute_prefix_chain_hash(&next_prefix);
                self.slots[new_bid] = OracleSlot::Sealed {
                    full_prefix: next_prefix.clone(),
                    chain_hash: hash,
                    lru_clock: tick,
                    reachable: true,
                };
                if let Some(s) = self.seqs.get_mut(seq_id) {
                    s.sealed_prefix = next_prefix;
                }
                checked_inc(&mut self.stats.blocks_allocated, 1, "blocks_allocated")?;
                checked_inc(&mut self.stats.block_misses, 1, "block_misses")?;
                checked_inc(
                    &mut self.stats.tokens_computed,
                    bs as u64,
                    "tokens_computed",
                )?;
            }
            cursor += bs;
        }

        // Step C: trailing partial tail.
        if cursor < tokens.len() {
            let rem = &tokens[cursor..];
            let sealed_prefix = self
                .seqs
                .get(seq_id)
                .map(|s| s.sealed_prefix.clone())
                .unwrap_or_default();
            let new_tid = self.oracle_alloc()?;
            self.slots[new_tid] = OracleSlot::Partial {
                sealed_prefix,
                tail_tokens: rem.to_vec(),
            };
            if let Some(s) = self.seqs.get_mut(seq_id) {
                s.tail_slot = Some(new_tid);
            }
            checked_inc(&mut self.stats.blocks_allocated, 1, "blocks_allocated")?;
            checked_inc(
                &mut self.stats.tokens_computed,
                rem.len() as u64,
                "tokens_computed",
            )?;
        }

        Ok(())
    }

    /// Four-way differential parity check against `Scheduler`.
    pub fn assert_matches(&self, sched: &Scheduler) -> Result<(), OracleMismatch> {
        let snap = sched.snapshot();
        let bs = self.block_size as usize;

        if snap.capacity != self.capacity
            || snap.block_size != self.block_size
            || snap.policy != self.policy
        {
            return Err(OracleMismatch::new(
                "config mismatch between oracle and scheduler",
            ));
        }

        // Conservation check in both models.
        let mut o_reach: u32 = 0;
        let mut o_orph: u32 = 0;
        let mut o_part: u32 = 0;
        let mut o_free: u32 = 0;
        for slot in &self.slots {
            match slot {
                OracleSlot::Free => o_free += 1,
                OracleSlot::Sealed {
                    reachable: true, ..
                } => o_reach += 1,
                OracleSlot::Sealed {
                    reachable: false, ..
                } => o_orph += 1,
                OracleSlot::Partial { .. } => o_part += 1,
            }
        }
        let o_live = o_reach + o_orph + o_part;
        if o_live + o_free != self.capacity {
            return Err(OracleMismatch::new("oracle internal conservation failure"));
        }
        if !snap.state.conservation_ok {
            return Err(OracleMismatch::new("scheduler conservation_ok == false"));
        }

        // Clock, handle counts, and all 15 Stats counters.
        if snap.state.clock != self.clock {
            return Err(OracleMismatch::new(format!(
                "clock mismatch: sched={} oracle={}",
                snap.state.clock, self.clock
            )));
        }
        if snap.state.live_sealed_reachable != o_reach
            || snap.state.live_sealed_orphaned != o_orph
            || snap.state.live_partial_tail != o_part
            || snap.state.free_blocks != o_free
            || snap.state.active_seqs as usize != self.seqs.len()
            || snap.state.active_leases as usize != self.leases.len()
        {
            return Err(OracleMismatch::new(format!(
                "state summary mismatch: sched={:?} oracle=({o_reach},{o_orph},{o_part},{o_free},seqs={},leases={})",
                snap.state,
                self.seqs.len(),
                self.leases.len()
            )));
        }
        if snap.summary != self.stats {
            return Err(OracleMismatch::new(format!(
                "stats mismatch: sched={:?} oracle={:?}",
                snap.summary, self.stats
            )));
        }

        // Slot-by-slot parity across 0..capacity.
        if snap.slots.len() != self.slots.len() {
            return Err(OracleMismatch::new("slots.len() mismatch"));
        }
        for (i, (s_slot, o_slot)) in snap.slots.iter().zip(self.slots.iter()).enumerate() {
            let o_pinned = self.oracle_is_pinned(i);
            match (s_slot, o_slot) {
                (SlotSnapshot::Free { block_id }, OracleSlot::Free) => {
                    if *block_id as usize != i {
                        return Err(OracleMismatch::new(format!("slot[{i}]: block_id mismatch")));
                    }
                }
                (
                    SlotSnapshot::Sealed {
                        block_id,
                        orphaned,
                        depth,
                        lru_clock,
                        pinned,
                        chain_hash: s_hash,
                        tokens: s_toks,
                    },
                    OracleSlot::Sealed {
                        full_prefix,
                        chain_hash: o_hash,
                        lru_clock: o_clk,
                        reachable,
                    },
                ) => {
                    let o_depth = u32::try_from(full_prefix.len() / bs).unwrap_or(u32::MAX);
                    let o_toks = &full_prefix[full_prefix.len() - bs..];
                    if *block_id as usize != i
                        || *orphaned != !*reachable
                        || *depth != o_depth
                        || *lru_clock != *o_clk
                        || *pinned != o_pinned
                        || s_hash != o_hash
                        || s_toks.as_slice() != o_toks
                    {
                        return Err(OracleMismatch::new(format!(
                            "slot[{i}] Sealed mismatch: sched={s_slot:?} oracle=(reachable={reachable}, depth={o_depth}, lru={o_clk}, pinned={o_pinned}, toks={o_toks:?})"
                        )));
                    }
                }
                (
                    SlotSnapshot::Partial {
                        block_id,
                        tokens: s_toks,
                        cow_refs: s_refs,
                    },
                    OracleSlot::Partial { tail_tokens, .. },
                ) => {
                    let o_refs = self.oracle_cow_refs(i);
                    if *block_id as usize != i
                        || s_toks != tail_tokens
                        || *s_refs != o_refs
                        || !o_pinned
                    {
                        return Err(OracleMismatch::new(format!(
                            "slot[{i}] Partial mismatch: sched={s_slot:?} oracle=(refs={o_refs}, pinned={o_pinned}, toks={tail_tokens:?})"
                        )));
                    }
                }
                _ => {
                    return Err(OracleMismatch::new(format!(
                        "slot[{i}] state kind mismatch: sched={s_slot:?} oracle={o_slot:?}"
                    )));
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn err_oracle_mismatch_detected_on_divergent_oracle() {
        let mut sched = Scheduler::new(4, 4, Policy::PrefixLru).expect("sched");
        let oracle = FlatOracle::new(4, 4, Policy::PrefixLru).expect("oracle");
        sched
            .apply(
                &Command::Admit {
                    seq_id: "s1".to_string(),
                    tokens: vec![1, 2, 3, 4],
                },
                false,
            )
            .expect("admit");
        let err = oracle.assert_matches(&sched).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrOracleMismatch);
    }
}
