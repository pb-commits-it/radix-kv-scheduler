use std::collections::BTreeSet;

pub type BlockId = u32;
pub type TokenId = u32;
pub type ChainHash = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    FlatLru,
    PrefixLru,
}

impl Policy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FlatLru => "flat_lru",
            Self::PrefixLru => "prefix_lru",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedBlock {
    pub block_id: BlockId,
    pub parent_id: Option<BlockId>,
    pub parent_hash: ChainHash,
    pub chain_hash: ChainHash,
    pub tokens: Vec<TokenId>,
    pub depth: u32,
    pub lru_clock: u64,
    pub direct_pins: u32,
    pub pinned_children: u32,
    pub children: BTreeSet<BlockId>,
    pub children_by_hash: BTreeSet<(ChainHash, BlockId)>,
    pub orphaned: bool,
    pub alloc_seq: u64,
}

impl SealedBlock {
    pub fn is_pinned(&self) -> bool {
        self.direct_pins > 0 || self.pinned_children > 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartialTailBlock {
    pub block_id: BlockId,
    pub parent_tip: Option<BlockId>,
    pub tokens: Vec<TokenId>,
    pub cow_refs: u32,
    pub alloc_seq: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Slot {
    Free,
    Sealed(SealedBlock),
    Partial(PartialTailBlock),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeqHandle {
    pub tip: Option<BlockId>,
    pub tail: Option<BlockId>,
    pub total_tokens: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub commands_executed: u64,
    pub oom_refusals: u64,
    pub block_hits: u64,
    pub block_misses: u64,
    pub tokens_hit: u64,
    pub tokens_computed: u64,
    pub blocks_allocated: u64,
    pub blocks_freed: u64,
    pub evictions: u64,
    pub forks: u64,
    pub cow_splits: u64,
    pub cow_copied_tokens: u64,
    pub seal_dedup_merges: u64,
    pub prefix_breaks: u64,
    pub blocks_orphaned: u64,
}

impl Stats {
    /// Computes exact integer basis-point hit rate `(hits * 10_000) / (hits + misses)`
    /// using checked arithmetic (returns `0` when `hits + misses == 0`).
    pub fn hit_rate_bps(&self) -> Option<u64> {
        let total = self.block_hits.checked_add(self.block_misses)?;
        if total == 0 {
            return Some(0);
        }
        let num = self.block_hits.checked_mul(10_000)?;
        Some(num / total)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StepOutcome {
    pub committed: bool,
    pub clock: u64,
    pub fork_pin_ops: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StateSummary {
    pub clock: u64,
    pub live_blocks: u32,
    pub free_blocks: u32,
    pub live_sealed_reachable: u32,
    pub live_sealed_orphaned: u32,
    pub live_partial_tail: u32,
    pub conservation_ok: bool,
    pub active_seqs: u32,
    pub active_leases: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotSnapshot {
    Free {
        block_id: BlockId,
    },
    Sealed {
        block_id: BlockId,
        orphaned: bool,
        depth: u32,
        lru_clock: u64,
        pinned: bool,
        chain_hash: ChainHash,
        tokens: Vec<TokenId>,
    },
    Partial {
        block_id: BlockId,
        tokens: Vec<TokenId>,
        cow_refs: u32,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulerSnapshot {
    pub capacity: u32,
    pub block_size: u32,
    pub policy: Policy,
    pub state: StateSummary,
    pub summary: Stats,
    pub hit_rate_bps: u64,
    pub slots: Vec<SlotSnapshot>,
}
