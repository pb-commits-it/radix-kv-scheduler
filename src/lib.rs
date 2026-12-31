#![forbid(unsafe_code)]

pub mod bench;
pub mod disagg;
pub mod error;
pub mod grammar;
pub mod json;
pub mod jsonl;
pub mod model;
pub mod oracle;
pub mod scheduler;
pub mod sha256;
pub mod tenant;
pub mod tiered;
pub mod workload;

pub use crate::bench::{
    run_bench, BenchReport, BenchSemantic, BenchSuiteName, BenchSuiteResult, BenchSuiteSelection,
    BenchTiming, DEFAULT_BENCH_ITERATIONS, MAX_BENCH_ITERATIONS,
};
pub use crate::disagg::{
    ClusterRequest, DisaggCluster, DisaggConfig, DisaggStats, RequestSummary, RoutingStrategy,
    DECODE_TOKEN_BASE, DECODE_TOKEN_STRIDE, MAX_ARRIVAL_TICK, MAX_CHUNK_TOKEN_BUDGET,
    MAX_CLUSTER_REQUESTS, MAX_CONCURRENT_PREFILLS_PER_WORKER, MAX_DECODE_BATCH,
    MAX_DECODE_TOKENS_PER_REQ, MAX_DECODE_WORKERS, MAX_DISAGG_TOTAL_SLOTS, MAX_HIT_WEIGHT_BPS,
    MAX_KV_TRANSFER_BASE_TICKS, MAX_KV_TRANSFER_TICKS_PER_BLOCK, MAX_LOAD_PENALTY_BPS,
    MAX_LOAD_SKEW_TOKENS, MAX_PREFILL_WORKERS, MAX_TOTAL_DECODE_TOKENS,
};
pub use crate::error::{
    ErrorCode, InvariantError, OracleMismatch, ParseError, SchedError, StructuredError,
};
pub use crate::grammar::{
    check_oracle_bounds, parse_trace, parse_trace_with_limits, read_bounded_reader, Command,
    ParsedCommand, ParsedTrace, TraceLimits, MAX_ACTIVE_LEASES, MAX_ACTIVE_SEQS, MAX_BLOCK_SIZE,
    MAX_CAPACITY, MAX_COMMANDS, MAX_ID_BYTES, MAX_LINE_BYTES, MAX_TOKENS_PER_CMD, MAX_TOTAL_TOKENS,
    MAX_TRACE_BYTES, MAX_TRACE_LINES, ORACLE_MAX_BLOCK_SIZE, ORACLE_MAX_CAPACITY,
    ORACLE_MAX_COMMANDS, ORACLE_MAX_HANDLE_CMDS, ORACLE_MAX_PREFIX_TOKENS, ORACLE_MAX_TOTAL_TOKENS,
};
pub use crate::jsonl::{
    compare_jsonl, parse_jsonl_trace, replay_jsonl, replay_jsonl_with_metrics, CompareJsonlDeltas,
    CompareJsonlOutcome, DisaggCompareDeltas, DisaggReplayOutcome, ParsedJsonlTrace, ReplayOptions,
    ReplayOutcome, ReplayWorkMetrics, RoutingOverride, TenantCompareDeltas, TenantReplayOutcome,
    TieredCompareDeltas, TieredReplayOutcome, WorkloadConfig, WorkloadMode, WorkloadRecord,
    MAX_EXPLICIT_TICK_COUNT, MAX_JSONL_LINE_BYTES, MAX_JSON_DEPTH, MAX_TOTAL_EXPLICIT_TICKS,
    WORKLOAD_SCHEMA_V1,
};
pub use crate::model::{
    BlockId, ChainHash, PartialTailBlock, Policy, SchedulerSnapshot, SealedBlock, SeqHandle, Slot,
    SlotSnapshot, StateSummary, Stats, StepOutcome, TokenId,
};
pub use crate::oracle::FlatOracle;
#[cfg(feature = "mutants")]
pub use crate::scheduler::Mutant;
pub use crate::scheduler::{EvictedBlock, InvariantWork, Scheduler, SealedEvent, SealedEventKind};
pub use crate::sha256::{chain_hash, hex_encode, hex_prefix_16, Sha256, GENESIS_HASH};
pub use crate::tenant::{
    DrainStatus, FairShareConfig, ServedRequest, TenantConfig, TenantScheduler,
    TenantSchedulerStats, TenantUsage, TickOutcome, MAX_AGING_INTERVAL, MAX_DRR_QUANTUM_TOKENS,
    MAX_PRIORITY, MAX_QUEUED_REQUESTS, MAX_SIM_TICKS, MAX_STARVATION_TICKS, MAX_TENANTS,
    MAX_TENANT_WEIGHT, MAX_TRIAL_WALKED_TOKENS,
};
pub use crate::tiered::{
    ColdTierEviction, OffloadPolicy, TierInclusion, TierLatencyModel, TieredConfig, TieredKvCache,
    TieredStats, MAX_COLD_TIER_CAPACITY, MAX_LATENCY_PARAM,
};
pub use crate::workload::{
    generate_disagg_skew_burst, generate_hash_chain_collision_trap, generate_high_fanout_cow_storm,
    generate_multi_tenant_flood, generate_pathological_comb, generate_tiered_thrash_wave,
    DisaggWorkload, MultiTenantWorkload, SingleWorkload, SplitMix64, TenantWorkloadStep,
    TieredWorkload,
};
