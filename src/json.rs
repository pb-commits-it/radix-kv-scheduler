//! Deterministic canonical JSON serializer (integer-only, streamed directly to `io::Write`).

use std::io::{self, Write};

use crate::bench::{BenchReport, BenchSemantic};
use crate::disagg::DisaggStats;
use crate::error::StructuredError;
use crate::grammar::ParsedTrace;
use crate::jsonl::{
    CompareJsonlDeltas, CompareJsonlOutcome, ReplayOutcome, TenantReplayOutcome,
    TieredReplayOutcome,
};
use crate::model::{Policy, SchedulerSnapshot, SlotSnapshot, StateSummary, Stats};
use crate::sha256::hex_prefix_16;
use crate::tenant::{TenantSchedulerStats, TenantUsage};
use crate::tiered::{ColdTierEviction, OffloadPolicy, TierInclusion, TieredStats};

pub const SCHEMA_VERSION: &str = "rkv-sim/v1";
pub const SCHEMA_VERSION_V2: &str = "rkv-sim/v2";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyRunOutput {
    pub error: Option<StructuredError>,
    pub snapshot: SchedulerSnapshot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareDeltas {
    pub delta_block_hits: i128,
    pub delta_tokens_hit: i128,
    pub delta_evictions: i128,
    pub delta_prefix_breaks: i128,
    pub delta_blocks_orphaned: i128,
}

impl CompareDeltas {
    pub fn compute(prefix: &Stats, flat: &Stats) -> Self {
        Self {
            delta_block_hits: i128::from(prefix.block_hits) - i128::from(flat.block_hits),
            delta_tokens_hit: i128::from(prefix.tokens_hit) - i128::from(flat.tokens_hit),
            delta_evictions: i128::from(prefix.evictions) - i128::from(flat.evictions),
            delta_prefix_breaks: i128::from(prefix.prefix_breaks) - i128::from(flat.prefix_breaks),
            delta_blocks_orphaned: i128::from(prefix.blocks_orphaned)
                - i128::from(flat.blocks_orphaned),
        }
    }
}

/// Escapes all control bytes (`0x00..=0x1F`, `0x7F`) for safe optional Stage 1–2 stderr diagnostics.
pub fn escape_stderr_text(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        let code = ch as u32;
        if code <= 0x1F || code == 0x7F {
            out.push_str("\\x");
            out.push(HEX[((code >> 4) & 0xF) as usize] as char);
            out.push(HEX[(code & 0xF) as usize] as char);
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn write_json_str<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    w.write_all(b"\"")?;
    for ch in s.chars() {
        match ch {
            '"' => w.write_all(b"\\\"")?,
            '\\' => w.write_all(b"\\\\")?,
            '\u{0008}' => w.write_all(b"\\b")?,
            '\u{000C}' => w.write_all(b"\\f")?,
            '\n' => w.write_all(b"\\n")?,
            '\r' => w.write_all(b"\\r")?,
            '\t' => w.write_all(b"\\t")?,
            c if (c as u32) <= 0x1F => {
                let code = c as u32;
                let esc = [
                    b'\\',
                    b'u',
                    b'0',
                    b'0',
                    HEX[((code >> 4) & 0xF) as usize],
                    HEX[(code & 0xF) as usize],
                ];
                w.write_all(&esc)?;
            }
            c => {
                let mut buf = [0u8; 4];
                w.write_all(c.encode_utf8(&mut buf).as_bytes())?;
            }
        }
    }
    w.write_all(b"\"")
}

fn write_opt_u32<W: Write>(w: &mut W, v: Option<u32>) -> io::Result<()> {
    match v {
        Some(n) => write!(w, "{n}"),
        None => w.write_all(b"null"),
    }
}

fn write_error_opt<W: Write>(w: &mut W, err: Option<&StructuredError>) -> io::Result<()> {
    match err {
        None => w.write_all(b"null"),
        Some(e) => {
            w.write_all(b"{\"code\":")?;
            write_json_str(w, e.code.as_str())?;
            w.write_all(b",\"line\":")?;
            write_opt_u32(w, e.line)?;
            w.write_all(b",\"cmd_index\":")?;
            write_opt_u32(w, e.cmd_index)?;
            w.write_all(b",\"message\":")?;
            write_json_str(w, &e.message)?;
            w.write_all(b"}")
        }
    }
}

fn write_state<W: Write>(w: &mut W, st: &StateSummary) -> io::Result<()> {
    write!(
        w,
        "{{\"clock\":{},\"live_blocks\":{},\"free_blocks\":{},\"live_sealed_reachable\":{},\"live_sealed_orphaned\":{},\"live_partial_tail\":{},\"conservation_ok\":{},\"active_seqs\":{},\"active_leases\":{}}}",
        st.clock,
        st.live_blocks,
        st.free_blocks,
        st.live_sealed_reachable,
        st.live_sealed_orphaned,
        st.live_partial_tail,
        st.conservation_ok,
        st.active_seqs,
        st.active_leases
    )
}

fn write_summary<W: Write>(w: &mut W, s: &Stats, hit_rate_bps: u64) -> io::Result<()> {
    write!(
        w,
        "{{\"commands_executed\":{},\"oom_refusals\":{},\"block_hits\":{},\"block_misses\":{},\"hit_rate_bps\":{},\"tokens_hit\":{},\"tokens_computed\":{},\"blocks_allocated\":{},\"blocks_freed\":{},\"evictions\":{},\"forks\":{},\"cow_splits\":{},\"cow_copied_tokens\":{},\"seal_dedup_merges\":{},\"prefix_breaks\":{},\"blocks_orphaned\":{}}}",
        s.commands_executed,
        s.oom_refusals,
        s.block_hits,
        s.block_misses,
        hit_rate_bps,
        s.tokens_hit,
        s.tokens_computed,
        s.blocks_allocated,
        s.blocks_freed,
        s.evictions,
        s.forks,
        s.cow_splits,
        s.cow_copied_tokens,
        s.seal_dedup_merges,
        s.prefix_breaks,
        s.blocks_orphaned
    )
}

fn write_tokens<W: Write>(w: &mut W, tokens: &[u32]) -> io::Result<()> {
    w.write_all(b"[")?;
    for (i, &t) in tokens.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        write!(w, "{t}")?;
    }
    w.write_all(b"]")
}

fn write_slots<W: Write>(w: &mut W, slots: &[SlotSnapshot]) -> io::Result<()> {
    w.write_all(b"[")?;
    for (i, slot) in slots.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        match slot {
            SlotSnapshot::Free { block_id } => {
                write!(w, "{{\"block_id\":{block_id},\"state\":\"free\"}}")?;
            }
            SlotSnapshot::Sealed {
                block_id,
                orphaned,
                depth,
                lru_clock,
                pinned,
                chain_hash,
                tokens,
            } => {
                let state_str = if *orphaned { "orphaned" } else { "sealed" };
                let prefix = hex_prefix_16(chain_hash);
                write!(
                    w,
                    "{{\"block_id\":{block_id},\"state\":\"{state_str}\",\"depth\":{depth},\"lru_clock\":{lru_clock},\"pinned\":{pinned},\"chain_hash_prefix\":\"{prefix}\",\"tokens\":"
                )?;
                write_tokens(w, tokens)?;
                w.write_all(b"}")?;
            }
            SlotSnapshot::Partial {
                block_id,
                tokens,
                cow_refs,
            } => {
                write!(
                    w,
                    "{{\"block_id\":{block_id},\"state\":\"partial\",\"tokens\":"
                )?;
                write_tokens(w, tokens)?;
                write!(w, ",\"cow_refs\":{cow_refs}}}")?;
            }
        }
    }
    w.write_all(b"]")
}

pub fn write_stage1_to_6_error<W: Write>(w: &mut W, err: &StructuredError) -> io::Result<()> {
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION)?;
    w.write_all(b",\"status\":\"error\",\"error\":")?;
    write_error_opt(w, Some(err))?;
    w.write_all(b"}\n")?;
    w.flush()
}

pub fn write_validate_ok<W: Write>(w: &mut W, trace: &ParsedTrace) -> io::Result<()> {
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION)?;
    writeln!(
        w,
        ",\"status\":\"ok\",\"command\":\"validate\",\"config\":{{\"capacity\":{},\"block_size\":{},\"policy\":\"{}\"}},\"counts\":{{\"lines\":{},\"commands\":{},\"total_tokens\":{},\"handle_cmds\":{}}},\"error\":null}}",
        trace.capacity,
        trace.block_size,
        trace.policy.as_str(),
        trace.total_lines,
        trace.commands.len(),
        trace.total_tokens,
        trace.handle_cmds
    )?;
    w.flush()
}

pub fn write_run_output<W: Write>(
    w: &mut W,
    policy: Policy,
    allow_oom_refusal: bool,
    out: &PolicyRunOutput,
) -> io::Result<()> {
    let status = if out.error.is_none() { "ok" } else { "error" };
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION)?;
    write!(
        w,
        ",\"status\":\"{status}\",\"config\":{{\"capacity\":{},\"block_size\":{},\"policy\":\"{}\",\"allow_oom_refusal\":{allow_oom_refusal}}},\"error\":",
        out.snapshot.capacity,
        out.snapshot.block_size,
        policy.as_str(),
    )?;
    write_error_opt(w, out.error.as_ref())?;
    w.write_all(b",\"state\":")?;
    write_state(w, &out.snapshot.state)?;
    w.write_all(b",\"summary\":")?;
    write_summary(w, &out.snapshot.summary, out.snapshot.hit_rate_bps)?;
    w.write_all(b",\"slots\":")?;
    write_slots(w, &out.snapshot.slots)?;
    w.write_all(b"}\n")?;
    w.flush()
}

fn write_policy_subobject<W: Write>(w: &mut W, out: &PolicyRunOutput) -> io::Result<()> {
    let status = if out.error.is_none() { "ok" } else { "error" };
    write!(w, "{{\"status\":\"{status}\",\"error\":")?;
    write_error_opt(w, out.error.as_ref())?;
    w.write_all(b",\"state\":")?;
    write_state(w, &out.snapshot.state)?;
    w.write_all(b",\"summary\":")?;
    write_summary(w, &out.snapshot.summary, out.snapshot.hit_rate_bps)?;
    w.write_all(b",\"slots\":")?;
    write_slots(w, &out.snapshot.slots)?;
    w.write_all(b"}")
}

pub struct CompareOutput<'a> {
    pub capacity: u32,
    pub block_size: u32,
    pub allow_oom_refusal: bool,
    pub top_error: Option<&'a StructuredError>,
    pub prefix_out: &'a PolicyRunOutput,
    pub flat_out: &'a PolicyRunOutput,
    pub deltas: Option<&'a CompareDeltas>,
}

pub fn write_compare_output<W: Write>(w: &mut W, cmp: &CompareOutput<'_>) -> io::Result<()> {
    let status = if cmp.top_error.is_none() {
        "ok"
    } else {
        "error"
    };
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION)?;
    write!(
        w,
        ",\"command\":\"compare\",\"status\":\"{status}\",\"config\":{{\"capacity\":{},\"block_size\":{},\"allow_oom_refusal\":{}}},\"error\":",
        cmp.capacity, cmp.block_size, cmp.allow_oom_refusal
    )?;
    write_error_opt(w, cmp.top_error)?;
    w.write_all(b",\"prefix_lru\":")?;
    write_policy_subobject(w, cmp.prefix_out)?;
    w.write_all(b",\"flat_lru\":")?;
    write_policy_subobject(w, cmp.flat_out)?;
    w.write_all(b",\"deltas\":")?;
    match cmp.deltas {
        None => w.write_all(b"null")?,
        Some(d) => {
            write!(
                w,
                "{{\"delta_block_hits\":{},\"delta_tokens_hit\":{},\"delta_evictions\":{},\"delta_prefix_breaks\":{},\"delta_blocks_orphaned\":{}}}",
                d.delta_block_hits,
                d.delta_tokens_hit,
                d.delta_evictions,
                d.delta_prefix_breaks,
                d.delta_blocks_orphaned
            )?;
        }
    }
    w.write_all(b"}\n")?;
    w.flush()
}

// =============================================================================
// rkv-sim/v2 Writers (replay, compare-jsonl)
// =============================================================================

pub fn write_v2_error<W: Write>(w: &mut W, err: &StructuredError) -> io::Result<()> {
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION_V2)?;
    w.write_all(b",\"status\":\"error\",\"error\":")?;
    write_error_opt(w, Some(err))?;
    w.write_all(b"}\n")?;
    w.flush()
}

fn write_tenant_stats<W: Write>(
    w: &mut W,
    st: &TenantSchedulerStats,
    fairness_index_bps: u64,
    stalled_queued: usize,
) -> io::Result<()> {
    write!(
        w,
        "{{\"ticks_executed\":{},\"requests_enqueued\":{},\"requests_served\":{},\"guarded_serves\":{},\"bypassed_releases\":{},\"quota_deferrals\":{},\"oom_deferrals\":{},\"reservation_deferrals\":{},\"max_wait_ticks\":{},\"fairness_index_bps\":{},\"stalled_queued\":{}}}",
        st.ticks_executed,
        st.requests_enqueued,
        st.requests_served,
        st.guarded_serves,
        st.bypassed_releases,
        st.quota_deferrals,
        st.oom_deferrals,
        st.reservation_deferrals,
        st.max_wait_ticks,
        fairness_index_bps,
        stalled_queued
    )
}

fn write_tenant_usages<W: Write>(w: &mut W, usages: &[TenantUsage]) -> io::Result<()> {
    w.write_all(b"[")?;
    for (i, u) in usages.iter().enumerate() {
        if i > 0 {
            w.write_all(b",")?;
        }
        w.write_all(b"{\"tenant_id\":")?;
        write_json_str(w, &u.tenant_id)?;
        write!(
            w,
            ",\"weight\":{},\"base_priority\":{},\"hard_quota_blocks\":{},\"soft_quota_blocks\":{},\"attributed_blocks\":{},\"exclusive_blocks\":{},\"shared_blocks\":{},\"fair_share_milli\":{},\"active_seqs\":{},\"active_leases\":{},\"queued_requests\":{},\"requests_enqueued\":{},\"requests_served\":{},\"tokens_served\":{},\"max_wait_ticks\":{},\"quota_deferrals\":{},\"oom_deferrals\":{},\"reservation_deferrals\":{},\"bypassed_releases\":{}}}",
            u.weight,
            u.base_priority,
            u.hard_quota_blocks,
            u.soft_quota_blocks,
            u.attributed_blocks,
            u.exclusive_blocks,
            u.shared_blocks,
            u.fair_share_milli,
            u.active_seqs,
            u.active_leases,
            u.queued_requests,
            u.requests_enqueued,
            u.requests_served,
            u.tokens_served,
            u.max_wait_ticks,
            u.quota_deferrals,
            u.oom_deferrals,
            u.reservation_deferrals,
            u.bypassed_releases
        )?;
    }
    w.write_all(b"]")
}

fn write_tiered_stats<W: Write>(
    w: &mut W,
    st: &TieredStats,
    dram_live: usize,
    nvme_live: usize,
) -> io::Result<()> {
    write!(
        w,
        "{{\"oom_refusals\":{},\"hbm_hits\":{},\"dram_promotions\":{},\"dram_promotions_removed\":{},\"dram_promotion_refreshes\":{},\"nvme_promotions\":{},\"nvme_promotions_removed\":{},\"nvme_promotion_refreshes\":{},\"cold_recomputes\":{},\"hbm_demoted_new_to_dram\":{},\"hbm_demoted_refresh_dram\":{},\"hbm_duplicate_orphan_drops\":{},\"hbm_policy_drops\":{},\"hbm_capacity_drops\":{},\"dram_inserts\":{},\"dram_refreshes\":{},\"dram_evictions_to_nvme\":{},\"dram_drops\":{},\"nvme_inserts\":{},\"nvme_refreshes\":{},\"nvme_drops\":{},\"dram_live\":{},\"nvme_live\":{},\"simulated_total_us\":{},\"no_offload_baseline_us\":{},\"latency_saved_us\":{},\"bytes_hbm_to_dram\":{},\"bytes_dram_to_hbm\":{},\"bytes_dram_to_nvme\":{},\"bytes_nvme_to_hbm\":{}}}",
        st.oom_refusals,
        st.hbm_hits,
        st.dram_promotions,
        st.dram_promotions_removed,
        st.dram_promotion_refreshes,
        st.nvme_promotions,
        st.nvme_promotions_removed,
        st.nvme_promotion_refreshes,
        st.cold_recomputes,
        st.hbm_demoted_new_to_dram,
        st.hbm_demoted_refresh_dram,
        st.hbm_duplicate_orphan_drops,
        st.hbm_policy_drops,
        st.hbm_capacity_drops,
        st.dram_inserts,
        st.dram_refreshes,
        st.dram_evictions_to_nvme,
        st.dram_drops,
        st.nvme_inserts,
        st.nvme_refreshes,
        st.nvme_drops,
        dram_live,
        nvme_live,
        st.simulated_total_us,
        st.no_offload_baseline_us,
        st.latency_saved_us(),
        st.bytes_hbm_to_dram,
        st.bytes_dram_to_hbm,
        st.bytes_dram_to_nvme,
        st.bytes_nvme_to_hbm
    )
}

fn write_disagg_stats<W: Write>(w: &mut W, st: &DisaggStats) -> io::Result<()> {
    write!(
        w,
        "{{\"sim_steps\":{},\"final_tick\":{},\"idle_fast_forwards\":{},\"requests_submitted\":{},\"requests_completed\":{},\"prefill_block_hits\":{},\"prefill_block_misses\":{},\"prefill_hit_rate_bps\":{},\"prefill_tokens_processed\":{},\"decode_tokens_generated\":{},\"kv_blocks_transferred\":{},\"decode_worker_reselections\":{},\"prefill_oom_deferrals\":{},\"handoff_oom_deferrals\":{},\"decode_oom_deferrals\":{},\"prefill_preemptions\":{},\"decode_preemptions\":{},\"p50_ttft_ticks\":{},\"p95_ttft_ticks\":{},\"p99_ttft_ticks\":{},\"p50_tpot_ticks\":{},\"p95_tpot_ticks\":{},\"p99_tpot_ticks\":{}}}",
        st.sim_steps,
        st.final_tick,
        st.idle_fast_forwards,
        st.requests_submitted,
        st.requests_completed,
        st.prefill_block_hits,
        st.prefill_block_misses,
        st.prefill_hit_rate_bps,
        st.prefill_tokens_processed,
        st.decode_tokens_generated,
        st.kv_blocks_transferred,
        st.decode_worker_reselections,
        st.prefill_oom_deferrals,
        st.handoff_oom_deferrals,
        st.decode_oom_deferrals,
        st.prefill_preemptions,
        st.decode_preemptions,
        st.p50_ttft_ticks,
        st.p95_ttft_ticks,
        st.p99_ttft_ticks,
        st.p50_tpot_ticks,
        st.p95_tpot_ticks,
        st.p99_tpot_ticks
    )
}

fn write_replay_subobject<W: Write>(w: &mut W, out: &ReplayOutcome) -> io::Result<()> {
    let status = if out.error().is_none() { "ok" } else { "error" };
    match out {
        ReplayOutcome::Single {
            policy,
            allow_oom_refusal,
            output,
        } => {
            write!(
                w,
                "{{\"status\":\"{status}\",\"config\":{{\"capacity\":{},\"block_size\":{},\"policy\":\"{}\",\"allow_oom_refusal\":{allow_oom_refusal}}},\"error\":",
                output.snapshot.capacity,
                output.snapshot.block_size,
                policy.as_str()
            )?;
            write_error_opt(w, output.error.as_ref())?;
            w.write_all(b",\"state\":")?;
            write_state(w, &output.snapshot.state)?;
            w.write_all(b",\"summary\":")?;
            write_summary(w, &output.snapshot.summary, output.snapshot.hit_rate_bps)?;
            w.write_all(b"}")
        }
        ReplayOutcome::Tenant(TenantReplayOutcome {
            error,
            policy,
            capacity,
            block_size,
            scheduler_snapshot,
            tenant_stats,
            fairness_index_bps,
            stalled_queued,
            tenants,
        }) => {
            write!(
                w,
                "{{\"status\":\"{status}\",\"config\":{{\"capacity\":{capacity},\"block_size\":{block_size},\"policy\":\"{}\"}},\"error\":",
                policy.as_str()
            )?;
            write_error_opt(w, error.as_ref())?;
            w.write_all(b",\"state\":")?;
            write_state(w, &scheduler_snapshot.state)?;
            w.write_all(b",\"summary\":")?;
            write_summary(
                w,
                &scheduler_snapshot.summary,
                scheduler_snapshot.hit_rate_bps,
            )?;
            w.write_all(b",\"tenant_stats\":")?;
            write_tenant_stats(w, tenant_stats, *fairness_index_bps, *stalled_queued)?;
            w.write_all(b",\"tenants\":")?;
            write_tenant_usages(w, tenants)?;
            w.write_all(b"}")
        }
        ReplayOutcome::Tiered(TieredReplayOutcome {
            error,
            config,
            hbm_snapshot,
            tiered_stats,
            dram_live,
            nvme_live,
        }) => {
            let offload_str = match config.offload_policy {
                OffloadPolicy::DemoteOnEvict => "demote_on_evict",
                OffloadPolicy::SelectivePrefixDepth { .. } => "selective_prefix_depth",
                OffloadPolicy::WriteThrough => "write_through",
            };
            let inc_str = match config.inclusion {
                TierInclusion::Exclusive => "exclusive",
                TierInclusion::Inclusive => "inclusive",
            };
            let cold_str = match config.cold_eviction {
                ColdTierEviction::Lru => "lru",
                ColdTierEviction::PrefixDepthLru => "prefix_depth_lru",
            };
            write!(
                w,
                "{{\"status\":\"{status}\",\"config\":{{\"hbm_capacity\":{},\"dram_capacity\":{},\"nvme_capacity\":{},\"block_size\":{},\"policy\":\"{}\",\"offload_policy\":\"{offload_str}\",\"inclusion\":\"{inc_str}\",\"cold_eviction\":\"{cold_str}\"}},\"error\":",
                config.hbm_capacity,
                config.dram_capacity,
                config.nvme_capacity,
                config.block_size,
                config.hbm_policy.as_str()
            )?;
            write_error_opt(w, error.as_ref())?;
            w.write_all(b",\"hbm_state\":")?;
            write_state(w, &hbm_snapshot.state)?;
            w.write_all(b",\"hbm_summary\":")?;
            write_summary(w, &hbm_snapshot.summary, hbm_snapshot.hit_rate_bps)?;
            w.write_all(b",\"tiered_stats\":")?;
            write_tiered_stats(w, tiered_stats, *dram_live, *nvme_live)?;
            w.write_all(b"}")
        }
        ReplayOutcome::Disagg(d) => {
            write!(
                w,
                "{{\"status\":\"{status}\",\"config\":{{\"prefill_workers\":{},\"decode_workers\":{},\"prefill_capacity\":{},\"decode_capacity\":{},\"block_size\":{},\"policy\":\"{}\",\"routing\":\"{}\"}},\"error\":",
                d.config.prefill_workers,
                d.config.decode_workers,
                d.config.prefill_capacity,
                d.config.decode_capacity,
                d.config.block_size,
                d.config.policy.as_str(),
                d.config.routing.name()
            )?;
            write_error_opt(w, d.error.as_ref())?;
            w.write_all(b",\"disagg_stats\":")?;
            write_disagg_stats(w, &d.stats)?;
            w.write_all(b"}")
        }
    }
}

pub fn write_replay_output<W: Write>(w: &mut W, out: &ReplayOutcome) -> io::Result<()> {
    let status = if out.error().is_none() { "ok" } else { "error" };
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION_V2)?;
    write!(
        w,
        ",\"command\":\"replay\",\"mode\":\"{}\",\"status\":\"{status}\",\"error\":",
        out.mode().as_str()
    )?;
    write_error_opt(w, out.error())?;
    w.write_all(b",\"result\":")?;
    write_replay_subobject(w, out)?;
    w.write_all(b"}\n")?;
    w.flush()
}

pub fn write_compare_jsonl_output<W: Write>(
    w: &mut W,
    cmp: &CompareJsonlOutcome,
) -> io::Result<()> {
    let status = if cmp.top_error.is_none() {
        "ok"
    } else {
        "error"
    };
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION_V2)?;
    write!(
        w,
        ",\"command\":\"compare-jsonl\",\"mode\":\"{}\",\"status\":\"{status}\",\"allow_oom_refusal\":{},\"error\":",
        cmp.mode.as_str(),
        cmp.allow_oom_refusal
    )?;
    write_error_opt(w, cmp.top_error.as_ref())?;
    w.write_all(b",\"primary_label\":")?;
    write_json_str(w, cmp.primary_label)?;
    w.write_all(b",\"baseline_label\":")?;
    write_json_str(w, cmp.baseline_label)?;
    w.write_all(b",\"primary\":")?;
    write_replay_subobject(w, &cmp.primary)?;
    w.write_all(b",\"baseline\":")?;
    write_replay_subobject(w, &cmp.baseline)?;
    w.write_all(b",\"deltas\":")?;
    match &cmp.deltas {
        None => w.write_all(b"null")?,
        Some(CompareJsonlDeltas::Single(d)) => {
            write!(
                w,
                "{{\"delta_block_hits\":{},\"delta_tokens_hit\":{},\"delta_evictions\":{},\"delta_prefix_breaks\":{},\"delta_blocks_orphaned\":{}}}",
                d.delta_block_hits,
                d.delta_tokens_hit,
                d.delta_evictions,
                d.delta_prefix_breaks,
                d.delta_blocks_orphaned
            )?;
        }
        Some(CompareJsonlDeltas::Tenant(d)) => {
            write!(
                w,
                "{{\"delta_block_hits\":{},\"delta_evictions\":{},\"delta_prefix_breaks\":{},\"delta_fairness_index_bps\":{},\"delta_max_wait_ticks\":{}}}",
                d.delta_block_hits,
                d.delta_evictions,
                d.delta_prefix_breaks,
                d.delta_fairness_index_bps,
                d.delta_max_wait_ticks
            )?;
        }
        Some(CompareJsonlDeltas::Tiered(d)) => {
            write!(
                w,
                "{{\"delta_simulated_total_us\":{},\"delta_latency_saved_us\":{},\"delta_dram_promotions\":{},\"delta_nvme_promotions\":{},\"delta_cold_recomputes\":{}}}",
                d.delta_simulated_total_us,
                d.delta_latency_saved_us,
                d.delta_dram_promotions,
                d.delta_nvme_promotions,
                d.delta_cold_recomputes
            )?;
        }
        Some(CompareJsonlDeltas::Disagg(d)) => {
            write!(
                w,
                "{{\"delta_prefill_hit_rate_bps\":{},\"delta_prefill_block_hits\":{},\"delta_kv_blocks_transferred\":{},\"delta_p50_ttft_ticks\":{},\"delta_p95_ttft_ticks\":{},\"delta_p99_tpot_ticks\":{}}}",
                d.delta_prefill_hit_rate_bps,
                d.delta_prefill_block_hits,
                d.delta_kv_blocks_transferred,
                d.delta_p50_ttft_ticks,
                d.delta_p95_ttft_ticks,
                d.delta_p99_tpot_ticks
            )?;
        }
    }
    w.write_all(b"}\n")?;
    w.flush()
}

pub fn write_bench_output<W: Write>(w: &mut W, report: &BenchReport) -> io::Result<()> {
    w.write_all(b"{\"schema\":")?;
    write_json_str(w, SCHEMA_VERSION_V2)?;
    write!(
        w,
        ",\"command\":\"bench\",\"status\":\"ok\",\"iterations\":{},\"error\":null,\"suites\":[",
        report.iterations
    )?;
    for (idx, suite) in report.suites.iter().enumerate() {
        if idx > 0 {
            w.write_all(b",")?;
        }
        w.write_all(b"{\"name\":")?;
        write_json_str(w, suite.name.as_str())?;
        w.write_all(b",\"semantic\":")?;
        match &suite.semantic {
            BenchSemantic::Radix {
                hit_rate_bps,
                block_hits,
                evictions,
                prefix_breaks,
                baseline_hit_rate_bps,
                baseline_block_hits,
                baseline_prefix_breaks,
                baseline_blocks_orphaned,
            } => {
                write!(
                    w,
                    "{{\"hit_rate_bps\":{hit_rate_bps},\"block_hits\":{block_hits},\"evictions\":{evictions},\"prefix_breaks\":{prefix_breaks},\"baseline_hit_rate_bps\":{baseline_hit_rate_bps},\"baseline_block_hits\":{baseline_block_hits},\"baseline_prefix_breaks\":{baseline_prefix_breaks},\"baseline_blocks_orphaned\":{baseline_blocks_orphaned}}}"
                )?;
            }
            BenchSemantic::Tenant {
                fairness_index_bps,
                max_wait_ticks,
                requests_served,
                guarded_serves,
                hit_rate_bps,
                block_hits,
                evictions,
                prefix_breaks,
                baseline_max_wait_ticks,
            } => {
                write!(
                    w,
                    "{{\"fairness_index_bps\":{fairness_index_bps},\"max_wait_ticks\":{max_wait_ticks},\"requests_served\":{requests_served},\"guarded_serves\":{guarded_serves},\"hit_rate_bps\":{hit_rate_bps},\"block_hits\":{block_hits},\"evictions\":{evictions},\"prefix_breaks\":{prefix_breaks},\"baseline_max_wait_ticks\":{baseline_max_wait_ticks}}}"
                )?;
            }
            BenchSemantic::Tiered {
                hbm_hits,
                dram_promotions,
                nvme_promotions,
                cold_recomputes,
                simulated_total_us,
                no_offload_baseline_us,
                latency_saved_us,
            } => {
                write!(
                    w,
                    "{{\"hbm_hits\":{hbm_hits},\"dram_promotions\":{dram_promotions},\"nvme_promotions\":{nvme_promotions},\"cold_recomputes\":{cold_recomputes},\"simulated_total_us\":{simulated_total_us},\"no_offload_baseline_us\":{no_offload_baseline_us},\"latency_saved_us\":{latency_saved_us}}}"
                )?;
            }
            BenchSemantic::Disagg {
                prefill_hit_rate_bps,
                prefill_block_hits,
                p50_ttft_ticks,
                p95_ttft_ticks,
                p99_tpot_ticks,
                baseline_prefill_hit_rate_bps,
                baseline_prefill_block_hits,
                baseline_p95_ttft_ticks,
            } => {
                write!(
                    w,
                    "{{\"prefill_hit_rate_bps\":{prefill_hit_rate_bps},\"prefill_block_hits\":{prefill_block_hits},\"p50_ttft_ticks\":{p50_ttft_ticks},\"p95_ttft_ticks\":{p95_ttft_ticks},\"p99_tpot_ticks\":{p99_tpot_ticks},\"baseline_prefill_hit_rate_bps\":{baseline_prefill_hit_rate_bps},\"baseline_prefill_block_hits\":{baseline_prefill_block_hits},\"baseline_p95_ttft_ticks\":{baseline_p95_ttft_ticks}}}"
                )?;
            }
        }
        write!(
            w,
            ",\"timing\":{{\"total_ops\":{},\"elapsed_us\":{},\"ops_per_sec\":{},\"tokens_per_sec\":{}}}}}",
            suite.timing.total_ops,
            suite.timing.elapsed_us,
            suite.timing.ops_per_sec,
            suite.timing.tokens_per_sec
        )?;
    }
    w.write_all(b"]}\n")?;
    w.flush()
}
