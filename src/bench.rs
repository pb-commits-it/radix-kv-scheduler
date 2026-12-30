//! Deterministic CPU-only throughput and policy-comparison benchmark runner (`rkv-sim bench`).
//!
//! Strictly separates deterministic integer `semantic` metrics (identical across every run and
//! platform) from informational wall-clock `timing` counters (`elapsed_us`, `ops_per_sec`,
//! `tokens_per_sec`).

use std::time::Instant;

use crate::disagg::{DisaggCluster, RoutingStrategy};
use crate::error::{ErrorCode, SchedError};
use crate::grammar::Command;
use crate::model::Policy;
use crate::scheduler::Scheduler;
use crate::tenant::{DrainStatus, FairShareConfig, TenantScheduler};
use crate::tiered::{
    ColdTierEviction, OffloadPolicy, TierInclusion, TierLatencyModel, TieredConfig, TieredKvCache,
};
use crate::workload::{
    generate_disagg_skew_burst, generate_multi_tenant_flood, generate_pathological_comb,
    generate_tiered_thrash_wave, TenantWorkloadStep,
};

pub const DEFAULT_BENCH_ITERATIONS: u32 = 3;
pub const MAX_BENCH_ITERATIONS: u32 = 100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchSuiteSelection {
    All,
    Radix,
    Tenant,
    Tiered,
    Disagg,
}

impl BenchSuiteSelection {
    pub fn parse_cli(s: &str) -> Option<Self> {
        match s {
            "all" => Some(Self::All),
            "radix" => Some(Self::Radix),
            "tenant" => Some(Self::Tenant),
            "tiered" => Some(Self::Tiered),
            "disagg" => Some(Self::Disagg),
            _ => None,
        }
    }

    pub fn suites(self) -> Vec<BenchSuiteName> {
        match self {
            Self::All => vec![
                BenchSuiteName::Radix,
                BenchSuiteName::Tenant,
                BenchSuiteName::Tiered,
                BenchSuiteName::Disagg,
            ],
            Self::Radix => vec![BenchSuiteName::Radix],
            Self::Tenant => vec![BenchSuiteName::Tenant],
            Self::Tiered => vec![BenchSuiteName::Tiered],
            Self::Disagg => vec![BenchSuiteName::Disagg],
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BenchSuiteName {
    Radix,
    Tenant,
    Tiered,
    Disagg,
}

impl BenchSuiteName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Radix => "radix",
            Self::Tenant => "tenant",
            Self::Tiered => "tiered",
            Self::Disagg => "disagg",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchTiming {
    pub total_ops: u64,
    pub elapsed_us: u64,
    pub ops_per_sec: u64,
    pub tokens_per_sec: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BenchSemantic {
    Radix {
        hit_rate_bps: u64,
        block_hits: u64,
        evictions: u64,
        prefix_breaks: u64,
        baseline_hit_rate_bps: u64,
        baseline_block_hits: u64,
        baseline_prefix_breaks: u64,
        baseline_blocks_orphaned: u64,
    },
    Tenant {
        fairness_index_bps: u64,
        max_wait_ticks: u64,
        requests_served: u64,
        guarded_serves: u64,
        hit_rate_bps: u64,
        block_hits: u64,
        evictions: u64,
        prefix_breaks: u64,
        baseline_max_wait_ticks: u64,
    },
    Tiered {
        hbm_hits: u64,
        dram_promotions: u64,
        nvme_promotions: u64,
        cold_recomputes: u64,
        simulated_total_us: u64,
        no_offload_baseline_us: u64,
        latency_saved_us: i128,
    },
    Disagg {
        prefill_hit_rate_bps: u64,
        prefill_block_hits: u64,
        p50_ttft_ticks: u64,
        p95_ttft_ticks: u64,
        p99_tpot_ticks: u64,
        baseline_prefill_hit_rate_bps: u64,
        baseline_prefill_block_hits: u64,
        baseline_p95_ttft_ticks: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchSuiteResult {
    pub name: BenchSuiteName,
    pub semantic: BenchSemantic,
    pub timing: BenchTiming,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BenchReport {
    pub iterations: u32,
    pub suites: Vec<BenchSuiteResult>,
}

fn count_cmd_tokens(cmds: &[Command]) -> u64 {
    let mut sum: u64 = 0;
    for cmd in cmds {
        if let Command::Admit { tokens, .. } | Command::Append { tokens, .. } = cmd {
            sum = sum.saturating_add(tokens.len() as u64);
        }
    }
    sum
}

fn compute_timing(total_ops: u64, total_tokens: u64, elapsed_us: u64) -> BenchTiming {
    let denom = u128::from(elapsed_us.max(1));
    let ops_per_sec = ((u128::from(total_ops) * 1_000_000) / denom) as u64;
    let tokens_per_sec = ((u128::from(total_tokens) * 1_000_000) / denom) as u64;
    BenchTiming {
        total_ops,
        elapsed_us,
        ops_per_sec,
        tokens_per_sec,
    }
}

pub fn run_bench(
    selection: BenchSuiteSelection,
    iterations: u32,
) -> Result<BenchReport, SchedError> {
    if !(1..=MAX_BENCH_ITERATIONS).contains(&iterations) {
        return Err(SchedError::new(
            ErrorCode::ErrCliInvalidIterations,
            format!("iterations {iterations} outside 1..={MAX_BENCH_ITERATIONS}"),
        ));
    }

    let mut results = Vec::new();
    for suite in selection.suites() {
        let res = match suite {
            BenchSuiteName::Radix => run_radix_suite(iterations)?,
            BenchSuiteName::Tenant => run_tenant_suite(iterations)?,
            BenchSuiteName::Tiered => run_tiered_suite(iterations)?,
            BenchSuiteName::Disagg => run_disagg_suite(iterations)?,
        };
        results.push(res);
    }

    Ok(BenchReport {
        iterations,
        suites: results,
    })
}

fn run_radix_suite(iterations: u32) -> Result<BenchSuiteResult, SchedError> {
    let wl = generate_pathological_comb(42, 4, 4, 6);
    let single_ops = (wl.commands.len() as u64).saturating_mul(2);
    let single_tokens = count_cmd_tokens(&wl.commands).saturating_mul(2);

    let start = Instant::now();
    let mut final_semantic: Option<BenchSemantic> = None;

    for _ in 0..iterations {
        let mut pref = Scheduler::new(wl.capacity, wl.block_size, Policy::PrefixLru)?;
        let mut flat = Scheduler::new(wl.capacity, wl.block_size, Policy::FlatLru)?;
        for cmd in &wl.commands {
            pref.apply(cmd, true)?;
            flat.apply(cmd, true)?;
        }
        let ps = pref.stats();
        let fs = flat.stats();
        let sem = BenchSemantic::Radix {
            hit_rate_bps: ps.hit_rate_bps().unwrap_or(0),
            block_hits: ps.block_hits,
            evictions: ps.evictions,
            prefix_breaks: ps.prefix_breaks,
            baseline_hit_rate_bps: fs.hit_rate_bps().unwrap_or(0),
            baseline_block_hits: fs.block_hits,
            baseline_prefix_breaks: fs.prefix_breaks,
            baseline_blocks_orphaned: fs.blocks_orphaned,
        };
        final_semantic = Some(sem);
    }

    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    let timing = compute_timing(
        single_ops.saturating_mul(u64::from(iterations)),
        single_tokens.saturating_mul(u64::from(iterations)),
        elapsed_us,
    );
    Ok(BenchSuiteResult {
        name: BenchSuiteName::Radix,
        semantic: final_semantic.expect("at least 1 iteration"),
        timing,
    })
}

fn run_tenant_once(fair_share: FairShareConfig) -> Result<(TenantScheduler, u64, u64), SchedError> {
    let wl = generate_multi_tenant_flood(7, 24, 4);
    let mut ts = TenantScheduler::new(wl.capacity, wl.block_size, Policy::PrefixLru, fair_share)?;
    for tc in &wl.tenants {
        ts.register_tenant(tc.clone())?;
    }
    let mut ops: u64 = 0;
    let mut tokens: u64 = 0;
    for step in &wl.steps {
        match step {
            TenantWorkloadStep::Enqueue {
                tenant_id,
                priority,
                command,
            } => {
                if let Command::Admit { tokens: toks, .. } | Command::Append { tokens: toks, .. } =
                    command
                {
                    tokens = tokens.saturating_add(toks.len() as u64);
                }
                ts.enqueue(tenant_id, command.clone(), *priority)?;
                ops = ops.saturating_add(1);
            }
            TenantWorkloadStep::Tick(n) => {
                for _ in 0..*n {
                    ts.schedule_tick()?;
                    ops = ops.saturating_add(1);
                }
            }
        }
    }
    let drain = ts.drain(2_000)?;
    if let DrainStatus::Completed { ticks_elapsed, .. } = drain {
        ops = ops.saturating_add(ticks_elapsed);
    }
    Ok((ts, ops, tokens))
}

fn run_tenant_suite(iterations: u32) -> Result<BenchSuiteResult, SchedError> {
    let wl = generate_multi_tenant_flood(7, 24, 4);
    let guarded_fs = wl.fair_share;
    let unaged_fs = FairShareConfig {
        aging_interval: 10_000,
        max_starvation_ticks: 50_000,
        drr_quantum_tokens: guarded_fs.drr_quantum_tokens,
    };

    let start = Instant::now();
    let mut total_ops: u64 = 0;
    let mut total_tokens: u64 = 0;
    let mut final_semantic: Option<BenchSemantic> = None;

    for _ in 0..iterations {
        let (ts, ops1, toks1) = run_tenant_once(guarded_fs.clone())?;
        let (ts_base, ops2, toks2) = run_tenant_once(unaged_fs.clone())?;
        total_ops = total_ops.saturating_add(ops1).saturating_add(ops2);
        total_tokens = total_tokens.saturating_add(toks1).saturating_add(toks2);

        let fairness_index_bps = ts.fairness_index_bps()?;
        let sched_stats = ts.scheduler().stats();
        let victim_wait = ts
            .tenant_usage("victim")
            .map_or(ts.stats().max_wait_ticks, |u| u.max_wait_ticks);
        let base_victim_wait = ts_base
            .tenant_usage("victim")
            .map_or(ts_base.stats().max_wait_ticks, |u| u.max_wait_ticks);

        final_semantic = Some(BenchSemantic::Tenant {
            fairness_index_bps,
            max_wait_ticks: victim_wait,
            requests_served: ts.stats().requests_served,
            guarded_serves: ts.stats().guarded_serves,
            hit_rate_bps: sched_stats.hit_rate_bps().unwrap_or(0),
            block_hits: sched_stats.block_hits,
            evictions: sched_stats.evictions,
            prefix_breaks: sched_stats.prefix_breaks,
            baseline_max_wait_ticks: base_victim_wait,
        });
    }

    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(BenchSuiteResult {
        name: BenchSuiteName::Tenant,
        semantic: final_semantic.expect("at least 1 iteration"),
        timing: compute_timing(total_ops, total_tokens, elapsed_us),
    })
}

fn run_tiered_suite(iterations: u32) -> Result<BenchSuiteResult, SchedError> {
    let wl = generate_tiered_thrash_wave(11, 4, 6, 8, 4);
    let single_ops = wl.commands.len() as u64;
    let single_tokens = count_cmd_tokens(&wl.commands);
    let cfg = TieredConfig {
        hbm_capacity: wl.hbm_capacity,
        block_size: wl.block_size,
        hbm_policy: Policy::PrefixLru,
        dram_capacity: wl.dram_capacity,
        nvme_capacity: wl.nvme_capacity,
        offload_policy: OffloadPolicy::DemoteOnEvict,
        inclusion: TierInclusion::Exclusive,
        cold_eviction: ColdTierEviction::PrefixDepthLru,
        latency: TierLatencyModel::default(),
    };

    let start = Instant::now();
    let mut final_semantic: Option<BenchSemantic> = None;

    for _ in 0..iterations {
        let mut cache = TieredKvCache::new(cfg.clone())?;
        for cmd in &wl.commands {
            cache.apply(cmd, true)?;
        }
        let st = cache.stats();
        final_semantic = Some(BenchSemantic::Tiered {
            hbm_hits: st.hbm_hits,
            dram_promotions: st.dram_promotions,
            nvme_promotions: st.nvme_promotions,
            cold_recomputes: st.cold_recomputes,
            simulated_total_us: st.simulated_total_us,
            no_offload_baseline_us: st.no_offload_baseline_us,
            latency_saved_us: st.latency_saved_us(),
        });
    }

    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(BenchSuiteResult {
        name: BenchSuiteName::Tiered,
        semantic: final_semantic.expect("at least 1 iteration"),
        timing: compute_timing(
            single_ops.saturating_mul(u64::from(iterations)),
            single_tokens.saturating_mul(u64::from(iterations)),
            elapsed_us,
        ),
    })
}

fn run_disagg_suite(iterations: u32) -> Result<BenchSuiteResult, SchedError> {
    let wl = generate_disagg_skew_burst(42, 4, 2, 4);
    let mut rr_cfg = wl.config.clone();
    rr_cfg.routing = RoutingStrategy::RoundRobin;

    let start = Instant::now();
    let mut total_ops: u64 = 0;
    let mut total_tokens: u64 = 0;
    let mut final_semantic: Option<BenchSemantic> = None;

    for _ in 0..iterations {
        let mut pa = DisaggCluster::new(wl.config.clone())?;
        let mut rr = DisaggCluster::new(rr_cfg.clone())?;
        for r in &wl.requests {
            pa.submit(r.clone())?;
            rr.submit(r.clone())?;
        }
        let st_pa = pa.run_until_complete()?;
        let st_rr = rr.run_until_complete()?;

        total_ops = total_ops
            .saturating_add(st_pa.sim_steps)
            .saturating_add(st_rr.sim_steps);
        total_tokens = total_tokens
            .saturating_add(st_pa.prefill_tokens_processed)
            .saturating_add(st_pa.decode_tokens_generated)
            .saturating_add(st_rr.prefill_tokens_processed)
            .saturating_add(st_rr.decode_tokens_generated);

        final_semantic = Some(BenchSemantic::Disagg {
            prefill_hit_rate_bps: st_pa.prefill_hit_rate_bps,
            prefill_block_hits: st_pa.prefill_block_hits,
            p50_ttft_ticks: st_pa.p50_ttft_ticks,
            p95_ttft_ticks: st_pa.p95_ttft_ticks,
            p99_tpot_ticks: st_pa.p99_tpot_ticks,
            baseline_prefill_hit_rate_bps: st_rr.prefill_hit_rate_bps,
            baseline_prefill_block_hits: st_rr.prefill_block_hits,
            baseline_p95_ttft_ticks: st_rr.p95_ttft_ticks,
        });
    }

    let elapsed_us = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
    Ok(BenchSuiteResult {
        name: BenchSuiteName::Disagg,
        semantic: final_semantic.expect("at least 1 iteration"),
        timing: compute_timing(total_ops, total_tokens, elapsed_us),
    })
}
