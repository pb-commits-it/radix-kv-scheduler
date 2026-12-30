//! Zero-dependency deterministic (`SplitMix64`) workload generators for canonical and
//! pathological KV-cache scheduling stress tests and benchmarks.

use crate::disagg::{ClusterRequest, DisaggConfig, RoutingStrategy};
use crate::grammar::Command;
use crate::model::{Policy, TokenId};
use crate::tenant::{FairShareConfig, TenantConfig};

/// Deterministic SplitMix64 PRNG (zero external crates, bit-exact across platforms).
#[derive(Clone, Copy, Debug)]
pub struct SplitMix64 {
    state: u64,
}

impl SplitMix64 {
    pub fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub fn gen_range(&mut self, bound: u64) -> u64 {
        if bound <= 1 {
            return 0;
        }
        self.next_u64() % bound
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SingleWorkload {
    pub capacity: u32,
    pub block_size: u32,
    pub commands: Vec<Command>,
}

impl SingleWorkload {
    /// Formats this workload into canonical RKV1 text for parser and oracle verification.
    pub fn to_rkv1_trace(&self, policy: Policy) -> String {
        let mut out = format!(
            "RKV1 capacity={} block_size={} policy={}\n",
            self.capacity,
            self.block_size,
            policy.as_str()
        );
        for cmd in &self.commands {
            match cmd {
                Command::Admit { seq_id, tokens } => {
                    out.push_str("ADMIT ");
                    out.push_str(seq_id);
                    for &t in tokens {
                        out.push(' ');
                        out.push_str(&t.to_string());
                    }
                    out.push('\n');
                }
                Command::Append { seq_id, tokens } => {
                    out.push_str("APPEND ");
                    out.push_str(seq_id);
                    for &t in tokens {
                        out.push(' ');
                        out.push_str(&t.to_string());
                    }
                    out.push('\n');
                }
                Command::Fork {
                    src_seq_id,
                    dst_seq_id,
                } => {
                    out.push_str("FORK ");
                    out.push_str(src_seq_id);
                    out.push(' ');
                    out.push_str(dst_seq_id);
                    out.push('\n');
                }
                Command::Pin { lease_id, seq_id } => {
                    out.push_str("PIN ");
                    out.push_str(lease_id);
                    out.push(' ');
                    out.push_str(seq_id);
                    out.push('\n');
                }
                Command::Unpin { lease_id } => {
                    out.push_str("UNPIN ");
                    out.push_str(lease_id);
                    out.push('\n');
                }
                Command::Release { seq_id } => {
                    out.push_str("RELEASE ");
                    out.push_str(seq_id);
                    out.push('\n');
                }
            }
        }
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantWorkloadStep {
    Enqueue {
        tenant_id: String,
        priority: Option<u8>,
        command: Command,
    },
    Tick(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiTenantWorkload {
    pub capacity: u32,
    pub block_size: u32,
    pub fair_share: FairShareConfig,
    pub tenants: Vec<TenantConfig>,
    pub steps: Vec<TenantWorkloadStep>,
    pub victim_tenant_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredWorkload {
    pub hbm_capacity: u32,
    pub dram_capacity: usize,
    pub nvme_capacity: usize,
    pub block_size: u32,
    pub commands: Vec<Command>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisaggWorkload {
    pub config: DisaggConfig,
    pub requests: Vec<ClusterRequest>,
}

fn make_block_tokens(rng: &mut SplitMix64, bs: usize, salt: u32) -> Vec<TokenId> {
    let mut v = Vec::with_capacity(bs);
    for j in 0..bs {
        let tok = ((rng.next_u32() & 0x0FFF_FFFF) ^ salt.wrapping_mul(2654435761))
            .wrapping_add(j as u32)
            & 0x3FFF_FFFF;
        v.push(tok);
    }
    v
}

/// Generates a pathological comb workload: a shared linear spine of `depth` blocks with
/// repeated 1-block side branches, eviction waves that cause internal-node orphaning under
/// `FlatLru` while remaining zero-orphan under `PrefixLru`, and a mid-command OOM probe.
pub fn generate_pathological_comb(
    seed: u64,
    depth: u32,
    block_size: u32,
    capacity: u32,
) -> SingleWorkload {
    let mut rng = SplitMix64::new(seed ^ 0xC0B0_1234);
    let bs = block_size.max(1) as usize;
    let d = depth.clamp(2, 16);
    let cap = capacity.max(d + 2);

    // Build shared spine of `d` distinct blocks.
    let mut spine_blocks: Vec<Vec<TokenId>> = Vec::with_capacity(d as usize);
    for level in 0..d {
        spine_blocks.push(make_block_tokens(&mut rng, bs, 10_000 + level));
    }

    let mut commands = Vec::new();
    let mut seq_counter: u32 = 0;

    // 1. Admit full spine (d blocks) and release so all spine blocks enter eviction index at tick 1.
    let mut full_spine = Vec::with_capacity(d as usize * bs);
    for blk in &spine_blocks {
        full_spine.extend_from_slice(blk);
    }
    let s0 = format!("sp{seq_counter}");
    seq_counter += 1;
    commands.push(Command::Admit {
        seq_id: s0.clone(),
        tokens: full_spine,
    });
    commands.push(Command::Release { seq_id: s0 });

    // 2. Overfill remaining capacity by +1 with disposable filler blocks so the final filler
    // triggers eviction BEFORE the branch waves begin: FlatLru evicts slot 0 (depth-1 spine
    // root -> prefix break & orphans!), while PrefixLru evicts the deepest leaf (spine[d-1]),
    // preserving the shared (d - 1)-block prefix spine!
    let filler_needed = (cap - d) + 1;
    for f in 0..filler_needed {
        let sid = format!("fl{seq_counter}");
        seq_counter += 1;
        commands.push(Command::Admit {
            seq_id: sid.clone(),
            tokens: make_block_tokens(&mut rng, bs, 20_000 + f),
        });
        commands.push(Command::Release { seq_id: sid });
    }

    // 3. Repeatedly emit side branches sharing the first (d - 1) spine blocks + 1 unique leaf,
    // punctuated by filler pressure waves so FlatLru repeatedly breaks the shared prefix spine
    // while PrefixLru preserves it.
    let waves = 6u32;
    for w in 0..waves {
        let mut branch_tokens = Vec::with_capacity(d as usize * bs);
        for blk in &spine_blocks[..(d as usize - 1)] {
            branch_tokens.extend_from_slice(blk);
        }
        branch_tokens.extend_from_slice(&make_block_tokens(&mut rng, bs, 30_000 + w));
        let sid = format!("br{seq_counter}");
        seq_counter += 1;
        commands.push(Command::Admit {
            seq_id: sid.clone(),
            tokens: branch_tokens,
        });
        commands.push(Command::Release { seq_id: sid });

        // Emit (cap - d) fillers so the next filler wave pushes eviction pressure onto the spine.
        let pressure_fillers = (cap - d).min(2);
        for pf in 0..pressure_fillers {
            let fsid = format!("pf{seq_counter}");
            seq_counter += 1;
            commands.push(Command::Admit {
                seq_id: fsid.clone(),
                tokens: make_block_tokens(&mut rng, bs, 35_000 + w * 16 + pf),
            });
            commands.push(Command::Release { seq_id: fsid });
        }
    }

    // 4. Mid-command OOM rollback probe (handled cleanly under allow_oom_refusal = true):
    // pin `cap` blocks across active sequences, attempt one 2-block Admit, then release all.
    let mut pinned_ids = Vec::new();
    for p in 0..cap {
        let sid = format!("pn{seq_counter}");
        seq_counter += 1;
        commands.push(Command::Admit {
            seq_id: sid.clone(),
            tokens: make_block_tokens(&mut rng, bs, 40_000 + p),
        });
        pinned_ids.push(sid);
    }
    let oom_id = format!("oom{seq_counter}");
    seq_counter += 1;
    let mut oom_toks = make_block_tokens(&mut rng, bs, 50_000);
    oom_toks.extend_from_slice(&make_block_tokens(&mut rng, bs, 50_001));
    commands.push(Command::Admit {
        seq_id: oom_id,
        tokens: oom_toks,
    });
    for sid in pinned_ids {
        commands.push(Command::Release { seq_id: sid });
    }
    // One final branch after recovery to verify healthy post-rollback reuse.
    let mut final_branch = Vec::with_capacity(d as usize * bs);
    for blk in &spine_blocks[..(d as usize - 1)] {
        final_branch.extend_from_slice(blk);
    }
    final_branch.extend_from_slice(&make_block_tokens(&mut rng, bs, 60_000));
    let final_id = format!("br{seq_counter}");
    commands.push(Command::Admit {
        seq_id: final_id.clone(),
        tokens: final_branch,
    });
    commands.push(Command::Release { seq_id: final_id });

    SingleWorkload {
        capacity: cap,
        block_size: block_size.max(1),
        commands,
    }
}

/// Generates an N-way `FORK` storm on shared partial tails with alternating CoW splits,
/// seal-dedup merges, and pin/unpin lease churn.
pub fn generate_high_fanout_cow_storm(
    seed: u64,
    fanout: u32,
    block_size: u32,
    capacity: u32,
) -> SingleWorkload {
    let mut rng = SplitMix64::new(seed ^ 0xF024_5678);
    let bs = block_size.max(2) as usize;
    let n = fanout.clamp(2, 12);
    let cap = capacity.max(n + 4);

    let mut commands = Vec::new();
    // Base sequence: 1 full sealed block + 1 partial tail token.
    let mut base_toks = make_block_tokens(&mut rng, bs, 70_000);
    let shared_partial_tok = (rng.next_u32() & 0x0FFF_FFFF) + 1;
    base_toks.push(shared_partial_tok);
    commands.push(Command::Admit {
        seq_id: "root".to_string(),
        tokens: base_toks,
    });
    commands.push(Command::Pin {
        lease_id: "l_root".to_string(),
        seq_id: "root".to_string(),
    });

    // N-way FORK sharing the exact same PartialTailBlock (cow_refs = n + 1).
    for i in 0..n {
        commands.push(Command::Fork {
            src_seq_id: "root".to_string(),
            dst_seq_id: format!("f{i}"),
        });
    }

    // Common completion suffix for seal-dedup merges (bs - 1 tokens).
    let dedup_suffix: Vec<TokenId> = (0..(bs - 1))
        .map(|k| 80_000 + k as u32 + (rng.next_u32() & 0xFF))
        .collect();

    // Alternate CoW partial splits (1 token if bs >= 3) and seal-dedup merges.
    for i in 0..n {
        let sid = format!("f{i}");
        if i % 2 == 0 {
            // Seal with shared suffix -> first seals via CoW split, subsequent ones seal-dedup merge!
            commands.push(Command::Append {
                seq_id: sid.clone(),
                tokens: dedup_suffix.clone(),
            });
        } else if bs >= 3 {
            // Stay partial (CoW partial split) then seal with a unique suffix.
            let split_tok = 90_000 + i;
            commands.push(Command::Append {
                seq_id: sid.clone(),
                tokens: vec![split_tok],
            });
            let mut rem = Vec::with_capacity(bs - 2);
            for k in 0..(bs - 2) {
                rem.push(95_000 + i * 16 + k as u32);
            }
            commands.push(Command::Append {
                seq_id: sid.clone(),
                tokens: rem,
            });
        } else {
            commands.push(Command::Append {
                seq_id: sid.clone(),
                tokens: vec![91_000 + i],
            });
        }
    }

    // Release all forked sequences and root, then unpin lease.
    for i in 0..n {
        commands.push(Command::Release {
            seq_id: format!("f{i}"),
        });
    }
    commands.push(Command::Release {
        seq_id: "root".to_string(),
    });
    commands.push(Command::Unpin {
        lease_id: "l_root".to_string(),
    });

    SingleWorkload {
        capacity: cap,
        block_size: block_size.max(2),
        commands,
    }
}

/// Generates identical token blocks mounted under distinct parent chains across branching
/// subtrees to verify causal SHA-256 chain isolation under eviction and re-admission.
pub fn generate_hash_chain_collision_trap(
    seed: u64,
    branches: u32,
    depth: u32,
    block_size: u32,
) -> SingleWorkload {
    let mut rng = SplitMix64::new(seed ^ 0xC4A1_9ABC);
    let bs = block_size.max(1) as usize;
    let b = branches.clamp(2, 8);
    let d = depth.clamp(2, 6);
    let capacity = (b * d).min(32).max(d + 2);

    // Shared suffix payload repeated under every distinct root block.
    let shared_payload: Vec<Vec<TokenId>> = (0..(d - 1))
        .map(|lvl| make_block_tokens(&mut rng, bs, 110_000 + lvl))
        .collect();

    let mut commands = Vec::new();
    let mut roots = Vec::with_capacity(b as usize);
    for br in 0..b {
        roots.push(make_block_tokens(&mut rng, bs, 120_000 + br));
    }

    for pass in 0..2u32 {
        for (br, root_blk) in roots.iter().enumerate() {
            let mut toks = Vec::with_capacity(d as usize * bs);
            toks.extend_from_slice(root_blk);
            for blk in &shared_payload {
                toks.extend_from_slice(blk);
            }
            let sid = format!("c{pass}_{br}");
            commands.push(Command::Admit {
                seq_id: sid.clone(),
                tokens: toks,
            });
            commands.push(Command::Release { seq_id: sid });
        }
    }

    SingleWorkload {
        capacity,
        block_size: block_size.max(1),
        commands,
    }
}

/// Generates a multi-tenant adversarial flood workload: pre-existing and continuous priority-7
/// backlog across multiple tenants competing with a priority-0 victim, plus weighted fair-share
/// tenants and `PIN`/`RELEASE`/`UNPIN` lease churn.
pub fn generate_multi_tenant_flood(
    seed: u64,
    capacity: u32,
    block_size: u32,
) -> MultiTenantWorkload {
    let mut rng = SplitMix64::new(seed ^ 0x7E1A_D001);
    let bs = block_size.max(1) as usize;
    let cap = capacity.max(16);

    let fair_share = FairShareConfig {
        aging_interval: 4,
        max_starvation_ticks: 10,
        drr_quantum_tokens: (bs as u64).saturating_mul(2).max(4),
    };

    let tenants = vec![
        TenantConfig {
            tenant_id: "flood_a".to_string(),
            weight: 4,
            hard_quota_blocks: (cap / 2).max(4),
            soft_quota_blocks: (cap / 4).max(2),
            base_priority: 7,
        },
        TenantConfig {
            tenant_id: "flood_b".to_string(),
            weight: 2,
            hard_quota_blocks: (cap / 2).max(4),
            soft_quota_blocks: (cap / 4).max(2),
            base_priority: 7,
        },
        TenantConfig {
            tenant_id: "steady".to_string(),
            weight: 2,
            hard_quota_blocks: (cap / 2).max(4),
            soft_quota_blocks: (cap / 4).max(2),
            base_priority: 3,
        },
        TenantConfig {
            tenant_id: "victim".to_string(),
            weight: 1,
            hard_quota_blocks: 4.min(cap),
            soft_quota_blocks: 2.min(cap),
            base_priority: 0,
        },
    ];

    let shared_root = make_block_tokens(&mut rng, bs, 200_000);
    let mut steps = Vec::new();

    // Pre-existing priority-7 backlog enqueued at tick 0 (24 admit+release pairs).
    for i in 0..12u32 {
        let mut t_a = shared_root.clone();
        t_a.extend_from_slice(&make_block_tokens(&mut rng, bs, 210_000 + i));
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_a".to_string(),
            priority: Some(7),
            command: Command::Admit {
                seq_id: format!("fa{i}"),
                tokens: t_a,
            },
        });
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_a".to_string(),
            priority: Some(7),
            command: Command::Release {
                seq_id: format!("fa{i}"),
            },
        });

        let mut t_b = shared_root.clone();
        t_b.extend_from_slice(&make_block_tokens(&mut rng, bs, 220_000 + i));
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_b".to_string(),
            priority: Some(7),
            command: Command::Admit {
                seq_id: format!("fb{i}"),
                tokens: t_b,
            },
        });
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_b".to_string(),
            priority: Some(7),
            command: Command::Release {
                seq_id: format!("fb{i}"),
            },
        });
    }

    // Steady tenant with PIN -> RELEASE -> UNPIN lease churn.
    steps.push(TenantWorkloadStep::Enqueue {
        tenant_id: "steady".to_string(),
        priority: Some(3),
        command: Command::Admit {
            seq_id: "st0".to_string(),
            tokens: shared_root.clone(),
        },
    });
    steps.push(TenantWorkloadStep::Enqueue {
        tenant_id: "steady".to_string(),
        priority: Some(3),
        command: Command::Pin {
            lease_id: "lst0".to_string(),
            seq_id: "st0".to_string(),
        },
    });
    steps.push(TenantWorkloadStep::Enqueue {
        tenant_id: "steady".to_string(),
        priority: Some(3),
        command: Command::Release {
            seq_id: "st0".to_string(),
        },
    });
    steps.push(TenantWorkloadStep::Enqueue {
        tenant_id: "steady".to_string(),
        priority: Some(3),
        command: Command::Unpin {
            lease_id: "lst0".to_string(),
        },
    });

    // Advance 1 tick so priority-0 victim arrives strictly behind the pre-existing backlog.
    steps.push(TenantWorkloadStep::Tick(1));

    // Enqueue 4 priority-0 victim requests interspersed with continuous priority-7 arrivals.
    for v in 0..4u32 {
        let mut vt = shared_root.clone();
        vt.extend_from_slice(&make_block_tokens(&mut rng, bs, 230_000 + v));
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "victim".to_string(),
            priority: Some(0),
            command: Command::Admit {
                seq_id: format!("v{v}"),
                tokens: vt,
            },
        });
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "victim".to_string(),
            priority: Some(0),
            command: Command::Release {
                seq_id: format!("v{v}"),
            },
        });
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_a".to_string(),
            priority: Some(7),
            command: Command::Admit {
                seq_id: format!("fc{v}"),
                tokens: make_block_tokens(&mut rng, bs, 240_000 + v),
            },
        });
        steps.push(TenantWorkloadStep::Enqueue {
            tenant_id: "flood_a".to_string(),
            priority: Some(7),
            command: Command::Release {
                seq_id: format!("fc{v}"),
            },
        });
        steps.push(TenantWorkloadStep::Tick(2));
    }

    MultiTenantWorkload {
        capacity: cap,
        block_size: block_size.max(1),
        fair_share,
        tenants,
        steps,
        victim_tenant_id: "victim".to_string(),
    }
}

/// Generates cyclic working-set thrash waves across `HBM`, `HBM + DRAM`, and `HBM + DRAM + NVMe`
/// boundaries, plus an OOM burst for rollback verification.
pub fn generate_tiered_thrash_wave(
    seed: u64,
    hbm_cap: u32,
    dram_cap: usize,
    nvme_cap: usize,
    block_size: u32,
) -> TieredWorkload {
    let mut rng = SplitMix64::new(seed ^ 0x71E2_AA55);
    let bs = block_size.max(1) as usize;
    let hbm = hbm_cap.max(2);
    let mut commands = Vec::new();
    let mut seq_id = 0u32;

    // Build a catalog of distinct 2-block sequences (each depth 1 + depth 2).
    // Phase 1 uses a working set that exceeds HBM (hbm/2 sequences) while fitting inside DRAM
    // (dram_cap/2 sequences) so both Exclusive and Inclusive/WriteThrough hit DRAM on pass 2.
    let hbm_seqs = (hbm as usize) / 2;
    let min_ws = hbm_seqs + 1;
    let max_ws = min_ws.max(8);
    let phase1_len = if dram_cap >= 2 {
        (dram_cap / 2).clamp(min_ws, max_ws)
    } else {
        min_ws.max(3)
    };
    let nvme_seqs = ((hbm as usize) + dram_cap.min(8) + nvme_cap.min(8)) / 2;
    let total_seqs = nvme_seqs
        .max(phase1_len + 2)
        .clamp(4, 24.max(phase1_len + 2));

    let mut catalog: Vec<Vec<TokenId>> = Vec::with_capacity(total_seqs);
    for i in 0..total_seqs {
        let mut toks = make_block_tokens(&mut rng, bs, 300_000 + i as u32 * 2);
        toks.extend_from_slice(&make_block_tokens(&mut rng, bs, 300_001 + i as u32 * 2));
        catalog.push(toks);
    }

    // Phase 1: DRAM-sized working set looped twice (drives HBM->DRAM demotions & DRAM promotions).
    let phase1_len = phase1_len.min(catalog.len()).max(2);
    for _pass in 0..2 {
        for toks in &catalog[..phase1_len] {
            let sid = format!("w1_{seq_id}");
            seq_id += 1;
            commands.push(Command::Admit {
                seq_id: sid.clone(),
                tokens: toks.clone(),
            });
            commands.push(Command::Release { seq_id: sid });
        }
    }

    // Phase 2: NVMe-sized working set looped twice (drives DRAM->NVMe cascades & NVMe promotions).
    for _pass in 0..2 {
        for toks in &catalog {
            let sid = format!("w2_{seq_id}");
            seq_id += 1;
            commands.push(Command::Admit {
                seq_id: sid.clone(),
                tokens: toks.clone(),
            });
            commands.push(Command::Release { seq_id: sid });
        }
    }

    // Phase 3: Pin all HBM slots, probe an OOM refusal, then release.
    let mut pinned = Vec::new();
    for p in 0..hbm {
        let sid = format!("pin_{seq_id}");
        seq_id += 1;
        commands.push(Command::Admit {
            seq_id: sid.clone(),
            tokens: make_block_tokens(&mut rng, bs, 350_000 + p),
        });
        pinned.push(sid);
    }
    let oom_sid = format!("oom_{seq_id}");
    commands.push(Command::Admit {
        seq_id: oom_sid,
        tokens: make_block_tokens(&mut rng, bs, 360_000),
    });
    for sid in pinned {
        commands.push(Command::Release { seq_id: sid });
    }

    TieredWorkload {
        hbm_capacity: hbm,
        dram_capacity: dram_cap,
        nvme_capacity: nvme_cap,
        block_size: block_size.max(1),
        commands,
    }
}

/// Generates a skewed multi-agent shared-prefix disaggregated burst where `PrefixAffinity`
/// strictly outperforms `RoundRobin` while exercising chunked prefill and decode batching.
pub fn generate_disagg_skew_burst(
    seed: u64,
    prefill_workers: usize,
    decode_workers: usize,
    block_size: u32,
) -> DisaggWorkload {
    let mut rng = SplitMix64::new(seed ^ 0xD15A_9900);
    let bs = block_size.max(1) as usize;
    let pw = prefill_workers.clamp(2, 8);
    let dw = decode_workers.clamp(1, 8);

    // One distinct 4-block system prompt per agent (`pw` agents).
    let num_agents = pw;
    let mut agent_prompts: Vec<Vec<TokenId>> = Vec::with_capacity(num_agents);
    for a in 0..num_agents {
        let mut sys = Vec::with_capacity(4 * bs);
        for blk in 0..4u32 {
            sys.extend_from_slice(&make_block_tokens(
                &mut rng,
                bs,
                400_000 + (a as u32) * 16 + blk,
            ));
        }
        agent_prompts.push(sys);
    }

    let mut requests = Vec::new();
    let waves = 8u32;
    for wave in 0..waves {
        for slot in 0..num_agents {
            // Rotate agent order each wave so round-robin misses worker caches while
            // prefix-affinity routes each agent back to its warm worker.
            let agent = (slot + (wave as usize)) % num_agents;
            let mut prompt = agent_prompts[agent].clone();
            prompt.extend_from_slice(&make_block_tokens(
                &mut rng,
                bs,
                500_000 + wave * 64 + agent as u32,
            ));
            let arrival_tick = u64::from(wave) * 6 + slot as u64;
            let priority = ((agent as u8) + (wave as u8)) % 6;
            requests.push(ClusterRequest {
                request_id: format!("req_{wave}_{slot}"),
                tenant_id: format!("agent{agent}"),
                arrival_tick,
                priority,
                prompt_tokens: prompt,
                max_decode_tokens: 3,
            });
        }
    }

    // Tight prefill capacity (8 blocks) so spreading multiple 4-block agent prompts across the
    // same worker under RoundRobin evicts warm prefixes, whereas PrefixAffinity stays warm!
    let config = DisaggConfig {
        prefill_workers: pw,
        decode_workers: dw,
        prefill_capacity: 8,
        decode_capacity: 24,
        block_size: block_size.max(1),
        policy: Policy::PrefixLru,
        chunk_token_budget: (bs as u32).saturating_mul(4),
        max_decode_batch: 16,
        max_concurrent_prefills_per_worker: 4,
        kv_transfer_base_ticks: 1,
        kv_transfer_ticks_per_block: 0,
        prefill_aging_interval: 4,
        prefill_max_starvation_ticks: 12,
        routing: RoutingStrategy::PrefixAffinity {
            hit_weight_bps: 10_000,
            load_penalty_bps: 50,
            max_load_skew_tokens: (bs as u64) * 20,
        },
    };

    DisaggWorkload { config, requests }
}
