//! Deterministic canonical JSON serializer (integer-only, streamed directly to `io::Write`).

use std::io::{self, Write};

use crate::error::StructuredError;
use crate::grammar::ParsedTrace;
use crate::model::{Policy, SchedulerSnapshot, SlotSnapshot, StateSummary, Stats};
use crate::sha256::hex_prefix_16;

pub const SCHEMA_VERSION: &str = "rkv-sim/v1";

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
