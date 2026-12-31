//! Strict zero-dependency RFC-8259 integer-only JSONL workload parser and deterministic
//! 4-mode replay & comparator engine (`rkv-workload/v1`).

use std::collections::BTreeMap;

use crate::disagg::{
    ClusterRequest, DisaggCluster, DisaggConfig, DisaggStats, RoutingStrategy, DECODE_TOKEN_BASE,
    MAX_ARRIVAL_TICK, MAX_DECODE_TOKENS_PER_REQ, MAX_TOTAL_DECODE_TOKENS,
};
use crate::error::{ErrorCode, ParseError, StructuredError};
use crate::grammar::{
    is_valid_id, Command, MAX_BLOCK_SIZE, MAX_CAPACITY, MAX_COMMANDS, MAX_TOKENS_PER_CMD,
    MAX_TOTAL_TOKENS, MAX_TRACE_BYTES, MAX_TRACE_LINES,
};
use crate::json::{CompareDeltas, PolicyRunOutput};
use crate::model::{Policy, SchedulerSnapshot};
use crate::scheduler::Scheduler;
use crate::tenant::{
    DrainStatus, FairShareConfig, TenantConfig, TenantScheduler, TenantSchedulerStats, TenantUsage,
    MAX_PRIORITY, MAX_SIM_TICKS,
};
use crate::tiered::{
    ColdTierEviction, OffloadPolicy, TierInclusion, TierLatencyModel, TieredConfig, TieredKvCache,
    TieredStats,
};

pub const WORKLOAD_SCHEMA_V1: &str = "rkv-workload/v1";
pub const MAX_JSONL_LINE_BYTES: usize = 16_384;
pub const MAX_JSON_DEPTH: usize = 16;
pub const MAX_EXPLICIT_TICK_COUNT: u64 = 4_096;
pub const MAX_TOTAL_EXPLICIT_TICKS: u64 = 65_536;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkloadMode {
    Single,
    Tenant,
    Tiered,
    Disagg,
}

impl WorkloadMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Single => "single",
            Self::Tenant => "tenant",
            Self::Tiered => "tiered",
            Self::Disagg => "disagg",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingOverride {
    RoundRobin,
    LeastLoaded,
    PrefixAffinity,
}

impl RoutingOverride {
    pub fn parse_cli(s: &str) -> Option<Self> {
        match s {
            "round_robin" => Some(Self::RoundRobin),
            "least_loaded" => Some(Self::LeastLoaded),
            "prefix_affinity" => Some(Self::PrefixAffinity),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadConfig {
    Single {
        capacity: u32,
        block_size: u32,
        policy: Policy,
    },
    Tenant {
        capacity: u32,
        block_size: u32,
        policy: Policy,
        fair_share: FairShareConfig,
    },
    Tiered(TieredConfig),
    Disagg(DisaggConfig),
}

impl WorkloadConfig {
    pub fn mode(&self) -> WorkloadMode {
        match self {
            Self::Single { .. } => WorkloadMode::Single,
            Self::Tenant { .. } => WorkloadMode::Tenant,
            Self::Tiered(_) => WorkloadMode::Tiered,
            Self::Disagg(_) => WorkloadMode::Disagg,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkloadRecord {
    Command {
        line: u32,
        cmd_index: u32,
        command: Command,
    },
    TenantRegister {
        line: u32,
        cmd_index: u32,
        config: TenantConfig,
    },
    TenantCommand {
        line: u32,
        cmd_index: u32,
        tenant_id: String,
        priority: Option<u8>,
        command: Command,
    },
    DisaggRequest {
        line: u32,
        cmd_index: u32,
        request: ClusterRequest,
    },
    Tick {
        line: u32,
        cmd_index: u32,
        count: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedJsonlTrace {
    pub config: WorkloadConfig,
    pub records: Vec<WorkloadRecord>,
    pub total_lines: u32,
    pub total_tokens: u64,
    pub total_decode_tokens: u64,
    pub total_explicit_ticks: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReplayOptions {
    pub policy_override: Option<Policy>,
    pub routing_override: Option<RoutingOverride>,
    pub allow_oom_refusal: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReplayWorkMetrics {
    pub invariant_checks: u64,
    pub invariant_slots_visited: u64,
    pub invariant_hashes_verified: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantReplayOutcome {
    pub error: Option<StructuredError>,
    pub policy: Policy,
    pub capacity: u32,
    pub block_size: u32,
    pub scheduler_snapshot: SchedulerSnapshot,
    pub tenant_stats: TenantSchedulerStats,
    pub fairness_index_bps: u64,
    pub stalled_queued: usize,
    pub tenants: Vec<TenantUsage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredReplayOutcome {
    pub error: Option<StructuredError>,
    pub config: TieredConfig,
    pub hbm_snapshot: SchedulerSnapshot,
    pub tiered_stats: TieredStats,
    pub dram_live: usize,
    pub nvme_live: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisaggReplayOutcome {
    pub error: Option<StructuredError>,
    pub config: DisaggConfig,
    pub stats: DisaggStats,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplayOutcome {
    Single {
        policy: Policy,
        allow_oom_refusal: bool,
        output: PolicyRunOutput,
    },
    Tenant(TenantReplayOutcome),
    Tiered(TieredReplayOutcome),
    Disagg(DisaggReplayOutcome),
}

impl ReplayOutcome {
    pub fn mode(&self) -> WorkloadMode {
        match self {
            Self::Single { .. } => WorkloadMode::Single,
            Self::Tenant(_) => WorkloadMode::Tenant,
            Self::Tiered(_) => WorkloadMode::Tiered,
            Self::Disagg(_) => WorkloadMode::Disagg,
        }
    }

    pub fn error(&self) -> Option<&StructuredError> {
        match self {
            Self::Single { output, .. } => output.error.as_ref(),
            Self::Tenant(t) => t.error.as_ref(),
            Self::Tiered(t) => t.error.as_ref(),
            Self::Disagg(d) => d.error.as_ref(),
        }
    }

    pub fn exit_code(&self) -> u8 {
        self.error().map_or(0, |e| e.code.exit_code())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantCompareDeltas {
    pub delta_block_hits: i128,
    pub delta_evictions: i128,
    pub delta_prefix_breaks: i128,
    pub delta_fairness_index_bps: i128,
    pub delta_max_wait_ticks: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TieredCompareDeltas {
    pub delta_simulated_total_us: i128,
    pub delta_latency_saved_us: i128,
    pub delta_dram_promotions: i128,
    pub delta_nvme_promotions: i128,
    pub delta_cold_recomputes: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisaggCompareDeltas {
    pub delta_prefill_hit_rate_bps: i128,
    pub delta_prefill_block_hits: i128,
    pub delta_kv_blocks_transferred: i128,
    pub delta_p50_ttft_ticks: i128,
    pub delta_p95_ttft_ticks: i128,
    pub delta_p99_tpot_ticks: i128,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompareJsonlDeltas {
    Single(CompareDeltas),
    Tenant(TenantCompareDeltas),
    Tiered(TieredCompareDeltas),
    Disagg(DisaggCompareDeltas),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompareJsonlOutcome {
    pub mode: WorkloadMode,
    pub allow_oom_refusal: bool,
    pub primary_label: &'static str,
    pub baseline_label: &'static str,
    pub primary: ReplayOutcome,
    pub baseline: ReplayOutcome,
    pub top_error: Option<StructuredError>,
    pub deltas: Option<CompareJsonlDeltas>,
    pub exit_code: u8,
}

// =============================================================================
// Strict RFC-8259 Integer-Only JSON Parser (Zero External Crates)
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
enum JsonVal {
    Null,
    Bool(bool),
    Uint(u64),
    NegInt(i128),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

struct StrictJsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: u32,
}

impl<'a> StrictJsonParser<'a> {
    fn parse_line_object(
        input: &'a str,
        line: u32,
    ) -> Result<BTreeMap<String, JsonVal>, ParseError> {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
            line,
        };
        p.skip_ws();
        let val = p.parse_value(0)?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlSyntax,
                Some(line),
                format!("trailing bytes after JSON value at byte offset {}", p.pos),
            ));
        }
        match val {
            JsonVal::Obj(map) => Ok(map),
            _ => Err(ParseError::new(
                ErrorCode::ErrJsonlSyntax,
                Some(line),
                "each JSONL record must be a JSON object",
            )),
        }
    }

    fn err(&self, code: ErrorCode, msg: impl Into<String>) -> ParseError {
        ParseError::new(code, Some(self.line), msg)
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\n' | b'\r' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonVal, ParseError> {
        self.skip_ws();
        let b = self
            .peek()
            .ok_or_else(|| self.err(ErrorCode::ErrJsonlSyntax, "unexpected EOF in JSON value"))?;
        match b {
            b'{' => self.parse_object(depth),
            b'[' => self.parse_array(depth),
            b'"' => self.parse_string().map(JsonVal::Str),
            b't' => {
                self.expect_literal(b"true")?;
                Ok(JsonVal::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(JsonVal::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(JsonVal::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_integer(),
            _ => Err(self.err(
                ErrorCode::ErrJsonlSyntax,
                format!("unexpected byte {b:#04x} in JSON value"),
            )),
        }
    }

    fn expect_literal(&mut self, lit: &[u8]) -> Result<(), ParseError> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(self.err(ErrorCode::ErrJsonlSyntax, "invalid JSON literal"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonVal, ParseError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.err(
                ErrorCode::ErrJsonlMaxDepth,
                format!("JSON nesting depth exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"),
            ));
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = BTreeMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.err(
                    ErrorCode::ErrJsonlSyntax,
                    "expected quoted string key in JSON object",
                ));
            }
            // Key is unescaped BEFORE duplicate detection and allowlist matching.
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(self.err(
                    ErrorCode::ErrJsonlSyntax,
                    "expected ':' after JSON object key",
                ));
            }
            self.pos += 1;
            let val = self.parse_value(next_depth)?;
            if map.contains_key(&key) {
                return Err(self.err(
                    ErrorCode::ErrJsonlDuplicateKey,
                    format!("duplicate JSON key {key:?}"),
                ));
            }
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                _ => {
                    return Err(self.err(
                        ErrorCode::ErrJsonlSyntax,
                        "expected ',' or '}' in JSON object",
                    ));
                }
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonVal, ParseError> {
        let next_depth = depth + 1;
        if next_depth > MAX_JSON_DEPTH {
            return Err(self.err(
                ErrorCode::ErrJsonlMaxDepth,
                format!("JSON nesting depth exceeds MAX_JSON_DEPTH ({MAX_JSON_DEPTH})"),
            ));
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(arr));
        }
        loop {
            let val = self.parse_value(next_depth)?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(arr));
                }
                _ => {
                    return Err(self.err(
                        ErrorCode::ErrJsonlSyntax,
                        "expected ',' or ']' in JSON array",
                    ));
                }
            }
        }
    }

    fn parse_string(&mut self) -> Result<String, ParseError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc = self.peek().ok_or_else(|| {
                        self.err(ErrorCode::ErrJsonlSyntax, "unterminated string escape")
                    })?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // Must be followed immediately by a low surrogate \uDC00..\uDFFF.
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err(self.err(
                                        ErrorCode::ErrJsonlSyntax,
                                        "unpaired high UTF-16 surrogate in JSON string",
                                    ));
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err(
                                        ErrorCode::ErrJsonlSyntax,
                                        "invalid low UTF-16 surrogate in JSON string",
                                    ));
                                }
                                let scalar = 0x10000
                                    + (((u32::from(code) - 0xD800) << 10)
                                        | (u32::from(low) - 0xDC00));
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    self.err(ErrorCode::ErrJsonlSyntax, "invalid surrogate scalar")
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(self.err(
                                    ErrorCode::ErrJsonlSyntax,
                                    "unpaired low UTF-16 surrogate in JSON string",
                                ));
                            } else {
                                let ch = char::from_u32(u32::from(code)).ok_or_else(|| {
                                    self.err(ErrorCode::ErrJsonlSyntax, "invalid unicode escape")
                                })?;
                                out.push(ch);
                            }
                        }
                        _ => {
                            return Err(self.err(
                                ErrorCode::ErrJsonlSyntax,
                                format!("invalid escape character \\{esc:#04x}"),
                            ));
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(self.err(
                        ErrorCode::ErrJsonlSyntax,
                        format!("unescaped control byte {b:#04x} in JSON string"),
                    ));
                }
                _ => {
                    // Input was already validated as UTF-8; read full char slice.
                    let rest = std::str::from_utf8(&self.bytes[self.pos..]).map_err(|_| {
                        self.err(ErrorCode::ErrParseInvalidUtf8, "invalid UTF-8 in string")
                    })?;
                    let ch = rest.chars().next().ok_or_else(|| {
                        self.err(ErrorCode::ErrJsonlSyntax, "unexpected EOF in string")
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(self.err(ErrorCode::ErrJsonlSyntax, "unterminated JSON string"))
    }

    fn parse_hex4(&mut self) -> Result<u16, ParseError> {
        let Some(slice) = self.bytes.get(self.pos..self.pos + 4) else {
            return Err(self.err(ErrorCode::ErrJsonlSyntax, "truncated \\uXXXX escape"));
        };
        self.pos += 4;
        let mut val: u16 = 0;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => u16::from(b - b'0'),
                b'a'..=b'f' => u16::from(b - b'a' + 10),
                b'A'..=b'F' => u16::from(b - b'A' + 10),
                _ => {
                    return Err(
                        self.err(ErrorCode::ErrJsonlSyntax, "non-hex digit in \\uXXXX escape")
                    );
                }
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_integer(&mut self) -> Result<JsonVal, ParseError> {
        let start = self.pos;
        let negative = if self.peek() == Some(b'-') {
            self.pos += 1;
            true
        } else {
            false
        };
        let first = self
            .peek()
            .ok_or_else(|| self.err(ErrorCode::ErrJsonlSyntax, "expected digit in JSON number"))?;
        match first {
            b'0' => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.err(
                        ErrorCode::ErrJsonlSyntax,
                        "leading zeros are forbidden in JSON numbers",
                    ));
                }
                if negative {
                    return Err(
                        self.err(ErrorCode::ErrJsonlSyntax, "negative zero (-0) is forbidden")
                    );
                }
            }
            b'1'..=b'9' => {
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                return Err(self.err(
                    ErrorCode::ErrJsonlSyntax,
                    "expected digit after '-' in JSON number",
                ));
            }
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(self.err(
                ErrorCode::ErrJsonlSyntax,
                "floating-point and exponent numbers are forbidden in integer-only JSONL",
            ));
        }
        let num_str = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err(ErrorCode::ErrJsonlSyntax, "invalid number encoding"))?;
        if negative {
            let v = num_str.parse::<i128>().map_err(|_| {
                self.err(
                    ErrorCode::ErrJsonlInvalidValue,
                    format!("integer out of range: {num_str}"),
                )
            })?;
            Ok(JsonVal::NegInt(v))
        } else {
            let v = num_str.parse::<u64>().map_err(|_| {
                self.err(
                    ErrorCode::ErrJsonlInvalidValue,
                    format!("unsigned integer overflow: {num_str}"),
                )
            })?;
            Ok(JsonVal::Uint(v))
        }
    }
}

// =============================================================================
// JSONL Field Helpers & Mode-Scoped Validation
// =============================================================================

fn reject_unknown_fields(
    obj: &BTreeMap<String, JsonVal>,
    allowed: &[&str],
    line: u32,
) -> Result<(), ParseError> {
    for k in obj.keys() {
        if !allowed.contains(&k.as_str()) {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlUnknownField,
                Some(line),
                format!("unknown or disallowed field {k:?}"),
            ));
        }
    }
    Ok(())
}

fn req_str<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
    line: u32,
) -> Result<&'a str, ParseError> {
    match obj.get(key) {
        Some(JsonVal::Str(s)) => Ok(s.as_str()),
        _ => Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("missing or non-string field {key:?}"),
        )),
    }
}

fn opt_str<'a>(
    obj: &'a BTreeMap<String, JsonVal>,
    key: &str,
    line: u32,
) -> Result<Option<&'a str>, ParseError> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonVal::Str(s)) => Ok(Some(s.as_str())),
        _ => Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("field {key:?} must be a string"),
        )),
    }
}

fn req_u64(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<u64, ParseError> {
    match obj.get(key) {
        Some(JsonVal::Uint(v)) => Ok(*v),
        _ => Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("missing or non-unsigned-integer field {key:?}"),
        )),
    }
}

fn opt_u64(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line: u32,
) -> Result<Option<u64>, ParseError> {
    match obj.get(key) {
        None => Ok(None),
        Some(JsonVal::Uint(v)) => Ok(Some(*v)),
        _ => Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("field {key:?} must be an unsigned integer"),
        )),
    }
}

fn req_u32(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<u32, ParseError> {
    let v = req_u64(obj, key, line)?;
    u32::try_from(v).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("field {key:?} value {v} exceeds u32::MAX"),
        )
    })
}

fn req_usize(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<usize, ParseError> {
    let v = req_u64(obj, key, line)?;
    usize::try_from(v).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("field {key:?} value {v} exceeds usize::MAX"),
        )
    })
}

fn opt_usize(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line: u32,
) -> Result<Option<usize>, ParseError> {
    match opt_u64(obj, key, line)? {
        None => Ok(None),
        Some(v) => usize::try_from(v).map(Some).map_err(|_| {
            ParseError::new(
                ErrorCode::ErrJsonlInvalidValue,
                Some(line),
                format!("field {key:?} value {v} exceeds usize::MAX"),
            )
        }),
    }
}

fn req_u8(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<u8, ParseError> {
    let v = req_u64(obj, key, line)?;
    u8::try_from(v).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("field {key:?} value {v} exceeds u8::MAX"),
        )
    })
}

fn opt_u8(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<Option<u8>, ParseError> {
    match opt_u64(obj, key, line)? {
        None => Ok(None),
        Some(v) => u8::try_from(v).map(Some).map_err(|_| {
            ParseError::new(
                ErrorCode::ErrJsonlInvalidValue,
                Some(line),
                format!("field {key:?} value {v} exceeds u8::MAX"),
            )
        }),
    }
}

fn req_id(obj: &BTreeMap<String, JsonVal>, key: &str, line: u32) -> Result<String, ParseError> {
    let s = req_str(obj, key, line)?;
    if !is_valid_id(s) {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("invalid identifier {s:?} for field {key:?}"),
        ));
    }
    Ok(s.to_string())
}

fn parse_policy_str(s: &str, line: u32) -> Result<Policy, ParseError> {
    match s {
        "prefix_lru" => Ok(Policy::PrefixLru),
        "flat_lru" => Ok(Policy::FlatLru),
        _ => Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("invalid policy {s:?}; expected prefix_lru or flat_lru"),
        )),
    }
}

fn req_tokens(
    obj: &BTreeMap<String, JsonVal>,
    key: &str,
    line: u32,
    total_tokens: &mut u64,
    max_token_exclusive: Option<u32>,
) -> Result<Vec<u32>, ParseError> {
    let Some(JsonVal::Arr(arr)) = obj.get(key) else {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("missing or non-array field {key:?}"),
        ));
    };
    if arr.is_empty() {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidValue,
            Some(line),
            format!("token array {key:?} must not be empty"),
        ));
    }
    if arr.len() > MAX_TOKENS_PER_CMD {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTokensPerCmd,
            Some(line),
            format!(
                "token array {key:?} length {} exceeds MAX_TOKENS_PER_CMD ({MAX_TOKENS_PER_CMD})",
                arr.len()
            ),
        ));
    }
    let next_total = total_tokens.checked_add(arr.len() as u64).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrLimitTotalTokens,
            Some(line),
            "token sum overflow",
        )
    })?;
    if next_total > MAX_TOTAL_TOKENS as u64 {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTotalTokens,
            Some(line),
            format!("cumulative tokens {next_total} exceeds MAX_TOTAL_TOKENS ({MAX_TOTAL_TOKENS})"),
        ));
    }

    let mut tokens = Vec::with_capacity(arr.len());
    for item in arr {
        let JsonVal::Uint(v) = *item else {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidValue,
                Some(line),
                format!("non-unsigned-integer token in {key:?}"),
            ));
        };
        let tok = u32::try_from(v).map_err(|_| {
            ParseError::new(
                ErrorCode::ErrJsonlInvalidValue,
                Some(line),
                format!("token {v} exceeds u32::MAX"),
            )
        })?;
        if let Some(limit) = max_token_exclusive {
            if tok >= limit {
                return Err(ParseError::new(
                    ErrorCode::ErrJsonlInvalidValue,
                    Some(line),
                    format!("prompt token {tok} must be strictly below {limit:#x}"),
                ));
            }
        }
        tokens.push(tok);
    }
    *total_tokens = next_total;
    Ok(tokens)
}

fn parse_config_record(
    obj: &BTreeMap<String, JsonVal>,
    line: u32,
) -> Result<WorkloadConfig, ParseError> {
    let rec_type = match obj.get("type") {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidSchema,
                Some(line),
                "first non-blank JSONL record must have string field \"type\": \"config\"",
            ));
        }
    };
    if rec_type != "config" {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidSchema,
            Some(line),
            format!("first non-blank JSONL record must be \"config\", got {rec_type:?}"),
        ));
    }
    match obj.get("schema") {
        Some(JsonVal::Str(s)) if s == WORKLOAD_SCHEMA_V1 => {}
        _ => {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidSchema,
                Some(line),
                format!("config record must specify \"schema\": {WORKLOAD_SCHEMA_V1:?}"),
            ));
        }
    }

    let mode_str = match obj.get("mode") {
        Some(JsonVal::Str(s)) => s.as_str(),
        _ => {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidSchema,
                Some(line),
                "config record missing string field \"mode\"",
            ));
        }
    };
    let mode = match mode_str {
        "single" => WorkloadMode::Single,
        "tenant" => WorkloadMode::Tenant,
        "tiered" => WorkloadMode::Tiered,
        "disagg" => WorkloadMode::Disagg,
        _ => {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidSchema,
                Some(line),
                format!("unknown workload mode {mode_str:?}; expected single | tenant | tiered | disagg"),
            ));
        }
    };

    let policy = match opt_str(obj, "policy", line)? {
        Some(s) => parse_policy_str(s, line)?,
        None => Policy::PrefixLru,
    };

    match mode {
        WorkloadMode::Single => {
            reject_unknown_fields(
                obj,
                &["schema", "type", "mode", "block_size", "policy", "capacity"],
                line,
            )?;
            let capacity = req_u32(obj, "capacity", line)?;
            let block_size = req_u32(obj, "block_size", line)?;
            if !(1..=MAX_CAPACITY).contains(&capacity) {
                return Err(ParseError::new(
                    ErrorCode::ErrLimitCapacity,
                    Some(line),
                    format!("capacity {capacity} outside 1..={MAX_CAPACITY}"),
                ));
            }
            if !(1..=MAX_BLOCK_SIZE).contains(&block_size) {
                return Err(ParseError::new(
                    ErrorCode::ErrLimitBlockSize,
                    Some(line),
                    format!("block_size {block_size} outside 1..={MAX_BLOCK_SIZE}"),
                ));
            }
            Ok(WorkloadConfig::Single {
                capacity,
                block_size,
                policy,
            })
        }
        WorkloadMode::Tenant => {
            reject_unknown_fields(
                obj,
                &[
                    "schema",
                    "type",
                    "mode",
                    "block_size",
                    "policy",
                    "capacity",
                    "aging_interval",
                    "max_starvation_ticks",
                    "drr_quantum_tokens",
                ],
                line,
            )?;
            let capacity = req_u32(obj, "capacity", line)?;
            let block_size = req_u32(obj, "block_size", line)?;
            if !(1..=MAX_CAPACITY).contains(&capacity) {
                return Err(ParseError::new(
                    ErrorCode::ErrLimitCapacity,
                    Some(line),
                    format!("capacity {capacity} outside 1..={MAX_CAPACITY}"),
                ));
            }
            if !(1..=MAX_BLOCK_SIZE).contains(&block_size) {
                return Err(ParseError::new(
                    ErrorCode::ErrLimitBlockSize,
                    Some(line),
                    format!("block_size {block_size} outside 1..={MAX_BLOCK_SIZE}"),
                ));
            }
            let defaults = FairShareConfig::default();
            let fair_share = FairShareConfig {
                aging_interval: opt_u64(obj, "aging_interval", line)?
                    .unwrap_or(defaults.aging_interval),
                max_starvation_ticks: opt_u64(obj, "max_starvation_ticks", line)?
                    .unwrap_or(defaults.max_starvation_ticks),
                drr_quantum_tokens: opt_u64(obj, "drr_quantum_tokens", line)?
                    .unwrap_or(defaults.drr_quantum_tokens),
            };
            // Validate purely numerically without allocating a throwaway scheduler (Stage 5).
            fair_share
                .validate()
                .map_err(|e| ParseError::new(e.code, Some(line), e.message))?;
            Ok(WorkloadConfig::Tenant {
                capacity,
                block_size,
                policy,
                fair_share,
            })
        }
        WorkloadMode::Tiered => {
            reject_unknown_fields(
                obj,
                &[
                    "schema",
                    "type",
                    "mode",
                    "block_size",
                    "policy",
                    "hbm_capacity",
                    "dram_capacity",
                    "nvme_capacity",
                    "offload_policy",
                    "min_depth",
                    "max_depth",
                    "inclusion",
                    "cold_eviction",
                ],
                line,
            )?;
            let hbm_capacity = req_u32(obj, "hbm_capacity", line)?;
            let block_size = req_u32(obj, "block_size", line)?;
            let dram_capacity = req_usize(obj, "dram_capacity", line)?;
            let nvme_capacity = req_usize(obj, "nvme_capacity", line)?;
            let offload_str = opt_str(obj, "offload_policy", line)?.unwrap_or("demote_on_evict");
            let offload_policy = match offload_str {
                "demote_on_evict" => {
                    if obj.contains_key("min_depth") || obj.contains_key("max_depth") {
                        return Err(ParseError::new(
                            ErrorCode::ErrJsonlInvalidValue,
                            Some(line),
                            "min_depth/max_depth are only valid with offload_policy=\"selective_prefix_depth\"",
                        ));
                    }
                    OffloadPolicy::DemoteOnEvict
                }
                "selective_prefix_depth" => {
                    let min_depth = req_u32(obj, "min_depth", line)?;
                    let max_depth = req_u32(obj, "max_depth", line)?;
                    OffloadPolicy::SelectivePrefixDepth {
                        min_depth,
                        max_depth,
                    }
                }
                "write_through" => {
                    if obj.contains_key("min_depth") || obj.contains_key("max_depth") {
                        return Err(ParseError::new(
                            ErrorCode::ErrJsonlInvalidValue,
                            Some(line),
                            "min_depth/max_depth are only valid with offload_policy=\"selective_prefix_depth\"",
                        ));
                    }
                    OffloadPolicy::WriteThrough
                }
                other => {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line),
                        format!("invalid offload_policy {other:?}"),
                    ));
                }
            };
            let inclusion = match opt_str(obj, "inclusion", line)?.unwrap_or("exclusive") {
                "exclusive" => TierInclusion::Exclusive,
                "inclusive" => TierInclusion::Inclusive,
                other => {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line),
                        format!("invalid inclusion {other:?}; expected exclusive or inclusive"),
                    ));
                }
            };
            let cold_eviction = match opt_str(obj, "cold_eviction", line)?.unwrap_or("lru") {
                "lru" => ColdTierEviction::Lru,
                "prefix_depth_lru" => ColdTierEviction::PrefixDepthLru,
                other => {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line),
                        format!(
                            "invalid cold_eviction {other:?}; expected lru or prefix_depth_lru"
                        ),
                    ));
                }
            };
            let cfg = TieredConfig {
                hbm_capacity,
                block_size,
                hbm_policy: policy,
                dram_capacity,
                nvme_capacity,
                offload_policy,
                inclusion,
                cold_eviction,
                latency: TierLatencyModel::default(),
            };
            cfg.validate()
                .map_err(|e| ParseError::new(e.code, Some(line), e.message))?;
            Ok(WorkloadConfig::Tiered(cfg))
        }
        WorkloadMode::Disagg => {
            reject_unknown_fields(
                obj,
                &[
                    "schema",
                    "type",
                    "mode",
                    "block_size",
                    "policy",
                    "prefill_workers",
                    "decode_workers",
                    "prefill_capacity",
                    "decode_capacity",
                    "chunk_token_budget",
                    "max_decode_batch",
                    "max_concurrent_prefills_per_worker",
                    "kv_transfer_base_ticks",
                    "kv_transfer_ticks_per_block",
                    "prefill_aging_interval",
                    "prefill_max_starvation_ticks",
                    "routing",
                    "hit_weight_bps",
                    "load_penalty_bps",
                    "max_load_skew_tokens",
                ],
                line,
            )?;
            let prefill_workers = req_usize(obj, "prefill_workers", line)?;
            let decode_workers = req_usize(obj, "decode_workers", line)?;
            let prefill_capacity = req_u32(obj, "prefill_capacity", line)?;
            let decode_capacity = req_u32(obj, "decode_capacity", line)?;
            let block_size = req_u32(obj, "block_size", line)?;
            let chunk_token_budget = req_u32(obj, "chunk_token_budget", line)?;
            let max_decode_batch = req_usize(obj, "max_decode_batch", line)?;
            let max_concurrent_prefills_per_worker =
                opt_usize(obj, "max_concurrent_prefills_per_worker", line)?.unwrap_or(8);
            let kv_transfer_base_ticks = opt_u64(obj, "kv_transfer_base_ticks", line)?.unwrap_or(1);
            let kv_transfer_ticks_per_block =
                opt_u64(obj, "kv_transfer_ticks_per_block", line)?.unwrap_or(0);
            let prefill_aging_interval = opt_u64(obj, "prefill_aging_interval", line)?.unwrap_or(4);
            let prefill_max_starvation_ticks =
                opt_u64(obj, "prefill_max_starvation_ticks", line)?.unwrap_or(16);

            let hit_weight_bps = opt_u64(obj, "hit_weight_bps", line)?.unwrap_or(10_000);
            let load_penalty_bps = opt_u64(obj, "load_penalty_bps", line)?.unwrap_or(100);
            let max_load_skew_tokens = opt_u64(obj, "max_load_skew_tokens", line)?.unwrap_or(256);

            let routing = match opt_str(obj, "routing", line)?.unwrap_or("prefix_affinity") {
                "round_robin" => RoutingStrategy::RoundRobin,
                "least_loaded" => RoutingStrategy::LeastLoaded,
                "prefix_affinity" => RoutingStrategy::PrefixAffinity {
                    hit_weight_bps,
                    load_penalty_bps,
                    max_load_skew_tokens,
                },
                other => {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line),
                        format!("invalid routing {other:?}; expected round_robin | least_loaded | prefix_affinity"),
                    ));
                }
            };

            let cfg = DisaggConfig {
                prefill_workers,
                decode_workers,
                prefill_capacity,
                decode_capacity,
                block_size,
                policy,
                chunk_token_budget,
                max_decode_batch,
                max_concurrent_prefills_per_worker,
                kv_transfer_base_ticks,
                kv_transfer_ticks_per_block,
                prefill_aging_interval,
                prefill_max_starvation_ticks,
                routing,
            };
            cfg.validate()
                .map_err(|e| ParseError::new(e.code, Some(line), e.message))?;
            Ok(WorkloadConfig::Disagg(cfg))
        }
    }
}

/// Parses and statically validates an `rkv-workload/v1` JSONL trace through Stages 2–6.
pub fn parse_jsonl_trace(bytes: &[u8]) -> Result<ParsedJsonlTrace, ParseError> {
    if bytes.len() > MAX_TRACE_BYTES {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTraceBytes,
            None,
            format!(
                "trace size {} exceeds MAX_TRACE_BYTES ({MAX_TRACE_BYTES})",
                bytes.len()
            ),
        ));
    }

    let text = std::str::from_utf8(bytes).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrParseInvalidUtf8,
            None,
            "JSONL trace is not valid UTF-8",
        )
    })?;

    if text.as_bytes().starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlSyntax,
            Some(1),
            "UTF-8 BOM is forbidden in JSONL traces",
        ));
    }

    if let Some(pos) = bytes.iter().position(|&b| b == 0) {
        return Err(ParseError::new(
            ErrorCode::ErrParseNulByte,
            None,
            format!("NUL byte at offset {pos}"),
        ));
    }

    // Split lines strictly checking for bare CR (\r not followed by \n) and line caps.
    let mut lines: Vec<&str> = Vec::new();
    let raw = text.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'\n' => {
                lines.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'\r' => {
                if raw.get(i + 1) == Some(&b'\n') {
                    lines.push(&text[start..i]);
                    i += 2;
                    start = i;
                } else {
                    let line_no = u32::try_from(lines.len() + 1).unwrap_or(u32::MAX);
                    return Err(ParseError::new(
                        ErrorCode::ErrParseBareCr,
                        Some(line_no),
                        "bare CR without LF",
                    ));
                }
            }
            _ => i += 1,
        }
    }
    if start < raw.len() {
        lines.push(&text[start..]);
    }

    if lines.len() > MAX_TRACE_LINES {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTraceLines,
            Some(MAX_TRACE_LINES as u32 + 1),
            format!(
                "trace line count {} exceeds MAX_TRACE_LINES ({MAX_TRACE_LINES})",
                lines.len()
            ),
        ));
    }

    let mut config: Option<WorkloadConfig> = None;
    let mut records: Vec<WorkloadRecord> = Vec::new();
    let mut total_tokens: u64 = 0;
    let mut total_decode_tokens: u64 = 0;
    let mut total_explicit_ticks: u64 = 0;
    let mut cmd_index: u32 = 0;

    for (idx, &line_str) in lines.iter().enumerate() {
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if line_str.len() > MAX_JSONL_LINE_BYTES {
            return Err(ParseError::new(
                ErrorCode::ErrLimitLineBytes,
                Some(line_no),
                format!(
                    "JSONL line length {} exceeds MAX_JSONL_LINE_BYTES ({MAX_JSONL_LINE_BYTES})",
                    line_str.len()
                ),
            ));
        }
        if line_str.trim_matches([' ', '\t']).is_empty() {
            continue;
        }

        let obj = StrictJsonParser::parse_line_object(line_str, line_no)?;

        let Some(ref cfg) = config else {
            let parsed_cfg = parse_config_record(&obj, line_no)?;
            config = Some(parsed_cfg);
            continue;
        };

        let rec_type = req_str(&obj, "type", line_no)?;
        if rec_type == "config" {
            return Err(ParseError::new(
                ErrorCode::ErrJsonlInvalidSchema,
                Some(line_no),
                "duplicate or late \"config\" record is forbidden",
            ));
        }

        if records.len() >= MAX_COMMANDS {
            return Err(ParseError::new(
                ErrorCode::ErrLimitCommands,
                Some(line_no),
                format!("record count exceeds MAX_COMMANDS ({MAX_COMMANDS})"),
            ));
        }
        cmd_index += 1;

        let mode = cfg.mode();
        match rec_type {
            "tenant" => {
                if mode != WorkloadMode::Tenant {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        "\"tenant\" record is only valid in mode=\"tenant\"",
                    ));
                }
                reject_unknown_fields(
                    &obj,
                    &[
                        "type",
                        "tenant_id",
                        "weight",
                        "hard_quota_blocks",
                        "soft_quota_blocks",
                        "base_priority",
                    ],
                    line_no,
                )?;
                let tc = TenantConfig {
                    tenant_id: req_id(&obj, "tenant_id", line_no)?,
                    weight: req_u32(&obj, "weight", line_no)?,
                    hard_quota_blocks: req_u32(&obj, "hard_quota_blocks", line_no)?,
                    soft_quota_blocks: req_u32(&obj, "soft_quota_blocks", line_no)?,
                    base_priority: req_u8(&obj, "base_priority", line_no)?,
                };
                if tc.base_priority > MAX_PRIORITY {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!(
                            "base_priority {} exceeds MAX_PRIORITY ({MAX_PRIORITY})",
                            tc.base_priority
                        ),
                    ));
                }
                records.push(WorkloadRecord::TenantRegister {
                    line: line_no,
                    cmd_index,
                    config: tc,
                });
            }
            "admit" | "append" | "fork" | "pin" | "unpin" | "release" => {
                if mode == WorkloadMode::Disagg {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!("command {rec_type:?} is not valid in mode=\"disagg\""),
                    ));
                }
                let is_tenant = mode == WorkloadMode::Tenant;
                let cmd = match rec_type {
                    "admit" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "seq_id", "tokens", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(&obj, &["type", "seq_id", "tokens"], line_no)?;
                        }
                        Command::Admit {
                            seq_id: req_id(&obj, "seq_id", line_no)?,
                            tokens: req_tokens(&obj, "tokens", line_no, &mut total_tokens, None)?,
                        }
                    }
                    "append" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "seq_id", "tokens", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(&obj, &["type", "seq_id", "tokens"], line_no)?;
                        }
                        Command::Append {
                            seq_id: req_id(&obj, "seq_id", line_no)?,
                            tokens: req_tokens(&obj, "tokens", line_no, &mut total_tokens, None)?,
                        }
                    }
                    "fork" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "src_seq_id", "dst_seq_id", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(
                                &obj,
                                &["type", "src_seq_id", "dst_seq_id"],
                                line_no,
                            )?;
                        }
                        Command::Fork {
                            src_seq_id: req_id(&obj, "src_seq_id", line_no)?,
                            dst_seq_id: req_id(&obj, "dst_seq_id", line_no)?,
                        }
                    }
                    "pin" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "lease_id", "seq_id", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(&obj, &["type", "lease_id", "seq_id"], line_no)?;
                        }
                        Command::Pin {
                            lease_id: req_id(&obj, "lease_id", line_no)?,
                            seq_id: req_id(&obj, "seq_id", line_no)?,
                        }
                    }
                    "unpin" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "lease_id", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(&obj, &["type", "lease_id"], line_no)?;
                        }
                        Command::Unpin {
                            lease_id: req_id(&obj, "lease_id", line_no)?,
                        }
                    }
                    "release" => {
                        if is_tenant {
                            reject_unknown_fields(
                                &obj,
                                &["type", "seq_id", "tenant_id", "priority"],
                                line_no,
                            )?;
                        } else {
                            reject_unknown_fields(&obj, &["type", "seq_id"], line_no)?;
                        }
                        Command::Release {
                            seq_id: req_id(&obj, "seq_id", line_no)?,
                        }
                    }
                    _ => unreachable!(),
                };

                if is_tenant {
                    let tenant_id = req_id(&obj, "tenant_id", line_no)?;
                    let priority = opt_u8(&obj, "priority", line_no)?;
                    if let Some(p) = priority {
                        if p > MAX_PRIORITY {
                            return Err(ParseError::new(
                                ErrorCode::ErrJsonlInvalidValue,
                                Some(line_no),
                                format!("priority {p} exceeds MAX_PRIORITY ({MAX_PRIORITY})"),
                            ));
                        }
                    }
                    records.push(WorkloadRecord::TenantCommand {
                        line: line_no,
                        cmd_index,
                        tenant_id,
                        priority,
                        command: cmd,
                    });
                } else {
                    records.push(WorkloadRecord::Command {
                        line: line_no,
                        cmd_index,
                        command: cmd,
                    });
                }
            }
            "request" => {
                if mode != WorkloadMode::Disagg {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        "\"request\" record is only valid in mode=\"disagg\"",
                    ));
                }
                reject_unknown_fields(
                    &obj,
                    &[
                        "type",
                        "request_id",
                        "tenant_id",
                        "arrival_tick",
                        "priority",
                        "prompt_tokens",
                        "max_decode_tokens",
                    ],
                    line_no,
                )?;
                let arrival_tick = req_u64(&obj, "arrival_tick", line_no)?;
                if arrival_tick > MAX_ARRIVAL_TICK {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!(
                            "arrival_tick {arrival_tick} exceeds MAX_ARRIVAL_TICK ({MAX_ARRIVAL_TICK})"
                        ),
                    ));
                }
                let priority = req_u8(&obj, "priority", line_no)?;
                if priority > MAX_PRIORITY {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!("priority {priority} exceeds MAX_PRIORITY ({MAX_PRIORITY})"),
                    ));
                }
                let max_decode_tokens = req_u32(&obj, "max_decode_tokens", line_no)?;
                if max_decode_tokens > MAX_DECODE_TOKENS_PER_REQ {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!(
                            "max_decode_tokens {max_decode_tokens} exceeds MAX_DECODE_TOKENS_PER_REQ ({MAX_DECODE_TOKENS_PER_REQ})"
                        ),
                    ));
                }
                let next_decode = total_decode_tokens
                    .checked_add(u64::from(max_decode_tokens))
                    .ok_or_else(|| {
                        ParseError::new(
                            ErrorCode::ErrJsonlInvalidValue,
                            Some(line_no),
                            "total decode token sum overflow",
                        )
                    })?;
                if next_decode > MAX_TOTAL_DECODE_TOKENS {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!(
                            "cumulative max_decode_tokens {next_decode} exceeds MAX_TOTAL_DECODE_TOKENS ({MAX_TOTAL_DECODE_TOKENS})"
                        ),
                    ));
                }
                let prompt_tokens = req_tokens(
                    &obj,
                    "prompt_tokens",
                    line_no,
                    &mut total_tokens,
                    Some(DECODE_TOKEN_BASE),
                )?;
                total_decode_tokens = next_decode;
                records.push(WorkloadRecord::DisaggRequest {
                    line: line_no,
                    cmd_index,
                    request: ClusterRequest {
                        request_id: req_id(&obj, "request_id", line_no)?,
                        tenant_id: req_id(&obj, "tenant_id", line_no)?,
                        arrival_tick,
                        priority,
                        prompt_tokens,
                        max_decode_tokens,
                    },
                });
            }
            "tick" => {
                if !matches!(mode, WorkloadMode::Tenant | WorkloadMode::Disagg) {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        "\"tick\" record is only valid in mode=\"tenant\" or mode=\"disagg\"",
                    ));
                }
                reject_unknown_fields(&obj, &["type", "count"], line_no)?;
                let count = opt_u64(&obj, "count", line_no)?.unwrap_or(1);
                if !(1..=MAX_EXPLICIT_TICK_COUNT).contains(&count) {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!("tick count {count} outside 1..={MAX_EXPLICIT_TICK_COUNT}"),
                    ));
                }
                let next_ticks = total_explicit_ticks.checked_add(count).ok_or_else(|| {
                    ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        "explicit tick sum overflow",
                    )
                })?;
                if next_ticks > MAX_TOTAL_EXPLICIT_TICKS {
                    return Err(ParseError::new(
                        ErrorCode::ErrJsonlInvalidValue,
                        Some(line_no),
                        format!(
                            "cumulative explicit ticks {next_ticks} exceeds MAX_TOTAL_EXPLICIT_TICKS ({MAX_TOTAL_EXPLICIT_TICKS})"
                        ),
                    ));
                }
                total_explicit_ticks = next_ticks;
                records.push(WorkloadRecord::Tick {
                    line: line_no,
                    cmd_index,
                    count,
                });
            }
            other => {
                return Err(ParseError::new(
                    ErrorCode::ErrJsonlInvalidValue,
                    Some(line_no),
                    format!("unknown JSONL record type {other:?}"),
                ));
            }
        }
    }

    let Some(config) = config else {
        return Err(ParseError::new(
            ErrorCode::ErrJsonlInvalidSchema,
            None,
            "empty JSONL trace: missing config record",
        ));
    };

    Ok(ParsedJsonlTrace {
        config,
        records,
        total_lines: u32::try_from(lines.len()).unwrap_or(u32::MAX),
        total_tokens,
        total_decode_tokens,
        total_explicit_ticks,
    })
}

// =============================================================================
// 4-Mode Deterministic Replay & Comparison Engine
// =============================================================================

fn apply_routing_override(base: RoutingStrategy, ov: RoutingOverride) -> RoutingStrategy {
    match ov {
        RoutingOverride::RoundRobin => RoutingStrategy::RoundRobin,
        RoutingOverride::LeastLoaded => RoutingStrategy::LeastLoaded,
        RoutingOverride::PrefixAffinity => match base {
            RoutingStrategy::PrefixAffinity { .. } => base,
            _ => RoutingStrategy::PrefixAffinity {
                hit_weight_bps: 10_000,
                load_penalty_bps: 100,
                max_load_skew_tokens: 256,
            },
        },
    }
}

pub fn replay_jsonl(
    trace: &ParsedJsonlTrace,
    opts: &ReplayOptions,
) -> Result<ReplayOutcome, StructuredError> {
    replay_jsonl_with_metrics(trace, opts).map(|(out, _)| out)
}

/// Replays a parsed `rkv-workload/v1` trace and returns both the outcome and deterministic
/// end-of-run invariant verification work counters.
pub fn replay_jsonl_with_metrics(
    trace: &ParsedJsonlTrace,
    opts: &ReplayOptions,
) -> Result<(ReplayOutcome, ReplayWorkMetrics), StructuredError> {
    if opts.routing_override.is_some() && trace.config.mode() != WorkloadMode::Disagg {
        return Err(StructuredError::new(
            ErrorCode::ErrJsonlInvalidValue,
            None,
            None,
            format!(
                "--routing override is only valid for mode=\"disagg\" traces (trace mode is {:?})",
                trace.config.mode().as_str()
            ),
        ));
    }

    match &trace.config {
        WorkloadConfig::Single {
            capacity,
            block_size,
            policy,
        } => {
            let eff_policy = opts.policy_override.unwrap_or(*policy);
            Ok(replay_single(
                *capacity,
                *block_size,
                eff_policy,
                &trace.records,
                opts.allow_oom_refusal,
            ))
        }
        WorkloadConfig::Tenant {
            capacity,
            block_size,
            policy,
            fair_share,
        } => {
            let eff_policy = opts.policy_override.unwrap_or(*policy);
            Ok(replay_tenant(
                *capacity,
                *block_size,
                eff_policy,
                fair_share,
                &trace.records,
                opts.allow_oom_refusal,
            ))
        }
        WorkloadConfig::Tiered(cfg) => {
            let mut eff = cfg.clone();
            if let Some(p) = opts.policy_override {
                eff.hbm_policy = p;
            }
            Ok(replay_tiered(&eff, &trace.records, opts.allow_oom_refusal))
        }
        WorkloadConfig::Disagg(cfg) => {
            let mut eff = cfg.clone();
            if let Some(p) = opts.policy_override {
                eff.policy = p;
            }
            if let Some(ro) = opts.routing_override {
                eff.routing = apply_routing_override(eff.routing, ro);
            }
            Ok(replay_disagg(&eff, &trace.records))
        }
    }
}

fn replay_single(
    capacity: u32,
    block_size: u32,
    policy: Policy,
    records: &[WorkloadRecord],
    allow_oom_refusal: bool,
) -> (ReplayOutcome, ReplayWorkMetrics) {
    let mut sched = Scheduler::new(capacity, block_size, policy).expect("validated config");
    let mut metrics = ReplayWorkMetrics::default();

    for rec in records {
        let WorkloadRecord::Command {
            line,
            cmd_index,
            command,
        } = rec
        else {
            continue;
        };
        if let Err(se) = sched.apply(command, allow_oom_refusal) {
            metrics.invariant_checks += 1;
            match sched.check_invariants_with_work() {
                Ok(w) => {
                    metrics.invariant_slots_visited += w.slots_visited;
                    metrics.invariant_hashes_verified += w.chain_hashes_verified;
                }
                Err(inv) => {
                    return (
                        ReplayOutcome::Single {
                            policy,
                            allow_oom_refusal,
                            output: PolicyRunOutput {
                                error: Some(StructuredError::new(
                                    inv.code,
                                    Some(*line),
                                    Some(*cmd_index),
                                    inv.message,
                                )),
                                snapshot: sched.snapshot(),
                            },
                        },
                        metrics,
                    );
                }
            }
            return (
                ReplayOutcome::Single {
                    policy,
                    allow_oom_refusal,
                    output: PolicyRunOutput {
                        error: Some(StructuredError::new(
                            se.code,
                            Some(*line),
                            Some(*cmd_index),
                            se.message,
                        )),
                        snapshot: sched.snapshot(),
                    },
                },
                metrics,
            );
        }
    }

    metrics.invariant_checks += 1;
    let final_err = match sched.check_invariants_with_work() {
        Ok(w) => {
            metrics.invariant_slots_visited += w.slots_visited;
            metrics.invariant_hashes_verified += w.chain_hashes_verified;
            None
        }
        Err(inv) => Some(StructuredError::new(inv.code, None, None, inv.message)),
    };

    (
        ReplayOutcome::Single {
            policy,
            allow_oom_refusal,
            output: PolicyRunOutput {
                error: final_err,
                snapshot: sched.snapshot(),
            },
        },
        metrics,
    )
}

fn replay_tenant(
    capacity: u32,
    block_size: u32,
    policy: Policy,
    fair_share: &FairShareConfig,
    records: &[WorkloadRecord],
    allow_oom_refusal: bool,
) -> (ReplayOutcome, ReplayWorkMetrics) {
    let mut ts =
        TenantScheduler::new(capacity, block_size, policy, fair_share.clone()).expect("validated");
    let mut metrics = ReplayWorkMetrics::default();

    let make_outcome = |ts: &TenantScheduler,
                        error: Option<StructuredError>,
                        stalled_queued: usize|
     -> ReplayOutcome {
        let fairness_index_bps = ts.fairness_index_bps().unwrap_or(0);
        ReplayOutcome::Tenant(TenantReplayOutcome {
            error,
            policy,
            capacity,
            block_size,
            scheduler_snapshot: ts.scheduler().snapshot(),
            tenant_stats: ts.stats().clone(),
            fairness_index_bps,
            stalled_queued,
            tenants: ts.all_tenant_usages(),
        })
    };

    for rec in records {
        let (line, cmd_index, res, is_tick) = match rec {
            WorkloadRecord::TenantRegister {
                line,
                cmd_index,
                config,
            } => (*line, *cmd_index, ts.register_tenant(config.clone()), false),
            WorkloadRecord::TenantCommand {
                line,
                cmd_index,
                tenant_id,
                priority,
                command,
            } => (
                *line,
                *cmd_index,
                ts.enqueue_with_source(
                    tenant_id,
                    command.clone(),
                    *priority,
                    Some(*line),
                    Some(*cmd_index),
                )
                .map(|_| ()),
                false,
            ),
            WorkloadRecord::Tick {
                line,
                cmd_index,
                count,
            } => {
                let mut tick_res = Ok(());
                for _ in 0..*count {
                    if let Err(e) = ts.schedule_tick() {
                        tick_res = Err(e);
                        break;
                    }
                }
                (*line, *cmd_index, tick_res, true)
            }
            _ => continue,
        };
        if let Err(se) = res {
            let (err_line, err_cmd_idx) = if is_tick {
                let (sl, sc) = ts.last_error_source();
                if sl.is_some() {
                    (sl, sc)
                } else {
                    (Some(line), Some(cmd_index))
                }
            } else {
                (Some(line), Some(cmd_index))
            };
            metrics.invariant_checks += 1;
            match ts.check_invariants_with_work() {
                Ok(w) => {
                    metrics.invariant_slots_visited += w.slots_visited;
                    metrics.invariant_hashes_verified += w.chain_hashes_verified;
                }
                Err(inv) => {
                    return (
                        make_outcome(
                            &ts,
                            Some(StructuredError::new(
                                inv.code,
                                err_line,
                                err_cmd_idx,
                                inv.message,
                            )),
                            ts.total_queued(),
                        ),
                        metrics,
                    );
                }
            }
            return (
                make_outcome(
                    &ts,
                    Some(StructuredError::new(
                        se.code,
                        err_line,
                        err_cmd_idx,
                        se.message,
                    )),
                    ts.total_queued(),
                ),
                metrics,
            );
        }
    }

    let remaining_budget = MAX_SIM_TICKS.saturating_sub(ts.tick());
    let drain_res = ts.drain(remaining_budget);
    metrics.invariant_checks += 1;
    match ts.check_invariants_with_work() {
        Ok(w) => {
            metrics.invariant_slots_visited += w.slots_visited;
            metrics.invariant_hashes_verified += w.chain_hashes_verified;
        }
        Err(inv) => {
            return (
                make_outcome(
                    &ts,
                    Some(StructuredError::new(inv.code, None, None, inv.message)),
                    ts.total_queued(),
                ),
                metrics,
            );
        }
    }

    let outcome = match drain_res {
        Ok(DrainStatus::Completed { .. }) => {
            if let Err(e) = ts.fairness_index_bps() {
                make_outcome(
                    &ts,
                    Some(StructuredError::new(e.code, None, None, e.message)),
                    0,
                )
            } else {
                make_outcome(&ts, None, 0)
            }
        }
        Ok(DrainStatus::Stalled {
            remaining_queued,
            quota_blocked,
            ..
        }) => {
            if allow_oom_refusal {
                make_outcome(&ts, None, remaining_queued)
            } else {
                let code = if quota_blocked > 0 {
                    ErrorCode::ErrQuotaExceeded
                } else {
                    ErrorCode::ErrOomAllPinned
                };
                let (src_line, src_cmd_idx) = ts.oldest_blocked_head_source();
                make_outcome(
                    &ts,
                    Some(StructuredError::new(
                        code,
                        src_line,
                        src_cmd_idx,
                        format!(
                            "irrecoverable tenant scheduler stall with {remaining_queued} queued request(s)"
                        ),
                    )),
                    remaining_queued,
                )
            }
        }
        Ok(DrainStatus::TickBudgetExhausted {
            remaining_queued, ..
        }) => {
            let (src_line, src_cmd_idx) = ts.oldest_blocked_head_source();
            make_outcome(
                &ts,
                Some(StructuredError::new(
                    ErrorCode::ErrLimitSimTicks,
                    src_line,
                    src_cmd_idx,
                    format!(
                        "simulation tick cap ({MAX_SIM_TICKS}) exhausted with {remaining_queued} queued request(s)"
                    ),
                )),
                remaining_queued,
            )
        }
        Err(se) => {
            let (src_line, src_cmd_idx) = ts.last_error_source();
            make_outcome(
                &ts,
                Some(StructuredError::new(
                    se.code,
                    src_line,
                    src_cmd_idx,
                    se.message,
                )),
                ts.total_queued(),
            )
        }
    };
    (outcome, metrics)
}

fn replay_tiered(
    config: &TieredConfig,
    records: &[WorkloadRecord],
    allow_oom_refusal: bool,
) -> (ReplayOutcome, ReplayWorkMetrics) {
    let mut cache = TieredKvCache::new(config.clone()).expect("validated tiered config");
    let mut metrics = ReplayWorkMetrics::default();
    let make_outcome = |cache: &TieredKvCache, error: Option<StructuredError>| -> ReplayOutcome {
        ReplayOutcome::Tiered(TieredReplayOutcome {
            error,
            config: cache.config().clone(),
            hbm_snapshot: cache.hbm().snapshot(),
            tiered_stats: cache.stats().clone(),
            dram_live: cache.dram_len(),
            nvme_live: cache.nvme_len(),
        })
    };

    for rec in records {
        let WorkloadRecord::Command {
            line,
            cmd_index,
            command,
        } = rec
        else {
            continue;
        };
        if let Err(se) = cache.apply(command, allow_oom_refusal) {
            metrics.invariant_checks += 1;
            match cache.check_invariants_with_work() {
                Ok(w) => {
                    metrics.invariant_slots_visited += w.slots_visited;
                    metrics.invariant_hashes_verified += w.chain_hashes_verified;
                }
                Err(inv) => {
                    return (
                        make_outcome(
                            &cache,
                            Some(StructuredError::new(
                                inv.code,
                                Some(*line),
                                Some(*cmd_index),
                                inv.message,
                            )),
                        ),
                        metrics,
                    );
                }
            }
            return (
                make_outcome(
                    &cache,
                    Some(StructuredError::new(
                        se.code,
                        Some(*line),
                        Some(*cmd_index),
                        se.message,
                    )),
                ),
                metrics,
            );
        }
    }

    metrics.invariant_checks += 1;
    let final_err = match cache.check_invariants_with_work() {
        Ok(w) => {
            metrics.invariant_slots_visited += w.slots_visited;
            metrics.invariant_hashes_verified += w.chain_hashes_verified;
            None
        }
        Err(inv) => Some(StructuredError::new(inv.code, None, None, inv.message)),
    };
    (make_outcome(&cache, final_err), metrics)
}

fn replay_disagg(
    config: &DisaggConfig,
    records: &[WorkloadRecord],
) -> (ReplayOutcome, ReplayWorkMetrics) {
    let mut cluster = DisaggCluster::new(config.clone()).expect("validated disagg config");
    let mut metrics = ReplayWorkMetrics::default();
    let make_outcome = |cluster: &DisaggCluster, error: Option<StructuredError>| -> ReplayOutcome {
        ReplayOutcome::Disagg(DisaggReplayOutcome {
            error,
            config: cluster.config().clone(),
            stats: cluster.stats(),
        })
    };

    for rec in records {
        let (line, cmd_index, res) = match rec {
            WorkloadRecord::DisaggRequest {
                line,
                cmd_index,
                request,
            } => (*line, *cmd_index, cluster.submit(request.clone())),
            WorkloadRecord::Tick {
                line,
                cmd_index,
                count,
            } => (*line, *cmd_index, cluster.run_ticks(*count)),
            _ => continue,
        };
        if let Err(se) = res {
            metrics.invariant_checks += 1;
            match cluster.check_invariants_with_work() {
                Ok(w) => {
                    metrics.invariant_slots_visited += w.slots_visited;
                    metrics.invariant_hashes_verified += w.chain_hashes_verified;
                }
                Err(inv) => {
                    return (
                        make_outcome(
                            &cluster,
                            Some(StructuredError::new(
                                inv.code,
                                Some(line),
                                Some(cmd_index),
                                inv.message,
                            )),
                        ),
                        metrics,
                    );
                }
            }
            return (
                make_outcome(
                    &cluster,
                    Some(StructuredError::new(
                        se.code,
                        Some(line),
                        Some(cmd_index),
                        se.message,
                    )),
                ),
                metrics,
            );
        }
    }

    let run_res = cluster.run_until_complete();
    metrics.invariant_checks += 1;
    match cluster.check_invariants_with_work() {
        Ok(w) => {
            metrics.invariant_slots_visited += w.slots_visited;
            metrics.invariant_hashes_verified += w.chain_hashes_verified;
        }
        Err(inv) => {
            return (
                make_outcome(
                    &cluster,
                    Some(StructuredError::new(inv.code, None, None, inv.message)),
                ),
                metrics,
            );
        }
    }
    if let Err(se) = run_res {
        return (
            make_outcome(
                &cluster,
                Some(StructuredError::new(se.code, None, None, se.message)),
            ),
            metrics,
        );
    }
    (make_outcome(&cluster, None), metrics)
}

/// Runs side-by-side comparison appropriate to the JSONL trace mode, applying strict
/// Stage-8-over-Stage-7 cross-variant error precedence and exact `i128` deltas.
pub fn compare_jsonl(trace: &ParsedJsonlTrace, allow_oom_refusal: bool) -> CompareJsonlOutcome {
    let mode = trace.config.mode();
    let (primary_label, baseline_label, primary, baseline) = match &trace.config {
        WorkloadConfig::Single {
            capacity,
            block_size,
            ..
        } => (
            "prefix_lru",
            "flat_lru",
            replay_single(
                *capacity,
                *block_size,
                Policy::PrefixLru,
                &trace.records,
                allow_oom_refusal,
            )
            .0,
            replay_single(
                *capacity,
                *block_size,
                Policy::FlatLru,
                &trace.records,
                allow_oom_refusal,
            )
            .0,
        ),
        WorkloadConfig::Tenant {
            capacity,
            block_size,
            fair_share,
            ..
        } => (
            "prefix_lru",
            "flat_lru",
            replay_tenant(
                *capacity,
                *block_size,
                Policy::PrefixLru,
                fair_share,
                &trace.records,
                allow_oom_refusal,
            )
            .0,
            replay_tenant(
                *capacity,
                *block_size,
                Policy::FlatLru,
                fair_share,
                &trace.records,
                allow_oom_refusal,
            )
            .0,
        ),
        WorkloadConfig::Tiered(cfg) => {
            let hbm_only = TieredConfig {
                hbm_capacity: cfg.hbm_capacity,
                block_size: cfg.block_size,
                hbm_policy: cfg.hbm_policy,
                dram_capacity: 0,
                nvme_capacity: 0,
                offload_policy: OffloadPolicy::DemoteOnEvict,
                inclusion: TierInclusion::Exclusive,
                cold_eviction: cfg.cold_eviction,
                latency: cfg.latency,
            };
            (
                "tiered",
                "hbm_only",
                replay_tiered(cfg, &trace.records, allow_oom_refusal).0,
                replay_tiered(&hbm_only, &trace.records, allow_oom_refusal).0,
            )
        }
        WorkloadConfig::Disagg(cfg) => {
            let mut pa_cfg = cfg.clone();
            pa_cfg.routing = apply_routing_override(cfg.routing, RoutingOverride::PrefixAffinity);
            let mut rr_cfg = cfg.clone();
            rr_cfg.routing = RoutingStrategy::RoundRobin;
            (
                "prefix_affinity",
                "round_robin",
                replay_disagg(&pa_cfg, &trace.records).0,
                replay_disagg(&rr_cfg, &trace.records).0,
            )
        }
    };

    // Stage-8-over-Stage-7 precedence across primary and baseline.
    let stage8_err = [&primary, &baseline]
        .into_iter()
        .find_map(|out| out.error().filter(|e| e.code.stage() == 8).cloned());
    if let Some(err) = stage8_err {
        return CompareJsonlOutcome {
            mode,
            allow_oom_refusal,
            primary_label,
            baseline_label,
            top_error: Some(err),
            deltas: None,
            exit_code: 4,
            primary,
            baseline,
        };
    }
    let first_err = [&primary, &baseline]
        .into_iter()
        .find_map(|out| out.error().cloned());
    if let Some(err) = first_err {
        let exit_code = err.code.exit_code();
        return CompareJsonlOutcome {
            mode,
            allow_oom_refusal,
            primary_label,
            baseline_label,
            top_error: Some(err),
            deltas: None,
            exit_code,
            primary,
            baseline,
        };
    }

    let deltas = match (&primary, &baseline) {
        (ReplayOutcome::Single { output: p, .. }, ReplayOutcome::Single { output: b, .. }) => {
            CompareJsonlDeltas::Single(CompareDeltas::compute(
                &p.snapshot.summary,
                &b.snapshot.summary,
            ))
        }
        (ReplayOutcome::Tenant(p), ReplayOutcome::Tenant(b)) => {
            CompareJsonlDeltas::Tenant(TenantCompareDeltas {
                delta_block_hits: i128::from(p.scheduler_snapshot.summary.block_hits)
                    - i128::from(b.scheduler_snapshot.summary.block_hits),
                delta_evictions: i128::from(p.scheduler_snapshot.summary.evictions)
                    - i128::from(b.scheduler_snapshot.summary.evictions),
                delta_prefix_breaks: i128::from(p.scheduler_snapshot.summary.prefix_breaks)
                    - i128::from(b.scheduler_snapshot.summary.prefix_breaks),
                delta_fairness_index_bps: i128::from(p.fairness_index_bps)
                    - i128::from(b.fairness_index_bps),
                delta_max_wait_ticks: i128::from(p.tenant_stats.max_wait_ticks)
                    - i128::from(b.tenant_stats.max_wait_ticks),
            })
        }
        (ReplayOutcome::Tiered(p), ReplayOutcome::Tiered(b)) => {
            CompareJsonlDeltas::Tiered(TieredCompareDeltas {
                delta_simulated_total_us: i128::from(p.tiered_stats.simulated_total_us)
                    - i128::from(b.tiered_stats.simulated_total_us),
                delta_latency_saved_us: p.tiered_stats.latency_saved_us()
                    - b.tiered_stats.latency_saved_us(),
                delta_dram_promotions: i128::from(p.tiered_stats.dram_promotions)
                    - i128::from(b.tiered_stats.dram_promotions),
                delta_nvme_promotions: i128::from(p.tiered_stats.nvme_promotions)
                    - i128::from(b.tiered_stats.nvme_promotions),
                delta_cold_recomputes: i128::from(p.tiered_stats.cold_recomputes)
                    - i128::from(b.tiered_stats.cold_recomputes),
            })
        }
        (ReplayOutcome::Disagg(p), ReplayOutcome::Disagg(b)) => {
            CompareJsonlDeltas::Disagg(DisaggCompareDeltas {
                delta_prefill_hit_rate_bps: i128::from(p.stats.prefill_hit_rate_bps)
                    - i128::from(b.stats.prefill_hit_rate_bps),
                delta_prefill_block_hits: i128::from(p.stats.prefill_block_hits)
                    - i128::from(b.stats.prefill_block_hits),
                delta_kv_blocks_transferred: i128::from(p.stats.kv_blocks_transferred)
                    - i128::from(b.stats.kv_blocks_transferred),
                delta_p50_ttft_ticks: i128::from(p.stats.p50_ttft_ticks)
                    - i128::from(b.stats.p50_ttft_ticks),
                delta_p95_ttft_ticks: i128::from(p.stats.p95_ttft_ticks)
                    - i128::from(b.stats.p95_ttft_ticks),
                delta_p99_tpot_ticks: i128::from(p.stats.p99_tpot_ticks)
                    - i128::from(b.stats.p99_tpot_ticks),
            })
        }
        _ => unreachable!("compare_jsonl always produces matching variant pairs"),
    };

    CompareJsonlOutcome {
        mode,
        allow_oom_refusal,
        primary_label,
        baseline_label,
        primary,
        baseline,
        top_error: None,
        deltas: Some(deltas),
        exit_code: 0,
    }
}
