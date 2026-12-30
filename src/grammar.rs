//! Bounded RKV1 trace parser, static cap validator, and `--verify-oracle` static gate.
//!
//! The oracle static gate bounds both token comparisons (`<= 3_775_004_672` per policy)
//! and resident RAM (`< 1 MiB`, including rollback-clone copies bounded by
//! `k * (c + h) * L <= 16_777_216` `u32`s and bounded SHA-256 chain-hash recomputation).
//! All valid fixtures fit comfortably (largest: F05 with `c=4, b=16, k=8, t=144, h=4`,
//! `L = min(64, 144) = 64`, `(c + h) * L = 512 <= 65_536`).

use std::io::Read;

use crate::error::{ErrorCode, ParseError};
use crate::model::{Policy, TokenId};

pub const MAX_TRACE_BYTES: usize = 1_048_576;
pub const MAX_TRACE_LINES: usize = 65_536;
pub const MAX_LINE_BYTES: usize = 8_192;
pub const MAX_CAPACITY: u32 = 65_536;
pub const MAX_BLOCK_SIZE: u32 = 256;
pub const MAX_COMMANDS: usize = 16_384;
pub const MAX_TOKENS_PER_CMD: usize = 1_024;
pub const MAX_TOTAL_TOKENS: usize = 1_048_576;
pub const MAX_ACTIVE_SEQS: usize = 4_096;
pub const MAX_ACTIVE_LEASES: usize = 4_096;
pub const MAX_ID_BYTES: usize = 64;

pub const ORACLE_MAX_CAPACITY: u32 = 64;
pub const ORACLE_MAX_BLOCK_SIZE: u32 = 16;
pub const ORACLE_MAX_COMMANDS: usize = 256;
pub const ORACLE_MAX_TOTAL_TOKENS: usize = 2_048;
pub const ORACLE_MAX_HANDLE_CMDS: usize = 64;
pub const ORACLE_MAX_PREFIX_TOKENS: u64 = 65_536;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceLimits {
    pub max_trace_bytes: usize,
    pub max_trace_lines: usize,
    pub max_line_bytes: usize,
    pub max_capacity: u32,
    pub max_block_size: u32,
    pub max_commands: usize,
    pub max_tokens_per_cmd: usize,
    pub max_total_tokens: usize,
}

impl Default for TraceLimits {
    fn default() -> Self {
        Self {
            max_trace_bytes: MAX_TRACE_BYTES,
            max_trace_lines: MAX_TRACE_LINES,
            max_line_bytes: MAX_LINE_BYTES,
            max_capacity: MAX_CAPACITY,
            max_block_size: MAX_BLOCK_SIZE,
            max_commands: MAX_COMMANDS,
            max_tokens_per_cmd: MAX_TOKENS_PER_CMD,
            max_total_tokens: MAX_TOTAL_TOKENS,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    Admit {
        seq_id: String,
        tokens: Vec<TokenId>,
    },
    Append {
        seq_id: String,
        tokens: Vec<TokenId>,
    },
    Fork {
        src_seq_id: String,
        dst_seq_id: String,
    },
    Pin {
        lease_id: String,
        seq_id: String,
    },
    Unpin {
        lease_id: String,
    },
    Release {
        seq_id: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCommand {
    pub line: u32,
    pub cmd_index: u32,
    pub command: Command,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedTrace {
    pub capacity: u32,
    pub block_size: u32,
    pub policy: Policy,
    pub total_lines: usize,
    pub total_tokens: usize,
    pub handle_cmds: usize,
    pub commands: Vec<ParsedCommand>,
}

/// Reads at most `max_bytes + 1` bytes from `reader`, failing closed with
/// `ERR_LIMIT_TRACE_BYTES` if input exceeds `max_bytes` or `ERR_IO_READ` on I/O failure.
pub fn read_bounded_reader<R: Read>(reader: R, max_bytes: usize) -> Result<Vec<u8>, ParseError> {
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::new();
    let mut limited = reader.take(cap);
    limited.read_to_end(&mut buf).map_err(|e| {
        ParseError::new(
            ErrorCode::ErrIoRead,
            None,
            format!("failed reading trace input: {e}"),
        )
    })?;
    if buf.len() > max_bytes {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTraceBytes,
            None,
            format!("trace exceeds MAX_TRACE_BYTES ({max_bytes})"),
        ));
    }
    Ok(buf)
}

pub fn parse_trace(bytes: &[u8]) -> Result<ParsedTrace, ParseError> {
    parse_trace_with_limits(bytes, &TraceLimits::default())
}

pub fn parse_trace_with_limits(
    bytes: &[u8],
    limits: &TraceLimits,
) -> Result<ParsedTrace, ParseError> {
    // Stage 2 byte cap guard for direct library callers.
    if bytes.len() > limits.max_trace_bytes {
        return Err(ParseError::new(
            ErrorCode::ErrLimitTraceBytes,
            None,
            format!("trace exceeds max_trace_bytes ({})", limits.max_trace_bytes),
        ));
    }

    // Stage 3: byte encoding (UTF-8 -> NUL -> bare CR).
    let text = std::str::from_utf8(bytes).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrParseInvalidUtf8,
            None,
            "trace input is not valid UTF-8",
        )
    })?;
    if bytes.contains(&0x00) {
        return Err(ParseError::new(
            ErrorCode::ErrParseNulByte,
            None,
            "trace input contains NUL byte (0x00)",
        ));
    }
    for (i, &b) in bytes.iter().enumerate() {
        if b == b'\r' && bytes.get(i + 1) != Some(&b'\n') {
            return Err(ParseError::new(
                ErrorCode::ErrParseBareCr,
                None,
                "trace input contains bare CR (\\r not followed by \\n)",
            ));
        }
    }

    // Stage 4: line framing & caps (identical to str::lines()).
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() > limits.max_trace_lines {
        let offending = u32::try_from(limits.max_trace_lines.saturating_add(1)).ok();
        return Err(ParseError::new(
            ErrorCode::ErrLimitTraceLines,
            offending,
            format!(
                "trace has {} lines, exceeding MAX_TRACE_LINES ({})",
                lines.len(),
                limits.max_trace_lines
            ),
        ));
    }
    for (idx, line) in lines.iter().enumerate() {
        if line.len() > limits.max_line_bytes {
            let line_no = u32::try_from(idx + 1).ok();
            return Err(ParseError::new(
                ErrorCode::ErrLimitLineBytes,
                line_no,
                format!(
                    "line exceeds MAX_LINE_BYTES ({} > {})",
                    line.len(),
                    limits.max_line_bytes
                ),
            ));
        }
    }

    // Stage 5: header (skip leading blank/comment lines, structure before value, left-to-right).
    let mut header_idx: Option<usize> = None;
    for (idx, line) in lines.iter().enumerate() {
        if !is_blank_or_comment(line) {
            header_idx = Some(idx);
            break;
        }
    }
    let header_idx = match header_idx {
        Some(i) => i,
        None => {
            return Err(ParseError::new(
                ErrorCode::ErrParseMissingHeader,
                None,
                "trace has no RKV1 header line",
            ));
        }
    };

    let header_line_no = u32::try_from(header_idx + 1).unwrap_or(u32::MAX);
    let header_fields = split_rkv_ws(lines[header_idx]);
    if header_fields.len() != 4
        || header_fields[0] != "RKV1"
        || !header_fields[1].starts_with("capacity=")
        || !header_fields[2].starts_with("block_size=")
        || !header_fields[3].starts_with("policy=")
    {
        return Err(ParseError::new(
            ErrorCode::ErrParseBadHeader,
            Some(header_line_no),
            "malformed RKV1 header; expected: RKV1 capacity=<u32> block_size=<u32> policy=<flat_lru|prefix_lru>",
        ));
    }

    let cap_str = &header_fields[1]["capacity=".len()..];
    let capacity = parse_canonical_u32(cap_str).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrParseBadHeader,
            Some(header_line_no),
            "invalid canonical uint32 for capacity=",
        )
    })?;
    if capacity < 1 || capacity > limits.max_capacity {
        return Err(ParseError::new(
            ErrorCode::ErrLimitCapacity,
            Some(header_line_no),
            format!("capacity {capacity} outside 1..={}", limits.max_capacity),
        ));
    }

    let bs_str = &header_fields[2]["block_size=".len()..];
    let block_size = parse_canonical_u32(bs_str).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrParseBadHeader,
            Some(header_line_no),
            "invalid canonical uint32 for block_size=",
        )
    })?;
    if block_size < 1 || block_size > limits.max_block_size {
        return Err(ParseError::new(
            ErrorCode::ErrLimitBlockSize,
            Some(header_line_no),
            format!(
                "block_size {block_size} outside 1..={}",
                limits.max_block_size
            ),
        ));
    }

    let pol_str = &header_fields[3]["policy=".len()..];
    let policy = match pol_str {
        "flat_lru" => Policy::FlatLru,
        "prefix_lru" => Policy::PrefixLru,
        _ => {
            return Err(ParseError::new(
                ErrorCode::ErrParseInvalidPolicy,
                Some(header_line_no),
                "header policy= must be flat_lru or prefix_lru",
            ));
        }
    };

    // Stage 6: full top-to-bottom command parsing.
    let mut commands = Vec::new();
    let mut total_tokens: usize = 0;
    let mut handle_cmds: usize = 0;

    for (idx, line) in lines.iter().enumerate().skip(header_idx + 1) {
        if is_blank_or_comment(line) {
            continue;
        }
        let line_no = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        if commands.len() >= limits.max_commands {
            return Err(ParseError::new(
                ErrorCode::ErrLimitCommands,
                Some(line_no),
                format!(
                    "command count exceeds MAX_COMMANDS ({})",
                    limits.max_commands
                ),
            ));
        }

        let fields = split_rkv_ws(line);
        let opcode = fields[0];
        let cmd = match opcode {
            "ADMIT" | "APPEND" => {
                if fields.len() < 3 {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseArity,
                        Some(line_no),
                        format!("{opcode} requires seq_id and at least 1 token"),
                    ));
                }
                let seq_id = fields[1];
                if !is_valid_id(seq_id) {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseInvalidId,
                        Some(line_no),
                        "invalid sequence identifier",
                    ));
                }
                let mut tokens = Vec::with_capacity(fields.len() - 2);
                for &tok_str in &fields[2..] {
                    let tok = parse_canonical_u32(tok_str).ok_or_else(|| {
                        ParseError::new(
                            ErrorCode::ErrParseInvalidToken,
                            Some(line_no),
                            "invalid canonical uint32 token",
                        )
                    })?;
                    tokens.push(tok);
                }
                if tokens.len() > limits.max_tokens_per_cmd {
                    return Err(ParseError::new(
                        ErrorCode::ErrLimitTokensPerCmd,
                        Some(line_no),
                        format!(
                            "command token count {} exceeds MAX_TOKENS_PER_CMD ({})",
                            tokens.len(),
                            limits.max_tokens_per_cmd
                        ),
                    ));
                }
                let new_total = total_tokens.checked_add(tokens.len()).ok_or_else(|| {
                    ParseError::new(
                        ErrorCode::ErrLimitTotalTokens,
                        Some(line_no),
                        "cumulative token count overflow",
                    )
                })?;
                if new_total > limits.max_total_tokens {
                    return Err(ParseError::new(
                        ErrorCode::ErrLimitTotalTokens,
                        Some(line_no),
                        format!(
                            "cumulative token count {new_total} exceeds MAX_TOTAL_TOKENS ({})",
                            limits.max_total_tokens
                        ),
                    ));
                }
                total_tokens = new_total;
                if opcode == "ADMIT" {
                    handle_cmds += 1;
                    Command::Admit {
                        seq_id: seq_id.to_string(),
                        tokens,
                    }
                } else {
                    Command::Append {
                        seq_id: seq_id.to_string(),
                        tokens,
                    }
                }
            }
            "FORK" => {
                if fields.len() != 3 {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseArity,
                        Some(line_no),
                        "FORK requires exactly 2 arguments (src_seq_id dst_seq_id)",
                    ));
                }
                if !is_valid_id(fields[1]) || !is_valid_id(fields[2]) {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseInvalidId,
                        Some(line_no),
                        "invalid sequence identifier in FORK",
                    ));
                }
                handle_cmds += 1;
                Command::Fork {
                    src_seq_id: fields[1].to_string(),
                    dst_seq_id: fields[2].to_string(),
                }
            }
            "PIN" => {
                if fields.len() != 3 {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseArity,
                        Some(line_no),
                        "PIN requires exactly 2 arguments (lease_id seq_id)",
                    ));
                }
                if !is_valid_id(fields[1]) || !is_valid_id(fields[2]) {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseInvalidId,
                        Some(line_no),
                        "invalid identifier in PIN",
                    ));
                }
                handle_cmds += 1;
                Command::Pin {
                    lease_id: fields[1].to_string(),
                    seq_id: fields[2].to_string(),
                }
            }
            "UNPIN" => {
                if fields.len() != 2 {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseArity,
                        Some(line_no),
                        "UNPIN requires exactly 1 argument (lease_id)",
                    ));
                }
                if !is_valid_id(fields[1]) {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseInvalidId,
                        Some(line_no),
                        "invalid lease identifier in UNPIN",
                    ));
                }
                Command::Unpin {
                    lease_id: fields[1].to_string(),
                }
            }
            "RELEASE" => {
                if fields.len() != 2 {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseArity,
                        Some(line_no),
                        "RELEASE requires exactly 1 argument (seq_id)",
                    ));
                }
                if !is_valid_id(fields[1]) {
                    return Err(ParseError::new(
                        ErrorCode::ErrParseInvalidId,
                        Some(line_no),
                        "invalid sequence identifier in RELEASE",
                    ));
                }
                Command::Release {
                    seq_id: fields[1].to_string(),
                }
            }
            _ => {
                return Err(ParseError::new(
                    ErrorCode::ErrParseUnknownCmd,
                    Some(line_no),
                    "unknown RKV1 command opcode",
                ));
            }
        };

        let cmd_index = u32::try_from(commands.len() + 1).unwrap_or(u32::MAX);
        commands.push(ParsedCommand {
            line: line_no,
            cmd_index,
            command: cmd,
        });
    }

    Ok(ParsedTrace {
        capacity,
        block_size,
        policy,
        total_lines: lines.len(),
        total_tokens,
        handle_cmds,
        commands,
    })
}

/// Stage 6 static `--verify-oracle` gate enforcing all 6 oracle caps fail-closed
/// before any `Scheduler` or `FlatOracle` allocation occurs.
pub fn check_oracle_bounds(trace: &ParsedTrace) -> Result<(), ParseError> {
    if trace.capacity > ORACLE_MAX_CAPACITY {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "capacity {} exceeds ORACLE_MAX_CAPACITY ({ORACLE_MAX_CAPACITY})",
                trace.capacity
            ),
        ));
    }
    if trace.block_size > ORACLE_MAX_BLOCK_SIZE {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "block_size {} exceeds ORACLE_MAX_BLOCK_SIZE ({ORACLE_MAX_BLOCK_SIZE})",
                trace.block_size
            ),
        ));
    }
    if trace.commands.len() > ORACLE_MAX_COMMANDS {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "commands {} exceeds ORACLE_MAX_COMMANDS ({ORACLE_MAX_COMMANDS})",
                trace.commands.len()
            ),
        ));
    }
    if trace.total_tokens > ORACLE_MAX_TOTAL_TOKENS {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "total_tokens {} exceeds ORACLE_MAX_TOTAL_TOKENS ({ORACLE_MAX_TOTAL_TOKENS})",
                trace.total_tokens
            ),
        ));
    }
    if trace.handle_cmds > ORACLE_MAX_HANDLE_CMDS {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "handle_cmds {} exceeds ORACLE_MAX_HANDLE_CMDS ({ORACLE_MAX_HANDLE_CMDS})",
                trace.handle_cmds
            ),
        ));
    }

    let c = u64::from(trace.capacity);
    let b = u64::from(trace.block_size);
    let t = u64::try_from(trace.total_tokens).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            "total_tokens overflow in oracle bounds check",
        )
    })?;
    let h = u64::try_from(trace.handle_cmds).map_err(|_| {
        ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            "handle_cmds overflow in oracle bounds check",
        )
    })?;

    let cb = c.checked_mul(b).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            "capacity * block_size overflow in oracle bounds check",
        )
    })?;
    let max_prefix_len = cb.min(t);
    let ch = c.checked_add(h).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            "capacity + handle_cmds overflow in oracle bounds check",
        )
    })?;
    let budget = ch.checked_mul(max_prefix_len).ok_or_else(|| {
        ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            "(capacity + handle_cmds) * L overflow in oracle bounds check",
        )
    })?;
    if budget > ORACLE_MAX_PREFIX_TOKENS {
        return Err(ParseError::new(
            ErrorCode::ErrLimitOracleBounds,
            None,
            format!(
                "(capacity + handle_cmds) * L = {budget} exceeds ORACLE_MAX_PREFIX_TOKENS ({ORACLE_MAX_PREFIX_TOKENS})"
            ),
        ));
    }
    Ok(())
}

/// Collapses runs of ASCII `' '` and `'\t'` and ignores leading/trailing ASCII `' '` and `'\t'`
/// (does not treat non-ASCII or vertical whitespace as separators).
fn split_rkv_ws(line: &str) -> Vec<&str> {
    line.split([' ', '\t']).filter(|s| !s.is_empty()).collect()
}

fn is_blank_or_comment(line: &str) -> bool {
    let trimmed = line.trim_matches([' ', '\t']);
    trimmed.is_empty() || trimmed.starts_with('#')
}

pub(crate) fn is_valid_id(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > MAX_ID_BYTES {
        return false;
    }
    if !b[0].is_ascii_alphabetic() {
        return false;
    }
    b[1..]
        .iter()
        .all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn parse_canonical_u32(s: &str) -> Option<u32> {
    let b = s.as_bytes();
    if b.is_empty() {
        return None;
    }
    if b.len() > 1 && b[0] == b'0' {
        return None;
    }
    if !b.iter().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct FailingReader;

    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("injected read fault"))
        }
    }

    #[test]
    fn err_io_read_from_fault_injected_reader() {
        let err = read_bounded_reader(FailingReader, MAX_TRACE_BYTES).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrIoRead);
        assert_eq!(err.line, None);
    }

    #[test]
    fn err_limit_total_tokens_with_reduced_cap() {
        let limits = TraceLimits {
            max_total_tokens: 5,
            ..TraceLimits::default()
        };
        let trace =
            b"RKV1 capacity=4 block_size=4 policy=prefix_lru\nADMIT s1 1 2 3\nAPPEND s1 4 5 6\n";
        let err = parse_trace_with_limits(trace, &limits).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrLimitTotalTokens);
        assert_eq!(err.line, Some(3));
    }

    #[test]
    fn header_collapses_spaces_and_tabs_strictly_ascii() {
        let trace = b"  \t RKV1  \t capacity=4 \t\t block_size=4   policy=flat_lru \t\n";
        let parsed = parse_trace(trace).expect("ascii ws header");
        assert_eq!(parsed.capacity, 4);
        assert_eq!(parsed.block_size, 4);
        assert_eq!(parsed.policy, Policy::FlatLru);

        let bad = "RKV1\u{00A0}capacity=4 block_size=4 policy=flat_lru\n";
        let err = parse_trace(bad.as_bytes()).unwrap_err();
        assert_eq!(err.code, ErrorCode::ErrParseBadHeader);
    }
}
