use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorCode {
    ErrCliUsage,
    ErrCliUnknownFlag,
    ErrCliDuplicateFlag,
    ErrCliInvalidPolicy,
    ErrCliInvalidRouting,
    ErrCliInvalidBenchSuite,
    ErrCliInvalidIterations,
    ErrIoOpen,
    ErrIoNotRegularFile,
    ErrLimitTraceBytes,
    ErrIoRead,
    ErrParseInvalidUtf8,
    ErrParseNulByte,
    ErrParseBareCr,
    ErrLimitTraceLines,
    ErrLimitLineBytes,
    ErrParseMissingHeader,
    ErrParseBadHeader,
    ErrLimitCapacity,
    ErrLimitBlockSize,
    ErrParseInvalidPolicy,
    ErrLimitCommands,
    ErrParseUnknownCmd,
    ErrParseArity,
    ErrParseInvalidId,
    ErrParseInvalidToken,
    ErrLimitTokensPerCmd,
    ErrLimitTotalTokens,
    ErrLimitOracleBounds,
    ErrDuplicateSeq,
    ErrUnknownSeq,
    ErrLimitActiveSeqs,
    ErrDuplicateLease,
    ErrUnknownLease,
    ErrLimitActiveLeases,
    ErrNoSealedPrefix,
    ErrOomAllPinned,
    ErrArithOverflow,
    ErrInvalidTenantConfig,
    ErrUnknownTenant,
    ErrDuplicateTenant,
    ErrLimitTenants,
    ErrLimitQueueFull,
    ErrQuotaExceeded,
    ErrLimitSimTicks,
    ErrLimitTrialWork,
    ErrInvalidTierConfig,
    ErrInvalidDisaggConfig,
    ErrJsonlSyntax,
    ErrJsonlDuplicateKey,
    ErrJsonlMaxDepth,
    ErrJsonlUnknownField,
    ErrJsonlInvalidSchema,
    ErrJsonlInvalidValue,
    ErrDuplicateRequest,
    ErrLimitRequests,
    ErrRequestExceedsCapacity,
    ErrInvariantViolation,
    ErrOracleMismatch,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ErrCliUsage => "ERR_CLI_USAGE",
            Self::ErrCliUnknownFlag => "ERR_CLI_UNKNOWN_FLAG",
            Self::ErrCliDuplicateFlag => "ERR_CLI_DUPLICATE_FLAG",
            Self::ErrCliInvalidPolicy => "ERR_CLI_INVALID_POLICY",
            Self::ErrCliInvalidRouting => "ERR_CLI_INVALID_ROUTING",
            Self::ErrCliInvalidBenchSuite => "ERR_CLI_INVALID_BENCH_SUITE",
            Self::ErrCliInvalidIterations => "ERR_CLI_INVALID_ITERATIONS",
            Self::ErrIoOpen => "ERR_IO_OPEN",
            Self::ErrIoNotRegularFile => "ERR_IO_NOT_REGULAR_FILE",
            Self::ErrLimitTraceBytes => "ERR_LIMIT_TRACE_BYTES",
            Self::ErrIoRead => "ERR_IO_READ",
            Self::ErrParseInvalidUtf8 => "ERR_PARSE_INVALID_UTF8",
            Self::ErrParseNulByte => "ERR_PARSE_NUL_BYTE",
            Self::ErrParseBareCr => "ERR_PARSE_BARE_CR",
            Self::ErrLimitTraceLines => "ERR_LIMIT_TRACE_LINES",
            Self::ErrLimitLineBytes => "ERR_LIMIT_LINE_BYTES",
            Self::ErrParseMissingHeader => "ERR_PARSE_MISSING_HEADER",
            Self::ErrParseBadHeader => "ERR_PARSE_BAD_HEADER",
            Self::ErrLimitCapacity => "ERR_LIMIT_CAPACITY",
            Self::ErrLimitBlockSize => "ERR_LIMIT_BLOCK_SIZE",
            Self::ErrParseInvalidPolicy => "ERR_PARSE_INVALID_POLICY",
            Self::ErrLimitCommands => "ERR_LIMIT_COMMANDS",
            Self::ErrParseUnknownCmd => "ERR_PARSE_UNKNOWN_CMD",
            Self::ErrParseArity => "ERR_PARSE_ARITY",
            Self::ErrParseInvalidId => "ERR_PARSE_INVALID_ID",
            Self::ErrParseInvalidToken => "ERR_PARSE_INVALID_TOKEN",
            Self::ErrLimitTokensPerCmd => "ERR_LIMIT_TOKENS_PER_CMD",
            Self::ErrLimitTotalTokens => "ERR_LIMIT_TOTAL_TOKENS",
            Self::ErrLimitOracleBounds => "ERR_LIMIT_ORACLE_BOUNDS",
            Self::ErrDuplicateSeq => "ERR_DUPLICATE_SEQ",
            Self::ErrUnknownSeq => "ERR_UNKNOWN_SEQ",
            Self::ErrLimitActiveSeqs => "ERR_LIMIT_ACTIVE_SEQS",
            Self::ErrDuplicateLease => "ERR_DUPLICATE_LEASE",
            Self::ErrUnknownLease => "ERR_UNKNOWN_LEASE",
            Self::ErrLimitActiveLeases => "ERR_LIMIT_ACTIVE_LEASES",
            Self::ErrNoSealedPrefix => "ERR_NO_SEALED_PREFIX",
            Self::ErrOomAllPinned => "ERR_OOM_ALL_PINNED",
            Self::ErrArithOverflow => "ERR_ARITH_OVERFLOW",
            Self::ErrInvalidTenantConfig => "ERR_INVALID_TENANT_CONFIG",
            Self::ErrUnknownTenant => "ERR_UNKNOWN_TENANT",
            Self::ErrDuplicateTenant => "ERR_DUPLICATE_TENANT",
            Self::ErrLimitTenants => "ERR_LIMIT_TENANTS",
            Self::ErrLimitQueueFull => "ERR_LIMIT_QUEUE_FULL",
            Self::ErrQuotaExceeded => "ERR_QUOTA_EXCEEDED",
            Self::ErrLimitSimTicks => "ERR_LIMIT_SIM_TICKS",
            Self::ErrLimitTrialWork => "ERR_LIMIT_TRIAL_WORK",
            Self::ErrInvalidTierConfig => "ERR_INVALID_TIER_CONFIG",
            Self::ErrInvalidDisaggConfig => "ERR_INVALID_DISAGG_CONFIG",
            Self::ErrJsonlSyntax => "ERR_JSONL_SYNTAX",
            Self::ErrJsonlDuplicateKey => "ERR_JSONL_DUPLICATE_KEY",
            Self::ErrJsonlMaxDepth => "ERR_JSONL_MAX_DEPTH",
            Self::ErrJsonlUnknownField => "ERR_JSONL_UNKNOWN_FIELD",
            Self::ErrJsonlInvalidSchema => "ERR_JSONL_INVALID_SCHEMA",
            Self::ErrJsonlInvalidValue => "ERR_JSONL_INVALID_VALUE",
            Self::ErrDuplicateRequest => "ERR_DUPLICATE_REQUEST",
            Self::ErrLimitRequests => "ERR_LIMIT_REQUESTS",
            Self::ErrRequestExceedsCapacity => "ERR_REQUEST_EXCEEDS_CAPACITY",
            Self::ErrInvariantViolation => "ERR_INVARIANT_VIOLATION",
            Self::ErrOracleMismatch => "ERR_ORACLE_MISMATCH",
        }
    }

    pub fn stage(self) -> u8 {
        match self {
            Self::ErrCliUsage
            | Self::ErrCliUnknownFlag
            | Self::ErrCliDuplicateFlag
            | Self::ErrCliInvalidPolicy
            | Self::ErrCliInvalidRouting
            | Self::ErrCliInvalidBenchSuite
            | Self::ErrCliInvalidIterations => 1,
            Self::ErrIoOpen
            | Self::ErrIoNotRegularFile
            | Self::ErrLimitTraceBytes
            | Self::ErrIoRead => 2,
            Self::ErrParseInvalidUtf8 | Self::ErrParseNulByte | Self::ErrParseBareCr => 3,
            Self::ErrLimitTraceLines | Self::ErrLimitLineBytes => 4,
            Self::ErrParseMissingHeader
            | Self::ErrParseBadHeader
            | Self::ErrLimitCapacity
            | Self::ErrLimitBlockSize
            | Self::ErrParseInvalidPolicy
            | Self::ErrInvalidTenantConfig
            | Self::ErrInvalidTierConfig
            | Self::ErrInvalidDisaggConfig
            | Self::ErrJsonlInvalidSchema => 5,
            Self::ErrLimitCommands
            | Self::ErrParseUnknownCmd
            | Self::ErrParseArity
            | Self::ErrParseInvalidId
            | Self::ErrParseInvalidToken
            | Self::ErrLimitTokensPerCmd
            | Self::ErrLimitTotalTokens
            | Self::ErrLimitOracleBounds
            | Self::ErrJsonlSyntax
            | Self::ErrJsonlDuplicateKey
            | Self::ErrJsonlMaxDepth
            | Self::ErrJsonlUnknownField
            | Self::ErrJsonlInvalidValue => 6,
            Self::ErrDuplicateSeq
            | Self::ErrUnknownSeq
            | Self::ErrLimitActiveSeqs
            | Self::ErrDuplicateLease
            | Self::ErrUnknownLease
            | Self::ErrLimitActiveLeases
            | Self::ErrNoSealedPrefix
            | Self::ErrOomAllPinned
            | Self::ErrArithOverflow
            | Self::ErrUnknownTenant
            | Self::ErrDuplicateTenant
            | Self::ErrLimitTenants
            | Self::ErrLimitQueueFull
            | Self::ErrQuotaExceeded
            | Self::ErrLimitSimTicks
            | Self::ErrLimitTrialWork
            | Self::ErrDuplicateRequest
            | Self::ErrLimitRequests
            | Self::ErrRequestExceedsCapacity => 7,
            Self::ErrInvariantViolation | Self::ErrOracleMismatch => 8,
        }
    }

    pub fn exit_code(self) -> u8 {
        match self.stage() {
            1..=6 => 2,
            7 => 3,
            8 => 4,
            _ => 2,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StructuredError {
    pub code: ErrorCode,
    pub line: Option<u32>,
    pub cmd_index: Option<u32>,
    pub message: String,
}

impl StructuredError {
    pub fn new(
        code: ErrorCode,
        line: Option<u32>,
        cmd_index: Option<u32>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code,
            line,
            cmd_index,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParseError {
    pub code: ErrorCode,
    pub line: Option<u32>,
    pub message: String,
}

impl ParseError {
    pub fn new(code: ErrorCode, line: Option<u32>, message: impl Into<String>) -> Self {
        Self {
            code,
            line,
            message: message.into(),
        }
    }

    pub fn into_structured(self) -> StructuredError {
        StructuredError {
            code: self.code,
            line: self.line,
            cmd_index: None,
            message: self.message,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedError {
    pub code: ErrorCode,
    pub message: String,
}

impl SchedError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvariantError {
    pub code: ErrorCode,
    pub message: String,
}

impl InvariantError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ErrInvariantViolation,
            message: message.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OracleMismatch {
    pub code: ErrorCode,
    pub message: String,
}

impl OracleMismatch {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            code: ErrorCode::ErrOracleMismatch,
            message: message.into(),
        }
    }
}
