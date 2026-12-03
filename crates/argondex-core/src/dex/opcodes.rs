//! Dalvik 256-Opcode static lookup table (zero-allocation, O(1) lookup).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsnFormat {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c,
    F23x,
    F22b,
    F22t,
    F22s,
    F22c,
    F30t,
    F32x,
    F31i,
    F31t,
    F31c,
    F35c,
    F3rc,
    F51l,
    Payload,
}

impl InsnFormat {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::F10x => "10x",
            Self::F12x => "12x",
            Self::F11n => "11n",
            Self::F11x => "11x",
            Self::F10t => "10t",
            Self::F20t => "20t",
            Self::F22x => "22x",
            Self::F21t => "21t",
            Self::F21s => "21s",
            Self::F21h => "21h",
            Self::F21c => "21c",
            Self::F23x => "23x",
            Self::F22b => "22b",
            Self::F22t => "22t",
            Self::F22s => "22s",
            Self::F22c => "22c",
            Self::F30t => "30t",
            Self::F32x => "32x",
            Self::F31i => "31i",
            Self::F31t => "31t",
            Self::F31c => "31c",
            Self::F35c => "35c",
            Self::F3rc => "3rc",
            Self::F51l => "51l",
            Self::Payload => "payload",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    None,
    String,
    Type,
    Field,
    Method,
}

impl RefKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::String => "string",
            Self::Type => "type",
            Self::Field => "field",
            Self::Method => "method",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct OpcodeMeta {
    pub op: u8,
    pub name: &'static str,
    pub fmt: InsnFormat,
    pub ref_kind: RefKind,
}

const fn op(code: u8, name: &'static str, fmt: InsnFormat, ref_kind: RefKind) -> OpcodeMeta {
    OpcodeMeta {
        op: code,
        name,
        fmt,
        ref_kind,
    }
}

pub const OPCODE_TABLE: [OpcodeMeta; 256] = {
    use InsnFormat::*;
    use RefKind::*;

    let mut t = [op(0, "unused", F10x, None); 256];
    let mut i = 0;
    while i < 256 {
        t[i].op = i as u8;
        i += 1;
    }

    t[0x00] = op(0x00, "nop", F10x, None);
    t[0x01] = op(0x01, "move", F12x, None);
    t[0x02] = op(0x02, "move/from16", F22x, None);
    t[0x03] = op(0x03, "move/16", F32x, None);
    t[0x04] = op(0x04, "move-wide", F12x, None);
    t[0x05] = op(0x05, "move-wide/from16", F22x, None);
    t[0x06] = op(0x06, "move-wide/16", F32x, None);
    t[0x07] = op(0x07, "move-object", F12x, None);
    t[0x08] = op(0x08, "move-object/from16", F22x, None);
    t[0x09] = op(0x09, "move-object/16", F32x, None);
    t[0x0a] = op(0x0a, "move-result", F11x, None);
    t[0x0b] = op(0x0b, "move-result-wide", F11x, None);
    t[0x0c] = op(0x0c, "move-result-object", F11x, None);
    t[0x0d] = op(0x0d, "move-exception", F11x, None);
    t[0x0e] = op(0x0e, "return-void", F10x, None);
    t[0x0f] = op(0x0f, "return", F11x, None);
    t[0x10] = op(0x10, "return-wide", F11x, None);
    t[0x11] = op(0x11, "return-object", F11x, None);
    t[0x12] = op(0x12, "const/4", F11n, None);
    t[0x13] = op(0x13, "const/16", F21s, None);
    t[0x14] = op(0x14, "const", F31i, None);
    t[0x15] = op(0x15, "const/high16", F21h, None);
    t[0x16] = op(0x16, "const-wide/16", F21s, None);
    t[0x17] = op(0x17, "const-wide/32", F31i, None);
    t[0x18] = op(0x18, "const-wide", F51l, None);
    t[0x19] = op(0x19, "const-wide/high16", F21h, None);
    t[0x1a] = op(0x1a, "const-string", F21c, String);
    t[0x1b] = op(0x1b, "const-string/jumbo", F31c, String);
    t[0x1c] = op(0x1c, "const-class", F21c, Type);
    t[0x1d] = op(0x1d, "monitor-enter", F11x, None);
    t[0x1e] = op(0x1e, "monitor-exit", F11x, None);
    t[0x1f] = op(0x1f, "check-cast", F21c, Type);
    t[0x20] = op(0x20, "instance-of", F22c, Type);
    t[0x21] = op(0x21, "array-length", F12x, None);
    t[0x22] = op(0x22, "new-instance", F21c, Type);
    t[0x23] = op(0x23, "new-array", F22c, Type);
    t[0x24] = op(0x24, "filled-new-array", F35c, Type);
    t[0x25] = op(0x25, "filled-new-array/range", F3rc, Type);
    t[0x26] = op(0x26, "fill-array-data", F31t, None);
    t[0x27] = op(0x27, "throw", F11x, None);
    t[0x28] = op(0x28, "goto", F10t, None);
    t[0x29] = op(0x29, "goto/16", F20t, None);
    t[0x2a] = op(0x2a, "goto/32", F30t, None);
    t[0x2b] = op(0x2b, "packed-switch", F31t, None);
    t[0x2c] = op(0x2c, "sparse-switch", F31t, None);
    t[0x2d] = op(0x2d, "cmpl-float", F23x, None);
    t[0x2e] = op(0x2e, "cmpg-float", F23x, None);
    t[0x2f] = op(0x2f, "cmpl-double", F23x, None);
    t[0x30] = op(0x30, "cmpg-double", F23x, None);
    t[0x31] = op(0x31, "cmp-long", F23x, None);
    t[0x32] = op(0x32, "if-eq", F22t, None);
    t[0x33] = op(0x33, "if-ne", F22t, None);
    t[0x34] = op(0x34, "if-lt", F22t, None);
    t[0x35] = op(0x35, "if-ge", F22t, None);
    t[0x36] = op(0x36, "if-gt", F22t, None);
    t[0x37] = op(0x37, "if-le", F22t, None);
    t[0x38] = op(0x38, "if-eqz", F21t, None);
    t[0x39] = op(0x39, "if-nez", F21t, None);
    t[0x3a] = op(0x3a, "if-ltz", F21t, None);
    t[0x3b] = op(0x3b, "if-gez", F21t, None);
    t[0x3c] = op(0x3c, "if-gtz", F21t, None);
    t[0x3d] = op(0x3d, "if-lez", F21t, None);

    // Array ops 0x44..0x51
    let arr_ops = [
        "aget", "aget-wide", "aget-object", "aget-boolean", "aget-byte", "aget-char", "aget-short",
        "aput", "aput-wide", "aput-object", "aput-boolean", "aput-byte", "aput-char", "aput-short",
    ];
    let mut k = 0;
    while k < arr_ops.len() {
        t[0x44 + k] = op((0x44 + k) as u8, arr_ops[k], F23x, None);
        k += 1;
    }

    // Instance field ops 0x52..0x5f
    let ifield_ops = [
        "iget", "iget-wide", "iget-object", "iget-boolean", "iget-byte", "iget-char", "iget-short",
        "iput", "iput-wide", "iput-object", "iput-boolean", "iput-byte", "iput-char", "iput-short",
    ];
    k = 0;
    while k < ifield_ops.len() {
        t[0x52 + k] = op((0x52 + k) as u8, ifield_ops[k], F22c, Field);
        k += 1;
    }

    // Static field ops 0x60..0x6d
    let sfield_ops = [
        "sget", "sget-wide", "sget-object", "sget-boolean", "sget-byte", "sget-char", "sget-short",
        "sput", "sput-wide", "sput-object", "sput-boolean", "sput-byte", "sput-char", "sput-short",
    ];
    k = 0;
    while k < sfield_ops.len() {
        t[0x60 + k] = op((0x60 + k) as u8, sfield_ops[k], F21c, Field);
        k += 1;
    }

    // Invoke ops 0x6e..0x78
    t[0x6e] = op(0x6e, "invoke-virtual", F35c, Method);
    t[0x6f] = op(0x6f, "invoke-super", F35c, Method);
    t[0x70] = op(0x70, "invoke-direct", F35c, Method);
    t[0x71] = op(0x71, "invoke-static", F35c, Method);
    t[0x72] = op(0x72, "invoke-interface", F35c, Method);
    t[0x74] = op(0x74, "invoke-virtual/range", F3rc, Method);
    t[0x75] = op(0x75, "invoke-super/range", F3rc, Method);
    t[0x76] = op(0x76, "invoke-direct/range", F3rc, Method);
    t[0x77] = op(0x77, "invoke-static/range", F3rc, Method);
    t[0x78] = op(0x78, "invoke-interface/range", F3rc, Method);

    // Unary ops 0x7b..0x8f
    let unary_ops = [
        "neg-int", "not-int", "neg-long", "not-long", "neg-float", "neg-double",
        "int-to-long", "int-to-float", "int-to-double", "long-to-int", "long-to-float", "long-to-double",
        "float-to-int", "float-to-long", "float-to-double", "double-to-int", "double-to-long", "double-to-float",
        "int-to-byte", "int-to-char", "int-to-short",
    ];
    k = 0;
    while k < unary_ops.len() {
        t[0x7b + k] = op((0x7b + k) as u8, unary_ops[k], F12x, None);
        k += 1;
    }

    // Binary 23x (0x90..0xaf) & 2addr (0xb0..0xcf)
    let bin_ops = [
        "add-int", "sub-int", "mul-int", "div-int", "rem-int", "and-int", "or-int", "xor-int", "shl-int", "shr-int", "ushr-int",
        "add-long", "sub-long", "mul-long", "div-long", "rem-long", "and-long", "or-long", "xor-long", "shl-long", "shr-long", "ushr-long",
        "add-float", "sub-float", "mul-float", "div-float", "rem-float",
        "add-double", "sub-double", "mul-double", "div-double", "rem-double",
    ];
    let bin_2addr_ops = [
        "add-int/2addr", "sub-int/2addr", "mul-int/2addr", "div-int/2addr", "rem-int/2addr", "and-int/2addr", "or-int/2addr", "xor-int/2addr", "shl-int/2addr", "shr-int/2addr", "ushr-int/2addr",
        "add-long/2addr", "sub-long/2addr", "mul-long/2addr", "div-long/2addr", "rem-long/2addr", "and-long/2addr", "or-long/2addr", "xor-long/2addr", "shl-long/2addr", "shr-long/2addr", "ushr-long/2addr",
        "add-float/2addr", "sub-float/2addr", "mul-float/2addr", "div-float/2addr", "rem-float/2addr",
        "add-double/2addr", "sub-double/2addr", "mul-double/2addr", "div-double/2addr", "rem-double/2addr",
    ];
    k = 0;
    while k < bin_ops.len() {
        t[0x90 + k] = op((0x90 + k) as u8, bin_ops[k], F23x, None);
        t[0xb0 + k] = op((0xb0 + k) as u8, bin_2addr_ops[k], F12x, None);
        k += 1;
    }

    // Binary lit16 0xd0..0xd7
    let lit16_ops = [
        "add-int/lit16", "rsub-int", "mul-int/lit16", "div-int/lit16",
        "rem-int/lit16", "and-int/lit16", "or-int/lit16", "xor-int/lit16",
    ];
    k = 0;
    while k < lit16_ops.len() {
        t[0xd0 + k] = op((0xd0 + k) as u8, lit16_ops[k], F22s, None);
        k += 1;
    }

    // Binary lit8 0xd8..0xe2
    let lit8_ops = [
        "add-int/lit8", "rsub-int/lit8", "mul-int/lit8", "div-int/lit8", "rem-int/lit8",
        "and-int/lit8", "or-int/lit8", "xor-int/lit8", "shl-int/lit8", "shr-int/lit8", "ushr-int/lit8",
    ];
    k = 0;
    while k < lit8_ops.len() {
        t[0xd8 + k] = op((0xd8 + k) as u8, lit8_ops[k], F22b, None);
        k += 1;
    }

    t
};
