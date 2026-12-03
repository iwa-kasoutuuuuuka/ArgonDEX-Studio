//! Smali Disassembler, Dalvik-to-Java AST Structured Decompiler & Round-Trip DEX Patcher.

use super::{
    descriptor_to_java_type, escape_java_string, format_access_flags, DexClass, DexMethod,
    InsnLiteral, InsnRef, Instruction, Payload,
};
use crate::axml::ResourceTable;
use crate::error::{ArgonError, Result};
use crate::zip::{adler32, bytes_to_hex, sha1_bytes};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CrossRef {
    pub from_class: String,
    pub from_method: String,
    pub to_class: String,
    pub to_method: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DecompiledClass {
    pub java: String,
    pub smali: String,
    pub cross_refs: Vec<CrossRef>,
}

// ==================== SMALI GENERATOR ====================

pub fn generate_smali_for_class(cls: &DexClass) -> String {
    let mut lines: Vec<String> = Vec::with_capacity(64);
    let flags = format_access_flags(
        cls.access_flags,
        if cls.is_interface {
            "interface"
        } else {
            "class"
        },
    )
    .join(" ");
    lines.push(format!(
        ".class {}{}",
        if flags.is_empty() {
            String::new()
        } else {
            format!("{} ", flags)
        },
        cls.descriptor
    ));
    if let Some(ref sup) = cls.super_descriptor {
        lines.push(format!(".super {}", sup));
    }
    if let Some(ref sf) = cls.source_file {
        lines.push(format!(".source \"{}\"", sf));
    }
    for iface in &cls.interfaces {
        lines.push(format!(".implements {}", iface));
    }
    lines.push(String::new());

    if !cls.static_fields.is_empty() {
        lines.push("# static fields".to_string());
        for sf in &cls.static_fields {
            let f_flags = format_access_flags(sf.access_flags, "field").join(" ");
            let init_part = sf
                .initial_value
                .as_ref()
                .map(|v| format!(" = {}", v))
                .unwrap_or_default();
            lines.push(format!(
                ".field {}{}:{}{}",
                if f_flags.is_empty() {
                    String::new()
                } else {
                    format!("{} ", f_flags)
                },
                sf.name,
                sf.type_descriptor,
                init_part
            ));
        }
        lines.push(String::new());
    }

    if !cls.instance_fields.is_empty() {
        lines.push("# instance fields".to_string());
        for f in &cls.instance_fields {
            let f_flags = format_access_flags(f.access_flags, "field").join(" ");
            lines.push(format!(
                ".field {}{}:{}",
                if f_flags.is_empty() {
                    String::new()
                } else {
                    format!("{} ", f_flags)
                },
                f.name,
                f.type_descriptor
            ));
        }
        lines.push(String::new());
    }

    render_methods_section("direct methods", &cls.direct_methods, &mut lines);
    render_methods_section("virtual methods", &cls.virtual_methods, &mut lines);

    lines.join("\n")
}

fn render_methods_section(title: &str, method_list: &[DexMethod], lines: &mut Vec<String>) {
    if method_list.is_empty() {
        return;
    }
    lines.push(format!("# {}", title));
    for m in method_list {
        let m_flags = format_access_flags(m.access_flags, "method").join(" ");
        let ctor_flag = if m.is_constructor { "constructor " } else { "" };
        let sig = format!(
            "{}({}){}",
            m.name,
            m.proto.parameters.join(""),
            m.proto.return_type
        );
        lines.push(format!(
            ".method {}{}{}",
            if m_flags.is_empty() {
                String::new()
            } else {
                format!("{} ", m_flags)
            },
            ctor_flag,
            sig
        ));

        if let Some(ref code) = m.code {
            lines.push(format!("    .registers {}", code.registers_size));
            let mut label_by_pc: FxHashMap<usize, String> = FxHashMap::default();
            for ins in &code.instructions {
                if let Some(t) = ins.target {
                    if t >= 0 {
                        let prefix = if (0x32..=0x3d).contains(&ins.opcode) {
                            "cond"
                        } else if ins.opcode == 0x2b || ins.opcode == 0x2c {
                            "payload"
                        } else {
                            "goto"
                        };
                        label_by_pc.insert(t as usize, format!(":{}_{:x}", prefix, t));
                    }
                }
            }
            for tr in &code.tries {
                label_by_pc.insert(tr.start_addr, format!(":try_start_{:x}", tr.start_addr));
                label_by_pc.insert(tr.end_addr, format!(":try_end_{:x}", tr.end_addr));
                for h in &tr.handlers {
                    label_by_pc.insert(h.handler_addr, format!(":catch_{:x}", h.handler_addr));
                }
            }

            for ins in &code.instructions {
                if let Some(lbl) = label_by_pc.get(&ins.pc) {
                    lines.push(format!("    {}", lbl));
                }
                if let Some(line) = ins.line {
                    lines.push(format!("    .line {}", line));
                }
                lines.push(format!(
                    "    {}    # @{:04x} [{}]",
                    ins.smali, ins.pc, ins.raw_hex
                ));
            }
        }
        lines.push(".end method".to_string());
        lines.push(String::new());
    }
}

// ==================== DALVIK-TO-JAVA AST DECOMPILER ====================

fn invert_cond(name: &str) -> &'static str {
    match name {
        "if-eq" | "if-eqz" => "!=",
        "if-ne" | "if-nez" => "==",
        "if-lt" | "if-ltz" => ">=",
        "if-ge" | "if-gez" => "<",
        "if-gt" | "if-gtz" => "<=",
        "if-le" | "if-lez" => ">",
        _ => "!=",
    }
}

fn direct_cond(name: &str) -> &'static str {
    match name {
        "if-eq" | "if-eqz" => "==",
        "if-ne" | "if-nez" => "!=",
        "if-lt" | "if-ltz" => "<",
        "if-ge" | "if-gez" => ">=",
        "if-gt" | "if-gtz" => ">",
        "if-le" | "if-lez" => "<=",
        _ => "==",
    }
}

#[derive(Debug, Clone)]
struct RegVal {
    expr: String,
    ty: String,
}

#[derive(Debug, Clone)]
enum CloseAction {
    Close { is_loop: bool },
    Else,
}

fn format_resource_or_int(lit: i64, resource_table: Option<&ResourceTable>) -> String {
    let u = lit as u32;
    if let Some(res) = resource_table.and_then(|rt| rt.get_by_id(u)) {
        return format!("R.{}.{} /* 0x{:x} */", res.res_type, res.name, u);
    }
    if (0x7f00_0000..=0x7fff_ffff).contains(&u) {
        return format!("0x{:x}", u);
    }
    lit.to_string()
}

pub fn decompile_method_to_java(
    cls: &DexClass,
    method: &DexMethod,
    imports: &mut BTreeSet<String>,
    resource_table: Option<&ResourceTable>,
    cross_refs: &mut Vec<CrossRef>,
) -> String {
    let indent1 = "    ";
    let indent2 = "        ";
    let m_flags = format_access_flags(method.access_flags, "method");
    let return_java_type = descriptor_to_java_type(&method.proto.return_type, Some(imports));

    let mut param_decls: Vec<String> = Vec::with_capacity(method.proto.parameters.len());
    let mut param_reg_map: FxHashMap<usize, RegVal> = FxHashMap::default();
    let total_regs = method.code.as_ref().map(|c| c.registers_size as usize).unwrap_or(0);
    let ins_size = method.code.as_ref().map(|c| c.ins_size as usize).unwrap_or(0);
    let mut reg_cursor = total_regs.saturating_sub(ins_size);

    if !method.is_static {
        param_reg_map.insert(
            reg_cursor,
            RegVal {
                expr: "this".to_string(),
                ty: cls.simple_name.clone(),
            },
        );
        reg_cursor += 1;
    }

    let debug_param_names: &[Option<String>] = method
        .code
        .as_ref()
        .map(|c| c.debug_info.param_names.as_slice())
        .unwrap_or(&[]);

    for (p, p_desc) in method.proto.parameters.iter().enumerate() {
        let p_type = descriptor_to_java_type(p_desc, Some(imports));
        let p_name = debug_param_names
            .get(p)
            .and_then(|o| o.clone())
            .unwrap_or_else(|| format!("arg{}", p));
        param_decls.push(format!("{} {}", p_type, p_name));
        param_reg_map.insert(
            reg_cursor,
            RegVal {
                expr: p_name,
                ty: p_type,
            },
        );
        reg_cursor += if p_desc == "J" || p_desc == "D" { 2 } else { 1 };
    }

    let header = if method.name == "<clinit>" {
        format!("{}static", indent1)
    } else if method.name == "<init>" {
        let f_str = if m_flags.is_empty() {
            String::new()
        } else {
            format!("{} ", m_flags.join(" "))
        };
        format!("{}{}{}({})", indent1, f_str, cls.simple_name, param_decls.join(", "))
    } else {
        let f_str = if m_flags.is_empty() {
            String::new()
        } else {
            format!("{} ", m_flags.join(" "))
        };
        format!(
            "{}{}{} {}({})",
            indent1,
            f_str,
            return_java_type,
            method.name,
            param_decls.join(", ")
        )
    };

    let Some(code) = method.code.as_ref() else {
        return format!("{};\n", header);
    };

    let insns = &code.instructions;
    let mut reg_state: FxHashMap<usize, RegVal> = param_reg_map.clone();
    let mut declared_vars: FxHashSet<String> = FxHashSet::default();
    let mut last_result_expr = "result".to_string();
    let mut last_result_type = "Object".to_string();
    let mut last_result_is_sb = false;

    let get_reg_expr = |state: &FxHashMap<usize, RegVal>, r: usize| -> String {
        state
            .get(&r)
            .or_else(|| param_reg_map.get(&r))
            .map(|v| v.expr.clone())
            .unwrap_or_else(|| format!("v{}", r))
    };
    let get_reg_type = |state: &FxHashMap<usize, RegVal>, r: usize| -> String {
        state
            .get(&r)
            .or_else(|| param_reg_map.get(&r))
            .map(|v| v.ty.clone())
            .unwrap_or_else(|| "int".to_string())
    };

    let mut loop_headers: FxHashMap<usize, usize> = FxHashMap::default();
    let mut loop_mutated_regs: FxHashSet<usize> = FxHashSet::default();
    let mut insn_idx_by_pc: FxHashMap<usize, usize> = FxHashMap::default();
    for (idx, ins) in insns.iter().enumerate() {
        insn_idx_by_pc.insert(ins.pc, idx);
    }

    for (i, ins) in insns.iter().enumerate() {
        if let Some(target) = ins.target {
            if target >= 0
                && (target as usize) <= ins.pc
                && (0x28..=0x3d).contains(&ins.opcode)
            {
                loop_headers.insert(target as usize, ins.pc);
                let start_idx = insn_idx_by_pc.get(&(target as usize)).copied().unwrap_or(0);
                for body_ins in &insns[start_idx..=i] {
                    if (0x90..=0xe2).contains(&body_ins.opcode) {
                        loop_mutated_regs.insert(body_ins.v_a);
                    }
                }
            }
        }
    }

    let mut statements: Vec<String> = Vec::new();
    let mut indent_level: usize = 2;
    let mut active_loop_latch_pc: Option<usize> = None;
    let mut active_sync_depth: usize = 0;
    let mut close_indent_at_pc: FxHashMap<usize, Vec<CloseAction>> = FxHashMap::default();

    let format_cond_expr = |state: &FxHashMap<usize, RegVal>, branch_ins: &Instruction, invert: bool| -> String {
        let is_zero_cmp = branch_ins.opcode >= 0x38;
        let lhs = get_reg_expr(state, branch_ins.v_a);
        let lhs_type = get_reg_type(state, branch_ins.v_a);
        let mut rhs = if is_zero_cmp {
            "0".to_string()
        } else {
            get_reg_expr(state, branch_ins.v_b)
        };
        if is_zero_cmp && lhs_type == "boolean" {
            rhs = "false".to_string();
        } else if is_zero_cmp
            && !matches!(
                lhs_type.as_str(),
                "int" | "long" | "float" | "double" | "byte" | "short" | "char"
            )
        {
            rhs = "null".to_string();
        }
        let op_sym = if invert {
            invert_cond(&branch_ins.name)
        } else {
            direct_cond(&branch_ins.name)
        };
        if lhs_type == "boolean" && rhs == "false" {
            return if op_sym == "!=" {
                lhs
            } else {
                format!("!{}", lhs)
            };
        }
        format!("{} {} {}", lhs, op_sym, rhs)
    };

    let mut try_start_at_pc: FxHashMap<usize, usize> = FxHashMap::default();
    let mut try_end_at_pc: FxHashMap<usize, usize> = FxHashMap::default();
    for (t_idx, tr) in code.tries.iter().enumerate() {
        try_start_at_pc.insert(tr.start_addr, t_idx);
        try_end_at_pc.insert(tr.end_addr, t_idx);
    }

    let mut i = 0usize;
    while i < insns.len() {
        let ins = &insns[i];
        if ins.fmt == "payload" {
            i += 1;
            continue;
        }

        if let Some(actions) = close_indent_at_pc.get(&ins.pc) {
            for act in actions {
                match act {
                    CloseAction::Close { is_loop } => {
                        if *is_loop {
                            active_loop_latch_pc = None;
                        }
                        indent_level = indent_level.saturating_sub(1).max(2);
                        statements.push(format!("{}}}", "    ".repeat(indent_level)));
                    }
                    CloseAction::Else => {
                        indent_level = indent_level.saturating_sub(1).max(2);
                        statements.push(format!("{}}} else {{", "    ".repeat(indent_level)));
                        indent_level += 1;
                    }
                }
            }
        }

        if try_start_at_pc.contains_key(&ins.pc) {
            statements.push(format!("{}try {{", "    ".repeat(indent_level)));
            indent_level += 1;
        }

        let mut loop_header_consumed = false;
        if let Some(&latch_pc) = loop_headers.get(&ins.pc) {
            active_loop_latch_pc = Some(latch_pc);
            if let Some(&latch_idx) = insn_idx_by_pc.get(&latch_pc) {
                if latch_idx + 1 < insns.len() {
                    close_indent_at_pc
                        .entry(insns[latch_idx + 1].pc)
                        .or_default()
                        .push(CloseAction::Close { is_loop: true });
                }
            }
            if (0x32..=0x3d).contains(&ins.opcode)
                && ins.target.map(|t| t > latch_pc as i32).unwrap_or(false)
            {
                let cond = format_cond_expr(&reg_state, ins, true);
                statements.push(format!("{}while ({}) {{", "    ".repeat(indent_level), cond));
                indent_level += 1;
                loop_header_consumed = true;
            } else {
                statements.push(format!("{}while (true) {{", "    ".repeat(indent_level)));
                indent_level += 1;
            }
        }

        if loop_header_consumed {
            i += 1;
            continue;
        }

        let op = ins.opcode;
        let name = ins.name.as_str();

        // 1. Move
        if (0x01..=0x09).contains(&op) {
            let src_expr = get_reg_expr(&reg_state, ins.v_b);
            let src_type = get_reg_type(&reg_state, ins.v_b);
            let var_name = param_reg_map
                .get(&ins.v_a)
                .map(|p| p.expr.clone())
                .unwrap_or_else(|| format!("v{}", ins.v_a));
            if !declared_vars.contains(&var_name) && !param_reg_map.contains_key(&ins.v_a) {
                declared_vars.insert(var_name.clone());
                statements.push(format!(
                    "{}{} {} = {};",
                    "    ".repeat(indent_level),
                    src_type,
                    var_name,
                    src_expr
                ));
            } else if var_name != src_expr {
                statements.push(format!(
                    "{}{} = {};",
                    "    ".repeat(indent_level),
                    var_name,
                    src_expr
                ));
            }
            reg_state.insert(ins.v_a, RegVal { expr: var_name, ty: src_type });
        }
        // 2. Move-result
        else if (0x0a..=0x0c).contains(&op) {
            if last_result_is_sb {
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: last_result_expr.clone(),
                        ty: last_result_type.clone(),
                    },
                );
            } else {
                let mut used_count = 0usize;
                for nk in &insns[i + 1..] {
                    let fmt_reads_b = matches!(
                        nk.fmt.as_str(),
                        "12x" | "22x" | "32x" | "22t" | "22s" | "22b" | "22c" | "23x"
                    );
                    let fmt_reads_c = nk.fmt == "23x";
                    let reads_a = nk.args.contains(&ins.v_a)
                        || (matches!(
                            nk.opcode,
                            0x0f | 0x10 | 0x11 | 0x27 | 0x38 | 0x39 | 0x3a | 0x3b | 0x3c | 0x3d
                        ) && nk.v_a == ins.v_a)
                        || (fmt_reads_b && nk.v_b == ins.v_a)
                        || (fmt_reads_c && nk.v_c == ins.v_a);
                    if reads_a {
                        used_count += 1;
                    }
                    let writes_a = nk.v_a == ins.v_a
                        && matches!(
                            nk.opcode,
                            0x01 | 0x02
                                | 0x03
                                | 0x0a
                                | 0x0b
                                | 0x0c
                                | 0x12
                                | 0x13
                                | 0x14
                                | 0x15
                                | 0x1a
                                | 0x1b
                                | 0x1c
                                | 0x22
                                | 0x23
                        );
                    if writes_a {
                        break;
                    }
                }
                if used_count == 0 {
                    let var_name = format!("v{}", ins.v_a);
                    if !declared_vars.contains(&var_name) {
                        declared_vars.insert(var_name.clone());
                        statements.push(format!(
                            "{}{} {} = {};",
                            "    ".repeat(indent_level),
                            last_result_type,
                            var_name,
                            last_result_expr
                        ));
                    } else {
                        statements.push(format!(
                            "{}{} = {};",
                            "    ".repeat(indent_level),
                            var_name,
                            last_result_expr
                        ));
                    }
                    reg_state.insert(
                        ins.v_a,
                        RegVal {
                            expr: var_name,
                            ty: last_result_type.clone(),
                        },
                    );
                } else {
                    reg_state.insert(
                        ins.v_a,
                        RegVal {
                            expr: last_result_expr.clone(),
                            ty: last_result_type.clone(),
                        },
                    );
                }
            }
        }
        // 3. Move-exception
        else if op == 0x0d {
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: "e".to_string(),
                    ty: "Throwable".to_string(),
                },
            );
        }
        // 4. Return
        else if op == 0x0e {
            if i < insns.len() - 1 {
                statements.push(format!("{}return;", "    ".repeat(indent_level)));
            }
        } else if (0x0f..=0x11).contains(&op) {
            let mut ret_expr = get_reg_expr(&reg_state, ins.v_a);
            if return_java_type == "boolean" && (ret_expr == "0" || ret_expr == "1") {
                ret_expr = if ret_expr == "1" {
                    "true".to_string()
                } else {
                    "false".to_string()
                };
            }
            statements.push(format!("{}return {};", "    ".repeat(indent_level), ret_expr));
        }
        // 5. Const numbers
        else if (0x12..=0x19).contains(&op) {
            let is_wide = (0x16..=0x19).contains(&op);
            let lit_str = match &ins.literal {
                InsnLiteral::WideStr(s) => s.clone(),
                InsnLiteral::Int(v) => format_resource_or_int(*v, resource_table),
            };
            let t = if is_wide { "long" } else { "int" };
            if loop_mutated_regs.contains(&ins.v_a) && !param_reg_map.contains_key(&ins.v_a) {
                let var_name = format!("v{}", ins.v_a);
                if !declared_vars.contains(&var_name) {
                    declared_vars.insert(var_name.clone());
                    statements.push(format!(
                        "{}{} {} = {};",
                        "    ".repeat(indent_level),
                        t,
                        var_name,
                        lit_str
                    ));
                } else if var_name != lit_str {
                    statements.push(format!(
                        "{}{} = {};",
                        "    ".repeat(indent_level),
                        var_name,
                        lit_str
                    ));
                }
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: var_name,
                        ty: t.to_string(),
                    },
                );
            } else {
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: lit_str,
                        ty: t.to_string(),
                    },
                );
            }
        }
        // 6. Const-string
        else if op == 0x1a || op == 0x1b {
            let s = match &ins.ref_obj {
                InsnRef::String(st) => st.as_str(),
                _ => "",
            };
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("\"{}\"", escape_java_string(s)),
                    ty: "String".to_string(),
                },
            );
        }
        // 7. Const-class
        else if op == 0x1c {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let t_name = descriptor_to_java_type(desc, Some(imports));
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("{}.class", t_name),
                    ty: "Class<?>".to_string(),
                },
            );
        }
        // 7b. Synchronized
        else if op == 0x1d {
            statements.push(format!(
                "{}synchronized ({}) {{",
                "    ".repeat(indent_level),
                get_reg_expr(&reg_state, ins.v_a)
            ));
            indent_level += 1;
            active_sync_depth += 1;
        } else if op == 0x1e {
            let is_compiler_exc_exit = insns.get(i + 1).map(|n| n.opcode == 0x27).unwrap_or(false);
            if active_sync_depth > 0 && !is_compiler_exc_exit {
                active_sync_depth -= 1;
                indent_level = indent_level.saturating_sub(1).max(2);
                statements.push(format!("{}}}", "    ".repeat(indent_level)));
            }
        }
        // 8. Check-cast & instance-of
        else if op == 0x1f {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let t_name = descriptor_to_java_type(desc, Some(imports));
            let inner = get_reg_expr(&reg_state, ins.v_a);
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("(({}) {})", t_name, inner),
                    ty: t_name,
                },
            );
        } else if op == 0x20 {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let t_name = descriptor_to_java_type(desc, Some(imports));
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("({} instanceof {})", get_reg_expr(&reg_state, ins.v_b), t_name),
                    ty: "boolean".to_string(),
                },
            );
        }
        // 9. Array length & allocation
        else if op == 0x21 {
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("{}.length", get_reg_expr(&reg_state, ins.v_b)),
                    ty: "int".to_string(),
                },
            );
        } else if op == 0x22 {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let t_name = descriptor_to_java_type(desc, Some(imports));
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("__NEW__:{}", t_name),
                    ty: t_name,
                },
            );
        } else if op == 0x23 {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let full_t = descriptor_to_java_type(desc, Some(imports));
            let arr_type = full_t.strip_suffix("[]").unwrap_or(&full_t);
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!("new {}[{}]", arr_type, get_reg_expr(&reg_state, ins.v_b)),
                    ty: format!("{}[]", arr_type),
                },
            );
        } else if op == 0x24 || op == 0x25 {
            let desc = match &ins.ref_obj {
                InsnRef::Type(t) => t.as_str(),
                _ => "",
            };
            let arr_type = descriptor_to_java_type(desc, Some(imports));
            let elem_list: Vec<String> = ins.args.iter().map(|&r| get_reg_expr(&reg_state, r)).collect();
            last_result_expr = format!("new {}{{ {} }}", arr_type, elem_list.join(", "));
            last_result_type = arr_type;
            last_result_is_sb = false;
        } else if op == 0x26 {
            if let Some(t) = ins.target {
                if t >= 0 {
                    if let Some(Payload::ArrayData {
                        elem_width,
                        size,
                        elements,
                        ..
                    }) = code.payload_map.get(&(t as usize))
                    {
                        if !elements.is_empty() {
                            let cur_ty = get_reg_type(&reg_state, ins.v_a);
                            let base_type = cur_ty.strip_suffix("[]").unwrap_or(&cur_ty);
                            let base_type = if base_type.is_empty() { "byte" } else { base_type };
                            let formatted: Vec<String> = elements
                                .iter()
                                .map(|&v| {
                                    if *elem_width == 1 {
                                        format!("0x{:02x}", (v & 0xff) as u8)
                                    } else {
                                        v.to_string()
                                    }
                                })
                                .collect();
                            let ellipsis = if (*size as usize) > elements.len() {
                                ", ..."
                            } else {
                                ""
                            };
                            let lit_arr =
                                format!("new {}[]{{ {}{} }}", base_type, formatted.join(", "), ellipsis);
                            let var_name = format!("v{}", ins.v_a);
                            if !declared_vars.contains(&var_name) {
                                declared_vars.insert(var_name.clone());
                                statements.push(format!(
                                    "{}{}[] {} = {};",
                                    "    ".repeat(indent_level),
                                    base_type,
                                    var_name,
                                    lit_arr
                                ));
                            } else {
                                statements.push(format!(
                                    "{}{} = {};",
                                    "    ".repeat(indent_level),
                                    var_name,
                                    lit_arr
                                ));
                            }
                            reg_state.insert(
                                ins.v_a,
                                RegVal {
                                    expr: var_name,
                                    ty: format!("{}[]", base_type),
                                },
                            );
                        }
                    }
                }
            }
        }
        // 10. Throw
        else if op == 0x27 {
            statements.push(format!(
                "{}throw {};",
                "    ".repeat(indent_level),
                get_reg_expr(&reg_state, ins.v_a)
            ));
        }
        // 11. Cmp
        else if (0x2d..=0x31).contains(&op) {
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!(
                        "Long.compare({}, {})",
                        get_reg_expr(&reg_state, ins.v_b),
                        get_reg_expr(&reg_state, ins.v_c)
                    ),
                    ty: "int".to_string(),
                },
            );
        }
        // 12. Conditional branches with && / || short-circuit folding
        else if (0x32..=0x3d).contains(&op) {
            let target_i = ins.target.unwrap_or(0);
            if active_loop_latch_pc
                .map(|latch| target_i > latch as i32)
                .unwrap_or(false)
            {
                let cond_str = format_cond_expr(&reg_state, ins, false);
                statements.push(format!("{}if ({}) break;", "    ".repeat(indent_level), cond_str));
            } else if target_i > ins.pc as i32 {
                let mut cond_parts = vec![format_cond_expr(&reg_state, ins, true)];
                let mut join_op = "&&";
                let mut final_target = target_i as usize;

                while i + 1 < insns.len() {
                    let next_b = &insns[i + 1];
                    if (0x32..=0x3d).contains(&next_b.opcode)
                        && !close_indent_at_pc.contains_key(&next_b.pc)
                    {
                        let nb_target = next_b.target.unwrap_or(0);
                        if nb_target >= 0 && (nb_target as usize) == final_target {
                            cond_parts.push(format!("({})", format_cond_expr(&reg_state, next_b, true)));
                            join_op = "&&";
                            i += 1;
                            continue;
                        } else if i + 2 < insns.len()
                            && target_i >= 0
                            && (target_i as usize) == insns[i + 2].pc
                            && nb_target > next_b.pc as i32
                        {
                            cond_parts[0] = format!("({})", format_cond_expr(&reg_state, ins, false));
                            cond_parts.push(format!("({})", format_cond_expr(&reg_state, next_b, true)));
                            join_op = "||";
                            final_target = nb_target as usize;
                            i += 1;
                            break;
                        }
                    }
                    break;
                }

                let combined_cond = if cond_parts.len() > 1 {
                    cond_parts
                        .iter()
                        .map(|p| {
                            if p.starts_with('(') {
                                p.clone()
                            } else {
                                format!("({})", p)
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(&format!(" {} ", join_op))
                } else {
                    cond_parts.remove(0)
                };

                statements.push(format!(
                    "{}if ({}) {{",
                    "    ".repeat(indent_level),
                    combined_cond
                ));
                indent_level += 1;

                if let Some(&target_idx) = insn_idx_by_pc.get(&final_target) {
                    if target_idx > 0 {
                        let prev_ins = &insns[target_idx - 1];
                        if (0x28..=0x2a).contains(&prev_ins.opcode)
                            && prev_ins.target.map(|t| t > final_target as i32).unwrap_or(false)
                        {
                            close_indent_at_pc
                                .entry(final_target)
                                .or_default()
                                .push(CloseAction::Else);
                            close_indent_at_pc
                                .entry(prev_ins.target.unwrap() as usize)
                                .or_default()
                                .push(CloseAction::Close { is_loop: false });
                        } else {
                            close_indent_at_pc
                                .entry(final_target)
                                .or_default()
                                .push(CloseAction::Close { is_loop: false });
                        }
                    } else {
                        close_indent_at_pc
                            .entry(final_target)
                            .or_default()
                            .push(CloseAction::Close { is_loop: false });
                    }
                } else {
                    close_indent_at_pc
                        .entry(final_target)
                        .or_default()
                        .push(CloseAction::Close { is_loop: false });
                }
            } else {
                let cond_str = format_cond_expr(&reg_state, ins, false);
                statements.push(format!(
                    "{}if (!({})) break;",
                    "    ".repeat(indent_level),
                    cond_str
                ));
            }
        }
        // 13. Switch
        else if op == 0x2b || op == 0x2c {
            let sw_expr = get_reg_expr(&reg_state, ins.v_a);
            if let Some(t) = ins.target {
                if t >= 0 {
                    if let Some(payload) = code.payload_map.get(&(t as usize)) {
                        match payload {
                            Payload::PackedSwitch { targets, .. }
                            | Payload::SparseSwitch { targets } => {
                                statements.push(format!(
                                    "{}switch ({}) {{",
                                    "    ".repeat(indent_level),
                                    sw_expr
                                ));
                                for st in targets {
                                    let dest = (ins.pc as i64) + (st.rel_target as i64);
                                    statements.push(format!(
                                        "{}    case {}: /* -> @0x{:x} */ break;",
                                        "    ".repeat(indent_level),
                                        st.key,
                                        dest
                                    ));
                                }
                                statements.push(format!("{}}}", "    ".repeat(indent_level)));
                            }
                            Payload::ArrayData { .. } => {}
                        }
                    }
                }
            }
        }
        // 14. Array get/put
        else if (0x44..=0x4a).contains(&op) {
            reg_state.insert(
                ins.v_a,
                RegVal {
                    expr: format!(
                        "{}[{}]",
                        get_reg_expr(&reg_state, ins.v_b),
                        get_reg_expr(&reg_state, ins.v_c)
                    ),
                    ty: "Object".to_string(),
                },
            );
        } else if (0x4b..=0x51).contains(&op) {
            statements.push(format!(
                "{}{}[{}] = {};",
                "    ".repeat(indent_level),
                get_reg_expr(&reg_state, ins.v_b),
                get_reg_expr(&reg_state, ins.v_c),
                get_reg_expr(&reg_state, ins.v_a)
            ));
        }
        // 15. Instance field get/put
        else if (0x52..=0x58).contains(&op) {
            if let InsnRef::Field(f) = &ins.ref_obj {
                let obj_expr = get_reg_expr(&reg_state, ins.v_b);
                let f_type = descriptor_to_java_type(&f.type_descriptor, Some(imports));
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: format!("{}.{}", obj_expr, f.name),
                        ty: f_type,
                    },
                );
            }
        } else if (0x59..=0x5f).contains(&op) {
            if let InsnRef::Field(f) = &ins.ref_obj {
                let obj_expr = get_reg_expr(&reg_state, ins.v_b);
                let f_type = descriptor_to_java_type(&f.type_descriptor, Some(imports));
                let mut val_expr = get_reg_expr(&reg_state, ins.v_a);
                if f_type == "boolean" && (val_expr == "0" || val_expr == "1") {
                    val_expr = if val_expr == "1" {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    };
                }
                statements.push(format!(
                    "{}{}.{} = {};",
                    "    ".repeat(indent_level),
                    obj_expr,
                    f.name,
                    val_expr
                ));
            }
        }
        // 16. Static field get/put
        else if (0x60..=0x66).contains(&op) {
            if let InsnRef::Field(f) = &ins.ref_obj {
                let owner_type = descriptor_to_java_type(&f.class_descriptor, Some(imports));
                let f_type = descriptor_to_java_type(&f.type_descriptor, Some(imports));
                let prefix = if owner_type == cls.simple_name {
                    String::new()
                } else {
                    format!("{}.", owner_type)
                };
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: format!("{}{}", prefix, f.name),
                        ty: f_type,
                    },
                );
            }
        } else if (0x67..=0x6d).contains(&op) {
            if let InsnRef::Field(f) = &ins.ref_obj {
                let owner_type = descriptor_to_java_type(&f.class_descriptor, Some(imports));
                let f_type = descriptor_to_java_type(&f.type_descriptor, Some(imports));
                let prefix = if owner_type == cls.simple_name {
                    String::new()
                } else {
                    format!("{}.", owner_type)
                };
                let mut val_expr = get_reg_expr(&reg_state, ins.v_a);
                if f_type == "boolean" && (val_expr == "0" || val_expr == "1") {
                    val_expr = if val_expr == "1" {
                        "true".to_string()
                    } else {
                        "false".to_string()
                    };
                }
                statements.push(format!(
                    "{}{}{} = {};",
                    "    ".repeat(indent_level),
                    prefix,
                    f.name,
                    val_expr
                ));
            }
        }
        // 17. Method invocations
        else if (0x6e..=0x78).contains(&op) {
            if let InsnRef::Method(m_ref) = &ins.ref_obj {
                let is_static_call = op == 0x71 || op == 0x77;
                let is_super_call = op == 0x6f || op == 0x75;
                let owner_java = descriptor_to_java_type(&m_ref.class_descriptor, Some(imports));
                let ret_type = descriptor_to_java_type(&m_ref.proto.return_type, Some(imports));

                cross_refs.push(CrossRef {
                    from_class: cls.full_name.clone(),
                    from_method: method.name.clone(),
                    to_class: m_ref.class_name.clone(),
                    to_method: m_ref.name.clone(),
                    signature: m_ref.signature.clone(),
                });

                let mut call_args = Vec::new();
                let mut arg_cursor = if is_static_call { 0 } else { 1 };
                for p_desc in &m_ref.proto.parameters {
                    if arg_cursor >= ins.args.len() {
                        break;
                    }
                    let r_num = ins.args[arg_cursor];
                    let mut a_expr = get_reg_expr(&reg_state, r_num);
                    if p_desc == "Z" && (a_expr == "0" || a_expr == "1") {
                        a_expr = if a_expr == "1" {
                            "true".to_string()
                        } else {
                            "false".to_string()
                        };
                    } else if (p_desc.starts_with('L') || p_desc.starts_with('[')) && a_expr == "0" {
                        a_expr = "null".to_string();
                    }
                    call_args.push(a_expr);
                    arg_cursor += if p_desc == "J" || p_desc == "D" { 2 } else { 1 };
                }

                let result_captured = insns
                    .get(i + 1)
                    .map(|n| (0x0a..=0x0c).contains(&n.opcode))
                    .unwrap_or(false);

                if m_ref.name == "<init>" {
                    if let Some(&recv_reg) = ins.args.first() {
                        let recv_expr = get_reg_expr(&reg_state, recv_reg);
                        if recv_expr == "this" {
                            if owner_java != "Object" || !call_args.is_empty() {
                                statements.push(format!(
                                    "{}super({});",
                                    "    ".repeat(indent_level),
                                    call_args.join(", ")
                                ));
                            }
                        } else if let Some(new_type) = recv_expr.strip_prefix("__NEW__:") {
                            if new_type == "StringBuilder" {
                                let init_str = call_args.first().cloned().unwrap_or_default();
                                reg_state.insert(
                                    recv_reg,
                                    RegVal {
                                        expr: if init_str.is_empty() {
                                            "\"\"".to_string()
                                        } else {
                                            init_str
                                        },
                                        ty: "StringBuilder".to_string(),
                                    },
                                );
                            } else {
                                reg_state.insert(
                                    recv_reg,
                                    RegVal {
                                        expr: format!("new {}({})", new_type, call_args.join(", ")),
                                        ty: new_type.to_string(),
                                    },
                                );
                            }
                        } else {
                            statements.push(format!(
                                "{}new {}({});",
                                "    ".repeat(indent_level),
                                owner_java,
                                call_args.join(", ")
                            ));
                        }
                    }
                } else if !is_static_call && m_ref.class_name == "java.lang.StringBuilder" {
                    if let Some(&recv_reg) = ins.args.first() {
                        let cur_sb = get_reg_expr(&reg_state, recv_reg);
                        if m_ref.name == "append" && call_args.len() == 1 {
                            let appended = if cur_sb == "\"\"" || cur_sb.is_empty() {
                                call_args[0].clone()
                            } else {
                                format!("{} + {}", cur_sb, call_args[0])
                            };
                            reg_state.insert(
                                recv_reg,
                                RegVal {
                                    expr: appended.clone(),
                                    ty: "StringBuilder".to_string(),
                                },
                            );
                            last_result_expr = appended;
                            last_result_type = "StringBuilder".to_string();
                            last_result_is_sb = true;
                        } else if m_ref.name == "toString" {
                            last_result_expr = if cur_sb.is_empty() {
                                "\"\"".to_string()
                            } else {
                                cur_sb
                            };
                            last_result_type = "String".to_string();
                            last_result_is_sb = true;
                        }
                    }
                } else {
                    let call_expr = if is_static_call {
                        let prefix = if owner_java == cls.simple_name {
                            String::new()
                        } else {
                            format!("{}.", owner_java)
                        };
                        format!("{}{}({})", prefix, m_ref.name, call_args.join(", "))
                    } else if is_super_call {
                        format!("super.{}({})", m_ref.name, call_args.join(", "))
                    } else {
                        let recv_expr = ins
                            .args
                            .first()
                            .map(|&r| get_reg_expr(&reg_state, r))
                            .unwrap_or_else(|| "this".to_string());
                        format!("{}.{}({})", recv_expr, m_ref.name, call_args.join(", "))
                    };

                    if result_captured {
                        last_result_expr = call_expr;
                        last_result_type = ret_type;
                        last_result_is_sb = false;
                    } else {
                        statements.push(format!("{}{};", "    ".repeat(indent_level), call_expr));
                    }
                }
            }
        }
        // 18. Unary ops
        else if (0x7b..=0x8f).contains(&op) {
            let src = get_reg_expr(&reg_state, ins.v_b);
            if name.starts_with("neg-") {
                let ty = get_reg_type(&reg_state, ins.v_b);
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: format!("(-{})", src),
                        ty,
                    },
                );
            } else if name.starts_with("not-") {
                let ty = get_reg_type(&reg_state, ins.v_b);
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: format!("(~{})", src),
                        ty,
                    },
                );
            } else {
                let target_type = name.split("-to-").nth(1).unwrap_or("int");
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: format!("(({}) {})", target_type, src),
                        ty: target_type.to_string(),
                    },
                );
            }
        }
        // 19. Binary ops
        else if (0x90..=0xe2).contains(&op) {
            let base_op = name.split('-').next().unwrap_or("add");
            let sym = match base_op {
                "add" => "+",
                "sub" | "rsub" => "-",
                "mul" => "*",
                "div" => "/",
                "rem" => "%",
                "and" => "&",
                "or" => "|",
                "xor" => "^",
                "shl" => "<<",
                "shr" => ">>",
                "ushr" => ">>>",
                _ => "+",
            };
            let res_type = if name.contains("-double") {
                "double"
            } else if name.contains("-float") {
                "float"
            } else if name.contains("-long") {
                "long"
            } else {
                "int"
            };
            let bin_expr = if (0x90..=0xaf).contains(&op) {
                format!(
                    "({} {} {})",
                    get_reg_expr(&reg_state, ins.v_b),
                    sym,
                    get_reg_expr(&reg_state, ins.v_c)
                )
            } else if (0xb0..=0xcf).contains(&op) {
                format!(
                    "({} {} {})",
                    get_reg_expr(&reg_state, ins.v_a),
                    sym,
                    get_reg_expr(&reg_state, ins.v_b)
                )
            } else {
                let lit_i = match ins.literal {
                    InsnLiteral::Int(v) => v,
                    _ => 0,
                };
                if base_op == "rsub" {
                    format!("({} - {})", lit_i, get_reg_expr(&reg_state, ins.v_b))
                } else {
                    format!("({} {} {})", get_reg_expr(&reg_state, ins.v_b), sym, lit_i)
                }
            };

            if loop_mutated_regs.contains(&ins.v_a) && !param_reg_map.contains_key(&ins.v_a) {
                let var_name = format!("v{}", ins.v_a);
                if !declared_vars.contains(&var_name) {
                    declared_vars.insert(var_name.clone());
                    statements.push(format!(
                        "{}{} {} = {};",
                        "    ".repeat(indent_level),
                        res_type,
                        var_name,
                        bin_expr
                    ));
                } else if var_name != bin_expr {
                    statements.push(format!(
                        "{}{} = {};",
                        "    ".repeat(indent_level),
                        var_name,
                        bin_expr
                    ));
                }
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: var_name,
                        ty: res_type.to_string(),
                    },
                );
            } else {
                reg_state.insert(
                    ins.v_a,
                    RegVal {
                        expr: bin_expr,
                        ty: res_type.to_string(),
                    },
                );
            }
        }
        // 20. invoke-polymorphic / invoke-custom
        else if (0xfa..=0xfd).contains(&op) {
            let dyn_args: Vec<String> = ins.args.iter().map(|&r| get_reg_expr(&reg_state, r)).collect();
            let lambda_expr = format!(
                "/* invokedynamic callsite #{} */ ({}) -> {{ /* lambda body */ }}",
                ins.ref_index.unwrap_or(0),
                dyn_args.join(", ")
            );
            let captured = insns
                .get(i + 1)
                .map(|n| (0x0a..=0x0c).contains(&n.opcode))
                .unwrap_or(false);
            if captured {
                last_result_expr = lambda_expr;
                last_result_type = "Object".to_string();
                last_result_is_sb = false;
            } else {
                statements.push(format!("{}{};", "    ".repeat(indent_level), lambda_expr));
            }
        }

        if let Some(&t_idx) = try_end_at_pc.get(&ins.pc) {
            let tr = &code.tries[t_idx];
            indent_level = indent_level.saturating_sub(1).max(2);
            for h in &tr.handlers {
                let ex_type = descriptor_to_java_type(&h.exception_type, Some(imports));
                statements.push(format!(
                    "{}}} catch ({} e) {{",
                    "    ".repeat(indent_level),
                    ex_type
                ));
                statements.push(format!(
                    "{}    // Handler @0x{:x}",
                    "    ".repeat(indent_level),
                    h.handler_addr
                ));
            }
            statements.push(format!("{}}}", "    ".repeat(indent_level)));
        }

        i += 1;
    }

    while indent_level > 2 {
        indent_level -= 1;
        statements.push(format!("{}}}", "    ".repeat(indent_level)));
    }

    let body_lines = if statements.is_empty() {
        format!("{}// empty method body", indent2)
    } else {
        statements.join("\n")
    };
    format!("{} {{\n{}\n{}}}\n", header, body_lines, indent1)
}

pub fn decompile_class_to_java(
    cls: &DexClass,
    resource_table: Option<&ResourceTable>,
) -> DecompiledClass {
    let mut imports = BTreeSet::new();
    let mut cross_refs = Vec::new();
    let mut lines: Vec<String> = Vec::with_capacity(64);

    let c_flags = format_access_flags(
        cls.access_flags,
        if cls.is_interface {
            "interface"
        } else {
            "class"
        },
    );
    let kw = if cls.is_interface {
        "interface"
    } else if cls.is_enum {
        "enum"
    } else {
        "class"
    };
    let mut class_decl = format!(
        "{}{} {}",
        if c_flags.is_empty() {
            String::new()
        } else {
            format!("{} ", c_flags.join(" "))
        },
        kw,
        cls.simple_name
    );

    if let Some(ref sup) = cls.super_descriptor {
        if sup != "Ljava/lang/Object;" && !cls.is_enum {
            let super_java = descriptor_to_java_type(sup, Some(&mut imports));
            class_decl.push_str(&format!(" extends {}", super_java));
        }
    }
    if !cls.interfaces.is_empty() {
        let iface_names: Vec<String> = cls
            .interfaces
            .iter()
            .map(|d| descriptor_to_java_type(d, Some(&mut imports)))
            .collect();
        if cls.is_interface {
            class_decl.push_str(&format!(" extends {}", iface_names.join(", ")));
        } else {
            class_decl.push_str(&format!(" implements {}", iface_names.join(", ")));
        }
    }

    let mut field_lines = Vec::new();
    for sf in &cls.static_fields {
        let f_flags = format_access_flags(sf.access_flags, "field").join(" ");
        let f_type = descriptor_to_java_type(&sf.type_descriptor, Some(&mut imports));
        let init_str = sf
            .initial_value
            .as_ref()
            .map(|v| format!(" = {}", v))
            .unwrap_or_default();
        field_lines.push(format!(
            "    {}{} {}{};",
            if f_flags.is_empty() {
                String::new()
            } else {
                format!("{} ", f_flags)
            },
            f_type,
            sf.name,
            init_str
        ));
    }
    for f in &cls.instance_fields {
        let f_flags = format_access_flags(f.access_flags, "field").join(" ");
        let f_type = descriptor_to_java_type(&f.type_descriptor, Some(&mut imports));
        field_lines.push(format!(
            "    {}{} {};",
            if f_flags.is_empty() {
                String::new()
            } else {
                format!("{} ", f_flags)
            },
            f_type,
            f.name
        ));
    }

    let mut method_blocks = Vec::new();
    for m in cls.all_methods() {
        method_blocks.push(decompile_method_to_java(
            cls,
            m,
            &mut imports,
            resource_table,
            &mut cross_refs,
        ));
    }

    if !cls.package_name.is_empty() {
        lines.push(format!("package {};", cls.package_name));
        lines.push(String::new());
    }

    let sorted_imports: Vec<&String> = imports
        .iter()
        .filter(|imp| {
            imp.rfind('.')
                .map(|dot| {
                    let pkg = &imp[..dot];
                    !pkg.is_empty() && pkg != cls.package_name
                })
                .unwrap_or(false)
        })
        .collect();
    if !sorted_imports.is_empty() {
        for imp in sorted_imports {
            lines.push(format!("import {};", imp));
        }
        lines.push(String::new());
    }

    lines.push("/**".to_string());
    lines.push(" * Decompiled by ArgonDEX Studio".to_string());
    lines.push(format!(
        " * Source: {} ({})",
        cls.source_file.as_deref().unwrap_or("Unknown"),
        cls.dex_name
    ));
    lines.push(format!(" * Descriptor: {}", cls.descriptor));
    lines.push(" */".to_string());
    lines.push(format!("{} {{", class_decl));
    if !field_lines.is_empty() {
        lines.push(String::new());
        lines.extend(field_lines);
    }
    if !method_blocks.is_empty() {
        lines.push(String::new());
        lines.push(method_blocks.join("\n"));
    }
    lines.push("}".to_string());

    let smali = generate_smali_for_class(cls);
    DecompiledClass {
        java: lines.join("\n"),
        smali,
        cross_refs,
    }
}

// ==================== ROUND-TRIP DEX BYTECODE PATCHER ====================

pub fn recalculate_dex_checksums(dex_bytes: &[u8]) -> Result<Vec<u8>> {
    if dex_bytes.len() < 32 {
        return Err(ArgonError::InvalidFormat(
            "DEX buffer too small to recalculate header checksums".into(),
        ));
    }
    let mut out = dex_bytes.to_vec();
    // 1. SHA-1 over [32..end) -> write to [12..32]
    let sha1 = sha1_bytes(&out[32..]);
    out[12..32].copy_from_slice(&sha1);
    // 2. Adler-32 over [12..end) -> write LE u32 to [8..12]
    let adler = adler32(&out[12..]);
    out[8..12].copy_from_slice(&adler.to_le_bytes());
    Ok(out)
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchSpec {
    #[serde(rename = "type")]
    pub patch_type: String,
    #[serde(default = "default_unit_len")]
    pub unit_len: usize,
    pub register: Option<u8>,
    pub raw_words: Option<Vec<u16>>,
}

fn default_unit_len() -> usize {
    1
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PatchResult {
    #[serde(skip)]
    pub bytes: Vec<u8>,
    pub file_byte_offset: usize,
    pub patch_type: String,
    pub old_words_hex: String,
    pub new_words_hex: String,
    pub checksum_hex: String,
    pub signature_hex: String,
}

fn invert_branch_opcode(op: u8) -> Option<u8> {
    match op {
        0x32 => Some(0x33),
        0x33 => Some(0x32),
        0x34 => Some(0x35),
        0x35 => Some(0x34),
        0x36 => Some(0x37),
        0x37 => Some(0x36),
        0x38 => Some(0x39),
        0x39 => Some(0x38),
        0x3a => Some(0x3b),
        0x3b => Some(0x3a),
        0x3c => Some(0x3d),
        0x3d => Some(0x3c),
        _ => None,
    }
}

pub fn patch_dex_instruction(
    dex_bytes: &[u8],
    file_byte_offset: usize,
    spec: &PatchSpec,
) -> Result<PatchResult> {
    if file_byte_offset < 0x70 || file_byte_offset + 2 > dex_bytes.len() {
        return Err(ArgonError::OutOfBounds(format!(
            "Invalid DEX bytecode file offset: {}",
            file_byte_offset
        )));
    }
    let unit_len = spec.unit_len.max(1);
    let patch_bytes_len = spec
        .raw_words
        .as_ref()
        .map(|w| w.len() * 2)
        .unwrap_or(unit_len * 2);
    if file_byte_offset.saturating_add(patch_bytes_len) > dex_bytes.len() {
        return Err(ArgonError::OutOfBounds(
            "Patch extends beyond DEX file boundary".into(),
        ));
    }

    let read_hex_slice = |buf: &[u8], len: usize| -> String {
        let mut parts = Vec::with_capacity(len / 2);
        let mut off = 0;
        while off < len {
            let w = u16::from_le_bytes([buf[file_byte_offset + off], buf[file_byte_offset + off + 1]]);
            parts.push(format!("{:04x}", w));
            off += 2;
        }
        parts.join(" ")
    };

    let mut buf = dex_bytes.to_vec();
    let old_words_hex = read_hex_slice(&buf, patch_bytes_len);

    match spec.patch_type.as_str() {
        "invert-branch" => {
            let op = buf[file_byte_offset];
            let inverted = invert_branch_opcode(op).ok_or_else(|| {
                ArgonError::InvalidFormat(format!(
                    "Opcode 0x{:02x} is not an invertible conditional branch",
                    op
                ))
            })?;
            buf[file_byte_offset] = inverted;
        }
        "const-true" | "const-false" => {
            let orig_unit0 = u16::from_le_bytes([buf[file_byte_offset], buf[file_byte_offset + 1]]);
            let reg = (spec.register.unwrap_or(((orig_unit0 >> 8) & 0x0f) as u8) & 0x0f) as u16;
            let val: u16 = if spec.patch_type == "const-true" { 1 } else { 0 };
            let new_unit0 = 0x12u16 | (reg << 8) | ((val & 0x0f) << 12);
            buf[file_byte_offset..file_byte_offset + 2].copy_from_slice(&new_unit0.to_le_bytes());
            for u in 1..unit_len {
                let p = file_byte_offset + u * 2;
                buf[p..p + 2].copy_from_slice(&0u16.to_le_bytes());
            }
        }
        "nop" => {
            for u in 0..unit_len {
                let p = file_byte_offset + u * 2;
                buf[p..p + 2].copy_from_slice(&0u16.to_le_bytes());
            }
        }
        "rawWords" => {
            let words = spec.raw_words.as_ref().filter(|w| !w.is_empty()).ok_or_else(|| {
                ArgonError::InvalidFormat("rawWords patch requires non-empty rawWords".into())
            })?;
            for (idx, &w) in words.iter().enumerate() {
                let p = file_byte_offset + idx * 2;
                buf[p..p + 2].copy_from_slice(&w.to_le_bytes());
            }
        }
        other => {
            return Err(ArgonError::Unsupported(format!(
                "Unsupported DEX patch type: {}",
                other
            )));
        }
    }

    let new_words_hex = read_hex_slice(&buf, patch_bytes_len);
    let final_bytes = recalculate_dex_checksums(&buf)?;
    let checksum = u32::from_le_bytes([
        final_bytes[8],
        final_bytes[9],
        final_bytes[10],
        final_bytes[11],
    ]);
    let checksum_hex = format!("0x{:08x}", checksum);
    let signature_hex = bytes_to_hex(&final_bytes[12..32]);

    Ok(PatchResult {
        bytes: final_bytes,
        file_byte_offset,
        patch_type: spec.patch_type.clone(),
        old_words_hex,
        new_words_hex,
        checksum_hex,
        signature_hex,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::axml::parse_resources_arsc;
    use crate::dex::cfg::build_method_cfg;
    use crate::dex::{parse_dex_file, sanitize_class_path};
    use crate::zip::ApkArchive;
    use std::path::PathBuf;

    #[test]
    fn test_dex_full_golden_parity() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let apk_bytes = std::fs::read(root.join("ArgonVault_v2.4.1_sample.apk")).unwrap();
        let apk = ApkArchive::parse(apk_bytes, "ArgonVault_v2.4.1_sample.apk").unwrap();
        let arsc_bytes = apk.extract_entry("resources.arsc").unwrap();
        let arsc = parse_resources_arsc(&arsc_bytes).unwrap();
        let dex_bytes = apk.extract_entry("classes.dex").unwrap();
        let dex = parse_dex_file(&dex_bytes, "classes.dex", Some(&arsc)).unwrap();

        assert_eq!(dex.classes.len(), 6);

        // Verify every decompiled Java & Smali file matches golden decompiled_out/
        for cls in &dex.classes {
            let dec = decompile_class_to_java(cls, Some(&arsc));
            let rel = sanitize_class_path(&cls.full_name);

            let golden_java_path = root.join("decompiled_out/src/main/java").join(format!("{}.java", rel));
            let golden_java = std::fs::read_to_string(&golden_java_path)
                .unwrap_or_else(|e| panic!("missing {:?}: {}", golden_java_path, e));
            assert_eq!(
                dec.java.replace("\r\n", "\n").trim(),
                golden_java.replace("\r\n", "\n").trim(),
                "Java mismatch for {}",
                cls.full_name
            );

            let golden_smali_path = root.join("decompiled_out/smali").join(format!("{}.smali", rel));
            let golden_smali = std::fs::read_to_string(&golden_smali_path)
                .unwrap_or_else(|e| panic!("missing {:?}: {}", golden_smali_path, e));
            assert_eq!(
                dec.smali.replace("\r\n", "\n").trim(),
                golden_smali.replace("\r\n", "\n").trim(),
                "Smali mismatch for {}",
                cls.full_name
            );

            for m in cls.all_methods() {
                let cfg = build_method_cfg(m);
                if m.code.is_some() {
                    assert!(!cfg.blocks.is_empty());
                }
            }
        }
    }

    #[test]
    fn test_sanitize_class_path_traversal_guard() {
        let p = sanitize_class_path("../../etc/passwd");
        assert!(!p.contains(".."));
        assert!(!p.starts_with('/'));
    }

    #[test]
    fn test_dex_roundtrip_patcher() {
        let mut root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        root.pop();
        root.pop();
        let apk_bytes = std::fs::read(root.join("ArgonVault_v2.4.1_sample.apk")).unwrap();
        let apk = ApkArchive::parse(apk_bytes, "ArgonVault_v2.4.1_sample.apk").unwrap();
        let dex_bytes = apk.extract_entry("classes.dex").unwrap();
        let dex = parse_dex_file(&dex_bytes, "classes.dex", None).unwrap();

        // Find first conditional branch instruction
        let branch_off = dex
            .classes
            .iter()
            .flat_map(|c| c.all_methods())
            .filter_map(|m| m.code.as_ref())
            .flat_map(|code| code.instructions.iter())
            .find(|ins| (0x32..=0x3d).contains(&ins.opcode))
            .map(|ins| ins.file_byte_offset)
            .expect("should find at least one conditional branch");

        let res = patch_dex_instruction(
            &dex_bytes,
            branch_off,
            &PatchSpec {
                patch_type: "invert-branch".into(),
                unit_len: 2,
                register: None,
                raw_words: None,
            },
        )
        .expect("patch should succeed");
        assert_ne!(res.old_words_hex, res.new_words_hex);

        // Re-parse patched DEX to verify integrity
        let reparsed = parse_dex_file(&res.bytes, "patched.dex", None).unwrap();
        assert_eq!(reparsed.checksum, res.checksum_hex);
        assert_eq!(reparsed.signature_hex, res.signature_hex);
    }
}
