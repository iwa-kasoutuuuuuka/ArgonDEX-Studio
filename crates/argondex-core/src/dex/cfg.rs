//! Control Flow Graph (CFG) Builder for Dalvik Methods.

use super::{DexMethod, Instruction, Payload};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CfgEdge {
    pub from: String,
    pub to: String,
    pub from_index: usize,
    pub to_index: usize,
    #[serde(rename = "type")]
    pub edge_type: String,
    pub label: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CfgBlock {
    pub id: String,
    pub index: usize,
    pub start_pc: usize,
    pub end_pc: usize,
    pub instructions: Vec<Instruction>,
    pub out_edges: Vec<CfgEdge>,
    pub in_edges: Vec<CfgEdge>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MethodCfg {
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
}

pub fn build_method_cfg(method: &DexMethod) -> MethodCfg {
    let Some(code) = method.code.as_ref() else {
        return MethodCfg::default();
    };
    let insns: Vec<&Instruction> = code
        .instructions
        .iter()
        .filter(|ins| ins.fmt != "payload")
        .collect();
    if insns.is_empty() {
        return MethodCfg::default();
    }

    let mut leaders: FxHashSet<usize> = FxHashSet::default();
    leaders.insert(insns[0].pc);

    let mut insn_by_pc: FxHashMap<usize, usize> = FxHashMap::default();
    for (idx, ins) in insns.iter().enumerate() {
        insn_by_pc.insert(ins.pc, idx);
    }

    for (i, ins) in insns.iter().enumerate() {
        let op = ins.opcode;
        let is_branch = (0x28..=0x2c).contains(&op) || (0x32..=0x3d).contains(&op);
        let is_return_or_throw = (0x0e..=0x11).contains(&op) || op == 0x27;

        if is_branch {
            if let Some(target) = ins.target {
                if target >= 0 && insn_by_pc.contains_key(&(target as usize)) {
                    leaders.insert(target as usize);
                }
                if (op == 0x2b || op == 0x2c) && target >= 0 {
                    if let Some(payload) = code.payload_map.get(&(target as usize)) {
                        match payload {
                            Payload::PackedSwitch { targets, .. }
                            | Payload::SparseSwitch { targets } => {
                                for t in targets {
                                    let abs = (ins.pc as i64) + (t.rel_target as i64);
                                    if abs >= 0 && insn_by_pc.contains_key(&(abs as usize)) {
                                        leaders.insert(abs as usize);
                                    }
                                }
                            }
                            Payload::ArrayData { .. } => {}
                        }
                    }
                }
            }
            if i + 1 < insns.len() {
                leaders.insert(insns[i + 1].pc);
            }
        } else if is_return_or_throw && i + 1 < insns.len() {
            leaders.insert(insns[i + 1].pc);
        }
    }

    for tr in &code.tries {
        if insn_by_pc.contains_key(&tr.start_addr) {
            leaders.insert(tr.start_addr);
        }
        if insn_by_pc.contains_key(&tr.end_addr) {
            leaders.insert(tr.end_addr);
        }
        for h in &tr.handlers {
            if insn_by_pc.contains_key(&h.handler_addr) {
                leaders.insert(h.handler_addr);
            }
        }
    }

    let mut sorted_leaders: Vec<usize> = leaders.into_iter().collect();
    sorted_leaders.sort_unstable();

    let mut blocks: Vec<CfgBlock> = Vec::with_capacity(sorted_leaders.len());
    let mut block_by_start_pc: FxHashMap<usize, usize> = FxHashMap::default();

    for (b, &start_pc) in sorted_leaders.iter().enumerate() {
        let next_leader_pc = sorted_leaders.get(b + 1).copied().unwrap_or(usize::MAX);
        let block_insns: Vec<Instruction> = insns
            .iter()
            .filter(|ins| ins.pc >= start_pc && ins.pc < next_leader_pc)
            .map(|&ins| ins.clone())
            .collect();
        if block_insns.is_empty() {
            continue;
        }
        let end_pc = block_insns.last().unwrap().pc;
        let idx = blocks.len();
        block_by_start_pc.insert(start_pc, idx);
        blocks.push(CfgBlock {
            id: format!("B{}", idx),
            index: idx,
            start_pc,
            end_pc,
            instructions: block_insns,
            out_edges: Vec::new(),
            in_edges: Vec::new(),
        });
    }

    let mut edges: Vec<CfgEdge> = Vec::new();
    let num_blocks = blocks.len();

    for b in 0..num_blocks {
        let last_ins = blocks[b].instructions.last().unwrap().clone();
        let op = last_ins.opcode;
        let next_start_pc = if b + 1 < num_blocks {
            Some(blocks[b + 1].start_pc)
        } else {
            None
        };

        let mut pending: Vec<(usize, &'static str, String)> = Vec::new();

        if (0x0e..=0x11).contains(&op) || op == 0x27 {
            // return / throw
        } else if (0x28..=0x2a).contains(&op) {
            if let Some(t) = last_ins.target {
                if t >= 0 {
                    pending.push((t as usize, "jump", "goto".to_string()));
                }
            }
        } else if (0x32..=0x3d).contains(&op) {
            if let Some(t) = last_ins.target {
                if t >= 0 {
                    pending.push((t as usize, "true", "true".to_string()));
                }
            }
            if let Some(np) = next_start_pc {
                pending.push((np, "false", "false".to_string()));
            }
        } else if op == 0x2b || op == 0x2c {
            if let Some(t) = last_ins.target {
                if t >= 0 {
                    if let Some(payload) = code.payload_map.get(&(t as usize)) {
                        match payload {
                            Payload::PackedSwitch { targets, .. }
                            | Payload::SparseSwitch { targets } => {
                                for st in targets {
                                    let abs = (last_ins.pc as i64) + (st.rel_target as i64);
                                    if abs >= 0 {
                                        pending.push((
                                            abs as usize,
                                            "switch",
                                            format!("case {}", st.key),
                                        ));
                                    }
                                }
                            }
                            Payload::ArrayData { .. } => {}
                        }
                    }
                }
            }
            if let Some(np) = next_start_pc {
                pending.push((np, "default", "default".to_string()));
            }
        } else if let Some(np) = next_start_pc {
            pending.push((np, "fallthrough", String::new()));
        }

        for (to_pc, edge_type, label) in pending {
            if let Some(&to_idx) = block_by_start_pc.get(&to_pc) {
                let edge = CfgEdge {
                    from: blocks[b].id.clone(),
                    to: blocks[to_idx].id.clone(),
                    from_index: b,
                    to_index: to_idx,
                    edge_type: edge_type.to_string(),
                    label,
                };
                blocks[b].out_edges.push(edge.clone());
                blocks[to_idx].in_edges.push(edge.clone());
                edges.push(edge);
            }
        }
    }

    MethodCfg { blocks, edges }
}
