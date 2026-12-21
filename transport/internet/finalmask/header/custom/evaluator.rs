// Mirrors evaluator.go: item/expr evaluation, size measuring and
// endpoint metadata for the custom header DSL.
use super::config::{Expr, ExprArg, TCPSequence, UDPItem, expr_arg};
use super::state::Vars;
use crate::common::crypto::rand_bytes_between;
use crate::common::errors::{Error, Result};
use std::collections::HashMap;
use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub enum EvalValue {
    Bytes(Vec<u8>),
    U64(u64),
}

impl EvalValue {
    pub fn as_bytes(&self) -> Result<Vec<u8>> {
        match self {
            EvalValue::Bytes(bytes) => Ok(bytes.clone()),
            EvalValue::U64(_) => Err(Error::Message("expr value is not bytes".into())),
        }
    }

    pub fn as_u64(&self) -> Result<u64> {
        match self {
            EvalValue::U64(value) => Ok(*value),
            EvalValue::Bytes(_) => Err(Error::Message("expr value is not u64".into())),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct EvalContext {
    pub vars: Vars,
    pub metadata: HashMap<String, EvalValue>,
}

impl EvalContext {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_addrs(local: Option<SocketAddr>, remote: Option<SocketAddr>) -> Self {
        let mut ctx = Self::new();
        if let Some(local) = local {
            load_metadata(&mut ctx.metadata, "local", local);
        }
        if let Some(remote) = remote {
            load_metadata(&mut ctx.metadata, "remote", remote);
        }
        ctx
    }
}

fn load_metadata(dst: &mut HashMap<String, EvalValue>, prefix: &str, addr: SocketAddr) {
    let port = u64::from(addr.port());
    dst.insert(format!("{prefix}_port"), EvalValue::U64(port));
    // Go aliases: remote is the source, local is the destination.
    let alias_prefix = if prefix == "remote" { "src" } else { "dst" };
    dst.insert(format!("{alias_prefix}_port_u16"), EvalValue::U64(port));
    if let std::net::IpAddr::V4(ip4) = addr.ip() {
        let value = u64::from(u32::from(ip4));
        dst.insert(format!("{prefix}_ip4_u32"), EvalValue::U64(value));
        dst.insert(format!("{alias_prefix}_ip4_u32"), EvalValue::U64(value));
    }
}

pub fn evaluate_udp_items(items: &[UDPItem]) -> Result<Vec<u8>> {
    evaluate_udp_items_with_context(items, &mut EvalContext::new())
}

pub fn evaluate_udp_items_with_context(
    items: &[UDPItem],
    ctx: &mut EvalContext,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    for item in items {
        let value = evaluate_item(
            item.rand,
            item.rand_min,
            item.rand_max,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            ctx,
        )?;
        out.extend_from_slice(&value);
    }
    Ok(out)
}

pub fn measure_udp_items(items: &[UDPItem]) -> Result<usize> {
    measure_udp_items_with_fallback(items, None)
}

pub fn measure_udp_items_with_fallback(
    items: &[UDPItem],
    fallback: Option<&HashMap<String, usize>>,
) -> Result<usize> {
    let mut size_ctx: HashMap<String, usize> = fallback.cloned().unwrap_or_default();
    let mut total = 0usize;
    for item in items {
        total += measure_item(
            item.rand,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut size_ctx,
        )?;
    }
    Ok(total)
}

pub fn collect_saved_udp_sizes(items: &[UDPItem]) -> HashMap<String, usize> {
    let mut size_ctx = HashMap::new();
    for item in items {
        if let Ok(item_size) = measure_item(
            item.rand,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut size_ctx,
        ) {
            if !item.save.is_empty() {
                size_ctx.insert(item.save.clone(), item_size);
            }
        }
    }
    size_ctx
}

pub fn measure_item(
    rand_len: i32,
    packet: &[u8],
    save: &str,
    var_name: &str,
    expr: Option<&Expr>,
    size_ctx: &mut HashMap<String, usize>,
) -> Result<usize> {
    let size = if rand_len > 0 {
        rand_len as usize
    } else if !packet.is_empty() {
        packet.len()
    } else if !var_name.is_empty() {
        *size_ctx
            .get(var_name)
            .ok_or_else(|| Error::Message(format!("unknown variable: {var_name}")))?
    } else if let Some(expr) = expr {
        measure_expr(expr, size_ctx)?
    } else {
        0
    };
    if !save.is_empty() {
        size_ctx.insert(save.to_string(), size);
    }
    Ok(size)
}

pub fn evaluate_tcp_sequence(sequence: &TCPSequence) -> Result<Vec<u8>> {
    let mut ctx = EvalContext::new();
    let mut out = Vec::new();
    for item in &sequence.sequence {
        let value = evaluate_item(
            item.rand,
            item.rand_min,
            item.rand_max,
            &item.packet,
            &item.save,
            &item.var,
            item.expr.as_ref(),
            &mut ctx,
        )?;
        out.extend_from_slice(&value);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub fn evaluate_item(
    rand_len: i32,
    rand_min: i32,
    rand_max: i32,
    packet: &[u8],
    save: &str,
    var_name: &str,
    expr: Option<&Expr>,
    ctx: &mut EvalContext,
) -> Result<Vec<u8>> {
    let value = if rand_len > 0 {
        let mut value = vec![0u8; rand_len as usize];
        rand_bytes_between(&mut value, rand_min as u8, rand_max as u8);
        value
    } else if !packet.is_empty() {
        packet.to_vec()
    } else if !var_name.is_empty() {
        ctx.vars
            .get(var_name)
            .cloned()
            .ok_or_else(|| Error::Message(format!("unknown variable: {var_name}")))?
    } else if let Some(expr) = expr {
        evaluate_expr(expr, ctx)?.as_bytes()?
    } else {
        Vec::new()
    };
    if !save.is_empty() {
        ctx.vars.insert(save.to_string(), value.clone());
    }
    Ok(value)
}

pub fn evaluate_expr(expr: &Expr, ctx: &EvalContext) -> Result<EvalValue> {
    match expr.op.as_str() {
        "concat" => {
            let mut out = Vec::new();
            for arg in &expr.args {
                out.extend_from_slice(&evaluate_expr_arg(arg, ctx)?.as_bytes()?);
            }
            Ok(EvalValue::Bytes(out))
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err(Error::Message("slice expects 3 args".into()));
            }
            let source = evaluate_expr_arg(&expr.args[0], ctx)?.as_bytes()?;
            let offset = evaluate_expr_arg(&expr.args[1], ctx)?.as_u64()?;
            let length = evaluate_expr_arg(&expr.args[2], ctx)?.as_u64()?;
            let end = offset.checked_add(length).unwrap_or(u64::MAX);
            if end > source.len() as u64 {
                return Err(Error::Message("slice out of bounds".into()));
            }
            Ok(EvalValue::Bytes(
                source[offset as usize..end as usize].to_vec(),
            ))
        }
        "xor16" => evaluate_xor(&expr.args, 0xFFFF, 2, ctx),
        "xor32" => evaluate_xor(&expr.args, 0xFFFF_FFFF, 4, ctx),
        "be16" => evaluate_pack(&expr.args, "be16", 2, true, ctx),
        "be32" => evaluate_pack(&expr.args, "be32", 4, true, ctx),
        "le16" => evaluate_pack(&expr.args, "le16", 2, false, ctx),
        "le32" => evaluate_pack(&expr.args, "le32", 4, false, ctx),
        "le64" => evaluate_pack(&expr.args, "le64", 8, false, ctx),
        "pad" => evaluate_pad(&expr.args, ctx),
        "truncate" => evaluate_truncate(&expr.args, ctx),
        "add" => evaluate_binary_u64_op(&expr.args, "add", ctx, |left, right| {
            left.checked_add(right)
                .ok_or_else(|| Error::Message("add overflow".into()))
        }),
        "sub" => evaluate_binary_u64_op(&expr.args, "sub", ctx, |left, right| {
            left.checked_sub(right)
                .ok_or_else(|| Error::Message("sub underflow".into()))
        }),
        "and" => evaluate_binary_u64_op(&expr.args, "and", ctx, |l, r| Ok(l & r)),
        "or" => evaluate_binary_u64_op(&expr.args, "or", ctx, |l, r| Ok(l | r)),
        "shl" => evaluate_shift(&expr.args, "shl", ctx, |value, shift| {
            if shift >= 64 {
                return Err(Error::Message("shift out of range".into()));
            }
            if value > (u64::MAX >> shift) {
                return Err(Error::Message("shl overflow".into()));
            }
            Ok(value << shift)
        }),
        "shr" => evaluate_shift(&expr.args, "shr", ctx, |value, shift| {
            if shift >= 64 {
                return Err(Error::Message("shift out of range".into()));
            }
            Ok(value >> shift)
        }),
        op => Err(Error::Message(format!("unsupported expr op: {op}"))),
    }
}

fn evaluate_pack(
    args: &[ExprArg],
    name: &str,
    width: usize,
    big_endian: bool,
    ctx: &EvalContext,
) -> Result<EvalValue> {
    if args.len() != 1 {
        return Err(Error::Message(format!("{name} expects 1 arg")));
    }
    let value = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let out = match width {
        2 => {
            if value > 0xFFFF {
                return Err(Error::Message(format!("{name} overflow")));
            }
            if big_endian {
                (value as u16).to_be_bytes().to_vec()
            } else {
                (value as u16).to_le_bytes().to_vec()
            }
        }
        4 => {
            if value > 0xFFFF_FFFF {
                return Err(Error::Message(format!("{name} overflow")));
            }
            if big_endian {
                (value as u32).to_be_bytes().to_vec()
            } else {
                (value as u32).to_le_bytes().to_vec()
            }
        }
        8 => value.to_le_bytes().to_vec(),
        _ => return Err(Error::Message("unsupported pack width".into())),
    };
    Ok(EvalValue::Bytes(out))
}

fn evaluate_pad(args: &[ExprArg], ctx: &EvalContext) -> Result<EvalValue> {
    if args.len() != 3 {
        return Err(Error::Message("pad expects 3 args".into()));
    }
    let source = evaluate_expr_arg(&args[0], ctx)?.as_bytes()?;
    let target = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    let fill = evaluate_expr_arg(&args[2], ctx)?.as_bytes()?;
    if fill.is_empty() {
        return Err(Error::Message("pad fill must not be empty".into()));
    }
    if target < source.len() as u64 {
        return Err(Error::Message("pad target shorter than source".into()));
    }
    let mut out = source;
    while (out.len() as u64) < target {
        let remaining = target as usize - out.len();
        if remaining >= fill.len() {
            out.extend_from_slice(&fill);
        } else {
            out.extend_from_slice(&fill[..remaining]);
        }
    }
    Ok(EvalValue::Bytes(out))
}

fn evaluate_truncate(args: &[ExprArg], ctx: &EvalContext) -> Result<EvalValue> {
    if args.len() != 2 {
        return Err(Error::Message("truncate expects 2 args".into()));
    }
    let source = evaluate_expr_arg(&args[0], ctx)?.as_bytes()?;
    let length = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if length > source.len() as u64 {
        return Err(Error::Message("truncate out of bounds".into()));
    }
    Ok(EvalValue::Bytes(source[..length as usize].to_vec()))
}

fn evaluate_binary_u64_op(
    args: &[ExprArg],
    name: &str,
    ctx: &EvalContext,
    op: impl Fn(u64, u64) -> Result<u64>,
) -> Result<EvalValue> {
    if args.len() != 2 {
        return Err(Error::Message(format!("{name} expects 2 args")));
    }
    let left = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    Ok(EvalValue::U64(op(left, right)?))
}

fn evaluate_shift(
    args: &[ExprArg],
    name: &str,
    ctx: &EvalContext,
    op: impl Fn(u64, u32) -> Result<u64>,
) -> Result<EvalValue> {
    if args.len() != 2 {
        return Err(Error::Message(format!("{name} expects 2 args")));
    }
    let value = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let shift = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if shift >= 64 {
        return Err(Error::Message("shift out of range".into()));
    }
    Ok(EvalValue::U64(op(value, shift as u32)?))
}

fn evaluate_xor(args: &[ExprArg], mask: u64, width: usize, ctx: &EvalContext) -> Result<EvalValue> {
    if args.len() != 2 {
        return Err(Error::Message("xor expects 2 args".into()));
    }
    let left = evaluate_expr_arg(&args[0], ctx)?.as_u64()?;
    let right = evaluate_expr_arg(&args[1], ctx)?.as_u64()?;
    if width == 2 && (left > 0xFFFF || right > 0xFFFF) {
        return Err(Error::Message("xor16 overflow".into()));
    }
    if width == 4 && (left > 0xFFFF_FFFF || right > 0xFFFF_FFFF) {
        return Err(Error::Message("xor32 overflow".into()));
    }
    Ok(EvalValue::U64((left ^ right) & mask))
}

pub fn measure_expr(expr: &Expr, size_ctx: &HashMap<String, usize>) -> Result<usize> {
    match expr.op.as_str() {
        "concat" => {
            let mut total = 0usize;
            for arg in &expr.args {
                total += measure_expr_arg(arg, size_ctx)?;
            }
            Ok(total)
        }
        "slice" => {
            if expr.args.len() != 3 {
                return Err(Error::Message("slice expects 3 args".into()));
            }
            match &expr.args[2].value {
                Some(expr_arg::Value::U64(value)) => Ok(*value as usize),
                _ => Err(Error::Message("slice length must be u64".into())),
            }
        }
        "be16" | "le16" => Ok(2),
        "be32" | "le32" => Ok(4),
        "le64" => Ok(8),
        "pad" => {
            if expr.args.len() != 3 {
                return Err(Error::Message("pad expects 3 args".into()));
            }
            match &expr.args[1].value {
                Some(expr_arg::Value::U64(value)) => Ok(*value as usize),
                _ => Err(Error::Message("pad length must be u64".into())),
            }
        }
        "truncate" => {
            if expr.args.len() != 2 {
                return Err(Error::Message("truncate expects 2 args".into()));
            }
            match &expr.args[1].value {
                Some(expr_arg::Value::U64(value)) => Ok(*value as usize),
                _ => Err(Error::Message("truncate length must be u64".into())),
            }
        }
        op => Err(Error::Message(format!(
            "expr size is not bytes for op: {op}"
        ))),
    }
}

pub fn evaluate_expr_arg(arg: &ExprArg, ctx: &EvalContext) -> Result<EvalValue> {
    match &arg.value {
        Some(expr_arg::Value::Bytes(bytes)) => Ok(EvalValue::Bytes(bytes.clone())),
        Some(expr_arg::Value::U64(value)) => Ok(EvalValue::U64(*value)),
        Some(expr_arg::Value::Var(name)) => ctx
            .vars
            .get(name)
            .map(|saved| EvalValue::Bytes(saved.clone()))
            .ok_or_else(|| Error::Message(format!("unknown variable: {name}"))),
        Some(expr_arg::Value::Metadata(name)) => ctx
            .metadata
            .get(name)
            .cloned()
            .ok_or_else(|| Error::Message(format!("unknown metadata: {name}"))),
        Some(expr_arg::Value::Expr(expr)) => evaluate_expr(expr, ctx),
        None => Err(Error::Message("empty expr arg".into())),
    }
}

pub fn measure_expr_arg(arg: &ExprArg, size_ctx: &HashMap<String, usize>) -> Result<usize> {
    match &arg.value {
        Some(expr_arg::Value::Bytes(bytes)) => Ok(bytes.len()),
        Some(expr_arg::Value::U64(_)) => Err(Error::Message("u64 arg has no byte width".into())),
        Some(expr_arg::Value::Var(name)) => size_ctx
            .get(name)
            .copied()
            .ok_or_else(|| Error::Message(format!("unknown variable: {name}"))),
        Some(expr_arg::Value::Metadata(name)) => {
            Err(Error::Message(format!("metadata not implemented: {name}")))
        }
        Some(expr_arg::Value::Expr(expr)) => measure_expr(expr, size_ctx),
        None => Err(Error::Message("empty expr arg".into())),
    }
}

pub fn size_map_from_eval_context(ctx: &EvalContext) -> HashMap<String, usize> {
    ctx.vars
        .iter()
        .map(|(key, value)| (key.clone(), value.len()))
        .collect()
}
