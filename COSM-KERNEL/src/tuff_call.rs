//! Stability-first `TUFF-Call` entry/return safety guards and kernel dispatcher.
//!
//! Strictly follows `rustnt/docs/TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md` (ACCEPTED):
//! - `magic` is LE bytes `b"TUFF"` (`0x4646_5554`).
//! - `SYSCALL` does NOT rely on `TSS.RSP0` automatic stack switching.
//! - `SYSRET` targets are verified canonical & within user range; invalid
//!   targets fall back to `IRETQ` or local task termination.
//! - Caller `boot_epoch` / `domain_epoch` are checked against kernel context;
//!   self-declared frame values are never trusted alone.
//! - Unconnected operations fail closed with `STATUS_NOT_IMPLEMENTED`.

use cosm_kernel::memory::paging::{USER_VA_MAX, USER_VA_MIN};

pub const TUFF_CALL_MAGIC_LE: u32 = u32::from_le_bytes(*b"TUFF");
pub const TUFF_CALL_VERSION: u16 = 1;
pub const TUFF_CALL_HEADER_LEN: usize = 40;
pub const TUFF_CALL_REPLY_HEADER_LEN: usize = 16;

pub const OP_QUERY_AUTHORITY_EPOCH: u16 = 0x0080;

pub const NT_STATUS_SUCCESS: i32 = 0;
pub const NT_STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
pub const NT_STATUS_INVALID_PARAMETER: i32 = 0xC000_000Du32 as i32;
pub const NT_STATUS_ACCESS_DENIED: i32 = 0xC000_0022u32 as i32;
pub const NT_STATUS_ACCESS_VIOLATION: i32 = 0xC000_0005u32 as i32;

/// RFLAGS bits normalized before returning to CPL3 via `SYSRET` or `IRETQ`.
const RFLAGS_ALWAYS_ONE: u64 = 1 << 1;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_USER_ALLOWED_MASK: u64 = 0x0000_0000_0000_0CD5; // CF, PF, AF, ZF, SF, OF

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnPath {
    /// Safe to return via `SYSRETQ` with sanitized `RFLAGS`.
    Sysret { rip: u64, rflags: u64 },
    /// Must use `IRETQ` to restore full frame safely.
    Iretq { rip: u64, rflags: u64 },
    /// Target RIP is non-canonical or outside user space: terminate task locally.
    TerminateTask,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelCallContext {
    pub boot_epoch: u64,
    pub domain_epoch: u64,
    pub authority_epoch: u64,
}

#[inline]
pub const fn is_canonical_user_addr(addr: u64) -> bool {
    addr >= USER_VA_MIN && addr <= USER_VA_MAX
}

pub fn validate_user_buffer(ptr: u64, len: u64) -> Result<(), i32> {
    if len == 0 {
        return Ok(());
    }
    if !is_canonical_user_addr(ptr) {
        return Err(NT_STATUS_ACCESS_VIOLATION);
    }
    let end = ptr
        .checked_add(len - 1)
        .ok_or(NT_STATUS_ACCESS_VIOLATION)?;
    if !is_canonical_user_addr(end) {
        return Err(NT_STATUS_ACCESS_VIOLATION);
    }
    Ok(())
}

/// Validates a user return target before `SYSRETQ`.
/// Sanitizes `RFLAGS` (`IF = 1`, `IOPL = 0`, clears `TF/RF/NT`).
pub fn classify_return_path(rip: u64, rflags: u64, require_full_restore: bool) -> ReturnPath {
    if !is_canonical_user_addr(rip) {
        return ReturnPath::TerminateTask;
    }
    let safe_rflags = (rflags & RFLAGS_USER_ALLOWED_MASK) | RFLAGS_ALWAYS_ONE | RFLAGS_IF;
    if require_full_restore {
        ReturnPath::Iretq {
            rip,
            rflags: safe_rflags,
        }
    } else {
        ReturnPath::Sysret {
            rip,
            rflags: safe_rflags,
        }
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let s = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let s = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let s = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn write_reply(status: i32, payload: &[u8], out: &mut [u8]) -> usize {
    let total = match TUFF_CALL_REPLY_HEADER_LEN.checked_add(payload.len()) {
        Some(n) if n <= out.len() => n,
        _ => return 0,
    };
    out[0..4].copy_from_slice(&TUFF_CALL_MAGIC_LE.to_le_bytes());
    out[4..6].copy_from_slice(&TUFF_CALL_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&0u16.to_le_bytes());
    out[8..12].copy_from_slice(&(status as u32).to_le_bytes());
    out[12..16].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[16..total].copy_from_slice(payload);
    total
}

/// Validates and dispatches a kernel-copied `TUFF-Call` request frame.
/// Never trusts caller-supplied epochs without matching `ctx`.
pub fn dispatch_tuff_call(ctx: &KernelCallContext, req: &[u8], reply_out: &mut [u8]) -> usize {
    if req.len() < TUFF_CALL_HEADER_LEN {
        return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out);
    }
    let magic = match read_u32_le(req, 0x00) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let version = match read_u16_le(req, 0x04) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let opcode = match read_u16_le(req, 0x06) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let flags = match read_u32_le(req, 0x08) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let payload_len = match read_u32_le(req, 0x0C) {
        Some(v) => v as usize,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let boot_epoch = match read_u64_le(req, 0x10) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    let domain_epoch = match read_u64_le(req, 0x18) {
        Some(v) => v,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    if magic != TUFF_CALL_MAGIC_LE || version != TUFF_CALL_VERSION || flags != 0 {
        return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out);
    }
    let expected = match TUFF_CALL_HEADER_LEN.checked_add(payload_len) {
        Some(n) => n,
        None => return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out),
    };
    if req.len() != expected {
        return write_reply(NT_STATUS_INVALID_PARAMETER, &[], reply_out);
    }
    // Always verify epochs against the kernel's authoritative context.
    if boot_epoch != ctx.boot_epoch || domain_epoch != ctx.domain_epoch {
        return write_reply(NT_STATUS_ACCESS_DENIED, &[], reply_out);
    }
    match (opcode, payload_len) {
        (OP_QUERY_AUTHORITY_EPOCH, 0) => {
            write_reply(NT_STATUS_SUCCESS, &ctx.authority_epoch.to_le_bytes(), reply_out)
        }
        _ => write_reply(NT_STATUS_NOT_IMPLEMENTED, &[], reply_out),
    }
}
