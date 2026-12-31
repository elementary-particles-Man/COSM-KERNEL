//! Architecture-independent, fixed little-endian wire codec for `TUFF-Call`.
//!
//! Layout strictly follows `rustnt/docs/TUFF_CALL_AND_CPL3_CONTRACT_DRAFT.md`
//! (ACCEPTED). Does NOT depend on Rust internal struct/enum representations.

use crate::cosm_adapter::{CosmCallFrame, CosmCallPayload, CosmOp};
use crate::{
    AuditEventKind, Completion, ObjectCheckResult, ObjectOpenMode, RequestKey, ResourceRef,
    SubjectRef, UserRange, VmProtection,
};
use rustnt_abi::{NtStatus, STATUS_BUFFER_TOO_SMALL, STATUS_INVALID_PARAMETER};

pub const TUFF_CALL_MAGIC_BYTES: [u8; 4] = *b"TUFF";
pub const TUFF_CALL_MAGIC_LE: u32 = u32::from_le_bytes(TUFF_CALL_MAGIC_BYTES);
pub const TUFF_CALL_VERSION: u16 = 1;
pub const TUFF_CALL_HEADER_LEN: usize = 40;
pub const TUFF_CALL_REPLY_HEADER_LEN: usize = 16;

// Category-based opcodes (D1)
pub const OP_DOMAIN_CREATE: u16 = 0x0001;
pub const OP_DOMAIN_DESTROY: u16 = 0x0002;
pub const OP_TASK_CREATE: u16 = 0x0003;
pub const OP_VM_RESERVE: u16 = 0x0010;
pub const OP_VM_MAP: u16 = 0x0011;
pub const OP_VM_PROTECT: u16 = 0x0012;
pub const OP_VM_UNMAP: u16 = 0x0013;
pub const OP_WAIT_ARM: u16 = 0x0020;
pub const OP_WAIT_WAKE: u16 = 0x0021;
pub const OP_OBJECT_OPEN: u16 = 0x0030;
pub const OP_OBJECT_CHECK: u16 = 0x0031;
pub const OP_IO_SUBMIT: u16 = 0x0040;
pub const OP_IO_CANCEL: u16 = 0x0041;
pub const OP_IO_QUERY: u16 = 0x0042;
pub const OP_STORE_COMMIT: u16 = 0x0050;
pub const OP_REVOKE_BARRIER: u16 = 0x0060;
pub const OP_AUDIT_EMIT: u16 = 0x0070;
pub const OP_QUERY_AUTHORITY_EPOCH: u16 = 0x0080;

pub const IO_QUERY_REPLY_LEN: usize = 48;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TuffCallHeader {
    pub magic: u32,
    pub version: u16,
    pub opcode: u16,
    pub flags: u32,
    pub payload_len: u32,
    pub boot_epoch: u64,
    pub domain_epoch: u64,
    pub seq: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TuffCallReplyHeader {
    pub magic: u32,
    pub version: u16,
    pub reserved: u16,
    pub status: NtStatus,
    pub payload_len: u32,
}

fn put_u16(out: &mut [u8], off: usize, v: u16) -> Result<(), NtStatus> {
    let end = off.checked_add(2).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    let dst = out.get_mut(off..end).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_u32(out: &mut [u8], off: usize, v: u32) -> Result<(), NtStatus> {
    let end = off.checked_add(4).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    let dst = out.get_mut(off..end).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn put_i32(out: &mut [u8], off: usize, v: i32) -> Result<(), NtStatus> {
    put_u32(out, off, v as u32)
}

fn put_u64(out: &mut [u8], off: usize, v: u64) -> Result<(), NtStatus> {
    let end = off.checked_add(8).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    let dst = out.get_mut(off..end).ok_or(STATUS_BUFFER_TOO_SMALL)?;
    dst.copy_from_slice(&v.to_le_bytes());
    Ok(())
}

fn get_u16(src: &[u8], off: usize) -> Result<u16, NtStatus> {
    let end = off.checked_add(2).ok_or(STATUS_INVALID_PARAMETER)?;
    let bytes = src.get(off..end).ok_or(STATUS_INVALID_PARAMETER)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn get_u32(src: &[u8], off: usize) -> Result<u32, NtStatus> {
    let end = off.checked_add(4).ok_or(STATUS_INVALID_PARAMETER)?;
    let bytes = src.get(off..end).ok_or(STATUS_INVALID_PARAMETER)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn get_i32(src: &[u8], off: usize) -> Result<i32, NtStatus> {
    Ok(get_u32(src, off)? as i32)
}

fn get_u64(src: &[u8], off: usize) -> Result<u64, NtStatus> {
    let end = off.checked_add(8).ok_or(STATUS_INVALID_PARAMETER)?;
    let bytes = src.get(off..end).ok_or(STATUS_INVALID_PARAMETER)?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn put_resource_ref(out: &mut [u8], off: usize, r: ResourceRef) -> Result<(), NtStatus> {
    put_u64(out, off, r.slot)?;
    put_u64(out, off + 8, r.generation)
}

fn get_resource_ref(src: &[u8], off: usize) -> Result<ResourceRef, NtStatus> {
    Ok(ResourceRef {
        slot: get_u64(src, off)?,
        generation: get_u64(src, off + 8)?,
    })
}

fn put_subject_ref(out: &mut [u8], off: usize, s: SubjectRef) -> Result<(), NtStatus> {
    put_resource_ref(out, off, s.task)?;
    put_u64(out, off + 16, s.exec_epoch)
}

fn get_subject_ref(src: &[u8], off: usize) -> Result<SubjectRef, NtStatus> {
    Ok(SubjectRef {
        task: get_resource_ref(src, off)?,
        exec_epoch: get_u64(src, off + 16)?,
    })
}

fn put_user_range(out: &mut [u8], off: usize, r: UserRange) -> Result<(), NtStatus> {
    put_u64(out, off, r.addr)?;
    put_u64(out, off + 8, r.len)
}

fn get_user_range(src: &[u8], off: usize) -> Result<UserRange, NtStatus> {
    Ok(UserRange {
        addr: get_u64(src, off)?,
        len: get_u64(src, off + 8)?,
    })
}

fn put_request_key(out: &mut [u8], off: usize, k: RequestKey) -> Result<(), NtStatus> {
    put_u64(out, off, k.boot_epoch)?;
    put_u64(out, off + 8, k.domain_epoch)?;
    put_u64(out, off + 16, k.seq)
}

fn get_request_key(src: &[u8], off: usize) -> Result<RequestKey, NtStatus> {
    Ok(RequestKey {
        boot_epoch: get_u64(src, off)?,
        domain_epoch: get_u64(src, off + 8)?,
        seq: get_u64(src, off + 16)?,
    })
}

pub const fn encode_vm_prot(p: VmProtection) -> u32 {
    match p {
        VmProtection::None => 0,
        VmProtection::ReadOnly => 1,
        VmProtection::ReadWrite => 2,
        VmProtection::ExecuteRead => 3,
        VmProtection::ExecuteReadWrite => 4,
    }
}

pub const fn decode_vm_prot(v: u32) -> Result<VmProtection, NtStatus> {
    match v {
        0 => Ok(VmProtection::None),
        1 => Ok(VmProtection::ReadOnly),
        2 => Ok(VmProtection::ReadWrite),
        3 => Ok(VmProtection::ExecuteRead),
        4 => Ok(VmProtection::ExecuteReadWrite),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub const fn encode_open_mode(m: ObjectOpenMode) -> u32 {
    match m {
        ObjectOpenMode::Read => 0,
        ObjectOpenMode::Write => 1,
        ObjectOpenMode::ReadWrite => 2,
        ObjectOpenMode::Execute => 3,
    }
}

pub const fn decode_open_mode(v: u32) -> Result<ObjectOpenMode, NtStatus> {
    match v {
        0 => Ok(ObjectOpenMode::Read),
        1 => Ok(ObjectOpenMode::Write),
        2 => Ok(ObjectOpenMode::ReadWrite),
        3 => Ok(ObjectOpenMode::Execute),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub const fn encode_check_result(r: ObjectCheckResult) -> u32 {
    match r {
        ObjectCheckResult::Allowed => 0,
        ObjectCheckResult::Denied => 1,
        ObjectCheckResult::Invisible => 2,
    }
}

pub const fn decode_check_result(v: u32) -> Result<ObjectCheckResult, NtStatus> {
    match v {
        0 => Ok(ObjectCheckResult::Allowed),
        1 => Ok(ObjectCheckResult::Denied),
        2 => Ok(ObjectCheckResult::Invisible),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub const fn encode_audit_kind(k: AuditEventKind) -> u32 {
    match k {
        AuditEventKind::DomainStart => 0,
        AuditEventKind::DomainStop => 1,
        AuditEventKind::RevokeBarrier => 2,
        AuditEventKind::AccessDenied => 3,
        AuditEventKind::SyscallError => 4,
        AuditEventKind::StoreCommit => 5,
        AuditEventKind::PanicRecovery => 6,
    }
}

pub const fn decode_audit_kind(v: u32) -> Result<AuditEventKind, NtStatus> {
    match v {
        0 => Ok(AuditEventKind::DomainStart),
        1 => Ok(AuditEventKind::DomainStop),
        2 => Ok(AuditEventKind::RevokeBarrier),
        3 => Ok(AuditEventKind::AccessDenied),
        4 => Ok(AuditEventKind::SyscallError),
        5 => Ok(AuditEventKind::StoreCommit),
        6 => Ok(AuditEventKind::PanicRecovery),
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub fn encode_header(h: TuffCallHeader, out: &mut [u8]) -> Result<(), NtStatus> {
    if out.len() < TUFF_CALL_HEADER_LEN {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    put_u32(out, 0x00, h.magic)?;
    put_u16(out, 0x04, h.version)?;
    put_u16(out, 0x06, h.opcode)?;
    put_u32(out, 0x08, h.flags)?;
    put_u32(out, 0x0C, h.payload_len)?;
    put_u64(out, 0x10, h.boot_epoch)?;
    put_u64(out, 0x18, h.domain_epoch)?;
    put_u64(out, 0x20, h.seq)?;
    Ok(())
}

pub fn decode_header(src: &[u8]) -> Result<TuffCallHeader, NtStatus> {
    if src.len() < TUFF_CALL_HEADER_LEN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let h = TuffCallHeader {
        magic: get_u32(src, 0x00)?,
        version: get_u16(src, 0x04)?,
        opcode: get_u16(src, 0x06)?,
        flags: get_u32(src, 0x08)?,
        payload_len: get_u32(src, 0x0C)?,
        boot_epoch: get_u64(src, 0x10)?,
        domain_epoch: get_u64(src, 0x18)?,
        seq: get_u64(src, 0x20)?,
    };
    if h.magic != TUFF_CALL_MAGIC_LE || h.version != TUFF_CALL_VERSION || h.flags != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(h)
}

pub fn encode_reply_frame(
    status: NtStatus,
    payload: &[u8],
    out: &mut [u8],
) -> Result<usize, NtStatus> {
    let total = TUFF_CALL_REPLY_HEADER_LEN
        .checked_add(payload.len())
        .ok_or(STATUS_BUFFER_TOO_SMALL)?;
    if out.len() < total {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    put_u32(out, 0x00, TUFF_CALL_MAGIC_LE)?;
    put_u16(out, 0x04, TUFF_CALL_VERSION)?;
    put_u16(out, 0x06, 0)?;
    put_i32(out, 0x08, status)?;
    put_u32(out, 0x0C, payload.len() as u32)?;
    out[TUFF_CALL_REPLY_HEADER_LEN..total].copy_from_slice(payload);
    Ok(total)
}

pub fn decode_reply_header(src: &[u8]) -> Result<TuffCallReplyHeader, NtStatus> {
    if src.len() < TUFF_CALL_REPLY_HEADER_LEN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let h = TuffCallReplyHeader {
        magic: get_u32(src, 0x00)?,
        version: get_u16(src, 0x04)?,
        reserved: get_u16(src, 0x06)?,
        status: get_i32(src, 0x08)?,
        payload_len: get_u32(src, 0x0C)?,
    };
    if h.magic != TUFF_CALL_MAGIC_LE || h.version != TUFF_CALL_VERSION || h.reserved != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let expected = TUFF_CALL_REPLY_HEADER_LEN
        .checked_add(h.payload_len as usize)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if src.len() != expected {
        return Err(STATUS_INVALID_PARAMETER);
    }
    Ok(h)
}

pub fn encode_io_query_reply(comp: Option<Completion>, out: &mut [u8]) -> Result<usize, NtStatus> {
    if out.len() < IO_QUERY_REPLY_LEN {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    out[..IO_QUERY_REPLY_LEN].fill(0);
    if let Some(c) = comp {
        put_u32(out, 0, 1)?;
        put_u32(out, 4, 0)?;
        put_request_key(out, 8, c.key)?;
        put_i32(out, 32, c.status)?;
        put_u32(out, 36, 0)?;
        put_u64(out, 40, c.information)?;
    }
    Ok(IO_QUERY_REPLY_LEN)
}

pub fn decode_io_query_reply(src: &[u8]) -> Result<Option<Completion>, NtStatus> {
    if src.len() != IO_QUERY_REPLY_LEN {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let found = get_u32(src, 0)?;
    let pad = get_u32(src, 4)?;
    if pad != 0 {
        return Err(STATUS_INVALID_PARAMETER);
    }
    match found {
        0 => Ok(None),
        1 => {
            let key = get_request_key(src, 8)?;
            let status = get_i32(src, 32)?;
            let pad2 = get_u32(src, 36)?;
            if pad2 != 0 {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let information = get_u64(src, 40)?;
            Ok(Some(Completion {
                key,
                status,
                information,
            }))
        }
        _ => Err(STATUS_INVALID_PARAMETER),
    }
}

pub fn encode_request_frame(frame: &CosmCallFrame, out: &mut [u8]) -> Result<usize, NtStatus> {
    if out.len() < TUFF_CALL_HEADER_LEN {
        return Err(STATUS_BUFFER_TOO_SMALL);
    }
    let p = &mut out[TUFF_CALL_HEADER_LEN..];
    let (opcode, plen) = match frame.payload {
        CosmCallPayload::DomainCreate { quota_pages } => {
            put_u64(p, 0, quota_pages)?;
            (OP_DOMAIN_CREATE, 8)
        }
        CosmCallPayload::DomainDestroy { domain } => {
            put_resource_ref(p, 0, domain)?;
            (OP_DOMAIN_DESTROY, 16)
        }
        CosmCallPayload::TaskCreate { domain } => {
            put_resource_ref(p, 0, domain)?;
            (OP_TASK_CREATE, 16)
        }
        CosmCallPayload::VmReserve { domain, range } => {
            put_resource_ref(p, 0, domain)?;
            put_user_range(p, 16, range)?;
            (OP_VM_RESERVE, 32)
        }
        CosmCallPayload::VmMap {
            domain,
            range,
            prot,
        } => {
            put_resource_ref(p, 0, domain)?;
            put_user_range(p, 16, range)?;
            put_u32(p, 32, encode_vm_prot(prot))?;
            put_u32(p, 36, 0)?;
            (OP_VM_MAP, 40)
        }
        CosmCallPayload::VmProtect {
            domain,
            range,
            prot,
        } => {
            put_resource_ref(p, 0, domain)?;
            put_user_range(p, 16, range)?;
            put_u32(p, 32, encode_vm_prot(prot))?;
            put_u32(p, 36, 0)?;
            (OP_VM_PROTECT, 40)
        }
        CosmCallPayload::VmUnmap { domain, range } => {
            put_resource_ref(p, 0, domain)?;
            put_user_range(p, 16, range)?;
            (OP_VM_UNMAP, 32)
        }
        CosmCallPayload::WaitArm {
            task,
            wait_seq,
            deadline_ns,
        } => {
            put_resource_ref(p, 0, task)?;
            put_u64(p, 16, wait_seq)?;
            put_u32(p, 24, if deadline_ns.is_some() { 1 } else { 0 })?;
            put_u32(p, 28, 0)?;
            put_u64(p, 32, deadline_ns.unwrap_or(0))?;
            (OP_WAIT_ARM, 40)
        }
        CosmCallPayload::WaitWake {
            task,
            wait_seq,
            status,
        } => {
            put_resource_ref(p, 0, task)?;
            put_u64(p, 16, wait_seq)?;
            put_i32(p, 24, status)?;
            put_u32(p, 28, 0)?;
            (OP_WAIT_WAKE, 32)
        }
        CosmCallPayload::ObjectOpen {
            namespace_hash,
            subject,
            mode,
        } => {
            put_u64(p, 0, namespace_hash)?;
            put_subject_ref(p, 8, subject)?;
            put_u32(p, 32, encode_open_mode(mode))?;
            put_u32(p, 36, 0)?;
            (OP_OBJECT_OPEN, 40)
        }
        CosmCallPayload::IoSubmit {
            key,
            target,
            offset,
            len,
            is_write,
        } => {
            put_request_key(p, 0, key)?;
            put_resource_ref(p, 24, target)?;
            put_u64(p, 40, offset)?;
            put_u64(p, 48, len)?;
            put_u32(p, 56, if is_write { 1 } else { 0 })?;
            put_u32(p, 60, 0)?;
            (OP_IO_SUBMIT, 64)
        }
        CosmCallPayload::IoCancel { key } => {
            put_request_key(p, 0, key)?;
            (OP_IO_CANCEL, 24)
        }
        CosmCallPayload::StoreCommit {
            key,
            data_id,
            expected_gen,
        } => {
            put_request_key(p, 0, key)?;
            put_u64(p, 24, data_id)?;
            put_u64(p, 32, expected_gen)?;
            (OP_STORE_COMMIT, 40)
        }
        CosmCallPayload::RevokeBarrier { authority_epoch } => {
            put_u64(p, 0, authority_epoch)?;
            (OP_REVOKE_BARRIER, 8)
        }
        CosmCallPayload::AuditEmit { key, kind, status } => {
            put_request_key(p, 0, key)?;
            put_u32(p, 24, encode_audit_kind(kind))?;
            put_i32(p, 28, status)?;
            (OP_AUDIT_EMIT, 32)
        }
    };
    encode_header(
        TuffCallHeader {
            magic: TUFF_CALL_MAGIC_LE,
            version: frame.version,
            opcode,
            flags: 0,
            payload_len: plen as u32,
            boot_epoch: frame.boot_epoch,
            domain_epoch: frame.domain_epoch,
            seq: frame.seq,
        },
        out,
    )?;
    Ok(TUFF_CALL_HEADER_LEN + plen)
}

pub fn decode_request_frame(src: &[u8]) -> Result<CosmCallFrame, NtStatus> {
    let h = decode_header(src)?;
    let total = TUFF_CALL_HEADER_LEN
        .checked_add(h.payload_len as usize)
        .ok_or(STATUS_INVALID_PARAMETER)?;
    if src.len() != total {
        return Err(STATUS_INVALID_PARAMETER);
    }
    let p = &src[TUFF_CALL_HEADER_LEN..total];
    let (op, payload) = match (h.opcode, p.len()) {
        (OP_DOMAIN_CREATE, 8) => (
            CosmOp::DomainCreate,
            CosmCallPayload::DomainCreate {
                quota_pages: get_u64(p, 0)?,
            },
        ),
        (OP_DOMAIN_DESTROY, 16) => (
            CosmOp::DomainDestroy,
            CosmCallPayload::DomainDestroy {
                domain: get_resource_ref(p, 0)?,
            },
        ),
        (OP_TASK_CREATE, 16) => (
            CosmOp::TaskCreate,
            CosmCallPayload::TaskCreate {
                domain: get_resource_ref(p, 0)?,
            },
        ),
        (OP_VM_RESERVE, 32) => (
            CosmOp::VmReserve,
            CosmCallPayload::VmReserve {
                domain: get_resource_ref(p, 0)?,
                range: get_user_range(p, 16)?,
            },
        ),
        (OP_VM_MAP, 40) => (
            CosmOp::VmMap,
            CosmCallPayload::VmMap {
                domain: get_resource_ref(p, 0)?,
                range: get_user_range(p, 16)?,
                prot: decode_vm_prot(get_u32(p, 32)?)?,
            },
        ),
        (OP_VM_PROTECT, 40) => (
            CosmOp::VmProtect,
            CosmCallPayload::VmProtect {
                domain: get_resource_ref(p, 0)?,
                range: get_user_range(p, 16)?,
                prot: decode_vm_prot(get_u32(p, 32)?)?,
            },
        ),
        (OP_VM_UNMAP, 32) => (
            CosmOp::VmUnmap,
            CosmCallPayload::VmUnmap {
                domain: get_resource_ref(p, 0)?,
                range: get_user_range(p, 16)?,
            },
        ),
        (OP_WAIT_ARM, 40) => {
            let has = get_u32(p, 24)?;
            let deadline_ns = match has {
                0 => None,
                1 => Some(get_u64(p, 32)?),
                _ => return Err(STATUS_INVALID_PARAMETER),
            };
            (
                CosmOp::WaitArm,
                CosmCallPayload::WaitArm {
                    task: get_resource_ref(p, 0)?,
                    wait_seq: get_u64(p, 16)?,
                    deadline_ns,
                },
            )
        }
        (OP_WAIT_WAKE, 32) => (
            CosmOp::WaitWake,
            CosmCallPayload::WaitWake {
                task: get_resource_ref(p, 0)?,
                wait_seq: get_u64(p, 16)?,
                status: get_i32(p, 24)?,
            },
        ),
        (OP_OBJECT_OPEN, 40) => (
            CosmOp::ObjectOpen,
            CosmCallPayload::ObjectOpen {
                namespace_hash: get_u64(p, 0)?,
                subject: get_subject_ref(p, 8)?,
                mode: decode_open_mode(get_u32(p, 32)?)?,
            },
        ),
        (OP_IO_SUBMIT, 64) => {
            let iw = get_u32(p, 56)?;
            let is_write = match iw {
                0 => false,
                1 => true,
                _ => return Err(STATUS_INVALID_PARAMETER),
            };
            (
                CosmOp::IoSubmit,
                CosmCallPayload::IoSubmit {
                    key: get_request_key(p, 0)?,
                    target: get_resource_ref(p, 24)?,
                    offset: get_u64(p, 40)?,
                    len: get_u64(p, 48)?,
                    is_write,
                },
            )
        }
        (OP_IO_CANCEL, 24) => (
            CosmOp::IoCancel,
            CosmCallPayload::IoCancel {
                key: get_request_key(p, 0)?,
            },
        ),
        (OP_STORE_COMMIT, 40) => (
            CosmOp::StoreCommit,
            CosmCallPayload::StoreCommit {
                key: get_request_key(p, 0)?,
                data_id: get_u64(p, 24)?,
                expected_gen: get_u64(p, 32)?,
            },
        ),
        (OP_REVOKE_BARRIER, 8) => (
            CosmOp::RevokeBarrier,
            CosmCallPayload::RevokeBarrier {
                authority_epoch: get_u64(p, 0)?,
            },
        ),
        (OP_AUDIT_EMIT, 32) => (
            CosmOp::AuditEmit,
            CosmCallPayload::AuditEmit {
                key: get_request_key(p, 0)?,
                kind: decode_audit_kind(get_u32(p, 24)?)?,
                status: get_i32(p, 28)?,
            },
        ),
        _ => return Err(STATUS_INVALID_PARAMETER),
    };
    Ok(CosmCallFrame {
        version: h.version,
        op,
        boot_epoch: h.boot_epoch,
        domain_epoch: h.domain_epoch,
        seq: h.seq,
        payload,
    })
}

pub fn nt_success_reply(hdr: &TuffCallReplyHeader) -> bool {
    rustnt_abi::nt_success(hdr.status) && hdr.status != STATUS_INVALID_PARAMETER
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cosm_adapter::COSM_CALL_FRAME_VERSION;
    use rustnt_abi::STATUS_SUCCESS;

    #[test]
    fn magic_bytes_are_little_endian_tuff() {
        assert_eq!(TUFF_CALL_MAGIC_LE.to_le_bytes(), *b"TUFF");
        assert_eq!(TUFF_CALL_MAGIC_LE, 0x4646_5554);
    }

    #[test]
    fn roundtrip_all_request_payloads_without_loss() {
        let domain = ResourceRef {
            slot: 1,
            generation: 2,
        };
        let task = ResourceRef {
            slot: 3,
            generation: 4,
        };
        let range = UserRange {
            addr: 0x0000_0001_0000_1000,
            len: 0x5000,
        };
        let subject = SubjectRef {
            task,
            exec_epoch: 0xDEAD_BEEF_CAFE_0001,
        };
        let key = RequestKey {
            boot_epoch: 11,
            domain_epoch: 22,
            seq: 33,
        };
        let cases = [
            (
                CosmOp::DomainCreate,
                CosmCallPayload::DomainCreate { quota_pages: 128 },
            ),
            (
                CosmOp::DomainDestroy,
                CosmCallPayload::DomainDestroy { domain },
            ),
            (CosmOp::TaskCreate, CosmCallPayload::TaskCreate { domain }),
            (
                CosmOp::VmReserve,
                CosmCallPayload::VmReserve { domain, range },
            ),
            (
                CosmOp::VmMap,
                CosmCallPayload::VmMap {
                    domain,
                    range,
                    prot: VmProtection::ExecuteRead,
                },
            ),
            (
                CosmOp::VmProtect,
                CosmCallPayload::VmProtect {
                    domain,
                    range,
                    prot: VmProtection::ReadWrite,
                },
            ),
            (CosmOp::VmUnmap, CosmCallPayload::VmUnmap { domain, range }),
            (
                CosmOp::WaitArm,
                CosmCallPayload::WaitArm {
                    task,
                    wait_seq: 9,
                    deadline_ns: Some(123456),
                },
            ),
            (
                CosmOp::WaitWake,
                CosmCallPayload::WaitWake {
                    task,
                    wait_seq: 9,
                    status: STATUS_SUCCESS,
                },
            ),
            (
                CosmOp::ObjectOpen,
                CosmCallPayload::ObjectOpen {
                    namespace_hash: 0x1234_5678,
                    subject,
                    mode: ObjectOpenMode::ReadWrite,
                },
            ),
            (
                CosmOp::IoSubmit,
                CosmCallPayload::IoSubmit {
                    key,
                    target: domain,
                    offset: 4096,
                    len: u64::MAX,
                    is_write: true,
                },
            ),
            (CosmOp::IoCancel, CosmCallPayload::IoCancel { key }),
            (
                CosmOp::StoreCommit,
                CosmCallPayload::StoreCommit {
                    key,
                    data_id: 77,
                    expected_gen: 88,
                },
            ),
            (
                CosmOp::RevokeBarrier,
                CosmCallPayload::RevokeBarrier {
                    authority_epoch: 99,
                },
            ),
            (
                CosmOp::AuditEmit,
                CosmCallPayload::AuditEmit {
                    key,
                    kind: AuditEventKind::AccessDenied,
                    status: STATUS_INVALID_PARAMETER,
                },
            ),
        ];

        let mut buf = [0u8; 256];
        for (op, payload) in cases {
            let frame = CosmCallFrame {
                version: COSM_CALL_FRAME_VERSION,
                op,
                boot_epoch: 11,
                domain_epoch: 22,
                seq: 33,
                payload,
            };
            let n = encode_request_frame(&frame, &mut buf).unwrap();
            let decoded = decode_request_frame(&buf[..n]).unwrap();
            assert_eq!(decoded, frame);
            assert_eq!(&buf[0..4], b"TUFF");
        }
    }

    #[test]
    fn roundtrip_io_query_reply_preserves_full_completion() {
        let comp = Completion {
            key: RequestKey {
                boot_epoch: 1,
                domain_epoch: 2,
                seq: 3,
            },
            status: STATUS_SUCCESS,
            information: 4096,
        };
        let mut pbuf = [0u8; IO_QUERY_REPLY_LEN];
        let n = encode_io_query_reply(Some(comp), &mut pbuf).unwrap();
        assert_eq!(n, IO_QUERY_REPLY_LEN);
        assert_eq!(decode_io_query_reply(&pbuf).unwrap(), Some(comp));

        let mut rbuf = [0u8; TUFF_CALL_REPLY_HEADER_LEN + IO_QUERY_REPLY_LEN];
        let total = encode_reply_frame(STATUS_SUCCESS, &pbuf, &mut rbuf).unwrap();
        let hdr = decode_reply_header(&rbuf[..total]).unwrap();
        assert!(nt_success_reply(&hdr));
        assert_eq!(hdr.payload_len as usize, IO_QUERY_REPLY_LEN);

        encode_io_query_reply(None, &mut pbuf).unwrap();
        assert_eq!(decode_io_query_reply(&pbuf).unwrap(), None);
    }

    #[test]
    fn rejects_corrupt_header_and_trailing_bytes() {
        let frame = CosmCallFrame {
            version: COSM_CALL_FRAME_VERSION,
            op: CosmOp::DomainCreate,
            boot_epoch: 1,
            domain_epoch: 2,
            seq: 3,
            payload: CosmCallPayload::DomainCreate { quota_pages: 4 },
        };
        let mut buf = [0u8; 64];
        let n = encode_request_frame(&frame, &mut buf).unwrap();
        assert_eq!(decode_request_frame(&buf[..n + 1]), Err(STATUS_INVALID_PARAMETER));
        let mut bad_magic = buf;
        bad_magic[0] ^= 1;
        assert_eq!(decode_request_frame(&bad_magic[..n]), Err(STATUS_INVALID_PARAMETER));
        let mut bad_flags = buf;
        bad_flags[8] = 1;
        assert_eq!(decode_request_frame(&bad_flags[..n]), Err(STATUS_INVALID_PARAMETER));
    }
}
