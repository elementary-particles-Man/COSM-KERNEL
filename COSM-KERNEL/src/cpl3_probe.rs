//! QEMU CPL3 end-to-end probe (feature `cpl3-probe`).
//!
//! Proves in a single boot without touching kernel 2 MiB mappings:
//! 1. Isolated domain PML4 + 4 KiB W^X user pages (`ExecuteRead` code, `ReadWrite|NX` data/stack).
//! 2. `SYSCALL`/`SYSRET` MSR setup with explicit kernel stack switch (not `TSS.RSP0`).
//! 3. Live CPL3 `TUFF-Call` (`OP_QUERY_AUTHORITY_EPOCH`) roundtrip & `SYSRETQ` return.
//! 4. Intentional CPL3 NULL-guard `#PF` contained by `interrupts::set_user_fault_handler`.
//! 5. Restoration of kernel CR3 and uninterrupted continuation into canonical kernel runtime.

use crate::interrupts::{self, UserFaultInfo, UserFaultKind};
use crate::tuff_call::{
    classify_return_path, dispatch_tuff_call, validate_user_buffer, KernelCallContext, ReturnPath,
    OP_QUERY_AUTHORITY_EPOCH, TUFF_CALL_HEADER_LEN, TUFF_CALL_MAGIC_LE, TUFF_CALL_REPLY_HEADER_LEN,
    TUFF_CALL_VERSION,
};
use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use cosm_kernel::memory::frame_allocator::FRAME_ALLOCATOR;
use cosm_kernel::memory::paging::{DomainAddressSpace, UserPageProt, PAGE_SIZE_4KIB};

// Placed in PML4[16] (0x0000_0800_0000_0000+, 8 TiB), completely disjoint
// from kernel identity-map and QEMU q35 64-bit PCI MMIO window (PML4[0..=1]).
const USER_CODE_VA: u64 = 0x0000_0800_0000_0000;
const USER_DATA_VA: u64 = 0x0000_0800_1000_0000;
const USER_REQ_VA: u64 = USER_DATA_VA + 0x100;
const USER_REPLY_VA: u64 = USER_DATA_VA + 0x200;
const USER_STACK_TOP: u64 = USER_DATA_VA + PAGE_SIZE_4KIB;

const PROBE_BOOT_EPOCH: u64 = 0x0000_0000_0000_0001;
const PROBE_DOMAIN_EPOCH: u64 = 0x0000_0000_0000_0007;
const PROBE_AUTHORITY_EPOCH: u64 = 0xCAFE_BABE_1234_5678;

const EFER_MSR: u32 = 0xC000_0080;
const STAR_MSR: u32 = 0xC000_0081;
const LSTAR_MSR: u32 = 0xC000_0082;
const SFMASK_MSR: u32 = 0xC000_0084;

/// User selectors for GDT order: KCode=0x08, KData=0x10, UData=0x18, UCode=0x20, TSS=0x28.
const USER_DATA_SEL: u64 = 0x18 | 3;
const USER_CODE_SEL: u64 = 0x20 | 3;
const STAR_VALUE: u64 = (0x10u64 << 48) | (0x08u64 << 32);
const SFMASK_VALUE: u64 = 0x4700; // Clear TF, IF, DF, NT on SYSCALL entry.

const KSTACK_SIZE: usize = 4096 * 4;
#[repr(align(16))]
struct AlignedStack([u8; KSTACK_SIZE]);
static mut SYSCALL_KSTACK: AlignedStack = AlignedStack([0; KSTACK_SIZE]);
static mut SYSCALL_KSTACK_TOP: u64 = 0;
static mut SAVED_USER_RSP: u64 = 0;
static mut SAVED_KERNEL_CR3: u64 = 0;
static mut SAVED_KERNEL_RSP: u64 = 0;
static mut SAVED_KERNEL_RIP: u64 = 0;

static CURRENT_DOMAIN_EPOCH: AtomicU64 = AtomicU64::new(PROBE_DOMAIN_EPOCH);
static SYSCALL_OK: AtomicBool = AtomicBool::new(false);
static FAULT_CONTAINED: AtomicBool = AtomicBool::new(false);
static LAST_REPLY_STATUS: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_REPLY_EPOCH: AtomicU64 = AtomicU64::new(0);

// User code executed at CPL3 (USER_CODE_VA):
//   0x00: 0F 05     syscall          ; call TUFF-Call OP_QUERY_AUTHORITY_EPOCH
//   0x02: 49 89 C4  mov r12, rax     ; preserve return status
//   0x05: 31 C0     xor eax, eax
//   0x07: 8A 00     mov al, [rax]    ; intentional NULL-guard read -> CPL3 #PF
//   0x09: 0F 0B     ud2              ; unreachable fallback
const USER_CODE: [u8; 11] = [
    0x0F, 0x05, 0x49, 0x89, 0xC4, 0x31, 0xC0, 0x8A, 0x00, 0x0F, 0x0B,
];

global_asm!(
    ".global cosm_syscall_entry",
    "cosm_syscall_entry:",
    // SYSCALL does NOT switch RSP via TSS.RSP0; switch explicitly here.
    "mov [rip + {saved_user_rsp}], rsp",
    "mov rsp, [rip + {kstack_top}]",
    // Save user RIP (rcx), user RFLAGS (r11), user RSP, and callee-saved regs.
    "push r11",
    "push rcx",
    "push qword ptr [rip + {saved_user_rsp}]",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    // 9 pushes: keep 16-byte stack alignment before call (sub 8).
    "sub rsp, 8",
    // Pass (req_ptr=rdi, req_len=rsi, reply_ptr=rdx, reply_cap=r10) -> SysV C args.
    "mov rcx, r10",
    "call {handler}",
    // Verify SYSRET target & sanitize RFLAGS before returning.
    "mov r15, rax",              // save NtStatus reply in r15
    "mov rdi, [rsp + 64]",       // user RIP (saved rcx)
    "mov rsi, [rsp + 72]",       // user RFLAGS (saved r11)
    "call {sanitize}",
    // Returns safe RFLAGS in rax (or halts/exits probe inside sanitize if invalid).
    "mov r11, rax",
    "mov rax, r15",
    "add rsp, 8",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "pop r8",                    // user RSP
    "pop rcx",                   // user RIP
    "add rsp, 8",                // drop old user RFLAGS
    "mov rsp, r8",
    "sysretq",
    saved_user_rsp = sym SAVED_USER_RSP,
    kstack_top = sym SYSCALL_KSTACK_TOP,
    handler = sym cpl3_syscall_handler,
    sanitize = sym cpl3_sanitize_sysret,
);

extern "C" {
    fn cosm_syscall_entry();
}

extern "sysv64" fn cpl3_syscall_handler(
    req_ptr: u64,
    req_len: u64,
    reply_ptr: u64,
    reply_cap: u64,
) -> i32 {
    if validate_user_buffer(req_ptr, req_len).is_err()
        || validate_user_buffer(reply_ptr, reply_cap).is_err()
    {
        return 0xC000_0005u32 as i32;
    }
    if req_len as usize > 256 || reply_cap as usize > 256 {
        return 0xC000_000Du32 as i32;
    }
    // Copy request frame from user space into kernel stack buffer (TOCTOU safe).
    let mut kreq = [0u8; 256];
    let mut kreply = [0u8; 256];
    let rlen = req_len as usize;
    unsafe {
        core::ptr::copy_nonoverlapping(req_ptr as *const u8, kreq.as_mut_ptr(), rlen);
    }
    let ctx = KernelCallContext {
        boot_epoch: PROBE_BOOT_EPOCH,
        domain_epoch: CURRENT_DOMAIN_EPOCH.load(Ordering::SeqCst),
        authority_epoch: PROBE_AUTHORITY_EPOCH,
    };
    let written = dispatch_tuff_call(&ctx, &kreq[..rlen], &mut kreply);
    if written == 0 || written > reply_cap as usize {
        return 0xC000_000Du32 as i32;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(kreply.as_ptr(), reply_ptr as *mut u8, written);
    }
    if written == TUFF_CALL_REPLY_HEADER_LEN + 8 {
        let status = i32::from_le_bytes([kreply[8], kreply[9], kreply[10], kreply[11]]);
        let epoch = u64::from_le_bytes([
            kreply[16], kreply[17], kreply[18], kreply[19], kreply[20], kreply[21], kreply[22],
            kreply[23],
        ]);
        LAST_REPLY_STATUS.store(status as u32 as u64, Ordering::SeqCst);
        LAST_REPLY_EPOCH.store(epoch, Ordering::SeqCst);
        if status == 0 && epoch == PROBE_AUTHORITY_EPOCH && &kreply[0..4] == b"TUFF" {
            SYSCALL_OK.store(true, Ordering::SeqCst);
        }
    }
    0
}

extern "sysv64" fn cpl3_sanitize_sysret(rip: u64, rflags: u64) -> u64 {
    match classify_return_path(rip, rflags, false) {
        ReturnPath::Sysret { rflags, .. } => rflags,
        ReturnPath::Iretq { rflags, .. } => rflags,
        ReturnPath::TerminateTask => unsafe { resume_kernel_after_probe() },
    }
}

fn probe_user_fault_handler(info: UserFaultInfo) -> ! {
    if info.kind == UserFaultKind::PageFault && info.fault_addr == 0 {
        FAULT_CONTAINED.store(true, Ordering::SeqCst);
    }
    unsafe { resume_kernel_after_probe() }
}

unsafe fn resume_kernel_after_probe() -> ! {
    let kcr3 = core::ptr::read_volatile(core::ptr::addr_of!(SAVED_KERNEL_CR3));
    let krsp = core::ptr::read_volatile(core::ptr::addr_of!(SAVED_KERNEL_RSP));
    let krip = core::ptr::read_volatile(core::ptr::addr_of!(SAVED_KERNEL_RIP));
    asm!(
        "mov cr3, {kcr3}",
        "mov rsp, {krsp}",
        "jmp {krip}",
        kcr3 = in(reg) kcr3,
        krsp = in(reg) krsp,
        krip = in(reg) krip,
        options(noreturn),
    );
}

unsafe fn write_msr(msr: u32, value: u64) {
    let low = value as u32;
    let high = (value >> 32) as u32;
    asm!("wrmsr", in("ecx") msr, in("eax") low, in("edx") high, options(nostack, preserves_flags));
}

unsafe fn read_msr(msr: u32) -> u64 {
    let low: u32;
    let high: u32;
    asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nostack, preserves_flags));
    ((high as u64) << 32) | (low as u64)
}

unsafe fn enable_syscall_msrs() {
    let efer = read_msr(EFER_MSR);
    write_msr(EFER_MSR, efer | 1); // EFER.SCE
    write_msr(STAR_MSR, STAR_VALUE);
    write_msr(LSTAR_MSR, cosm_syscall_entry as *const () as u64);
    write_msr(SFMASK_MSR, SFMASK_VALUE);
}

fn build_query_header(boot_epoch: u64, domain_epoch: u64, seq: u64) -> [u8; TUFF_CALL_HEADER_LEN] {
    let mut hdr = [0u8; TUFF_CALL_HEADER_LEN];
    hdr[0..4].copy_from_slice(&TUFF_CALL_MAGIC_LE.to_le_bytes());
    hdr[4..6].copy_from_slice(&TUFF_CALL_VERSION.to_le_bytes());
    hdr[6..8].copy_from_slice(&OP_QUERY_AUTHORITY_EPOCH.to_le_bytes());
    hdr[8..12].copy_from_slice(&0u32.to_le_bytes());
    hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
    hdr[16..24].copy_from_slice(&boot_epoch.to_le_bytes());
    hdr[24..32].copy_from_slice(&domain_epoch.to_le_bytes());
    hdr[32..40].copy_from_slice(&seq.to_le_bytes());
    hdr
}

fn run_single_domain(label: &str, domain_epoch: u64) -> Option<(i32, u64, bool)> {
    CURRENT_DOMAIN_EPOCH.store(domain_epoch, Ordering::SeqCst);
    SYSCALL_OK.store(false, Ordering::SeqCst);
    FAULT_CONTAINED.store(false, Ordering::SeqCst);
    LAST_REPLY_STATUS.store(u64::MAX, Ordering::SeqCst);
    LAST_REPLY_EPOCH.store(0, Ordering::SeqCst);

    let (mut domain_as, code_pa, data_pa) = unsafe {
        let domain_as = match DomainAddressSpace::create_from_kernel_cr3() {
            Ok(d) => d,
            Err(e) => {
                serial_println!("COSM-CPL3: {} FAIL domain_as={:?}", label, e);
                return None;
            }
        };
        let mut fa = FRAME_ALLOCATOR.lock();
        let code_pa = match fa.allocate_frame() {
            Some(p) => p,
            None => {
                serial_println!("COSM-CPL3: {} FAIL code_frame", label);
                return None;
            }
        };
        let data_pa = match fa.allocate_frame() {
            Some(p) => p,
            None => {
                serial_println!("COSM-CPL3: {} FAIL data_frame", label);
                return None;
            }
        };
        drop(fa);
        core::ptr::write_bytes(code_pa as *mut u8, 0, PAGE_SIZE_4KIB as usize);
        core::ptr::write_bytes(data_pa as *mut u8, 0, PAGE_SIZE_4KIB as usize);
        core::ptr::copy_nonoverlapping(
            USER_CODE.as_ptr(),
            code_pa as *mut u8,
            USER_CODE.len(),
        );
        let hdr = build_query_header(PROBE_BOOT_EPOCH, domain_epoch, 1);
        core::ptr::copy_nonoverlapping(hdr.as_ptr(), (data_pa + 0x100) as *mut u8, hdr.len());
        (domain_as, code_pa, data_pa)
    };

    unsafe {
        if let Err(e) = domain_as.map_user_page_4k(USER_CODE_VA, code_pa, UserPageProt::ExecuteRead)
        {
            let pml4_e1 = *((domain_as.pml4_phys() as *const u64).add(1));
            serial_println!(
                "COSM-CPL3: {} FAIL map_code={:?} va=0x{:x} pml4[1]=0x{:x} pml4=0x{:x}",
                label,
                e,
                USER_CODE_VA,
                pml4_e1,
                domain_as.pml4_phys()
            );
            return None;
        }
        if let Err(e) = domain_as.map_user_page_4k(USER_DATA_VA, data_pa, UserPageProt::ReadWrite) {
            serial_println!("COSM-CPL3: {} FAIL map_data={:?}", label, e);
            return None;
        }
    }

    let domain_cr3 = domain_as.pml4_phys();
    unsafe {
        asm!(
            "push rbx",
            "push rbp",
            "push r12",
            "push r13",
            "push r14",
            "push r15",
            "mov [rip + {saved_rsp}], rsp",
            "lea rax, [rip + 2f]",
            "mov [rip + {saved_rip}], rax",
            "mov cr3, {domain_cr3}",
            // Build IRETQ frame to enter CPL3 cleanly.
            "push {user_ss}",
            "push {user_rsp}",
            "push 0x202",          // RFLAGS: reserved bit 1 + IF=1
            "push {user_cs}",
            "push {user_rip}",
            "mov rdi, {req_va}",
            "mov rsi, {req_len}",
            "mov rdx, {reply_va}",
            "mov r10, {reply_cap}",
            "iretq",
            "2:",
            "pop r15",
            "pop r14",
            "pop r13",
            "pop r12",
            "pop rbp",
            "pop rbx",
            saved_rsp = sym SAVED_KERNEL_RSP,
            saved_rip = sym SAVED_KERNEL_RIP,
            domain_cr3 = in(reg) domain_cr3,
            user_ss = const USER_DATA_SEL,
            user_rsp = in(reg) USER_STACK_TOP,
            user_cs = const USER_CODE_SEL,
            user_rip = in(reg) USER_CODE_VA,
            req_va = const USER_REQ_VA,
            req_len = const TUFF_CALL_HEADER_LEN as u64,
            reply_va = const USER_REPLY_VA,
            reply_cap = const 64u64,
            out("rax") _,
            out("rdi") _,
            out("rsi") _,
            out("rdx") _,
            out("r10") _,
        );
    }

    // Reclaim user mappings from this isolated domain address space.
    unsafe {
        let _ = domain_as.unmap_user_page_4k(USER_CODE_VA);
        let _ = domain_as.unmap_user_page_4k(USER_DATA_VA);
    }

    let ok = SYSCALL_OK.load(Ordering::SeqCst);
    let fault_ok = FAULT_CONTAINED.load(Ordering::SeqCst);
    let status = LAST_REPLY_STATUS.load(Ordering::SeqCst) as u32 as i32;
    let epoch = LAST_REPLY_EPOCH.load(Ordering::SeqCst);
    if !ok {
        return Some((status, epoch, false));
    }
    Some((status, epoch, fault_ok))
}

pub fn run_probe() {
    serial_println!("COSM-CPL3: PROBE START");

    unsafe {
        let mut cur_cr3: u64;
        asm!("mov {}, cr3", out(reg) cur_cr3, options(nomem, nostack, preserves_flags));
        SAVED_KERNEL_CR3 = cur_cr3;
        SYSCALL_KSTACK_TOP =
            (core::ptr::addr_of!(SYSCALL_KSTACK) as u64 + KSTACK_SIZE as u64) & !0xFu64;
        enable_syscall_msrs();
    }

    interrupts::set_user_fault_handler(Some(probe_user_fault_handler));

    let (d1_status, d1_epoch, d1_fault) = match run_single_domain("DOMAIN1", PROBE_DOMAIN_EPOCH) {
        Some(v) => v,
        None => {
            interrupts::set_user_fault_handler(None);
            return;
        }
    };
    serial_println!(
        "COSM-CPL3: DOMAIN1 SYSCALL_REPLY status={} epoch=0x{:x} faults={}",
        d1_status,
        d1_epoch,
        interrupts::user_fault_count()
    );

    // Independent recovery: advance domain_epoch to invalidate stale domain references.
    let new_domain_epoch = PROBE_DOMAIN_EPOCH + 1;
    CURRENT_DOMAIN_EPOCH.store(new_domain_epoch, Ordering::SeqCst);
    serial_println!(
        "COSM-CPL3: DOMAIN1 RECOVERED old_epoch={} new_epoch={}",
        PROBE_DOMAIN_EPOCH,
        new_domain_epoch
    );

    // Verify stale domain_epoch is rejected fail-closed with STATUS_ACCESS_DENIED.
    let stale_req = build_query_header(PROBE_BOOT_EPOCH, PROBE_DOMAIN_EPOCH, 2);
    let mut stale_reply = [0u8; 64];
    let ctx = KernelCallContext {
        boot_epoch: PROBE_BOOT_EPOCH,
        domain_epoch: new_domain_epoch,
        authority_epoch: PROBE_AUTHORITY_EPOCH,
    };
    let n = dispatch_tuff_call(&ctx, &stale_req, &mut stale_reply);
    let stale_status = if n >= 12 {
        i32::from_le_bytes([stale_reply[8], stale_reply[9], stale_reply[10], stale_reply[11]])
    } else {
        0
    };
    serial_println!("COSM-CPL3: STALE_EPOCH_REJECTED status={}", stale_status);
    let stale_rejected = stale_status == (0xC000_0022u32 as i32);

    // Launch Domain #2 cleanly under the new domain_epoch.
    let (d2_status, d2_epoch, d2_fault) = match run_single_domain("DOMAIN2", new_domain_epoch) {
        Some(v) => v,
        None => {
            interrupts::set_user_fault_handler(None);
            return;
        }
    };
    serial_println!(
        "COSM-CPL3: DOMAIN2 SYSCALL_REPLY status={} epoch=0x{:x} faults={}",
        d2_status,
        d2_epoch,
        interrupts::user_fault_count()
    );

    let d1_ok = d1_status == 0 && d1_epoch == PROBE_AUTHORITY_EPOCH && d1_fault;
    let d2_ok = d2_status == 0 && d2_epoch == PROBE_AUTHORITY_EPOCH && d2_fault;
    if d1_ok && stale_rejected && d2_ok {
        serial_println!(
            "COSM-CPL3: PROBE PASS syscall_ok=1 fault_contained=1 recovered=1 stale_rejected=1 domain2_ok=1 kernel_alive=1"
        );
    } else {
        serial_println!(
            "COSM-CPL3: PROBE FAIL d1_ok={} stale_rejected={} d2_ok={}",
            d1_ok as u8,
            stale_rejected as u8,
            d2_ok as u8
        );
    }
    interrupts::set_user_fault_handler(None);
}
