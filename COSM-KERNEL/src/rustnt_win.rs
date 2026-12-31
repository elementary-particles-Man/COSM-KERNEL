//! RustNT Windows console stage hosted inside the COSM-KERNEL body.
//!
//! Loads a Windows PE32+ console payload from the boot volume through the UEFI
//! SimpleFileSystem protocol, maps it with the shared clean-room `pe-runtime`
//! loader, resolves the minimal kernel32 surface to COSM-KERNEL stubs, and
//! executes the PE32+ entry point. No Microsoft loader or OS DLL is used.

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use pe_runtime::{load_pe, LoadError, IMAGE_CAP, IMAGE_PAGES};
use uefi::prelude::*;
use uefi::proto::media::file::{File, FileAttribute, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;

const STD_OUTPUT_HANDLE: i32 = -11;
const STD_ERROR_HANDLE: i32 = -12;
const STD_OUTPUT_TOKEN: u64 = 0x1001;
const STD_ERROR_TOKEN: u64 = 0x1002;
const PROCESS_HEAP_TOKEN: u64 = 0x2001;
const KERNEL32_MODULE_BASE: u64 = 0x7FFE_0000_0000;
const MAIN_MODULE_BASE: u64 = 0x0000_0140_0000_0000;
const EXPECTED_EXIT_CODE: u64 = 42;

const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
const ERROR_INVALID_PARAMETER: u32 = 87;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
const ERROR_PROC_NOT_FOUND: u32 = 127;
const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
const FILE_TYPE_CHAR: u32 = 2;
const FILE_TYPE_UNKNOWN: u32 = 0;
const MEM_RELEASE: u32 = 0x0000_8000;
const PAGE_SIZE: usize = 4096;
const HEAP_CAP: usize = 64 * 1024;
const VM_CAP: usize = 64 * 1024;

const CMDLINE: &[u8] = b"winpe_cui.exe --cosm\0";
const ENV_COSM: &[u8] = b"COSM";
const ENV_RUSTNT: &[u8] = b"RUSTNT";
const ENV_COSM_VALUE: &[u8] = b"sovereign";
const ENV_RUSTNT_VALUE: &[u8] = b"winpe";

static LAST_ERROR: AtomicU32 = AtomicU32::new(0);
static TICK_MS: AtomicU64 = AtomicU64::new(1000);
static HEAP_OFF: AtomicUsize = AtomicUsize::new(0);
static VM_OFF: AtomicUsize = AtomicUsize::new(0);
static mut PE_FILE_BUF: [u8; IMAGE_CAP] = [0; IMAGE_CAP];

#[repr(align(16))]
struct AlignedHeap([u8; HEAP_CAP]);
static mut HEAP_BUF: AlignedHeap = AlignedHeap([0; HEAP_CAP]);

#[repr(align(4096))]
struct AlignedVm([u8; VM_CAP]);
static mut VM_BUF: AlignedVm = AlignedVm([0; VM_CAP]);

#[repr(C)]
struct SavedContext {
    rsp: u64,
    rip: u64,
}

static mut SAVED_CONTEXT: SavedContext = SavedContext { rsp: 0, rip: 0 };

core::arch::global_asm!(
    ".global cosm_enter_pe",
    "cosm_enter_pe:",
    // Win64 ABI: rcx = entry address, rdx = *mut SavedContext.
    "push rbp",
    "push rbx",
    "push rdi",
    "push rsi",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    // Entry rsp is 8 mod 16; 8 pushes keep it 8 mod 16.
    "sub rsp, 8",
    "mov [rdx], rsp",
    "lea rax, [rip + .Lcosm_pe_resume]",
    "mov [rdx + 8], rax",
    "call rcx",
    "add rsp, 8",
    "jmp .Lcosm_pe_done",
    ".Lcosm_pe_resume:",
    "add rsp, 8",
    ".Lcosm_pe_done:",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rsi",
    "pop rdi",
    "pop rbx",
    "pop rbp",
    "ret",
);

extern "efiapi" {
    fn cosm_enter_pe(entry: u64, ctx: *mut SavedContext) -> u64;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsoleError {
    FileSystem,
    OpenFile,
    ReadFile,
    TooLarge,
    Allocate,
    BadPeHeader,
    NotPe32Plus,
    ImageTooLarge,
    UnresolvedImport,
}

impl From<LoadError> for ConsoleError {
    fn from(e: LoadError) -> Self {
        match e {
            LoadError::BadPeHeader => ConsoleError::BadPeHeader,
            LoadError::NotPe32Plus => ConsoleError::NotPe32Plus,
            LoadError::ImageTooLarge => ConsoleError::ImageTooLarge,
            LoadError::UnresolvedImport => ConsoleError::UnresolvedImport,
        }
    }
}

fn write_serial_bytes(bytes: &[u8]) {
    let port = cosm_kernel::serial::COM1.lock();
    for &b in bytes {
        if b == b'\n' {
            port.write_byte(b'\r');
        }
        port.write_byte(b);
    }
}

fn cstr_bytes<'a>(ptr: *const u8, max: usize) -> Option<&'a [u8]> {
    if ptr.is_null() {
        return None;
    }
    let mut len = 0usize;
    while len < max {
        let b = unsafe { *ptr.add(len) };
        if b == 0 {
            return Some(unsafe { core::slice::from_raw_parts(ptr, len) });
        }
        len += 1;
    }
    None
}

fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    pe_runtime::ascii_eq_ignore_case(a, b)
}

fn env_lookup(name: &[u8]) -> Option<&'static [u8]> {
    if ascii_eq_ignore_case(name, ENV_COSM) {
        Some(ENV_COSM_VALUE)
    } else if ascii_eq_ignore_case(name, ENV_RUSTNT) {
        Some(ENV_RUSTNT_VALUE)
    } else {
        None
    }
}

#[no_mangle]
pub extern "win64" fn k32_set_last_error(code: u32) {
    LAST_ERROR.store(code, Ordering::SeqCst);
}

#[no_mangle]
pub extern "win64" fn k32_get_last_error() -> u32 {
    LAST_ERROR.load(Ordering::SeqCst)
}

#[no_mangle]
pub extern "win64" fn k32_get_std_handle(which: i32) -> u64 {
    match which {
        STD_OUTPUT_HANDLE => STD_OUTPUT_TOKEN,
        STD_ERROR_HANDLE => STD_ERROR_TOKEN,
        _ => u64::MAX,
    }
}

#[no_mangle]
pub extern "win64" fn k32_get_file_type(handle: u64) -> u32 {
    if handle == STD_OUTPUT_TOKEN || handle == STD_ERROR_TOKEN {
        FILE_TYPE_CHAR
    } else {
        FILE_TYPE_UNKNOWN
    }
}

#[no_mangle]
pub extern "win64" fn k32_write_file(
    handle: u64,
    buf: *const u8,
    num_bytes: u32,
    written: *mut u32,
    _overlapped: *mut u8,
) -> i32 {
    if (handle == STD_OUTPUT_TOKEN || handle == STD_ERROR_TOKEN) && !buf.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(buf, num_bytes as usize) };
        write_serial_bytes(slice);
        if !written.is_null() {
            unsafe { *written = num_bytes };
        }
        1
    } else {
        if !written.is_null() {
            unsafe { *written = 0 };
        }
        0
    }
}

#[no_mangle]
pub extern "win64" fn k32_write_console_a(
    handle: u64,
    buf: *const u8,
    num_chars: u32,
    written: *mut u32,
    _reserved: *mut u8,
) -> i32 {
    k32_write_file(handle, buf, num_chars, written, core::ptr::null_mut())
}

#[no_mangle]
pub extern "win64" fn k32_get_command_line_a() -> *mut u8 {
    CMDLINE.as_ptr() as *mut u8
}

#[no_mangle]
pub extern "win64" fn k32_get_environment_variable_a(
    name: *const u8,
    buf: *mut u8,
    size: u32,
) -> u32 {
    let name_bytes = match cstr_bytes(name, 128) {
        Some(v) => v,
        None => {
            LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
            return 0;
        }
    };
    let value = match env_lookup(name_bytes) {
        Some(v) => v,
        None => {
            LAST_ERROR.store(ERROR_ENVVAR_NOT_FOUND, Ordering::SeqCst);
            return 0;
        }
    };
    let needed = (value.len() + 1) as u32;
    if buf.is_null() || size == 0 {
        return needed;
    }
    if size < needed {
        LAST_ERROR.store(ERROR_INSUFFICIENT_BUFFER, Ordering::SeqCst);
        return needed;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(value.as_ptr(), buf, value.len());
        *buf.add(value.len()) = 0;
    }
    value.len() as u32
}

#[no_mangle]
pub extern "win64" fn k32_get_current_process_id() -> u32 {
    4
}

#[no_mangle]
pub extern "win64" fn k32_get_current_thread_id() -> u32 {
    1
}

#[no_mangle]
pub extern "win64" fn k32_get_tick_count() -> u32 {
    (TICK_MS.load(Ordering::SeqCst) & 0xFFFF_FFFF) as u32
}

#[no_mangle]
pub extern "win64" fn k32_sleep(ms: u32) {
    TICK_MS.fetch_add(ms as u64, Ordering::SeqCst);
    // Deterministic virtual clock: a short spin models scheduling latency
    // without depending on hardware timer calibration.
    for _ in 0..10_000 {
        core::hint::spin_loop();
    }
}

#[no_mangle]
pub extern "win64" fn k32_get_process_heap() -> u64 {
    PROCESS_HEAP_TOKEN
}

#[no_mangle]
pub extern "win64" fn k32_heap_alloc(_heap: u64, _flags: u32, bytes: u64) -> *mut u8 {
    if bytes == 0 || bytes > HEAP_CAP as u64 {
        LAST_ERROR.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let size = (bytes as usize + 15) & !15;
    let mut off = HEAP_OFF.load(Ordering::SeqCst);
    loop {
        if off + size > HEAP_CAP {
            LAST_ERROR.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
        match HEAP_OFF.compare_exchange(off, off + size, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(v) => off = v,
        }
    }
    let base = core::ptr::addr_of_mut!(HEAP_BUF) as *mut u8;
    let ptr = unsafe { base.add(off) };
    unsafe { core::ptr::write_bytes(ptr, 0, size) };
    ptr
}

#[no_mangle]
pub extern "win64" fn k32_heap_free(_heap: u64, _flags: u32, _mem: *mut u8) -> i32 {
    1
}

#[no_mangle]
pub extern "win64" fn k32_virtual_alloc(
    _addr: *mut u8,
    size: u64,
    _alloc_type: u32,
    _protect: u32,
) -> *mut u8 {
    if size == 0 {
        LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let pages = match (size as usize).checked_add(PAGE_SIZE - 1) {
        Some(v) => v / PAGE_SIZE,
        None => {
            LAST_ERROR.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
    };
    let bytes = pages * PAGE_SIZE;
    if bytes > VM_CAP {
        LAST_ERROR.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let mut off = VM_OFF.load(Ordering::SeqCst);
    loop {
        if off + bytes > VM_CAP {
            LAST_ERROR.store(ERROR_NOT_ENOUGH_MEMORY, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
        match VM_OFF.compare_exchange(off, off + bytes, Ordering::SeqCst, Ordering::SeqCst) {
            Ok(_) => break,
            Err(v) => off = v,
        }
    }
    let base = core::ptr::addr_of_mut!(VM_BUF) as *mut u8;
    let ptr = unsafe { base.add(off) };
    unsafe { core::ptr::write_bytes(ptr, 0, bytes) };
    ptr
}

#[no_mangle]
pub extern "win64" fn k32_virtual_free(addr: *mut u8, _size: u64, free_type: u32) -> i32 {
    let base = core::ptr::addr_of_mut!(VM_BUF) as *mut u8 as usize;
    let p = addr as usize;
    if free_type == MEM_RELEASE && p >= base && p < base + VM_CAP {
        1
    } else {
        LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
        0
    }
}

#[no_mangle]
pub extern "win64" fn k32_get_module_handle_a(name: *const u8) -> u64 {
    if name.is_null() {
        return MAIN_MODULE_BASE;
    }
    match cstr_bytes(name, 128) {
        Some(v) if ascii_eq_ignore_case(v, b"kernel32.dll") => KERNEL32_MODULE_BASE,
        Some(v) if ascii_eq_ignore_case(v, b"winpe_cui.exe") => MAIN_MODULE_BASE,
        _ => {
            LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
            0
        }
    }
}

#[no_mangle]
pub extern "win64" fn k32_get_proc_address(module: u64, name: *const u8) -> *mut u8 {
    if module != KERNEL32_MODULE_BASE {
        LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let name_bytes = match cstr_bytes(name, 128) {
        Some(v) => v,
        None => {
            LAST_ERROR.store(ERROR_INVALID_PARAMETER, Ordering::SeqCst);
            return core::ptr::null_mut();
        }
    };
    match resolve_kernel32(b"kernel32.dll", name_bytes) {
        Some(addr) => addr as *mut u8,
        None => {
            LAST_ERROR.store(ERROR_PROC_NOT_FOUND, Ordering::SeqCst);
            core::ptr::null_mut()
        }
    }
}

#[no_mangle]
pub extern "win64" fn k32_exit_process(code: u32) -> ! {
    let saved_ptr = core::ptr::addr_of!(SAVED_CONTEXT) as *const u64;
    let saved_rsp = unsafe { core::ptr::read_volatile(saved_ptr) };
    let saved_rip = unsafe { core::ptr::read_volatile(saved_ptr.add(1)) };
    unsafe {
        core::arch::asm!(
            "mov rsp, r10",
            "mov rax, r11",
            "jmp r8",
            in("r10") saved_rsp,
            in("r11") code as u64,
            in("r8") saved_rip,
            options(noreturn)
        );
    }
}

fn resolve_kernel32(dll: &[u8], func: &[u8]) -> Option<u64> {
    if !pe_runtime::ascii_eq_ignore_case(dll, b"kernel32.dll") {
        return None;
    }
    match func {
        b"SetLastError" => Some(k32_set_last_error as *const () as u64),
        b"GetLastError" => Some(k32_get_last_error as *const () as u64),
        b"GetStdHandle" => Some(k32_get_std_handle as *const () as u64),
        b"GetFileType" => Some(k32_get_file_type as *const () as u64),
        b"WriteFile" => Some(k32_write_file as *const () as u64),
        b"WriteConsoleA" => Some(k32_write_console_a as *const () as u64),
        b"GetCommandLineA" => Some(k32_get_command_line_a as *const () as u64),
        b"GetEnvironmentVariableA" => Some(k32_get_environment_variable_a as *const () as u64),
        b"GetCurrentProcessId" => Some(k32_get_current_process_id as *const () as u64),
        b"GetCurrentThreadId" => Some(k32_get_current_thread_id as *const () as u64),
        b"GetTickCount" => Some(k32_get_tick_count as *const () as u64),
        b"Sleep" => Some(k32_sleep as *const () as u64),
        b"GetProcessHeap" => Some(k32_get_process_heap as *const () as u64),
        b"HeapAlloc" => Some(k32_heap_alloc as *const () as u64),
        b"HeapFree" => Some(k32_heap_free as *const () as u64),
        b"VirtualAlloc" => Some(k32_virtual_alloc as *const () as u64),
        b"VirtualFree" => Some(k32_virtual_free as *const () as u64),
        b"GetModuleHandleA" => Some(k32_get_module_handle_a as *const () as u64),
        b"GetProcAddress" => Some(k32_get_proc_address as *const () as u64),
        b"ExitProcess" => Some(k32_exit_process as *const () as u64),
        _ => None,
    }
}

fn read_disk_pe(bt: &BootServices) -> Result<&'static [u8], ConsoleError> {
    let sfs_handle = bt
        .get_handle_for_protocol::<SimpleFileSystem>()
        .map_err(|_| ConsoleError::FileSystem)?;
    let mut sfs = bt
        .open_protocol_exclusive::<SimpleFileSystem>(sfs_handle)
        .map_err(|_| ConsoleError::FileSystem)?;
    let mut root = sfs.open_volume().map_err(|_| ConsoleError::FileSystem)?;
    let path = uefi::cstr16!("\\EFI\\RustNT\\hello_win.exe");
    let file = root
        .open(path, FileMode::Read, FileAttribute::empty())
        .map_err(|_| ConsoleError::OpenFile)?;
    let mut regular = file.into_regular_file().ok_or(ConsoleError::OpenFile)?;
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(PE_FILE_BUF) };
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            let mut probe = [0u8; 1];
            match regular.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => return Err(ConsoleError::TooLarge),
                Err(_) => return Err(ConsoleError::ReadFile),
            }
        }
        let n = regular
            .read(&mut buf[total..])
            .map_err(|_| ConsoleError::ReadFile)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    if total == 0 {
        return Err(ConsoleError::ReadFile);
    }
    Ok(&buf[..total])
}

pub fn run_console(system_table: &SystemTable<Boot>) -> Result<u64, ConsoleError> {
    let bt = system_table.boot_services();
    let pe = read_disk_pe(bt)?;
    serial_println!("COSM-RUSTNT: DISK PE LOADED size={}", pe.len());

    let load_addr = bt
        .allocate_pages(
            uefi::table::boot::AllocateType::AnyPages,
            uefi::table::boot::MemoryType::LOADER_CODE,
            IMAGE_PAGES,
        )
        .map_err(|_| ConsoleError::Allocate)?;
    let image = unsafe { core::slice::from_raw_parts_mut(load_addr as *mut u8, IMAGE_CAP) };
    let loaded = load_pe(pe, image, load_addr, resolve_kernel32)?;
    serial_println!(
        "COSM-RUSTNT: PE MAPPED entry=0x{:x} base=0x{:x} size={}",
        load_addr.wrapping_add(loaded.entry_rva as u64),
        loaded.image_base,
        loaded.size_of_image
    );

    let entry = load_addr.wrapping_add(loaded.entry_rva as u64);
    serial_println!("COSM-RUSTNT: JUMP PE32+ ENTRY");
    let ret = unsafe { cosm_enter_pe(entry, core::ptr::addr_of_mut!(SAVED_CONTEXT)) };
    if ret == EXPECTED_EXIT_CODE {
        serial_println!("COSM-RUSTNT: WIN_CONSOLE_PASS ret={}", ret);
    } else {
        serial_println!("COSM-RUSTNT: WIN_CONSOLE_FAIL ret={}", ret);
    }
    Ok(ret)
}
