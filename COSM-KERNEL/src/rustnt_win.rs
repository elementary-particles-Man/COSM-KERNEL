//! RustNT Windows console stage hosted inside the COSM-KERNEL body.
//!
//! Loads `\EFI\RustNT\hello_win.exe` from the boot volume through the UEFI
//! SimpleFileSystem protocol, maps it with the shared clean-room
//! `pe-runtime` loader, resolves the minimal kernel32 surface to COSM-KERNEL
//! stubs, and executes the PE32+ entry point. No Microsoft loader or OS DLL
//! is used.

use core::sync::atomic::{AtomicU32, Ordering};
use pe_runtime::{load_pe, LoadError, IMAGE_CAP, IMAGE_PAGES};
use uefi::prelude::*;
use uefi::proto::media::file::{File, FileAttribute, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;

const STD_OUTPUT_HANDLE: i32 = -11;
const STD_ERROR_HANDLE: i32 = -12;
const STD_OUTPUT_TOKEN: u64 = 0x1001;
const STD_ERROR_TOKEN: u64 = 0x1002;
const EXPECTED_EXIT_CODE: u64 = 42;

static LAST_ERROR: AtomicU32 = AtomicU32::new(0);
static mut PE_FILE_BUF: [u8; IMAGE_CAP] = [0; IMAGE_CAP];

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
        b"WriteFile" => Some(k32_write_file as *const () as u64),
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
