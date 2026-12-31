//! RustNT Windows console stage hosted inside the COSM-KERNEL body.
//!
//! Loads our own clean-room `kernel32.dll` PE32+ image from the boot volume,
//! maps it with the shared `pe-runtime` loader, calls its `DllMain` and
//! `CosmDllAttach` exports, then loads the application PE and resolves its
//! imports strictly from that DLL's export table. No Microsoft loader, OS DLL,
//! or built-in API fallback is used.

use core::sync::atomic::{AtomicU64, Ordering};
use pe_runtime::{find_export, load_pe, LoadError, IMAGE_CAP, IMAGE_PAGES};
use uefi::prelude::*;
use uefi::proto::media::file::{File, FileAttribute, FileMode};
use uefi::proto::media::fs::SimpleFileSystem;

const EXPECTED_EXIT_CODE: u64 = 42;
const DLL_ATTACH_REASON: u32 = 1;

#[repr(C)]
struct HostServices {
    exit_process: extern "win64" fn(u32) -> !,
    create_surface: extern "win64" fn(i32, i32, u32, u32, *const u8, u32, *const u8, u32) -> u64,
    destroy_surface: extern "win64" fn(u64) -> i32,
    show_window: extern "win64" fn(u64, i32) -> i32,
    is_visible: extern "win64" fn(u64) -> i32,
    get_client_rect: extern "win64" fn(u64, *mut i32) -> i32,
    begin_paint: extern "win64" fn(u64) -> u64,
    end_paint: extern "win64" fn(u64) -> i32,
    gdi_fill: extern "win64" fn(u64, i32, i32, i32, i32, u32) -> i32,
    gdi_text: extern "win64" fn(u64, i32, i32, u32, *const u8, u32) -> i32,
    post_message: extern "win64" fn(u64, u32, u64, u64) -> i32,
    send_message: extern "win64" fn(u64, u32, u64, u64) -> u64,
    set_timer: extern "win64" fn(u64, u64, u32, *const u8) -> u64,
    kill_timer: extern "win64" fn(u64, u64) -> i32,
}

static HOST_SERVICES: HostServices = HostServices {
    exit_process: host_exit_process,
    create_surface: crate::rustnt_xwin::cb_create_surface,
    destroy_surface: crate::rustnt_xwin::cb_destroy_surface,
    show_window: crate::rustnt_xwin::cb_show_window,
    is_visible: crate::rustnt_xwin::cb_is_visible,
    get_client_rect: crate::rustnt_xwin::cb_get_client_rect,
    begin_paint: crate::rustnt_xwin::cb_begin_paint,
    end_paint: crate::rustnt_xwin::cb_end_paint,
    gdi_fill: crate::rustnt_xwin::cb_gdi_fill,
    gdi_text: crate::rustnt_xwin::cb_gdi_text,
    post_message: crate::rustnt_xwin::cb_post_message,
    send_message: crate::rustnt_xwin::cb_send_message,
    set_timer: crate::rustnt_xwin::cb_set_timer,
    kill_timer: crate::rustnt_xwin::cb_kill_timer,
};

static KERNEL32_DLL_BASE: AtomicU64 = AtomicU64::new(0);
static USER32_DLL_BASE: AtomicU64 = AtomicU64::new(0);
static GDI32_DLL_BASE: AtomicU64 = AtomicU64::new(0);
static mut PE_FILE_BUF: [u8; IMAGE_CAP] = [0; IMAGE_CAP];
static mut DLL_FILE_BUF: [u8; IMAGE_CAP] = [0; IMAGE_CAP];
const MANIFEST_CAP: usize = 4096;
const SIG_CAP: usize = 256;
const KEY_CAP: usize = 128;
static mut MANIFEST_BUF: [u8; MANIFEST_CAP] = [0; MANIFEST_CAP];
static mut SIG_BUF: [u8; SIG_CAP] = [0; SIG_CAP];
static mut KEY_BUF: [u8; KEY_CAP] = [0; KEY_CAP];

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
    DllOpen,
    DllRead,
    DllTooLarge,
    DllAllocate,
    DllBadPeHeader,
    DllNotPe32Plus,
    DllImageTooLarge,
    DllUnresolvedImport,
    DllAttachMissing,
    PkgFileMissing,
    PkgManifestInvalid,
    PkgManifestSchema,
    PkgKeyInvalid,
    PkgKeyMismatch,
    PkgSigInvalid,
    PkgBadSignature,
    PkgSizeMismatch,
    PkgHashMismatch,
}

fn map_pkg_error(e: crate::rustnt_pkg::PkgError) -> ConsoleError {
    use crate::rustnt_pkg::PkgError;
    match e {
        PkgError::ManifestInvalid => ConsoleError::PkgManifestInvalid,
        PkgError::ManifestSchema => ConsoleError::PkgManifestSchema,
        PkgError::KeyInvalid => ConsoleError::PkgKeyInvalid,
        PkgError::KeyMismatch => ConsoleError::PkgKeyMismatch,
        PkgError::SigInvalid => ConsoleError::PkgSigInvalid,
        PkgError::BadSignature => ConsoleError::PkgBadSignature,
        PkgError::SizeMismatch => ConsoleError::PkgSizeMismatch,
        PkgError::HashMismatch => ConsoleError::PkgHashMismatch,
    }
}

fn map_load_error(e: LoadError, dll: bool) -> ConsoleError {
    match (e, dll) {
        (LoadError::BadPeHeader, false) => ConsoleError::BadPeHeader,
        (LoadError::NotPe32Plus, false) => ConsoleError::NotPe32Plus,
        (LoadError::ImageTooLarge, false) => ConsoleError::ImageTooLarge,
        (LoadError::UnresolvedImport, false) => ConsoleError::UnresolvedImport,
        (LoadError::BadPeHeader, true) => ConsoleError::DllBadPeHeader,
        (LoadError::NotPe32Plus, true) => ConsoleError::DllNotPe32Plus,
        (LoadError::ImageTooLarge, true) => ConsoleError::DllImageTooLarge,
        (LoadError::UnresolvedImport, true) => ConsoleError::DllUnresolvedImport,
    }
}

extern "win64" fn host_exit_process(code: u32) -> ! {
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

fn resolve_none(_dll: &[u8], _func: &[u8]) -> Option<u64> {
    None
}

fn resolve_import(dll: &[u8], func: &[u8]) -> Option<u64> {
    let base = if pe_runtime::ascii_eq_ignore_case(dll, b"kernel32.dll") {
        KERNEL32_DLL_BASE.load(Ordering::SeqCst)
    } else if pe_runtime::ascii_eq_ignore_case(dll, b"user32.dll") {
        USER32_DLL_BASE.load(Ordering::SeqCst)
    } else if pe_runtime::ascii_eq_ignore_case(dll, b"gdi32.dll") {
        GDI32_DLL_BASE.load(Ordering::SeqCst)
    } else {
        return None;
    };
    if base == 0 {
        return None;
    }
    let image = unsafe { core::slice::from_raw_parts(base as *const u8, IMAGE_CAP) };
    find_export(image, base, func)
}

fn read_disk_file(
    bt: &BootServices,
    path: &uefi::CStr16,
    buf: &'static mut [u8],
    dll: bool,
) -> Result<&'static [u8], ConsoleError> {
    let open_err = if dll {
        ConsoleError::DllOpen
    } else {
        ConsoleError::OpenFile
    };
    let read_err = if dll {
        ConsoleError::DllRead
    } else {
        ConsoleError::ReadFile
    };
    let large_err = if dll {
        ConsoleError::DllTooLarge
    } else {
        ConsoleError::TooLarge
    };
    let sfs_handle = bt
        .get_handle_for_protocol::<SimpleFileSystem>()
        .map_err(|_| ConsoleError::FileSystem)?;
    let mut sfs = bt
        .open_protocol_exclusive::<SimpleFileSystem>(sfs_handle)
        .map_err(|_| ConsoleError::FileSystem)?;
    let mut root = sfs.open_volume().map_err(|_| ConsoleError::FileSystem)?;
    let file = root
        .open(path, FileMode::Read, FileAttribute::empty())
        .map_err(|_| open_err)?;
    let mut regular = file.into_regular_file().ok_or(open_err)?;
    let mut total = 0usize;
    loop {
        if total == buf.len() {
            let mut probe = [0u8; 1];
            match regular.read(&mut probe) {
                Ok(0) => break,
                Ok(_) => return Err(large_err),
                Err(_) => return Err(read_err),
            }
        }
        let n = regular.read(&mut buf[total..]).map_err(|_| read_err)?;
        if n == 0 {
            break;
        }
        total += n;
    }
    if total == 0 {
        return Err(read_err);
    }
    Ok(&buf[..total])
}

fn load_own_dll(
    bt: &BootServices,
    path: &uefi::CStr16,
    base_slot: &AtomicU64,
    required: bool,
) -> Result<(), ConsoleError> {
    let dll_buf = unsafe { &mut *core::ptr::addr_of_mut!(DLL_FILE_BUF) };
    let pe = match read_disk_file(bt, path, dll_buf, true) {
        Ok(pe) => pe,
        Err(ConsoleError::DllOpen) if !required => return Ok(()),
        Err(e) => return Err(e),
    };
    serial_println!("COSM-RUSTNT: OWN DLL FILE size={}", pe.len());

    let load_addr = bt
        .allocate_pages(
            uefi::table::boot::AllocateType::AnyPages,
            uefi::table::boot::MemoryType::LOADER_CODE,
            IMAGE_PAGES,
        )
        .map_err(|_| ConsoleError::DllAllocate)?;
    let image = unsafe { core::slice::from_raw_parts_mut(load_addr as *mut u8, IMAGE_CAP) };
    let loaded =
        load_pe(pe, image, load_addr, resolve_none).map_err(|e| map_load_error(e, true))?;
    base_slot.store(load_addr, Ordering::SeqCst);
    serial_println!(
        "COSM-RUSTNT: OWN DLL MAPPED base=0x{:x} size={}",
        load_addr,
        loaded.size_of_image
    );

    type DllEntry = unsafe extern "win64" fn(u64, u32, u64) -> u32;
    let entry_addr = load_addr.wrapping_add(loaded.entry_rva as u64);
    let entry: DllEntry = unsafe { core::mem::transmute(entry_addr) };
    let ok = unsafe { entry(load_addr, DLL_ATTACH_REASON, 0) };
    if ok == 0 {
        return Err(ConsoleError::DllBadPeHeader);
    }

    let attach_addr =
        find_export(image, load_addr, b"CosmDllAttach").ok_or(ConsoleError::DllAttachMissing)?;
    type DllAttach = unsafe extern "win64" fn(u64, *const HostServices);
    let attach: DllAttach = unsafe { core::mem::transmute(attach_addr) };
    unsafe { attach(load_addr, &HOST_SERVICES) };
    serial_println!("COSM-RUSTNT: OWN DLL ATTACHED base=0x{:x}", load_addr);
    Ok(())
}

pub fn run_console(system_table: &SystemTable<Boot>) -> Result<u64, ConsoleError> {
    let bt = system_table.boot_services();
    load_own_dll(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\kernel32.dll"),
        &KERNEL32_DLL_BASE,
        true,
    )?;
    load_own_dll(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\user32.dll"),
        &USER32_DLL_BASE,
        false,
    )?;
    load_own_dll(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\gdi32.dll"),
        &GDI32_DLL_BASE,
        false,
    )?;

    let path = uefi::cstr16!("\\EFI\\RustNT\\hello_win.exe");
    let app_buf = unsafe { &mut *core::ptr::addr_of_mut!(PE_FILE_BUF) };
    let pe = read_disk_file(bt, path, app_buf, false)?;
    serial_println!("COSM-RUSTNT: DISK PE LOADED size={}", pe.len());

    let manifest_opt = match read_disk_file(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\manifest.json"),
        unsafe { &mut *core::ptr::addr_of_mut!(MANIFEST_BUF) },
        false,
    ) {
        Ok(b) => Some(b),
        Err(ConsoleError::OpenFile) => None,
        Err(e) => return Err(e),
    };
    let sig_opt = match read_disk_file(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\signature.ed25519"),
        unsafe { &mut *core::ptr::addr_of_mut!(SIG_BUF) },
        false,
    ) {
        Ok(b) => Some(b),
        Err(ConsoleError::OpenFile) => None,
        Err(e) => return Err(e),
    };
    let key_opt = match read_disk_file(
        bt,
        uefi::cstr16!("\\EFI\\RustNT\\verify.key"),
        unsafe { &mut *core::ptr::addr_of_mut!(KEY_BUF) },
        false,
    ) {
        Ok(b) => Some(b),
        Err(ConsoleError::OpenFile) => None,
        Err(e) => return Err(e),
    };

    match (manifest_opt, sig_opt, key_opt) {
        (None, None, None) => {}
        (Some(manifest), Some(sig), Some(key)) => {
            crate::rustnt_pkg::verify_signed_package(pe, manifest, sig, key)
                .map_err(map_pkg_error)?;
            serial_println!("COSM-RUSTNT: PKG VERIFIED");
        }
        _ => return Err(ConsoleError::PkgFileMissing),
    }

    let load_addr = bt
        .allocate_pages(
            uefi::table::boot::AllocateType::AnyPages,
            uefi::table::boot::MemoryType::LOADER_CODE,
            IMAGE_PAGES,
        )
        .map_err(|_| ConsoleError::Allocate)?;
    let image = unsafe { core::slice::from_raw_parts_mut(load_addr as *mut u8, IMAGE_CAP) };
    let loaded =
        load_pe(pe, image, load_addr, resolve_import).map_err(|e| map_load_error(e, false))?;
    serial_println!(
        "COSM-RUSTNT: PE MAPPED entry=0x{:x} base=0x{:x} size={}",
        load_addr.wrapping_add(loaded.entry_rva as u64),
        loaded.image_base,
        loaded.size_of_image
    );

    let entry = load_addr.wrapping_add(loaded.entry_rva as u64);
    serial_println!("COSM-RUSTNT: JUMP PE32+ ENTRY");
    let ret = unsafe { cosm_enter_pe(entry, core::ptr::addr_of_mut!(SAVED_CONTEXT)) };
    crate::rustnt_xwin::print_summary();
    if ret == EXPECTED_EXIT_CODE {
        serial_println!("COSM-RUSTNT: WIN_CONSOLE_PASS ret={}", ret);
    } else {
        serial_println!("COSM-RUSTNT: WIN_CONSOLE_FAIL ret={}", ret);
    }
    Ok(ret)
}
