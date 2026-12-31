#![no_std]
#![no_main]

use core::arch::asm;
use core::ffi::c_void;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU32, AtomicU8, Ordering};
use pe_runtime::{load_pe, LoadError, IMAGE_CAP, IMAGE_PAGES};

static EXIT_BASE: AtomicU8 = AtomicU8::new(0x17);
static LAST_ERROR: AtomicU32 = AtomicU32::new(0);

static PE_RELOC: &[u8] = include_bytes!("../../crates/loader/tests/fixtures/reloc_test.exe");
static PE_TLS: &[u8] = include_bytes!("../../crates/loader/tests/fixtures/tls_test.exe");
static PE_IAT: &[u8] = include_bytes!("../../crates/loader/tests/fixtures/iat_test.exe");
static PE_WIN_CON: &[u8] = include_bytes!("../../crates/loader/tests/fixtures/hello_win.exe");

const STD_OUTPUT_HANDLE: i32 = -11;
const STD_OUTPUT_TOKEN: u64 = 0x1001;

fn serial_putc(b: u8) {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") 0x3F8u16,
            in("al") b,
            options(nostack, preserves_flags)
        );
    }
}

fn serial_print(s: &str) {
    for &b in s.as_bytes() {
        serial_putc(b);
    }
}

fn qemu_exit(val: u8) -> ! {
    unsafe {
        asm!(
            "out dx, al",
            in("dx") 0xF4u16,
            in("al") val,
            options(nostack, preserves_flags)
        );
    }
    loop {
        unsafe { asm!("hlt", options(nostack)) }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    serial_print("UEFI PANIC\n");
    qemu_exit(0x2F);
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
    if which == STD_OUTPUT_HANDLE {
        STD_OUTPUT_TOKEN
    } else {
        u64::MAX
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
    if handle == STD_OUTPUT_TOKEN && !buf.is_null() {
        let slice = unsafe { core::slice::from_raw_parts(buf, num_bytes as usize) };
        for &b in slice {
            serial_putc(b);
        }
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
    let base = EXIT_BASE.load(Ordering::SeqCst);
    if code == 42 {
        qemu_exit(base)
    } else {
        qemu_exit(base.wrapping_add(0x10))
    }
}

fn uefi_alloc_loader_code(system_table: *const u8, pages: usize) -> *mut u8 {
    if system_table.is_null() {
        return core::ptr::null_mut();
    }
    let boot_services = unsafe { *((system_table.add(0x60)) as *const *const u8) };
    if boot_services.is_null() {
        return core::ptr::null_mut();
    }
    type AllocatePagesFn =
        unsafe extern "efiapi" fn(alloc_type: usize, mem_type: usize, pages: usize, memory: *mut u64) -> usize;
    let alloc_pages: AllocatePagesFn =
        unsafe { *((boot_services.add(0x28)) as *const AllocatePagesFn) };
    let mut addr: u64 = 0;
    let status = unsafe { alloc_pages(0, 1, pages, &mut addr) };
    if status != 0 || addr == 0 {
        return core::ptr::null_mut();
    }
    addr as *mut u8
}

fn resolve_kernel32(dll: &[u8], func: &[u8]) -> Option<u64> {
    if !pe_runtime::ascii_eq_ignore_case(dll, b"kernel32.dll") {
        return None;
    }
    if func == b"SetLastError" {
        Some(k32_set_last_error as *const () as u64)
    } else if func == b"GetLastError" {
        Some(k32_get_last_error as *const () as u64)
    } else if func == b"GetStdHandle" {
        Some(k32_get_std_handle as *const () as u64)
    } else if func == b"WriteFile" {
        Some(k32_write_file as *const () as u64)
    } else if func == b"ExitProcess" {
        Some(k32_exit_process as *const () as u64)
    } else {
        None
    }
}

fn draw_light_theme_gop_frame(system_table: *const u8) -> bool {
    if system_table.is_null() {
        return false;
    }
    let boot_services = unsafe { *(system_table.add(0x60) as *const *const u8) };
    if boot_services.is_null() {
        return false;
    }
    type LocateProtocolFn =
        unsafe extern "efiapi" fn(guid: *const u8, registration: *mut u8, iface: *mut *mut u8) -> usize;
    let locate_protocol: LocateProtocolFn =
        unsafe { *(boot_services.add(0x140) as *const LocateProtocolFn) };

    let guid: [u8; 16] = [
        0xde, 0xa9, 0x42, 0x90, 0xdc, 0x23, 0x38, 0x4a, 0x96, 0xfb, 0x7a, 0xde, 0xd0, 0x80, 0x51,
        0x6a,
    ];
    let mut gop: *mut u8 = core::ptr::null_mut();
    let status = unsafe { locate_protocol(guid.as_ptr(), core::ptr::null_mut(), &mut gop) };
    if status != 0 || gop.is_null() {
        return false;
    }
    let mode = unsafe { *(gop.add(0x18) as *const *const u8) };
    if mode.is_null() {
        return false;
    }
    let info = unsafe { *(mode.add(0x08) as *const *const u8) };
    if info.is_null() {
        return false;
    }
    let width = unsafe { *(info.add(0x04) as *const u32) };
    let height = unsafe { *(info.add(0x08) as *const u32) };
    let pixel_format = unsafe { *(info.add(0x0C) as *const u32) };
    let stride = unsafe { *(info.add(0x20) as *const u32) };
    let fb_base = unsafe { *(mode.add(0x18) as *const u64) };
    let fb_size = unsafe { *(mode.add(0x20) as *const usize) };

    if width == 0 || height == 0 || stride == 0 || fb_base == 0 {
        return false;
    }
    if pixel_format != 0 && pixel_format != 1 {
        return false;
    }
    let total = match (stride as usize)
        .checked_mul(height as usize)
        .and_then(|v| v.checked_mul(4))
    {
        Some(v) if v <= fb_size => v,
        _ => return false,
    };
    let _ = total;

    let win_x = width / 6;
    let win_y = height / 6;
    let win_w = width * 2 / 3;
    let win_h = height * 2 / 3;
    let win_x_end = win_x + win_w;
    let win_y_end = win_y + win_h;
    let taskbar_y = height.saturating_sub(36);

    let fb = fb_base as *mut u32;
    for y in 0..height {
        for x in 0..width {
            let (r, g, b): (u8, u8, u8) = if y >= taskbar_y {
                if y == taskbar_y {
                    (0xCC, 0xCC, 0xCC)
                } else {
                    (0xF3, 0xF3, 0xF3)
                }
            } else if x >= win_x && x < win_x_end && y >= win_y && y < win_y_end {
                if x == win_x || x == win_x_end - 1 || y == win_y || y == win_y_end - 1 {
                    (0x00, 0x78, 0xD7)
                } else if y >= win_y + 30 && y < win_y + 32 {
                    (0x00, 0x78, 0xD7)
                } else {
                    (0xFF, 0xFF, 0xFF)
                }
            } else {
                (0xE8, 0xEE, 0xF5)
            };
            // UEFI PixelFormat 0 = RGBX8888 (mem [R,G,B,0]), 1 = BGRX8888 (mem [B,G,R,0] == XRGB8888)
            let pixel: u32 = if pixel_format == 0 {
                ((b as u32) << 16) | ((g as u32) << 8) | (r as u32)
            } else {
                ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
            };
            let idx = (y as usize) * (stride as usize) + (x as usize);
            unsafe {
                core::ptr::write_volatile(fb.add(idx), pixel);
            }
        }
    }
    true
}

static mut DISK_PE: [u8; IMAGE_CAP] = [0; IMAGE_CAP];

// Load EFI\\RustNT\\hello_win.exe from the boot ESP via the UEFI
// SimpleFileSystem protocol (open-source EDK2/OVMF only; no Microsoft loader
// or binaries). BootServices offsets: HandleProtocol@0x98,
// LocateHandleBuffer@0x138, LocateProtocol@0x140. EFI_FILE_PROTOCOL offsets:
// Open@+0x08, Close@+0x10, Read@+0x20, GetInfo@+0x40.
fn try_read_sfs(sfs: *mut u8, path: &[u16]) -> Option<usize> {
    if sfs.is_null() {
        return None;
    }
    type OpenVolumeFn = unsafe extern "efiapi" fn(sfs: *mut u8, root: *mut *mut u8) -> usize;
    // EFI_FILE_OPEN(This, NewHandle, FileName, OpenMode, Attributes)
    type FileOpenFn = unsafe extern "efiapi" fn(
        file: *mut u8,
        handle: *mut *mut u8,
        name: *const u16,
        mode: u64,
        attrs: u64,
    ) -> usize;
    type FileCloseFn = unsafe extern "efiapi" fn(file: *mut u8) -> usize;
    type FileReadFn = unsafe extern "efiapi" fn(file: *mut u8, size: *mut usize, buf: *mut u8) -> usize;
    type FileGetInfoFn =
        unsafe extern "efiapi" fn(file: *mut u8, info_type: *const u8, info_size: *mut usize, info: *mut u8) -> usize;

    let open_volume: OpenVolumeFn = unsafe { *(sfs.add(0x08) as *const OpenVolumeFn) };
    let mut root: *mut u8 = core::ptr::null_mut();
    if unsafe { open_volume(sfs, &mut root) } != 0 || root.is_null() {
        return None;
    }
    let file_open: FileOpenFn = unsafe { *(root.add(0x08) as *const FileOpenFn) };
    let mut file: *mut u8 = core::ptr::null_mut();
    if unsafe { file_open(root, &mut file, path.as_ptr(), 1, 0) } != 0 || file.is_null() {
        let close_root: FileCloseFn = unsafe { *(root.add(0x10) as *const FileCloseFn) };
        let _ = unsafe { close_root(root) };
        return None;
    }

    let mut result: Option<usize> = None;
    let get_info: FileGetInfoFn = unsafe { *(file.add(0x40) as *const FileGetInfoFn) };
    let info_guid: [u8; 16] = [
        0x92, 0x6E, 0x57, 0x09, 0x3F, 0x6D, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72,
        0x3B,
    ];
    let mut info = [0u8; 512];
    let mut info_size: usize = info.len();
    let info_status =
        unsafe { get_info(file, info_guid.as_ptr(), &mut info_size, info.as_mut_ptr()) };
    let mut total: usize = 0;
    if info_status == 0 && info_size >= 16 {
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&info[8..16]);
        let file_size = u64::from_le_bytes(raw);
        if file_size > 0 && file_size as usize <= IMAGE_CAP {
            total = file_size as usize;
        }
    }
    if total > 0 {
        let read_fn: FileReadFn = unsafe { *(file.add(0x20) as *const FileReadFn) };
        let mut to_read = total;
        let buf_ptr = unsafe { DISK_PE.as_mut_ptr() };
        if unsafe { read_fn(file, &mut to_read, buf_ptr) } == 0 && to_read > 0 {
            result = Some(to_read);
        }
    }

    let close_file: FileCloseFn = unsafe { *(file.add(0x10) as *const FileCloseFn) };
    let _ = unsafe { close_file(file) };
    let close_root: FileCloseFn = unsafe { *(root.add(0x10) as *const FileCloseFn) };
    let _ = unsafe { close_root(root) };
    result
}

fn try_read_sfs_paths(sfs: *mut u8) -> Option<usize> {
    let path_plain: [u16; 25] = [
        'E' as u16, 'F' as u16, 'I' as u16, '\\' as u16, 'R' as u16, 'u' as u16, 's' as u16,
        't' as u16, 'N' as u16, 'T' as u16, '\\' as u16, 'h' as u16, 'e' as u16, 'l' as u16,
        'l' as u16, 'o' as u16, '_' as u16, 'w' as u16, 'i' as u16, 'n' as u16, '.' as u16,
        'e' as u16, 'x' as u16, 'e' as u16, 0,
    ];
    if let Some(n) = try_read_sfs(sfs, &path_plain) {
        return Some(n);
    }
    let path_abs: [u16; 26] = [
        '\\' as u16, 'E' as u16, 'F' as u16, 'I' as u16, '\\' as u16, 'R' as u16, 'u' as u16,
        's' as u16, 't' as u16, 'N' as u16, 'T' as u16, '\\' as u16, 'h' as u16, 'e' as u16,
        'l' as u16, 'l' as u16, 'o' as u16, '_' as u16, 'w' as u16, 'i' as u16, 'n' as u16,
        '.' as u16, 'e' as u16, 'x' as u16, 'e' as u16, 0,
    ];
    try_read_sfs(sfs, &path_abs)
}

fn load_disk_pe(image_handle: *mut c_void, system_table: *const u8) -> Option<&'static [u8]> {
    if system_table.is_null() {
        return None;
    }
    let boot_services = unsafe { *((system_table.add(0x60)) as *const *const u8) };
    if boot_services.is_null() {
        return None;
    }
    type HandleProtocolFn =
        unsafe extern "efiapi" fn(handle: *mut u8, protocol: *const u8, iface: *mut *mut u8) -> usize;
    type LocateProtocolFn =
        unsafe extern "efiapi" fn(guid: *const u8, registration: *mut u8, iface: *mut *mut u8) -> usize;
    type LocateHandleBufferFn = unsafe extern "efiapi" fn(
        search_type: usize,
        protocol: *const u8,
        search_key: *mut u8,
        no_handles: *mut usize,
        buffer: *mut *mut *mut u8,
    ) -> usize;
    type FreePoolFn = unsafe extern "efiapi" fn(buffer: *mut u8) -> usize;

    let handle_protocol: HandleProtocolFn =
        unsafe { *(boot_services.add(0x98) as *const HandleProtocolFn) };
    let locate_handle_buffer: LocateHandleBufferFn =
        unsafe { *(boot_services.add(0x138) as *const LocateHandleBufferFn) };
    let locate_protocol: LocateProtocolFn =
        unsafe { *(boot_services.add(0x140) as *const LocateProtocolFn) };
    let free_pool: FreePoolFn = unsafe { *(boot_services.add(0x48) as *const FreePoolFn) };

    // EFI_LOADED_IMAGE_PROTOCOL 5b1b31a1-9562-11d2-8e3f-00a0c969723b
    let loaded_image_guid: [u8; 16] = [
        0xA1, 0x31, 0x1B, 0x5B, 0x62, 0x95, 0xD2, 0x11, 0x8E, 0x3F, 0x00, 0xA0, 0xC9, 0x69, 0x72,
        0x3B,
    ];
    // EFI_SIMPLE_FILE_SYSTEM_PROTOCOL 964e5b22-6459-11d2-8e39-00a0c969723b
    let sfs_guid: [u8; 16] = [
        0x22, 0x5B, 0x4E, 0x96, 0x59, 0x64, 0xD2, 0x11, 0x8E, 0x39, 0x00, 0xA0, 0xC9, 0x69, 0x72,
        0x3B,
    ];

    // Prefer the SimpleFileSystem attached to the boot device that loaded us.
    let mut sfs: *mut u8 = core::ptr::null_mut();
    if !image_handle.is_null() {
        let mut loaded_image: *mut u8 = core::ptr::null_mut();
        if unsafe {
            handle_protocol(
                image_handle as *mut u8,
                loaded_image_guid.as_ptr(),
                &mut loaded_image,
            )
        } == 0
            && !loaded_image.is_null()
        {
            let device_handle = unsafe { *(loaded_image.add(0x18) as *const *mut u8) };
            if !device_handle.is_null() {
                let _ = unsafe {
                    handle_protocol(device_handle, sfs_guid.as_ptr(), &mut sfs)
                };
            }
        }
    }
    if sfs.is_null() {
        let _ = unsafe { locate_protocol(sfs_guid.as_ptr(), core::ptr::null_mut(), &mut sfs) };
    }
    if !sfs.is_null() {
        if let Some(n) = try_read_sfs_paths(sfs) {
            serial_print("DISK PE LOADED\n");
            return Some(unsafe { &DISK_PE[..n] });
        }
    }

    // Fallback: enumerate every SimpleFileSystem instance and try each one.
    let mut count: usize = 0;
    let mut handles: *mut *mut u8 = core::ptr::null_mut();
    if unsafe {
        locate_handle_buffer(
            2,
            sfs_guid.as_ptr(),
            core::ptr::null_mut(),
            &mut count,
            &mut handles,
        )
    } == 0
        && !handles.is_null()
    {
        let limit = count.min(32);
        for i in 0..limit {
            let handle = unsafe { *handles.add(i) };
            let mut candidate: *mut u8 = core::ptr::null_mut();
            if unsafe { handle_protocol(handle, sfs_guid.as_ptr(), &mut candidate) } == 0
                && !candidate.is_null()
            {
                if let Some(n) = try_read_sfs_paths(candidate) {
                    let _ = unsafe { free_pool(handles as *mut u8) };
                    serial_print("DISK PE LOADED\n");
                    return Some(unsafe { &DISK_PE[..n] });
                }
            }
        }
        let _ = unsafe { free_pool(handles as *mut u8) };
    }
    None
}

#[no_mangle]
pub extern "efiapi" fn efi_main(image_handle: *mut c_void, system_table: *mut c_void) -> usize {
    serial_print("UEFI RustNT WinTest start\n");
    let mode_str = option_env!("UEFI_RUNNER_MODE").unwrap_or("win_con");
    if mode_str == "gop_gui" {
        if draw_light_theme_gop_frame(system_table as *const u8) {
            serial_print("GOP LIGHT THEME FRAME PASS\n");
            qemu_exit(0x18);
        } else {
            serial_print("GOP LIGHT THEME FRAME FAIL\n");
            qemu_exit(0x3C);
        }
    }
    let is_disk_mode = mode_str == "win_disk"
        || mode_str == "win_disk_swap"
        || mode_str == "win_disk_missing"
        || mode_str == "win_disk_corrupt";
    let (pe, exit_base) = if is_disk_mode {
        match load_disk_pe(image_handle, system_table as *const u8) {
            Some(disk_pe) => (disk_pe, 0x17u8),
            None => {
                serial_print("DISK PE LOAD FAILED\n");
                qemu_exit(0x2D);
            }
        }
    } else {
        match mode_str {
            "reloc" => (PE_RELOC, 0x15u8),
            "tls_cb" => (PE_TLS, 0x14u8),
            "iat" => (PE_IAT, 0x16u8),
            _ => (PE_WIN_CON, 0x17u8),
        }
    };
    EXIT_BASE.store(exit_base, Ordering::SeqCst);

    let alloc_ptr = uefi_alloc_loader_code(system_table as *const u8, IMAGE_PAGES);
    if alloc_ptr.is_null() {
        serial_print("ALLOCATE PAGES FAILED\n");
        qemu_exit(0x3D);
    }
    let image = unsafe { core::slice::from_raw_parts_mut(alloc_ptr, IMAGE_CAP) };
    let load_addr = image.as_ptr() as u64;
    let entry_rva = match load_pe(pe, image, load_addr, resolve_kernel32) {
        Ok(loaded) => loaded.entry_rva,
        Err(LoadError::BadPeHeader | LoadError::ImageTooLarge) => {
            serial_print("BAD PE HEADER\n");
            qemu_exit(0x3E);
        }
        Err(LoadError::NotPe32Plus) => {
            serial_print("NOT PE32+\n");
            qemu_exit(0x3E);
        }
        Err(LoadError::UnresolvedImport) => {
            serial_print("UNRESOLVED IMPORT\n");
            qemu_exit(0x3F);
        }
    };

    type PeEntry = unsafe extern "win64" fn() -> u64;
    let entry: PeEntry = unsafe { core::mem::transmute(load_addr.wrapping_add(entry_rva as u64)) };
    serial_print("UEFI jumping to PE32+ entry\n");
    let ret = unsafe { entry() };
    if ret == 42 {
        qemu_exit(exit_base)
    } else {
        qemu_exit(exit_base.wrapping_add(0x10))
    }
}
