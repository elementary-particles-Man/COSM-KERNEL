//! Host-side Xwin surface/frame adapter for the RustNT Win32 GUI stage.
//!
//! No heap allocation and no framebuffer writes: window surfaces, GDI paint
//! queues, pixel payloads, commit generations, and presentation events are
//! kept in fixed static tables and reported on the COSM serial console. The
//! logical-frame semantics mirror `rustnt_xwin_bridge` (`XwinAdapter` +
//! `MockXwinAdapter::commit_frame`): increasing generations, size-checked
//! pixel payloads, and async presented events.

use core::sync::atomic::{AtomicU64, Ordering};

const MAX_SURFACES: usize = 4;
const MAX_W: u32 = 128;
const MAX_H: u32 = 128;
const PIX_CAP: usize = (MAX_W as usize) * (MAX_H as usize) * 4;
const TEXT_CAP: usize = 64;
const NAME_CAP: usize = 32;
const BRUSH_TAG_MASK: u64 = 0xFFFF_0000_0000_0000;
const BRUSH_TAG: u64 = 0x5000_0000_0000_0000;

#[derive(Clone, Copy)]
struct Surface {
    used: bool,
    id: u64,
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    visible: bool,
    alive: bool,
    generation: u64,
    present_count: u64,
    fill_active: bool,
    fill_left: i32,
    fill_top: i32,
    fill_right: i32,
    fill_bottom: i32,
    fill_color: u32,
    text: [u8; TEXT_CAP],
    text_len: usize,
    text_x: i32,
    text_y: i32,
    text_color: u32,
    class: [u8; NAME_CAP],
    class_len: usize,
    title: [u8; NAME_CAP],
    title_len: usize,
}

impl Surface {
    const fn empty() -> Self {
        Self {
            used: false,
            id: 0,
            x: 0,
            y: 0,
            w: 0,
            h: 0,
            visible: false,
            alive: false,
            generation: 0,
            present_count: 0,
            fill_active: false,
            fill_left: 0,
            fill_top: 0,
            fill_right: 0,
            fill_bottom: 0,
            fill_color: 0,
            text: [0; TEXT_CAP],
            text_len: 0,
            text_x: 0,
            text_y: 0,
            text_color: 0,
            class: [0; NAME_CAP],
            class_len: 0,
            title: [0; NAME_CAP],
            title_len: 0,
        }
    }
}

static mut SURFACES: [Surface; MAX_SURFACES] = [Surface::empty(); MAX_SURFACES];
static mut PIX_BUF: [u8; PIX_CAP] = [0; PIX_CAP];
static NEXT_SURFACE_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_COMMIT: AtomicU64 = AtomicU64::new(1);
static TOTAL_CREATED: AtomicU64 = AtomicU64::new(0);
static TOTAL_FRAMES: AtomicU64 = AtomicU64::new(0);

fn surfaces() -> &'static mut [Surface; MAX_SURFACES] {
    unsafe { &mut *core::ptr::addr_of_mut!(SURFACES) }
}

fn find_surface(id: u64) -> Option<&'static mut Surface> {
    for s in surfaces().iter_mut() {
        if s.used && s.alive && s.id == id {
            return Some(s);
        }
    }
    None
}

fn copy_name(dst: &mut [u8; NAME_CAP], len_slot: &mut usize, src: *const u8, len: u32) {
    let n = (len as usize).min(NAME_CAP - 1);
    if src.is_null() || n == 0 {
        *len_slot = 0;
        return;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(src, dst.as_mut_ptr(), n);
    }
    *len_slot = n;
}

fn name_str(buf: &[u8], len: usize) -> &str {
    core::str::from_utf8(&buf[..len.min(buf.len())]).unwrap_or("?")
}

pub extern "win64" fn cb_create_surface(
    x: i32,
    y: i32,
    w: u32,
    h: u32,
    class: *const u8,
    class_len: u32,
    title: *const u8,
    title_len: u32,
) -> u64 {
    if w == 0 || h == 0 || w > MAX_W || h > MAX_H {
        serial_println!("COSM-XWIN: CREATE_REJECT size={}x{}", w, h);
        return 0;
    }
    let id = NEXT_SURFACE_ID.fetch_add(1, Ordering::SeqCst);
    for slot in surfaces().iter_mut() {
        if !slot.used {
            *slot = Surface::empty();
            slot.used = true;
            slot.id = id;
            slot.x = x;
            slot.y = y;
            slot.w = w;
            slot.h = h;
            slot.visible = false;
            slot.alive = true;
            copy_name(&mut slot.class, &mut slot.class_len, class, class_len);
            copy_name(&mut slot.title, &mut slot.title_len, title, title_len);
            TOTAL_CREATED.fetch_add(1, Ordering::SeqCst);
            serial_println!(
                "COSM-XWIN: SURFACE_CREATE id={} rect={},{} {}x{} class={} title={}",
                id,
                x,
                y,
                w,
                h,
                name_str(&slot.class, slot.class_len),
                name_str(&slot.title, slot.title_len)
            );
            return id;
        }
    }
    serial_println!("COSM-XWIN: CREATE_REJECT no-free-slot");
    0
}

pub extern "win64" fn cb_destroy_surface(id: u64) -> i32 {
    if let Some(s) = find_surface(id) {
        s.alive = false;
        s.visible = false;
        s.used = false;
        serial_println!("COSM-XWIN: SURFACE_DESTROY id={}", id);
        serial_println!("COSM-XWIN: WINDOW_DESTROY hwnd={}", id);
        1
    } else {
        0
    }
}

pub extern "win64" fn cb_show_window(hwnd: u64, cmd: i32) -> i32 {
    if let Some(s) = find_surface(hwnd) {
        let previous = s.visible as i32;
        s.visible = cmd != 0;
        serial_println!(
            "COSM-XWIN: WINDOW_SHOW hwnd={} cmd={} visible={}",
            hwnd,
            cmd,
            s.visible as i32
        );
        previous
    } else {
        0
    }
}

pub extern "win64" fn cb_is_visible(hwnd: u64) -> i32 {
    match find_surface(hwnd) {
        Some(s) => (s.alive && s.visible) as i32,
        None => 0,
    }
}

pub extern "win64" fn cb_get_client_rect(hwnd: u64, out: *mut i32) -> i32 {
    if out.is_null() {
        return 0;
    }
    match find_surface(hwnd) {
        Some(s) => {
            unsafe {
                *out.add(0) = 0;
                *out.add(1) = 0;
                *out.add(2) = s.w as i32;
                *out.add(3) = s.h as i32;
            }
            1
        }
        None => 0,
    }
}

pub extern "win64" fn cb_begin_paint(hwnd: u64) -> u64 {
    match find_surface(hwnd) {
        Some(s) => {
            s.fill_active = false;
            s.text_len = 0;
            serial_println!("COSM-XWIN: PAINT_BEGIN hwnd={} hdc={}", hwnd, hwnd);
            hwnd
        }
        None => 0,
    }
}

pub extern "win64" fn cb_gdi_fill(
    hdc: u64,
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
    color: u32,
) -> i32 {
    match find_surface(hdc) {
        Some(s) => {
            s.fill_active = true;
            s.fill_left = left;
            s.fill_top = top;
            s.fill_right = right;
            s.fill_bottom = bottom;
            s.fill_color = color;
            1
        }
        None => 0,
    }
}

pub extern "win64" fn cb_gdi_text(
    hdc: u64,
    x: i32,
    y: i32,
    color: u32,
    text: *const u8,
    len: u32,
) -> i32 {
    match find_surface(hdc) {
        Some(s) => {
            let n = (len as usize).min(TEXT_CAP - 1);
            if !text.is_null() && n > 0 {
                unsafe {
                    core::ptr::copy_nonoverlapping(text, s.text.as_mut_ptr(), n);
                }
            }
            s.text_len = if text.is_null() { 0 } else { n };
            s.text_x = x;
            s.text_y = y;
            s.text_color = color;
            1
        }
        None => 0,
    }
}

pub extern "win64" fn cb_end_paint(hwnd: u64) -> i32 {
    let s = match find_surface(hwnd) {
        Some(s) if s.visible => s,
        _ => return 0,
    };
    let pixels = match (s.w as usize)
        .checked_mul(s.h as usize)
        .and_then(|v| v.checked_mul(4))
    {
        Some(v) if v <= PIX_CAP => v,
        _ => return 0,
    };
    let w = s.w as i32;
    let h = s.h as i32;
    let fill_active = s.fill_active;
    let fl = s.fill_left.max(0).min(w);
    let ft = s.fill_top.max(0).min(h);
    let fr = s.fill_right.max(0).min(w);
    let fb = s.fill_bottom.max(0).min(h);
    let fill_color = s.fill_color;
    let generation = s.generation.saturating_add(1);
    let pix = unsafe { &mut *core::ptr::addr_of_mut!(PIX_BUF) };
    // XRGB8888 little-endian background = 0x00FFFFFF.
    for px in pix[..pixels].chunks_exact_mut(4) {
        px[0] = 0xFF;
        px[1] = 0xFF;
        px[2] = 0xFF;
        px[3] = 0x00;
    }
    if fill_active && fr > fl && fb > ft {
        let r = (fill_color & 0xFF) as u8;
        let g = ((fill_color >> 8) & 0xFF) as u8;
        let b = ((fill_color >> 16) & 0xFF) as u8;
        for yy in ft..fb {
            for xx in fl..fr {
                let off = ((yy as usize) * (w as usize) + (xx as usize)) * 4;
                pix[off] = r;
                pix[off + 1] = g;
                pix[off + 2] = b;
                pix[off + 3] = 0x00;
            }
        }
    }
    let mut checksum: u64 = 0xcbf2_9ce4_8422_2325;
    for &byte in &pix[..pixels] {
        checksum ^= byte as u64;
        checksum = checksum.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let commit_id = NEXT_COMMIT.fetch_add(1, Ordering::SeqCst);
    s.generation = generation;
    s.present_count = s.present_count.wrapping_add(1);
    TOTAL_FRAMES.fetch_add(1, Ordering::SeqCst);
    let text_len = s.text_len;
    let text = name_str(&s.text, text_len);
    serial_println!(
        "COSM-XWIN: FRAME_COMMIT commit={} surface={} gen={} size={}x{} pixels={} fill=0x{:08x} rect={},{},{},{} checksum=0x{:016x}",
        commit_id,
        hwnd,
        generation,
        s.w,
        s.h,
        pixels,
        fill_color,
        fl,
        ft,
        fr,
        fb,
        checksum
    );
    if text_len > 0 {
        serial_println!(
            "COSM-XWIN: DRAW_TEXT x={} y={} color=0x{:08x} text={}",
            s.text_x,
            s.text_y,
            s.text_color,
            text
        );
    }
    serial_println!(
        "COSM-XWIN: FRAME_PRESENTED commit={} surface={} count={}",
        commit_id,
        hwnd,
        s.present_count
    );
    s.fill_active = false;
    s.text_len = 0;
    1
}

pub extern "win64" fn cb_post_message(hwnd: u64, msg: u32, wp: u64, lp: u64) -> i32 {
    if find_surface(hwnd).is_none() {
        return 0;
    }
    serial_println!(
        "COSM-XWIN: MSG_POST hwnd={} msg=0x{:x} wp=0x{:x} lp=0x{:x}",
        hwnd,
        msg,
        wp,
        lp
    );
    1
}

pub extern "win64" fn cb_send_message(hwnd: u64, msg: u32, wp: u64, lp: u64) -> u64 {
    if find_surface(hwnd).is_none() {
        return 0;
    }
    serial_println!(
        "COSM-XWIN: MSG_SEND hwnd={} msg=0x{:x} wp=0x{:x} lp=0x{:x}",
        hwnd,
        msg,
        wp,
        lp
    );
    wp ^ lp
}

pub extern "win64" fn cb_set_timer(hwnd: u64, id: u64, elapse: u32, _cb: *const u8) -> u64 {
    if find_surface(hwnd).is_none() {
        return 0;
    }
    let timer_id = if id == 0 { 1 } else { id };
    serial_println!(
        "COSM-XWIN: TIMER_SET hwnd={} id={} elapse={}",
        hwnd,
        timer_id,
        elapse
    );
    timer_id
}

pub extern "win64" fn cb_kill_timer(hwnd: u64, id: u64) -> i32 {
    if find_surface(hwnd).is_none() {
        return 0;
    }
    serial_println!("COSM-XWIN: TIMER_KILL hwnd={} id={}", hwnd, id);
    1
}

pub fn print_summary() {
    let created = TOTAL_CREATED.load(Ordering::SeqCst);
    let frames = TOTAL_FRAMES.load(Ordering::SeqCst);
    if created > 0 {
        serial_println!(
            "COSM-XWIN: SUMMARY surfaces_created={} frames_presented={}",
            created,
            frames
        );
    }
}

#[allow(dead_code)]
fn _assert_brush_tag(v: u64) -> bool {
    (v & BRUSH_TAG_MASK) == BRUSH_TAG
}
