#![no_std]

//! Minimal clean-room PE32+ runtime loader shared by the RustNT UEFI runner
//! and the COSM-KERNEL body.
//!
//! It maps a PE32+ image into caller-provided executable memory, applies base
//! relocations, binds imports through a caller-supplied symbol resolver, and
//! dispatches TLS callbacks. No Microsoft loader, OS DLL, or external runtime
//! is involved.

pub const IMAGE_CAP: usize = 0x20000;
pub const IMAGE_PAGES: usize = IMAGE_CAP / 0x1000;

pub type SymbolResolver = fn(dll: &[u8], func: &[u8]) -> Option<u64>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadError {
    BadPeHeader,
    NotPe32Plus,
    ImageTooLarge,
    UnresolvedImport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadedImage {
    pub entry_rva: usize,
    pub image_base: u64,
    pub size_of_headers: usize,
    pub size_of_image: usize,
}

fn read_u16(data: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    if end > data.len() {
        return None;
    }
    Some(u16::from_le_bytes([data[off], data[off + 1]]))
}

fn read_u32(data: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    if end > data.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
    ]))
}

fn read_u64(data: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    if end > data.len() {
        return None;
    }
    Some(u64::from_le_bytes([
        data[off],
        data[off + 1],
        data[off + 2],
        data[off + 3],
        data[off + 4],
        data[off + 5],
        data[off + 6],
        data[off + 7],
    ]))
}

fn read_ascii(data: &[u8], off: usize) -> Option<&[u8]> {
    let mut end = off;
    for _ in 0..128 {
        if end >= data.len() {
            return None;
        }
        if data[end] == 0 {
            return Some(&data[off..end]);
        }
        end = end.checked_add(1)?;
    }
    None
}

pub fn ascii_eq_ignore_case(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    for i in 0..a.len() {
        let ca = if a[i].is_ascii_uppercase() {
            a[i] + 32
        } else {
            a[i]
        };
        let cb = if b[i].is_ascii_uppercase() {
            b[i] + 32
        } else {
            b[i]
        };
        if ca != cb {
            return false;
        }
    }
    true
}

fn apply_relocations(image: &mut [u8], opt_bytes: &[u8], image_base: u64, load_addr: u64) {
    let num_dirs = match read_u32(opt_bytes, 108) {
        Some(v) => v,
        None => return,
    };
    if num_dirs < 6 {
        return;
    }
    let dd_off = 112usize + 5 * 8;
    let reloc_rva = match read_u32(opt_bytes, dd_off) {
        Some(v) => v as usize,
        None => return,
    };
    let reloc_size = match read_u32(opt_bytes, dd_off + 4) {
        Some(v) => v as usize,
        None => return,
    };
    if reloc_rva == 0 || reloc_size == 0 {
        return;
    }
    let reloc_end = match reloc_rva.checked_add(reloc_size) {
        Some(v) if v <= image.len() => v,
        _ => return,
    };
    let delta = load_addr.wrapping_sub(image_base);
    if delta == 0 {
        return;
    }
    let mut pos = reloc_rva;
    while pos < reloc_end {
        let page_rva = match read_u32(image, pos) {
            Some(v) => v as usize,
            None => break,
        };
        let block_size = match pos.checked_add(4).and_then(|o| read_u32(image, o)) {
            Some(v) => v as usize,
            None => break,
        };
        if block_size < 8 {
            break;
        }
        let block_end = match pos.checked_add(block_size) {
            Some(v) if v <= reloc_end && v <= image.len() => v,
            _ => break,
        };
        let entry_count = (block_size - 8) / 2;
        let mut entry_off = pos + 8;
        for _ in 0..entry_count {
            let entry = match read_u16(image, entry_off) {
                Some(v) => v,
                None => break,
            };
            entry_off += 2;
            if (entry >> 12) == 10 {
                let offset = (entry & 0x0FFF) as usize;
                if let Some(target) = page_rva.checked_add(offset) {
                    if let Some(val) = read_u64(image, target) {
                        let patched = val.wrapping_add(delta).to_le_bytes();
                        image[target..target + 8].copy_from_slice(&patched);
                    }
                }
            }
        }
        pos = block_end;
    }
}

fn resolve_imports(
    image: &mut [u8],
    opt_bytes: &[u8],
    resolver: SymbolResolver,
) -> Result<(), LoadError> {
    let num_dirs = read_u32(opt_bytes, 108).ok_or(LoadError::BadPeHeader)?;
    if num_dirs < 2 {
        return Ok(());
    }
    let imp_rva = read_u32(opt_bytes, 120).ok_or(LoadError::BadPeHeader)? as usize;
    let imp_size = read_u32(opt_bytes, 124).ok_or(LoadError::BadPeHeader)? as usize;
    if imp_rva == 0 || imp_size == 0 {
        return Ok(());
    }
    for idx in 0..64usize {
        let desc_off = idx
            .checked_mul(20)
            .and_then(|d| imp_rva.checked_add(d))
            .ok_or(LoadError::UnresolvedImport)?;
        let orig_first_thunk =
            read_u32(image, desc_off).ok_or(LoadError::UnresolvedImport)? as usize;
        let name_rva = read_u32(image, desc_off + 12).ok_or(LoadError::UnresolvedImport)? as usize;
        let first_thunk =
            read_u32(image, desc_off + 16).ok_or(LoadError::UnresolvedImport)? as usize;
        if orig_first_thunk == 0 && name_rva == 0 && first_thunk == 0 {
            break;
        }
        let mut dll_buf = [0u8; 128];
        let dll_name = read_ascii(image, name_rva).ok_or(LoadError::UnresolvedImport)?;
        if dll_name.len() > dll_buf.len() {
            return Err(LoadError::UnresolvedImport);
        }
        dll_buf[..dll_name.len()].copy_from_slice(dll_name);
        let dll_len = dll_name.len();
        let thunk_rva = if orig_first_thunk != 0 {
            orig_first_thunk
        } else {
            first_thunk
        };
        for i in 0..256usize {
            let entry_off = i
                .checked_mul(8)
                .and_then(|d| thunk_rva.checked_add(d))
                .ok_or(LoadError::UnresolvedImport)?;
            let entry = read_u64(image, entry_off).ok_or(LoadError::UnresolvedImport)?;
            if entry == 0 {
                break;
            }
            if entry & (1u64 << 63) != 0 {
                return Err(LoadError::UnresolvedImport);
            }
            let func_off = ((entry & 0xFFFF_FFFF) as usize)
                .checked_add(2)
                .ok_or(LoadError::UnresolvedImport)?;
            let func_name = read_ascii(image, func_off).ok_or(LoadError::UnresolvedImport)?;
            let addr =
                resolver(&dll_buf[..dll_len], func_name).ok_or(LoadError::UnresolvedImport)?;
            let patch_off = i
                .checked_mul(8)
                .and_then(|d| first_thunk.checked_add(d))
                .ok_or(LoadError::UnresolvedImport)?;
            let patch_end = patch_off
                .checked_add(8)
                .filter(|e| *e <= image.len())
                .ok_or(LoadError::UnresolvedImport)?;
            image[patch_off..patch_end].copy_from_slice(&addr.to_le_bytes());
        }
    }
    Ok(())
}

fn dispatch_tls_callbacks(image: &[u8], opt_bytes: &[u8], load_addr: u64) {
    let num_dirs = match read_u32(opt_bytes, 108) {
        Some(v) => v,
        None => return,
    };
    if num_dirs < 10 {
        return;
    }
    let dd_off = 112usize + 9 * 8;
    let tls_rva = match read_u32(opt_bytes, dd_off) {
        Some(v) => v as usize,
        None => return,
    };
    let tls_size = match read_u32(opt_bytes, dd_off + 4) {
        Some(v) => v,
        None => return,
    };
    if tls_rva == 0 || tls_size == 0 {
        return;
    }
    if tls_rva
        .checked_add(40)
        .map_or(true, |end| end > image.len())
    {
        return;
    }
    let callbacks_va = match tls_rva.checked_add(24).and_then(|o| read_u64(image, o)) {
        Some(v) if v >= load_addr => v,
        _ => return,
    };
    let cb_rva = (callbacks_va - load_addr) as usize;
    if cb_rva >= image.len() {
        return;
    }
    type TlsCb = unsafe extern "win64" fn(u64, u32, u64);
    for i in 0..64usize {
        let off = match i.checked_mul(8).and_then(|d| cb_rva.checked_add(d)) {
            Some(v) => v,
            None => break,
        };
        let cb_addr = match read_u64(image, off) {
            Some(v) if v != 0 => v,
            _ => break,
        };
        let cb: TlsCb = unsafe { core::mem::transmute(cb_addr) };
        unsafe { cb(load_addr, 1, 0) };
    }
}

/// Resolve an export name from a PE32+ image mapped at `load_addr`.
///
/// The image must already be mapped/relocated (export RVAs are relative to
/// `load_addr`). Forwarder strings are rejected rather than followed.
pub fn find_export(image: &[u8], load_addr: u64, name: &[u8]) -> Option<u64> {
    let nt_off = read_u32(image, 0x3C)? as usize;
    if nt_off.checked_add(4)? > image.len() || &image[nt_off..nt_off + 4] != b"PE\0\0" {
        return None;
    }
    let fh = nt_off.checked_add(4)?;
    let opt_size = read_u16(image, fh.checked_add(16)?)? as usize;
    let opt = fh.checked_add(20)?;
    if opt.checked_add(opt_size)? > image.len() {
        return None;
    }
    if opt_size < 120 {
        return None;
    }
    if read_u16(image, opt)? != 0x20B {
        return None;
    }
    let num_dirs = read_u32(image, opt.checked_add(108)?)?;
    if num_dirs < 1 {
        return None;
    }
    let exp_rva = read_u32(image, opt.checked_add(112)?)? as usize;
    let exp_size = read_u32(image, opt.checked_add(116)?)? as usize;
    if exp_rva == 0 || exp_size == 0 {
        return None;
    }
    let exp_end = exp_rva.checked_add(exp_size)?;
    if exp_end > image.len() || exp_rva.checked_add(40)? > image.len() {
        return None;
    }
    let num_funcs = read_u32(image, exp_rva.checked_add(20)?)? as usize;
    let num_names = read_u32(image, exp_rva.checked_add(24)?)? as usize;
    let addr_funcs = read_u32(image, exp_rva.checked_add(28)?)? as usize;
    let addr_names = read_u32(image, exp_rva.checked_add(32)?)? as usize;
    let addr_ords = read_u32(image, exp_rva.checked_add(36)?)? as usize;
    for i in 0..num_names.min(4096) {
        let name_rva = read_u32(image, addr_names.checked_add(i.checked_mul(4)?)?)? as usize;
        let exp_name = read_ascii(image, name_rva)?;
        if exp_name == name {
            let ord = read_u16(image, addr_ords.checked_add(i.checked_mul(2)?)?)? as usize;
            if ord >= num_funcs {
                return None;
            }
            let func_rva = read_u32(image, addr_funcs.checked_add(ord.checked_mul(4)?)?)? as usize;
            if func_rva == 0 || func_rva >= image.len() {
                return None;
            }
            if func_rva >= exp_rva && func_rva < exp_end {
                return None;
            }
            return Some(load_addr.wrapping_add(func_rva as u64));
        }
    }
    None
}

/// Map and relocate a PE32+ image into `image` at `load_addr`, bind imports
/// using `resolver`, and run TLS callbacks.
///
/// `image` must be at least `IMAGE_CAP` bytes and executable. The caller owns
/// the memory and the subsequent jump to `load_addr + entry_rva`.
pub fn load_pe(
    pe: &[u8],
    image: &mut [u8],
    load_addr: u64,
    resolver: SymbolResolver,
) -> Result<LoadedImage, LoadError> {
    let nt_off = match read_u32(pe, 0x3C) {
        Some(v)
            if (v as usize).checked_add(4).map_or(false, |e| e <= pe.len())
                && &pe[v as usize..v as usize + 4] == b"PE\0\0" =>
        {
            v as usize
        }
        _ => return Err(LoadError::BadPeHeader),
    };
    let fh = nt_off + 4;
    let num_sections = read_u16(pe, fh + 2).ok_or(LoadError::BadPeHeader)? as usize;
    let opt_size = read_u16(pe, fh + 16).ok_or(LoadError::BadPeHeader)? as usize;
    let opt = fh + 20;
    if opt.checked_add(opt_size).map_or(true, |end| end > pe.len()) {
        return Err(LoadError::BadPeHeader);
    }
    if read_u16(pe, opt).ok_or(LoadError::BadPeHeader)? != 0x20B {
        return Err(LoadError::NotPe32Plus);
    }
    let entry_rva = read_u32(pe, opt + 16).ok_or(LoadError::BadPeHeader)? as usize;
    let image_base = read_u64(pe, opt + 24).ok_or(LoadError::BadPeHeader)?;
    let size_of_image = read_u32(pe, opt + 56).ok_or(LoadError::BadPeHeader)? as usize;
    let size_of_headers = read_u32(pe, opt + 60).ok_or(LoadError::BadPeHeader)? as usize;
    if size_of_image > image.len() || size_of_headers > image.len() {
        return Err(LoadError::ImageTooLarge);
    }
    if size_of_image == 0 || entry_rva >= size_of_image {
        return Err(LoadError::BadPeHeader);
    }

    for b in image.iter_mut() {
        *b = 0;
    }

    let hdr_len = size_of_headers.min(pe.len()).min(image.len());
    image[..hdr_len].copy_from_slice(&pe[..hdr_len]);

    let sec_off = opt + opt_size;
    for i in 0..num_sections {
        let s = i
            .checked_mul(40)
            .and_then(|d| sec_off.checked_add(d))
            .ok_or(LoadError::BadPeHeader)?;
        if s.checked_add(40).map_or(true, |end| end > pe.len()) {
            return Err(LoadError::BadPeHeader);
        }
        let va = read_u32(pe, s + 12).ok_or(LoadError::BadPeHeader)? as usize;
        let raw_size = read_u32(pe, s + 16).ok_or(LoadError::BadPeHeader)? as usize;
        let raw_ptr = read_u32(pe, s + 20).ok_or(LoadError::BadPeHeader)? as usize;
        if va < image.len() && raw_ptr < pe.len() {
            let copy_len = raw_size.min(pe.len() - raw_ptr).min(image.len() - va);
            image[va..va + copy_len].copy_from_slice(&pe[raw_ptr..raw_ptr + copy_len]);
        }
    }

    let opt_bytes = &pe[opt..opt + opt_size];
    apply_relocations(image, opt_bytes, image_base, load_addr);
    resolve_imports(image, opt_bytes, resolver)?;
    dispatch_tls_callbacks(image, opt_bytes, load_addr);

    Ok(LoadedImage {
        entry_rva,
        image_base,
        size_of_headers,
        size_of_image,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_resolver(_dll: &[u8], _func: &[u8]) -> Option<u64> {
        None
    }

    fn make_minimal_pe32_plus(size_of_image: u32, entry_rva: u32, num_dirs: u32) -> [u8; 0x400] {
        let mut pe = [0u8; 0x400];
        pe[0] = b'M';
        pe[1] = b'Z';
        pe[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        let fh = 0x84;
        // 0 sections, SizeOfOptionalHeader = 0xF0
        pe[fh + 2..fh + 4].copy_from_slice(&0u16.to_le_bytes());
        pe[fh + 16..fh + 18].copy_from_slice(&0xF0u16.to_le_bytes());
        let opt = fh + 20;
        pe[opt..opt + 2].copy_from_slice(&0x20Bu16.to_le_bytes());
        pe[opt + 16..opt + 20].copy_from_slice(&entry_rva.to_le_bytes());
        pe[opt + 24..opt + 32].copy_from_slice(&0x1000_0000u64.to_le_bytes());
        pe[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
        pe[opt + 60..opt + 64].copy_from_slice(&0x200u32.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&num_dirs.to_le_bytes());
        pe
    }

    #[test]
    fn rejects_invalid_headers_and_bounds() {
        let mut image = [0u8; 0x1000];
        assert_eq!(load_pe(b"NOT-A-PE", &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::BadPeHeader));

        let pe_zero = make_minimal_pe32_plus(0, 0x100, 0);
        assert_eq!(load_pe(&pe_zero, &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::BadPeHeader));

        let pe_bad_entry = make_minimal_pe32_plus(0x1000, 0x1000, 0);
        assert_eq!(load_pe(&pe_bad_entry, &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::BadPeHeader));

        let pe_too_big = make_minimal_pe32_plus(0x2000, 0x100, 0);
        assert_eq!(load_pe(&pe_too_big, &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::ImageTooLarge));

        let mut pe_pe32 = make_minimal_pe32_plus(0x1000, 0x100, 0);
        pe_pe32[0x98..0x9A].copy_from_slice(&0x10Bu16.to_le_bytes());
        assert_eq!(load_pe(&pe_pe32, &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::NotPe32Plus));
    }

    #[test]
    fn rejects_truncated_section_header() {
        let mut pe = make_minimal_pe32_plus(0x1000, 0x100, 0);
        let fh = 0x84;
        pe[fh + 2..fh + 4].copy_from_slice(&1u16.to_le_bytes());
        let opt = fh + 20;
        let sec_off = opt + 0xF0;
        // Truncate right in the middle of the single 40-byte section header.
        let mut image = [0u8; 0x1000];
        assert_eq!(load_pe(&pe[..sec_off + 12], &mut image, 0x2000_0000, dummy_resolver), Err(LoadError::BadPeHeader));
    }

    #[test]
    fn find_export_validates_bounds_and_forwarders() {
        let mut pe = make_minimal_pe32_plus(0x1000, 0x200, 1);
        let opt = 0x98;
        pe[opt + 60..opt + 64].copy_from_slice(&0x380u32.to_le_bytes());
        let exp_rva = 0x300usize;
        let exp_size = 0x80usize;
        pe[opt + 112..opt + 116].copy_from_slice(&(exp_rva as u32).to_le_bytes());
        pe[opt + 116..opt + 120].copy_from_slice(&(exp_size as u32).to_le_bytes());
        // Export directory at 0x300
        pe[exp_rva + 20..exp_rva + 24].copy_from_slice(&1u32.to_le_bytes()); // NumberOfFunctions
        pe[exp_rva + 24..exp_rva + 28].copy_from_slice(&1u32.to_le_bytes()); // NumberOfNames
        pe[exp_rva + 28..exp_rva + 32].copy_from_slice(&0x330u32.to_le_bytes()); // AddressOfFunctions
        pe[exp_rva + 32..exp_rva + 36].copy_from_slice(&0x334u32.to_le_bytes()); // AddressOfNames
        pe[exp_rva + 36..exp_rva + 40].copy_from_slice(&0x338u32.to_le_bytes()); // AddressOfNameOrdinals
        pe[0x334..0x338].copy_from_slice(&0x340u32.to_le_bytes());
        pe[0x338..0x33A].copy_from_slice(&0u16.to_le_bytes());
        pe[0x340..0x344].copy_from_slice(b"Foo\0");

        let mut image = [0u8; 0x1000];
        let base = 0x2000_0000u64;

        // Valid export RVA inside image
        pe[0x330..0x334].copy_from_slice(&0x400u32.to_le_bytes());
        load_pe(&pe, &mut image, base, dummy_resolver).unwrap();
        assert_eq!(find_export(&image, base, b"Foo"), Some(base + 0x400));

        // Forwarder RVA inside export directory must be rejected
        pe[0x330..0x334].copy_from_slice(&0x320u32.to_le_bytes());
        load_pe(&pe, &mut image, base, dummy_resolver).unwrap();
        assert_eq!(find_export(&image, base, b"Foo"), None);

        // Out-of-bounds func_rva >= image.len() must be rejected
        pe[0x330..0x334].copy_from_slice(&0x2000u32.to_le_bytes());
        load_pe(&pe, &mut image, base, dummy_resolver).unwrap();
        assert_eq!(find_export(&image, base, b"Foo"), None);
    }

    #[test]
    fn load_pe_applies_dir64_relocation() {
        let mut pe = make_minimal_pe32_plus(0x1000, 0x200, 6);
        let opt = 0x98;
        let reloc_rva = 0x300usize;
        let reloc_size = 12usize;
        pe[opt + 112 + 5 * 8..opt + 112 + 5 * 8 + 4].copy_from_slice(&(reloc_rva as u32).to_le_bytes());
        pe[opt + 112 + 5 * 8 + 4..opt + 112 + 5 * 8 + 8].copy_from_slice(&(reloc_size as u32).to_le_bytes());
        // Reloc block: page_rva = 0x200, block_size = 12, entry = (10 << 12) | 0x000
        pe[reloc_rva..reloc_rva + 4].copy_from_slice(&0x200u32.to_le_bytes());
        pe[reloc_rva + 4..reloc_rva + 8].copy_from_slice(&(reloc_size as u32).to_le_bytes());
        pe[reloc_rva + 8..reloc_rva + 10].copy_from_slice(&((10u16 << 12) | 0x000).to_le_bytes());

        let mut image = [0u8; 0x1000];
        let old_base = 0x1000_0000u64;
        let new_base = 0x2000_0000u64;
        // Patch a pointer at 0x200 (outside the optional header, inside copied headers).
        pe[reloc_rva..reloc_rva + 4].copy_from_slice(&0x200u32.to_le_bytes());
        pe[0x200..0x208].copy_from_slice(&(old_base + 0x55).to_le_bytes());

        // size_of_headers must cover target and reloc table so both are copied into `image`.
        pe[opt + 60..opt + 64].copy_from_slice(&0x320u32.to_le_bytes());
        load_pe(&pe, &mut image, new_base, dummy_resolver).unwrap();
        let patched = u64::from_le_bytes(image[0x200..0x208].try_into().unwrap());
        assert_eq!(patched, new_base + 0x55);
    }
}
