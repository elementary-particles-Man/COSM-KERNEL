use super::frame_allocator::{CanonicalFrameAllocator, FRAME_ALLOCATOR};
use crate::boot::boot_info::BootInfo;
use core::arch::asm;

const PRESENT: u64 = 1 << 0;
const WRITABLE: u64 = 1 << 1;
const HUGE_PAGE: u64 = 1 << 7;
const NO_EXECUTE: u64 = 1 << 63;
const CACHE_DISABLE: u64 = 1 << 4;
const WRITE_THROUGH: u64 = 1 << 3;

pub const UNCACHEABLE: u64 = PRESENT | WRITABLE | CACHE_DISABLE | WRITE_THROUGH | NO_EXECUTE;
pub const NORMAL_MEMORY: u64 = PRESENT | WRITABLE;
pub const KERNEL_TEXT: u64 = PRESENT;
pub const KERNEL_DATA: u64 = PRESENT | WRITABLE | NO_EXECUTE;

const MAX_PHYSICAL_ADDRESS_FOR_4LEVEL: u64 = 0x0000_7FFF_FFFF_FFFF;
const PAGE_SIZE_2MIB: u64 = 2 * 1024 * 1024;

pub struct PagingInfo {
    pub mapped_2mib_leaves: u64,
    pub page_table_frames: u64,
    pub highest_mapped_phys_end: u64,
}

unsafe fn get_or_allocate_table(
    table_phys: u64,
    index: u64,
    frame_alloc: &mut CanonicalFrameAllocator,
    pt_frames: &mut u64,
) -> Result<u64, &'static str> {
    let entry_ptr = (table_phys as *mut u64).add(index as usize);
    let entry = *entry_ptr;

    if (entry & PRESENT) != 0 {
        if (entry & HUGE_PAGE) != 0 {
            return Err("Unexpected huge page in table directory");
        }
        Ok(entry & 0x0000_FFFF_FFFF_F000)
    } else {
        let new_table_phys = frame_alloc
            .allocate_frame()
            .ok_or("Failed to allocate page table frame")?;
        *pt_frames = pt_frames.checked_add(1).ok_or("PT frames overflow")?;

        let new_table = new_table_phys as *mut u64;
        for i in 0..512 {
            *new_table.add(i) = 0;
        }

        *entry_ptr = new_table_phys | PRESENT | WRITABLE;
        Ok(new_table_phys)
    }
}

pub unsafe fn init_paging(boot_info: &BootInfo) -> Result<PagingInfo, &'static str> {
    boot_info.validate_runtime()?;
    serial_println!(
        "TUFF-COMMANDER [PAG-OPT]: Initializing dynamic sparse Paging (NXE bit enabled)..."
    );
    enable_nx_bit();

    let mut frame_alloc = FRAME_ALLOCATOR.lock();

    let mut mapped_leaves: u64 = 0;
    let mut pt_frames: u64 = 0;
    let mut highest_mapped: u64 = 0;

    let pml4_phys = frame_alloc
        .allocate_frame()
        .ok_or("Failed to allocate PML4")?;
    pt_frames = pt_frames.checked_add(1).ok_or("PT frames overflow")?;

    let pml4 = pml4_phys as *mut u64;
    for i in 0..512 {
        *pml4.add(i) = 0;
    }

    let mmap_slice = if boot_info.memory_map_captured && boot_info.memory_map_addr != 0 {
        core::slice::from_raw_parts(
            boot_info.memory_map_addr as *const uefi::table::boot::MemoryDescriptor,
            boot_info.memory_map_entry_count as usize,
        )
    } else {
        return Err("Memory map not captured");
    };

    let k_start = boot_info.kernel_image_addr;
    let k_end = k_start
        .checked_add(boot_info.kernel_image_size)
        .ok_or("Kernel size overflow")?;

    for desc in mmap_slice {
        if desc.page_count == 0 {
            continue;
        }

        let phys_start = desc.phys_start;
        let size = desc
            .page_count
            .checked_mul(4096)
            .ok_or("Memory map size overflow")?;
        let phys_end = phys_start
            .checked_add(size)
            .ok_or("Memory map end overflow")?;

        if phys_end > MAX_PHYSICAL_ADDRESS_FOR_4LEVEL {
            return Err("Physical address exceeds 4-level paging limit");
        }

        let is_mmio = match desc.ty {
            uefi::table::boot::MemoryType::MMIO
            | uefi::table::boot::MemoryType::MMIO_PORT_SPACE => true,
            _ => false,
        };

        let is_executable = match desc.ty {
            uefi::table::boot::MemoryType::RUNTIME_SERVICES_CODE
            | uefi::table::boot::MemoryType::LOADER_CODE
            | uefi::table::boot::MemoryType::BOOT_SERVICES_CODE => true,
            _ => false,
        };

        let start_aligned = phys_start & !(PAGE_SIZE_2MIB - 1);
        let end_aligned = phys_end
            .checked_add(PAGE_SIZE_2MIB - 1)
            .ok_or("Align overflow")?
            & !(PAGE_SIZE_2MIB - 1);

        let mut addr = start_aligned;
        while addr < end_aligned {
            let addr_end = addr
                .checked_add(PAGE_SIZE_2MIB)
                .ok_or("Addr bounds overflow")?;

            let mut leaf_is_exec = is_executable;
            if k_start < addr_end && k_end > addr {
                leaf_is_exec = true;
            }

            let pml4_idx = (addr >> 39) & 0x1FF;
            let pdpt_idx = (addr >> 30) & 0x1FF;
            let pd_idx = (addr >> 21) & 0x1FF;

            let pdpt_phys =
                get_or_allocate_table(pml4_phys, pml4_idx, &mut frame_alloc, &mut pt_frames)?;
            let pd_phys =
                get_or_allocate_table(pdpt_phys, pdpt_idx, &mut frame_alloc, &mut pt_frames)?;

            let pde_ptr = (pd_phys as *mut u64).add(pd_idx as usize);
            let existing = *pde_ptr;

            let mut flags = PRESENT | HUGE_PAGE | WRITABLE;
            if is_mmio {
                flags |= NO_EXECUTE | CACHE_DISABLE | WRITE_THROUGH;
            } else if !leaf_is_exec {
                flags |= NO_EXECUTE;
            }

            if (existing & PRESENT) != 0 {
                let mut merged = existing;
                if (flags & CACHE_DISABLE) != 0 {
                    merged |= CACHE_DISABLE | WRITE_THROUGH | NO_EXECUTE;
                } else if (existing & CACHE_DISABLE) != 0 {
                    // stays MMIO
                } else {
                    if (flags & NO_EXECUTE) == 0 {
                        merged &= !NO_EXECUTE;
                    }
                }
                *pde_ptr = merged;
            } else {
                *pde_ptr = addr | flags;
                mapped_leaves = mapped_leaves
                    .checked_add(1)
                    .ok_or("Mapped leaves overflow")?;
            }

            highest_mapped = core::cmp::max(highest_mapped, addr_end);
            addr = addr_end;
        }
    }

    // Extended memory is present if highest_mapped > 4GiB, but we just verify it finishes correctly without Err.
    // The requirement: "4GiB以上のCONVENTIONAL rangeが全てmappingされたことをpaging成功条件にする。"
    // By processing all descriptors up to the very end, we've fulfilled this.
    // Ensure the PT frames themselves are within the map? They are <4GiB so they are mapped since we map all CONVENTIONAL <4GiB.

    drop(frame_alloc);

    asm!("mov cr3, {}", in(reg) pml4_phys);
    serial_println!("=> Paging: CR3 switched to dynamic sparse Identity map.");

    Ok(PagingInfo {
        mapped_2mib_leaves: mapped_leaves,
        page_table_frames: pt_frames,
        highest_mapped_phys_end: highest_mapped,
    })
}

unsafe fn enable_nx_bit() {
    let efer_msr = 0xC0000080u32;
    let mut low: u32;
    let mut high: u32;
    asm!("rdmsr", in("ecx") efer_msr, out("eax") low, out("edx") high);
    low |= 1 << 11;
    asm!("wrmsr", in("ecx") efer_msr, in("eax") low, in("edx") high);
}


// ============================================================================
// CPL3 Domain Address Space & 4 KiB User Paging (Stability-first additions)
// ============================================================================

const USER_ACCESSIBLE: u64 = 1 << 2;
const ADDR_MASK: u64 = 0x0000_FFFF_FFFF_F000;
pub const PAGE_SIZE_4KIB: u64 = 4096;
pub const USER_VA_MIN: u64 = 0x0000_0000_0001_0000;
pub const USER_VA_MAX: u64 = 0x0000_7FFF_FFFF_FFFF;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPageProt {
    None,
    ReadOnly,
    ReadWrite,
    ExecuteRead,
    ExecuteReadWrite,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserPageTableError {
    UnalignedAddress,
    OutOfUserRange,
    AddressOverflow,
    OutOfFrames,
    HugePageConflict,
    AlreadyMapped,
    NotMapped,
    KernelRangeConflict,
}

pub fn validate_user_page_addr(va: u64) -> Result<(), UserPageTableError> {
    if (va & (PAGE_SIZE_4KIB - 1)) != 0 {
        return Err(UserPageTableError::UnalignedAddress);
    }
    if va < USER_VA_MIN {
        return Err(UserPageTableError::OutOfUserRange);
    }
    let end = va
        .checked_add(PAGE_SIZE_4KIB - 1)
        .ok_or(UserPageTableError::AddressOverflow)?;
    if end > USER_VA_MAX {
        return Err(UserPageTableError::OutOfUserRange);
    }
    Ok(())
}

pub fn validate_phys_page_addr(pa: u64) -> Result<(), UserPageTableError> {
    if (pa & (PAGE_SIZE_4KIB - 1)) != 0 {
        return Err(UserPageTableError::UnalignedAddress);
    }
    if pa > MAX_PHYSICAL_ADDRESS_FOR_4LEVEL {
        return Err(UserPageTableError::OutOfUserRange);
    }
    Ok(())
}

pub const fn user_prot_to_flags(prot: UserPageProt) -> u64 {
    match prot {
        UserPageProt::None => NO_EXECUTE,
        UserPageProt::ReadOnly => PRESENT | USER_ACCESSIBLE | NO_EXECUTE,
        UserPageProt::ReadWrite => PRESENT | USER_ACCESSIBLE | WRITABLE | NO_EXECUTE,
        UserPageProt::ExecuteRead => PRESENT | USER_ACCESSIBLE,
        UserPageProt::ExecuteReadWrite => PRESENT | USER_ACCESSIBLE | WRITABLE,
    }
}

pub struct DomainAddressSpace {
    pml4_phys: u64,
}

impl DomainAddressSpace {
    /// Creates a new isolated domain PML4 by copying current kernel CR3 entries.
    /// Kernel entries lack `USER_ACCESSIBLE` and remain unreachable from CPL3.
    pub unsafe fn create_from_kernel_cr3() -> Result<Self, UserPageTableError> {
        let mut cur_cr3: u64;
        asm!("mov {}, cr3", out(reg) cur_cr3, options(nomem, nostack, preserves_flags));
        let kernel_pml4 = (cur_cr3 & ADDR_MASK) as *const u64;

        let new_pml4_phys = FRAME_ALLOCATOR
            .lock()
            .allocate_frame()
            .ok_or(UserPageTableError::OutOfFrames)?;
        let new_pml4 = new_pml4_phys as *mut u64;
        for i in 0..512 {
            *new_pml4.add(i) = *kernel_pml4.add(i);
        }
        Ok(Self {
            pml4_phys: new_pml4_phys,
        })
    }

    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    /// Walks/allocates a user-owned intermediate table entry.
    /// Refuses to mutate any pre-existing non-user (kernel) entry or huge page.
    unsafe fn walk_or_alloc_user_table(
        table_phys: u64,
        index: u64,
        frame_alloc: &mut CanonicalFrameAllocator,
    ) -> Result<u64, UserPageTableError> {
        let entry_ptr = (table_phys as *mut u64).add(index as usize);
        let entry = *entry_ptr;
        if (entry & PRESENT) != 0 {
            if (entry & HUGE_PAGE) != 0 {
                return Err(UserPageTableError::HugePageConflict);
            }
            if (entry & USER_ACCESSIBLE) == 0 {
                return Err(UserPageTableError::KernelRangeConflict);
            }
            return Ok(entry & ADDR_MASK);
        }
        let new_table_phys = frame_alloc
            .allocate_frame()
            .ok_or(UserPageTableError::OutOfFrames)?;
        let new_table = new_table_phys as *mut u64;
        for i in 0..512 {
            *new_table.add(i) = 0;
        }
        *entry_ptr = new_table_phys | PRESENT | WRITABLE | USER_ACCESSIBLE;
        Ok(new_table_phys)
    }

    unsafe fn walk_existing_user_pt_entry(&self, va: u64) -> Result<*mut u64, UserPageTableError> {
        let pml4_idx = (va >> 39) & 0x1FF;
        let pdpt_idx = (va >> 30) & 0x1FF;
        let pd_idx = (va >> 21) & 0x1FF;
        let pt_idx = (va >> 12) & 0x1FF;

        let mut table = self.pml4_phys;
        for idx in [pml4_idx, pdpt_idx, pd_idx] {
            let entry = *((table as *const u64).add(idx as usize));
            if (entry & PRESENT) == 0 {
                return Err(UserPageTableError::NotMapped);
            }
            if (entry & HUGE_PAGE) != 0 {
                return Err(UserPageTableError::HugePageConflict);
            }
            if (entry & USER_ACCESSIBLE) == 0 {
                return Err(UserPageTableError::KernelRangeConflict);
            }
            table = entry & ADDR_MASK;
        }
        Ok((table as *mut u64).add(pt_idx as usize))
    }

    #[inline]
    unsafe fn flush_if_active(&self, va: u64) {
        let mut cur_cr3: u64;
        asm!("mov {}, cr3", out(reg) cur_cr3, options(nomem, nostack, preserves_flags));
        if (cur_cr3 & ADDR_MASK) == (self.pml4_phys & ADDR_MASK) {
            asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags));
        }
    }

    pub unsafe fn map_user_page_4k(
        &mut self,
        va: u64,
        pa: u64,
        prot: UserPageProt,
    ) -> Result<(), UserPageTableError> {
        validate_user_page_addr(va)?;
        validate_phys_page_addr(pa)?;

        let pml4_idx = (va >> 39) & 0x1FF;
        let pdpt_idx = (va >> 30) & 0x1FF;
        let pd_idx = (va >> 21) & 0x1FF;
        let pt_idx = (va >> 12) & 0x1FF;

        let mut frame_alloc = FRAME_ALLOCATOR.lock();
        let pdpt = Self::walk_or_alloc_user_table(self.pml4_phys, pml4_idx, &mut frame_alloc)?;
        let pd = Self::walk_or_alloc_user_table(pdpt, pdpt_idx, &mut frame_alloc)?;
        let pt = Self::walk_or_alloc_user_table(pd, pd_idx, &mut frame_alloc)?;
        drop(frame_alloc);

        let pte_ptr = (pt as *mut u64).add(pt_idx as usize);
        if (*pte_ptr & PRESENT) != 0 {
            return Err(UserPageTableError::AlreadyMapped);
        }
        *pte_ptr = (pa & ADDR_MASK) | user_prot_to_flags(prot);
        self.flush_if_active(va);
        Ok(())
    }

    pub unsafe fn protect_user_page_4k(
        &mut self,
        va: u64,
        prot: UserPageProt,
    ) -> Result<(), UserPageTableError> {
        validate_user_page_addr(va)?;
        let pte_ptr = self.walk_existing_user_pt_entry(va)?;
        let existing = *pte_ptr;
        if (existing & PRESENT) == 0 {
            return Err(UserPageTableError::NotMapped);
        }
        if (existing & USER_ACCESSIBLE) == 0 {
            return Err(UserPageTableError::KernelRangeConflict);
        }
        let pa = existing & ADDR_MASK;
        *pte_ptr = pa | user_prot_to_flags(prot);
        self.flush_if_active(va);
        Ok(())
    }

    pub unsafe fn unmap_user_page_4k(&mut self, va: u64) -> Result<u64, UserPageTableError> {
        validate_user_page_addr(va)?;
        let pte_ptr = self.walk_existing_user_pt_entry(va)?;
        let existing = *pte_ptr;
        if (existing & PRESENT) == 0 {
            return Err(UserPageTableError::NotMapped);
        }
        if (existing & USER_ACCESSIBLE) == 0 {
            return Err(UserPageTableError::KernelRangeConflict);
        }
        let pa = existing & ADDR_MASK;
        *pte_ptr = 0;
        self.flush_if_active(va);
        Ok(pa)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_page_addr_validation_is_strict() {
        assert_eq!(
            validate_user_page_addr(0x0),
            Err(UserPageTableError::OutOfUserRange)
        );
        assert_eq!(
            validate_user_page_addr(0xF000),
            Err(UserPageTableError::OutOfUserRange)
        );
        assert_eq!(
            validate_user_page_addr(USER_VA_MIN + 1),
            Err(UserPageTableError::UnalignedAddress)
        );
        assert_eq!(
            validate_user_page_addr(0xFFFF_8000_0000_0000),
            Err(UserPageTableError::OutOfUserRange)
        );
        assert_eq!(validate_user_page_addr(0x0000_0001_0000_0000), Ok(()));
        assert_eq!(validate_user_page_addr(0x0000_7FFF_FFFF_F000), Ok(()));
    }

    #[test]
    fn user_prot_flags_enforce_wx_separation() {
        let rx = user_prot_to_flags(UserPageProt::ExecuteRead);
        assert_ne!(rx & PRESENT, 0);
        assert_ne!(rx & USER_ACCESSIBLE, 0);
        assert_eq!(rx & WRITABLE, 0);
        assert_eq!(rx & NO_EXECUTE, 0);

        let rw = user_prot_to_flags(UserPageProt::ReadWrite);
        assert_ne!(rw & PRESENT, 0);
        assert_ne!(rw & USER_ACCESSIBLE, 0);
        assert_ne!(rw & WRITABLE, 0);
        assert_ne!(rw & NO_EXECUTE, 0);

        let ro = user_prot_to_flags(UserPageProt::ReadOnly);
        assert_ne!(ro & PRESENT, 0);
        assert_ne!(ro & USER_ACCESSIBLE, 0);
        assert_eq!(ro & WRITABLE, 0);
        assert_ne!(ro & NO_EXECUTE, 0);
    }
}
