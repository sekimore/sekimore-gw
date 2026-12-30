//! The allocator of the service: the system's, which overwrites what is given back. The values of
//! secrets pass through buffers of TLS, HTTP and JSON that nobody else would overwrite. All of those
//! are far smaller than `LARGE`. Larger blocks are rule documents and packs: to grow one by a copy
//! would take its memory twice, so they are left to the system.

use std::alloc::{GlobalAlloc, Layout, System};

pub struct Wiping;

const LARGE: usize = 1 << 20;

/// # Safety
/// `p` is valid for writes of `n` bytes.
unsafe fn wipe(p: *mut u8, n: usize) {
    // SAFETY: as the caller says. The empty `asm!` may read the memory as far as the compiler
    // knows, so the writes before it are not left out for being followed by `dealloc` only.
    unsafe {
        p.write_bytes(0, n);
        std::arch::asm!("/* {0} */", in(reg) p, options(nostack, preserves_flags));
    }
}

// SAFETY: every block comes from `System` with the layout it is given back with.
unsafe impl GlobalAlloc for Wiping {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        // SAFETY: as the caller says.
        unsafe { System.alloc(l) }
    }

    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        // SAFETY: as the caller says.
        unsafe { System.alloc_zeroed(l) }
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        // SAFETY: the block is the caller's, of that size, until it is given back here.
        unsafe {
            if l.size() <= LARGE {
                wipe(p, l.size());
            }
            System.dealloc(p, l);
        }
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, size: usize) -> *mut u8 {
        // SAFETY: as the caller says; `size` is valid for a layout with that alignment. The new
        // block is another one, with room for what is copied.
        unsafe {
            if l.size() > LARGE {
                return System.realloc(p, l, size);
            }
            let new = self.alloc(Layout::from_size_align_unchecked(size, l.align()));
            if !new.is_null() {
                new.copy_from_nonoverlapping(p, l.size().min(size));
                self.dealloc(p, l);
            }
            new
        }
    }
}
