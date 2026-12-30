//! File work that can take as long as the disk likes. None of it is done while a lock of the
//! store is held: the service asks for the state of the records on the threads that carry the
//! traffic, and would wait for that lock. In tests `asks` checks it.

use std::fs::{File, ReadDir};
use std::io;
use std::path::Path;

/// Before each piece of file work.
pub fn asks(p: &Path) {
    #[cfg(test)]
    tests::asks(p);
    let _ = p;
}

pub fn list(p: &Path) -> io::Result<ReadDir> {
    asks(p);
    std::fs::read_dir(p)
}

pub fn read(p: &Path) -> io::Result<Vec<u8>> {
    asks(p);
    std::fs::read(p)
}

pub fn exists(p: &Path) -> io::Result<bool> {
    asks(p);
    p.try_exists()
}

/// On the disk itself when it returns.
pub fn write(p: &Path, b: &[u8]) -> io::Result<()> {
    asks(p);
    std::fs::write(p, b)?;
    File::open(p)?.sync_all()
}

pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    asks(from);
    std::fs::rename(from, to)
}

/// Fine if it is not there.
pub fn remove(p: &Path) -> io::Result<()> {
    asks(p);
    gone(std::fs::remove_file(p))
}

pub fn remove_all(p: &Path) -> io::Result<()> {
    asks(p);
    gone(std::fs::remove_dir_all(p))
}

fn gone(r: io::Result<()>) -> io::Result<()> {
    match r {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        r => r,
    }
}

#[cfg(test)]
pub mod tests {
    #![allow(clippy::unwrap_used)]
    use std::cell::Cell;
    use std::ops::{Deref, DerefMut};
    use std::path::{Path, PathBuf};
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;

    thread_local!(static LOCKS: Cell<usize> = const { Cell::new(0) });

    /// Work on these paths does not get on. By path: tests run side by side.
    pub static HANGS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub fn asks(p: &Path) {
        assert_eq!(LOCKS.get(), 0, "{} while a lock is held", p.display());
        while HANGS.lock().unwrap().iter().any(|h| h == p) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A lock of the store, counted.
    pub struct Held<'a, T>(MutexGuard<'a, T>);

    impl<'a, T> Held<'a, T> {
        pub fn new(g: MutexGuard<'a, T>) -> Self {
            LOCKS.set(LOCKS.get() + 1);
            Held(g)
        }
    }

    impl<T> Drop for Held<'_, T> {
        fn drop(&mut self) {
            LOCKS.set(LOCKS.get() - 1);
        }
    }

    impl<T> Deref for Held<'_, T> {
        type Target = T;
        fn deref(&self) -> &T {
            &self.0
        }
    }

    impl<T> DerefMut for Held<'_, T> {
        fn deref_mut(&mut self) -> &mut T {
            &mut self.0
        }
    }
}
