//! Descriptor-relative reads of untrusted workspace files. Never reopen a
//! checked name through a mutable pathname; never follow symlinks.
use std::{
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Read},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Component, Path},
};

pub fn open_dir(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn open_child(parent: &File, name: &std::ffi::OsStr, flags: libc::c_int) -> io::Result<File> {
    let name =
        CString::new(name.as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // The parent descriptor pins the directory inode, regardless of renames.
    let fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// Read only a regular, singly-linked file of the expected workspace owner.
/// Every path component must be a normal relative name. Limits apply to bytes
/// read, not just the metadata snapshot.
pub fn read_owned(root: &File, relative: &Path, uid: u32, max: usize) -> io::Result<Vec<u8>> {
    let mut current = root.try_clone()?;
    let mut parts = relative.components().peekable();
    while let Some(part) = parts.next() {
        let Component::Normal(name) = part else {
            return Err(io::Error::from(io::ErrorKind::InvalidInput));
        };
        if parts.peek().is_some() {
            current = open_child(&current, name, libc::O_RDONLY | libc::O_DIRECTORY)?;
            continue;
        }
        // Pin the inode without activating devices or blocking on FIFOs.
        let pinned = open_child(&current, name, libc::O_PATH)?;
        let meta = pinned.metadata()?;
        if !meta.is_file() || meta.uid() != uid || meta.nlink() != 1 || meta.len() > max as u64 {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        // Linux procfs resolves the pinned descriptor, not the attacker name.
        let mut file = File::open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))?;
        let mut bytes = Vec::new();
        file.by_ref().take(max as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        return Ok(bytes);
    }
    Err(io::Error::from(io::ErrorKind::InvalidInput))
}

/// A control directory is owned by the gateway, never writable by workers.
pub fn control_dir(path: &Path, private: bool) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    match fs::DirBuilder::new()
        .mode(if private { 0o700 } else { 0o711 })
        .create(path)
    {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let file = open_dir(path)?;
    let m = file.metadata()?;
    let forbidden = if private { 0o077 } else { 0o022 };
    if m.uid() != unsafe { libc::geteuid() } || m.mode() & forbidden != 0 {
        return Err(io::Error::from(io::ErrorKind::PermissionDenied));
    }
    Ok(())
}

/// Walk directory entries relative to pinned descriptors. Never follow links
/// or read contents. Bound traversal work and fail closed on unexpected errors.
pub fn disk_usage(path: &Path) -> io::Result<u64> {
    use std::collections::HashSet;
    let root = match open_dir(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e),
    };
    let device = root.metadata()?.dev();
    let mut seen = HashSet::new();
    let mut remaining = 100_000usize;
    fn walk(
        dir: &File,
        device: u64,
        depth: usize,
        seen: &mut HashSet<(u64, u64)>,
        remaining: &mut usize,
    ) -> io::Result<u64> {
        if depth > 128 {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        let mut total = 0u64;
        for entry in fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd()))? {
            *remaining = remaining.checked_sub(1).ok_or(io::ErrorKind::InvalidData)?;
            let entry = entry?;
            let pinned = match open_child(dir, &entry.file_name(), libc::O_PATH) {
                Ok(f) => f,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            };
            let meta = pinned.metadata()?;
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.dev() != device {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            if !seen.insert((meta.dev(), meta.ino())) {
                continue;
            }
            total = total.saturating_add(meta.blocks().saturating_mul(512));
            if meta.is_dir() {
                total = total.saturating_add(walk(&pinned, device, depth + 1, seen, remaining)?);
            }
        }
        Ok(total)
    }
    walk(&root, device, 0, &mut seen, &mut remaining)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    #[test]
    fn owned_read_rejects_links_fifo_and_oversized_files() {
        let root = std::env::temp_dir().join(format!("jani-secure-fs-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::create_dir(root.join("state")).unwrap();
        fs::write(root.join("state/good"), b"good").unwrap();
        symlink("good", root.join("state/link")).unwrap();
        fs::hard_link(root.join("state/good"), root.join("state/hard")).unwrap();
        fs::write(root.join("state/large"), b"12345").unwrap();
        let fifo = CString::new(root.join("state/fifo").as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        let fd = open_dir(&root).unwrap();
        let uid = unsafe { libc::geteuid() };
        for name in [
            "state/link",
            "state/hard",
            "state/good",
            "state/fifo",
            "state/large",
            "../outside",
        ] {
            assert!(read_owned(&fd, Path::new(name), uid, 4).is_err(), "{name}");
        }
        fs::remove_file(root.join("state/hard")).unwrap();
        assert_eq!(
            read_owned(&fd, Path::new("state/good"), uid, 4).unwrap(),
            b"good"
        );
        fs::rename(root.join("state"), root.join("moved")).unwrap();
        symlink("moved", root.join("state")).unwrap();
        assert!(read_owned(&fd, Path::new("state/good"), uid, 4).is_err());
        fs::remove_dir_all(root).unwrap();
    }
}
