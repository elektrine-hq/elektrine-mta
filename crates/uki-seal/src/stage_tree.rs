use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use data_encoding::HEXLOWER;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone)]
pub struct StageTreeConfig {
    pub src_dir: PathBuf,
    pub dst_dir: PathBuf,
    pub only_file: Option<String>,
    pub require_uid: Option<u32>,
    pub max_depth: usize,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    pub max_files: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageTreeResult {
    pub file_count: usize,
    pub total_bytes: u64,
    pub sha256_hex: String,
}

struct DirGuard(*mut libc::DIR);

impl Drop for DirGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: self.0 came from fdopendir and is closed exactly once on drop.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
}

fn cstring_from_os(s: &OsStr) -> Result<CString, String> {
    CString::new(s.as_bytes()).map_err(|_| "path component contains NUL byte".to_string())
}

fn open_dir_no_symlinks(path: &Path) -> Result<OwnedFd, String> {
    if !path.is_absolute() {
        return Err(format!("src_dir must be absolute: {}", path.display()));
    }
    let root_c = CString::new("/").unwrap();
    // SAFETY: valid NUL-terminated path string and flags.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        return Err(format!(
            "failed to open root directory: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: root_fd is a freshly opened valid file descriptor.
    let mut cur = unsafe { OwnedFd::from_raw_fd(root_fd) };

    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(part) => {
                let cpart = cstring_from_os(part)?;
                // SAFETY: cur is a valid directory FD; O_DIRECTORY | O_NOFOLLOW atomically
                // prevents traversing any symlink along every path component.
                let next_fd = unsafe {
                    libc::openat(
                        cur.as_raw_fd(),
                        cpart.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if next_fd < 0 {
                    return Err(format!(
                        "refused or failed to open directory component {:?} in {}: {}",
                        part,
                        path.display(),
                        std::io::Error::last_os_error()
                    ));
                }
                // SAFETY: next_fd is a freshly opened valid file descriptor.
                cur = unsafe { OwnedFd::from_raw_fd(next_fd) };
            }
            _ => {
                return Err(format!(
                    "disallowed path component {:?} in {}",
                    comp,
                    path.display()
                ));
            }
        }
    }

    Ok(cur)
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, String> {
    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: fd is valid and st is a valid writable pointer.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(format!("fstat failed: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: fstat succeeded and initialized st.
    Ok(unsafe { st.assume_init() })
}

fn read_dir_names(
    dir_fd: RawFd,
    visited_entries: &mut usize,
    max_entries: usize,
) -> Result<Vec<OsString>, String> {
    // Duplicate dir_fd because fdopendir takes ownership of the FD it receives.
    // SAFETY: dir_fd is a valid open directory FD.
    let dup_fd = unsafe { libc::fcntl(dir_fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(format!(
            "fcntl(F_DUPFD_CLOEXEC) failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: dup_fd is a valid duplicated directory FD.
    let dir_ptr = unsafe { libc::fdopendir(dup_fd) };
    if dir_ptr.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: fdopendir failed so dup_fd is still owned by us.
        unsafe {
            libc::close(dup_fd);
        }
        return Err(format!("fdopendir failed: {err}"));
    }
    let _guard = DirGuard(dir_ptr);

    let mut names = Vec::new();
    loop {
        // SAFETY: dir_ptr is a valid DIR* owned by _guard.
        let entry = unsafe { libc::readdir(dir_ptr) };
        if entry.is_null() {
            break;
        }
        // SAFETY: d_name is NUL-terminated inside dirent.
        let cname = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
        let bytes = cname.to_bytes();
        if bytes == b"." || bytes == b".." {
            continue;
        }
        if bytes.contains(&b'/') {
            return Err("directory entry name contains path separator".to_string());
        }
        *visited_entries = visited_entries.saturating_add(1);
        if *visited_entries > max_entries {
            return Err(format!(
                "source directory entries exceed hard cap ({max_entries})"
            ));
        }
        names.push(OsStr::from_bytes(bytes).to_os_string());
    }
    names.sort();
    Ok(names)
}

struct WalkState {
    file_count: usize,
    dir_count: usize,
    visited_entries: usize,
    max_dirs: usize,
    max_entries: usize,
    total_bytes: u64,
    entries: Vec<(String, String)>,
}

fn ensure_dir_0700(path: &Path) -> Result<(), String> {
    if path.exists() {
        let meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to inspect {}: {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "destination {} is not a real directory",
                path.display()
            ));
        }
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("failed to create {}: {e}", path.display()))
}

fn stage_dir_recursive(
    dir_fd: RawFd,
    rel_prefix: &str,
    dst_dir: &Path,
    depth: usize,
    cfg: &StageTreeConfig,
    state: &mut WalkState,
) -> Result<(), String> {
    let names = read_dir_names(dir_fd, &mut state.visited_entries, state.max_entries)?;
    for name in names {
        let c_name = cstring_from_os(&name)?;
        let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
        // SAFETY: dir_fd is valid, c_name is NUL-terminated, AT_SYMLINK_NOFOLLOW avoids symlinks.
        let rc = unsafe {
            libc::fstatat(
                dir_fd,
                c_name.as_ptr(),
                st.as_mut_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            continue;
        }
        // SAFETY: fstatat succeeded.
        let st = unsafe { st.assume_init() };
        let ftype = st.st_mode & libc::S_IFMT;

        if ftype == libc::S_IFLNK {
            // Never follow symlinks.
            continue;
        }

        let name_str = name.to_string_lossy();
        let rel_path = if rel_prefix.is_empty() {
            name_str.into_owned()
        } else {
            format!("{rel_prefix}/{name_str}")
        };

        if ftype == libc::S_IFDIR {
            if cfg.only_file.is_some() || depth >= cfg.max_depth {
                continue;
            }
            state.dir_count = state.dir_count.saturating_add(1);
            if state.dir_count > state.max_dirs {
                return Err(format!(
                    "source subdirectories exceed hard cap ({})",
                    state.max_dirs
                ));
            }
            // Atomically open subdirectory without following symlinks (defeats TOCTOU swap).
            // SAFETY: dir_fd is a valid directory FD and c_name is NUL-terminated.
            let child_fd = unsafe {
                libc::openat(
                    dir_fd,
                    c_name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if child_fd < 0 {
                continue;
            }
            // SAFETY: child_fd is a freshly opened valid directory FD.
            let child_owned = unsafe { OwnedFd::from_raw_fd(child_fd) };
            let child_st = fstat_fd(child_owned.as_raw_fd())?;
            if (child_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                continue;
            }
            if let Some(uid) = cfg.require_uid
                && child_st.st_uid != uid
                && child_st.st_uid != 0
            {
                continue;
            }
            let child_dst = dst_dir.join(&name);
            stage_dir_recursive(
                child_owned.as_raw_fd(),
                &rel_path,
                &child_dst,
                depth + 1,
                cfg,
                state,
            )?;
            continue;
        }

        if ftype != libc::S_IFREG {
            // Skip FIFOs, sockets, and device nodes.
            continue;
        }

        if let Some(ref want) = cfg.only_file
            && (depth != 0 || name.as_os_str() != OsStr::new(want.as_str()))
        {
            continue;
        }

        // Atomically open regular file without following symlinks and without blocking on FIFOs.
        // SAFETY: dir_fd is a valid directory FD and c_name is NUL-terminated.
        let file_fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if file_fd < 0 {
            continue;
        }
        // SAFETY: file_fd is a freshly opened valid FD.
        let file_owned = unsafe { OwnedFd::from_raw_fd(file_fd) };
        let fst = fstat_fd(file_owned.as_raw_fd())?;
        if (fst.st_mode & libc::S_IFMT) != libc::S_IFREG {
            // Defeats concurrent swap to FIFO/device/socket.
            continue;
        }
        if let Some(uid) = cfg.require_uid
            && fst.st_uid != uid
        {
            // Defeats ownership mismatch (e.g. root-owned 0640 secret).
            continue;
        }
        if fst.st_size < 0 || (fst.st_size as u64) > cfg.max_file_bytes {
            return Err(format!(
                "file {} exceeds max_file_bytes ({})",
                rel_path, cfg.max_file_bytes
            ));
        }

        if state.file_count >= cfg.max_files {
            return Err(format!(
                "staged file count exceeds max_files ({})",
                cfg.max_files
            ));
        }

        ensure_dir_0700(dst_dir)?;
        let dst_file_path = dst_dir.join(&name);
        let mut dst_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dst_file_path)
            .map_err(|e| format!("failed to create {}: {e}", dst_file_path.display()))?;

        let mut src_file = File::from(file_owned);
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 65536];
        let mut file_bytes: u64 = 0;

        loop {
            let n = match src_file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    let _ = fs::remove_file(&dst_file_path);
                    return Err(format!("failed to read {rel_path}: {e}"));
                }
            };
            file_bytes = match file_bytes.checked_add(n as u64) {
                Some(v) if v <= cfg.max_file_bytes => v,
                _ => {
                    let _ = fs::remove_file(&dst_file_path);
                    return Err(format!(
                        "file {rel_path} grew beyond max_file_bytes ({})",
                        cfg.max_file_bytes
                    ));
                }
            };
            let next_total = match state.total_bytes.checked_add(n as u64) {
                Some(v) if v <= cfg.max_total_bytes => v,
                _ => {
                    let _ = fs::remove_file(&dst_file_path);
                    return Err(format!(
                        "total staged bytes exceed max_total_bytes ({})",
                        cfg.max_total_bytes
                    ));
                }
            };
            dst_file
                .write_all(&buf[..n])
                .map_err(|e| format!("failed to write {}: {e}", dst_file_path.display()))?;
            hasher.update(&buf[..n]);
            state.total_bytes = next_total;
        }

        state.file_count += 1;
        state
            .entries
            .push((rel_path, HEXLOWER.encode(&hasher.finalize())));
    }
    Ok(())
}

/// Safely copies a directory tree (or single file via `only_file`) into a root-owned
/// staging directory using strictly component-by-component `openat(..., O_NOFOLLOW)`
/// and `fstat` verification on every opened descriptor.
pub fn stage_tree(cfg: &StageTreeConfig) -> Result<StageTreeResult, String> {
    if cfg.max_files == 0 {
        return Err("max_files must be >= 1".to_string());
    }
    let root_fd = open_dir_no_symlinks(&cfg.src_dir)?;
    let root_st = fstat_fd(root_fd.as_raw_fd())?;
    if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(format!("{} is not a directory", cfg.src_dir.display()));
    }

    ensure_dir_0700(&cfg.dst_dir)?;

    let mut state = WalkState {
        file_count: 0,
        dir_count: 0,
        visited_entries: 0,
        max_dirs: cfg.max_files.clamp(256, 1024),
        max_entries: cfg.max_files.saturating_mul(8).clamp(512, 4096),
        total_bytes: 0,
        entries: Vec::new(),
    };
    stage_dir_recursive(root_fd.as_raw_fd(), "", &cfg.dst_dir, 0, cfg, &mut state)?;

    if state.file_count == 0 {
        return Ok(StageTreeResult {
            file_count: 0,
            total_bytes: 0,
            sha256_hex: String::new(),
        });
    }

    state.entries.sort_by(|a, b| a.0.cmp(&b.0));
    let mut tree_hasher = Sha256::new();
    for (rel, digest) in &state.entries {
        tree_hasher.update(digest.as_bytes());
        tree_hasher.update(b"  ");
        tree_hasher.update(rel.as_bytes());
        tree_hasher.update(b"\n");
    }

    Ok(StageTreeResult {
        file_count: state.file_count,
        total_bytes: state.total_bytes,
        sha256_hex: HEXLOWER.encode(&tree_hasher.finalize()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn unique_temp_dir(label: &str) -> PathBuf {
        let base = fs::canonicalize(std::env::temp_dir()).expect("canonical temp dir");
        let dir = base.join(format!(
            "uki-seal-stage-test-{}-{}-{}",
            label,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn skips_file_and_intermediate_dir_symlinks_and_handles_empty_files() {
        let root = unique_temp_dir("symlinks");
        let src = root.join("src");
        let outside = root.join("outside");
        let dst = root.join("dst");
        fs::create_dir_all(src.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(src.join("ok.txt"), b"hello").unwrap();
        fs::write(src.join("empty.txt"), b"").unwrap();
        fs::write(src.join("sub/nested.json"), b"{\"v\":1}").unwrap();
        fs::write(outside.join("secret.key"), b"TOP_SECRET").unwrap();

        // Plant both a file symlink and an intermediate directory symlink pointing outside.
        symlink(outside.join("secret.key"), src.join("file_link.key")).unwrap();
        symlink(&outside, src.join("dir_link")).unwrap();

        let uid = unsafe { libc::geteuid() };
        let res = stage_tree(&StageTreeConfig {
            src_dir: src.clone(),
            dst_dir: dst.clone(),
            only_file: None,
            require_uid: Some(uid),
            max_depth: 4,
            max_file_bytes: 4096,
            max_total_bytes: 8192,
            max_files: 32,
        })
        .expect("stage_tree should succeed");

        assert_eq!(res.file_count, 3);
        assert_eq!(res.total_bytes, 12);
        assert_eq!(res.sha256_hex.len(), 64);
        assert_eq!(fs::read(dst.join("ok.txt")).unwrap(), b"hello");
        assert_eq!(fs::read(dst.join("empty.txt")).unwrap(), b"");
        assert_eq!(fs::read(dst.join("sub/nested.json")).unwrap(), b"{\"v\":1}");
        assert!(!dst.join("file_link.key").exists());
        assert!(!dst.join("dir_link").exists());

        // Reject if src_dir itself traverses a symlink.
        let src_link = root.join("src_link");
        symlink(&src, &src_link).unwrap();
        let err = stage_tree(&StageTreeConfig {
            src_dir: src_link,
            dst_dir: root.join("dst2"),
            only_file: None,
            require_uid: Some(uid),
            max_depth: 4,
            max_file_bytes: 4096,
            max_total_bytes: 8192,
            max_files: 32,
        })
        .unwrap_err();
        assert!(
            err.contains("refused or failed to open directory component"),
            "{err}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn enforces_only_file_uid_size_and_empty_dir() {
        let root = unique_temp_dir("limits");
        let src = root.join("src");
        let dst = root.join("dst");
        fs::create_dir_all(&src).unwrap();

        // Empty dir returns file_count=0 and empty sha256.
        let empty = stage_tree(&StageTreeConfig {
            src_dir: src.clone(),
            dst_dir: dst.clone(),
            only_file: None,
            require_uid: None,
            max_depth: 4,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_files: 16,
        })
        .unwrap();
        assert_eq!(empty.file_count, 0);
        assert!(empty.sha256_hex.is_empty());

        fs::write(src.join("state.json"), b"{\"size\":42}").unwrap();
        fs::write(src.join("witness.key"), b"PRIVATE_KEY").unwrap();

        let only = stage_tree(&StageTreeConfig {
            src_dir: src.clone(),
            dst_dir: root.join("dst_only"),
            only_file: Some("state.json".to_string()),
            require_uid: None,
            max_depth: 1,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_files: 1,
        })
        .unwrap();
        assert_eq!(only.file_count, 1);
        assert!(root.join("dst_only/state.json").exists());
        assert!(!root.join("dst_only/witness.key").exists());

        // Oversized file is rejected fail-closed.
        let err = stage_tree(&StageTreeConfig {
            src_dir: src.clone(),
            dst_dir: root.join("dst_big"),
            only_file: Some("state.json".to_string()),
            require_uid: None,
            max_depth: 1,
            max_file_bytes: 4,
            max_total_bytes: 4096,
            max_files: 1,
        })
        .unwrap_err();
        assert!(err.contains("exceeds max_file_bytes"), "{err}");

        // Wrong UID filters out files safely.
        let wrong_uid = unsafe { libc::geteuid() }.wrapping_add(1);
        let filtered = stage_tree(&StageTreeConfig {
            src_dir: src.clone(),
            dst_dir: root.join("dst_uid"),
            only_file: None,
            require_uid: Some(wrong_uid),
            max_depth: 1,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_files: 16,
        })
        .unwrap();
        assert_eq!(filtered.file_count, 0);

        // Empty-subdirectory fanout DoS exceeds max_dirs cap and fails closed.
        let flood_src = root.join("flood_src");
        fs::create_dir_all(&flood_src).unwrap();
        for idx in 0..260 {
            fs::create_dir(flood_src.join(format!("d{idx:03}"))).unwrap();
        }
        let flood_err = stage_tree(&StageTreeConfig {
            src_dir: flood_src,
            dst_dir: root.join("flood_dst"),
            only_file: None,
            require_uid: None,
            max_depth: 2,
            max_file_bytes: 1024,
            max_total_bytes: 4096,
            max_files: 16,
        })
        .unwrap_err();
        assert!(flood_err.contains("exceed hard cap"), "{flood_err}");

        let _ = fs::remove_dir_all(&root);
    }
}
