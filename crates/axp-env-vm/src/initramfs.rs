//! Pure-Rust `newc` (`070701`) cpio segment writer for per-boot initramfs generation
//! and retry-based removal (RFC 0008 §6).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use axp_core::{Error, Result};
use axp_env_agent::protocol::VmBootConfig;

use crate::sys::{set_owner_only_file, sync_file_stable};

const CPIO_NEWC_MAGIC: &[u8; 6] = b"070701";
const CPIO_TRAILER_NAME: &str = "TRAILER!!!";
const MODE_DIR_0700: u32 = 0o040_700;
const MODE_REG_0600: u32 = 0o100_600;
const IO_CHUNK_SIZE: usize = 64 * 1024;
const DEFAULT_REMOVE_RETRY_INTERVAL: Duration = Duration::from_secs(10);
const DEFAULT_REMOVE_MAX_ATTEMPTS: usize = 8_640; // 24 hours at 10s interval

/// Entry encoded into a `newc` (`070701`) cpio archive segment.
#[derive(Debug, Clone, Copy)]
pub struct CpioEntry<'a> {
    pub path: &'a str,
    pub mode: u32,
    pub nlink: u32,
    pub data: &'a [u8],
}

/// Encode `entries` plus `TRAILER!!!` as a valid Linux `newc` (`070701`) cpio archive segment.
pub fn build_newc_cpio_segment(entries: &[CpioEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for (idx, entry) in entries.iter().enumerate() {
        let ino = (idx as u32) + 1;
        write_newc_record(
            &mut out,
            ino,
            entry.mode,
            entry.nlink,
            entry.path,
            entry.data,
        );
    }
    write_newc_record(&mut out, 0, 0, 1, CPIO_TRAILER_NAME, &[]);
    out
}

fn write_newc_record(out: &mut Vec<u8>, ino: u32, mode: u32, nlink: u32, name: &str, data: &[u8]) {
    let clean_name = name.trim_start_matches('/');
    let name_bytes = clean_name.as_bytes();
    let namesize = name_bytes.len() + 1; // includes trailing NUL
    let filesize = data.len();

    let header = format!(
        "{}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}{:08x}",
        std::str::from_utf8(CPIO_NEWC_MAGIC).unwrap_or("070701"),
        ino,
        mode,
        0u32, // uid
        0u32, // gid
        nlink,
        0u32, // mtime
        filesize as u32,
        0u32, // devmajor
        0u32, // devminor
        0u32, // rdevmajor
        0u32, // rdevminor
        namesize as u32,
        0u32, // check
    );
    debug_assert_eq!(header.len(), 110);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(name_bytes);
    out.push(0);

    let header_plus_name = 110 + namesize;
    let name_pad = (4 - (header_plus_name % 4)) % 4;
    out.resize(out.len() + name_pad, 0);

    out.extend_from_slice(data);
    let data_pad = (4 - (filesize % 4)) % 4;
    out.resize(out.len() + data_pad, 0);
}

/// Append a `newc` cpio segment holding `/axp-boot`, `/axp-boot/key`, `/axp-boot/seed`,
/// and `/axp-boot/config` onto `kit_initramfs`, writing `<env_state_dir>/boot.initramfs`
/// with owner-only access.
pub fn write_boot_initramfs(
    kit_initramfs: &mut File,
    env_state_dir: &Path,
    key: &[u8; 32],
    seed: &[u8; 32],
    config: &VmBootConfig,
) -> Result<PathBuf> {
    let config_json = serde_json::to_vec(config).map_err(|e| Error::ExecutionFailed {
        reason: format!("failed to serialize VmBootConfig: {e}"),
    })?;

    let out_path = env_state_dir.join("boot.initramfs");
    let res = (|| -> io::Result<()> {
        kit_initramfs.seek(SeekFrom::Start(0))?;
        let mut out = open_owner_only_truncate(&out_path)?;
        let mut buf = vec![0u8; IO_CHUNK_SIZE];
        let mut kit_len = 0u64;
        loop {
            let n = match kit_initramfs.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            out.write_all(&buf[..n])?;
            kit_len += n as u64;
        }

        let align_pad = ((4 - (kit_len % 4)) % 4) as usize;
        if align_pad > 0 {
            out.write_all(&vec![0u8; align_pad])?;
        }

        let segment = build_newc_cpio_segment(&[
            CpioEntry {
                path: "axp-boot",
                mode: MODE_DIR_0700,
                nlink: 2,
                data: &[],
            },
            CpioEntry {
                path: "axp-boot/key",
                mode: MODE_REG_0600,
                nlink: 1,
                data: key,
            },
            CpioEntry {
                path: "axp-boot/seed",
                mode: MODE_REG_0600,
                nlink: 1,
                data: seed,
            },
            CpioEntry {
                path: "axp-boot/config",
                mode: MODE_REG_0600,
                nlink: 1,
                data: &config_json,
            },
        ]);
        out.write_all(&segment)?;
        sync_file_stable(&out)?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = std::fs::remove_file(&out_path);
        return Err(Error::ExecutionFailed {
            reason: format!(
                "failed to write per-boot initramfs `{}`: {e}",
                out_path.display()
            ),
        });
    }

    Ok(out_path)
}

/// Remove `path` immediately; if removal fails (e.g. Windows VM worker still holding the
/// file handle), spawn a background 10-second retry loop until removal succeeds.
pub fn remove_with_retry(path: PathBuf) {
    remove_with_retry_interval(
        path,
        DEFAULT_REMOVE_RETRY_INTERVAL,
        DEFAULT_REMOVE_MAX_ATTEMPTS,
    );
}

/// Remove `path` immediately or spawn a background retry loop with explicit `interval` and
/// `max_attempts`.
pub fn remove_with_retry_interval(path: PathBuf, interval: Duration, max_attempts: usize) {
    match std::fs::remove_file(&path) {
        Ok(()) => return,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(_) => {}
    }

    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            for _ in 0..max_attempts {
                tokio::time::sleep(interval).await;
                match std::fs::remove_file(&path) {
                    Ok(()) => return,
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                    Err(_) => continue,
                }
            }
        });
    } else {
        let _ = std::thread::Builder::new()
            .name("axp-initramfs-rm".to_owned())
            .spawn(move || {
                for _ in 0..max_attempts {
                    std::thread::sleep(interval);
                    match std::fs::remove_file(&path) {
                        Ok(()) => return,
                        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
                        Err(_) => continue,
                    }
                }
            });
    }
}

fn open_owner_only_truncate(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    set_owner_only_file(path)?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axp_env_agent::protocol::{
        VmBusKind, VmDiskLocator, VmRootfsMode, VmShareMount, VmShareTransport,
    };
    use tempfile::tempdir;

    fn parse_newc_entries(mut data: &[u8]) -> Vec<(String, u32, Vec<u8>)> {
        let mut parsed = Vec::new();
        while !data.is_empty() {
            assert!(data.len() >= 110);
            assert_eq!(&data[0..6], b"070701");
            let mode =
                u32::from_str_radix(std::str::from_utf8(&data[14..22]).unwrap(), 16).unwrap();
            let filesize =
                usize::from_str_radix(std::str::from_utf8(&data[54..62]).unwrap(), 16).unwrap();
            let namesize =
                usize::from_str_radix(std::str::from_utf8(&data[94..102]).unwrap(), 16).unwrap();

            let name_start = 110;
            let name_end = name_start + namesize;
            let name = std::str::from_utf8(&data[name_start..name_end - 1])
                .unwrap()
                .to_owned();
            let name_aligned = (name_end + 3) & !3;

            let payload_end = name_aligned + filesize;
            let payload = data[name_aligned..payload_end].to_vec();
            let next = (payload_end + 3) & !3;
            data = &data[next..];

            let is_trailer = name == CPIO_TRAILER_NAME;
            parsed.push((name, mode, payload));
            if is_trailer {
                break;
            }
        }
        parsed
    }

    #[test]
    fn write_boot_initramfs_appends_valid_newc_segment() {
        let dir = tempdir().unwrap();
        let base_path = dir.path().join("kit.initramfs");
        // Non-4-byte-aligned base initramfs to verify padding before newc segment.
        let base_bytes = b"BASE_INITRAMFS";
        std::fs::write(&base_path, base_bytes).unwrap();
        let mut base_file = File::open(&base_path).unwrap();

        let key = [0x11u8; 32];
        let seed = [0x22u8; 32];
        let cfg = VmBootConfig {
            environment_id: "env_test".to_owned(),
            generation: 1,
            rootfs: VmRootfsMode::Writable,
            pids: 256,
            memory_bytes: 512 * 1024 * 1024,
            root_disk: VmDiskLocator::VirtioSerial("axp-root".to_owned()),
            writable_disk: Some(VmDiskLocator::VirtioSerial("axp-rw".to_owned())),
            shares: vec![VmShareMount {
                guest_path: "/workspace".to_owned(),
                read_only: false,
                transport: VmShareTransport::VirtioFs {
                    tag: "share0".to_owned(),
                },
            }],
            has_egress: false,
            bus: VmBusKind::Virtio,
        };

        let out_path = write_boot_initramfs(&mut base_file, dir.path(), &key, &seed, &cfg).unwrap();
        let written = std::fs::read(&out_path).unwrap();
        assert_eq!(&written[..base_bytes.len()], base_bytes);
        // Padded to 4 bytes (14 -> 16)
        assert_eq!(&written[base_bytes.len()..16], &[0, 0]);

        let entries = parse_newc_entries(&written[16..]);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].0, "axp-boot");
        assert_eq!(entries[0].1, MODE_DIR_0700);
        assert_eq!(entries[1].0, "axp-boot/key");
        assert_eq!(entries[1].2, key);
        assert_eq!(entries[2].0, "axp-boot/seed");
        assert_eq!(entries[2].2, seed);
        assert_eq!(entries[3].0, "axp-boot/config");
        let decoded_cfg: VmBootConfig = serde_json::from_slice(&entries[3].2).unwrap();
        assert_eq!(decoded_cfg, cfg);
        assert_eq!(entries[4].0, "TRAILER!!!");
    }

    #[tokio::test]
    async fn remove_with_retry_cleans_file_after_initial_failure() {
        let dir = tempdir().unwrap();
        // Put file inside a read-only/missing situation or remove immediately on normal file.
        let path = dir.path().join("boot.initramfs");
        std::fs::write(&path, b"secret").unwrap();
        remove_with_retry_interval(path.clone(), Duration::from_millis(10), 5);
        assert!(!path.exists());

        // Simulate transient failure (on Unix, make parent dir non-writable so remove_file fails
        // with EACCES, then restore parent dir writable after 25ms).
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let sub = dir.path().join("locked");
            std::fs::create_dir(&sub).unwrap();
            let locked_file = sub.join("boot.initramfs");
            std::fs::write(&locked_file, b"secret").unwrap();
            // Skip permission test if running as root (uid 0 ignores 0o500).
            if std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o500)).is_ok()
                && std::fs::remove_file(&locked_file).is_err()
            {
                remove_with_retry_interval(locked_file.clone(), Duration::from_millis(20), 20);
                assert!(locked_file.exists());
                tokio::time::sleep(Duration::from_millis(30)).await;
                std::fs::set_permissions(&sub, std::fs::Permissions::from_mode(0o700)).unwrap();
                tokio::time::sleep(Duration::from_millis(60)).await;
                assert!(!locked_file.exists());
            }
        }
    }
}
