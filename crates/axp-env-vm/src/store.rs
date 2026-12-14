//! Image and guest kit store with streaming verification and Fixed VHD generation
//! (RFC 0008 §§3–4).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use axp_core::{Error, Result};
use axp_env_agent::protocol::hex_encode;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sys::{
    clear_immutable_and_remove, set_owner_only_dir, set_owner_only_file, set_read_only_immutable,
    sync_file_stable,
};

/// Compiled SHA-256 of `SHA256SUMS` for the `x86_64` guest kit.
pub const COMPILED_KIT_SHA256_X86_64: Option<&str> = option_env!("AXP_VM_KIT_SHA256_X86_64");

/// Compiled SHA-256 of `SHA256SUMS` for the `aarch64` guest kit.
pub const COMPILED_KIT_SHA256_AARCH64: Option<&str> = option_env!("AXP_VM_KIT_SHA256_AARCH64");

const IO_CHUNK_SIZE: usize = 64 * 1024;
const MAX_PAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_SMALL_KIT_FILE_BYTES: u64 = 1024 * 1024;
const KIT_REQUIRED_FILES: [&str; 4] = ["kernel", "initramfs", "manifest.json", "SHA256SUMS"];
const KIT_SUMMED_FILES: [&str; 3] = ["kernel", "initramfs", "manifest.json"];

/// Guest kit `manifest.json` schema (RFC 0008 §3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KitManifest {
    pub kit_version: String,
    pub arch: String,
    pub kernel_format: String,
    pub proc_version: String,
    pub agent_version: String,
}

/// Stored rootfs image metadata persisted alongside `<sha256>.img` / `<sha256>.vhd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredImage {
    pub image_ref: String,
    pub raw_sha256: String,
    pub raw_size: u64,
    pub raw_path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhd_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhd_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vhd_path: Option<PathBuf>,
}

/// Open, freshly verified kit handles ready for hypervisor boot (RFC 0008 §3).
pub struct VerifiedKit {
    pub manifest: KitManifest,
    pub kernel: File,
    pub initramfs: File,
    pub manifest_file: File,
    pub sums_sha256: String,
}

/// Return the canonical host kit architecture name (`"x86_64"` or `"aarch64"`).
pub fn host_kit_arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("x86_64"),
        "aarch64" => Ok("aarch64"),
        other => Err(Error::EnvironmentBackendUnavailable {
            reason: format!("unsupported VM host architecture `{other}`"),
            cause: None,
        }),
    }
}

/// Resolve the active `SHA256SUMS` hash for the current host architecture,
/// preferring `override_sha256` when configured (RFC 0008 §3).
pub fn active_kit_sha256(override_sha256: Option<&str>) -> Result<String> {
    let arch = host_kit_arch()?;
    active_kit_sha256_for_arch(arch, override_sha256)
}

/// Return the compiled-in `SHA256SUMS` hash for an explicit `arch`, or `None`
/// when unset or all-zeros.
pub fn compiled_kit_sha256_for_arch(arch: &str) -> Result<Option<&'static str>> {
    let raw = match arch {
        "x86_64" => COMPILED_KIT_SHA256_X86_64,
        "aarch64" => COMPILED_KIT_SHA256_AARCH64,
        other => {
            return Err(Error::EnvironmentBackendUnavailable {
                reason: format!("unsupported VM kit architecture `{other}`"),
                cause: None,
            });
        }
    };
    Ok(raw.filter(|s| !s.is_empty() && !s.bytes().all(|b| b == b'0')))
}

/// Return the compiled-in `SHA256SUMS` hash for the current host architecture,
/// or `None` when unset or all-zeros.
pub fn compiled_kit_sha256() -> Result<Option<&'static str>> {
    let arch = host_kit_arch()?;
    compiled_kit_sha256_for_arch(arch)
}

/// Resolve the active `SHA256SUMS` hash for an explicit `arch`.
pub fn active_kit_sha256_for_arch(arch: &str, override_sha256: Option<&str>) -> Result<String> {
    if let Some(ov) = override_sha256 {
        return normalize_sha256_hex(ov).ok_or_else(|| Error::InvalidParams {
            reason: format!("invalid vm_kit_override_sha256 `{ov}`: expected 64 hex chars"),
        });
    }
    if let Some(compiled) = compiled_kit_sha256_for_arch(arch)? {
        return normalize_sha256_hex(compiled).ok_or_else(|| {
            Error::EnvironmentBackendUnavailable {
                reason: format!(
                    "compiled AXP_VM_KIT_SHA256_{} `{compiled}` is not 64 hex chars",
                    arch.to_uppercase()
                ),
                cause: None,
            }
        });
    }
    Err(Error::EnvironmentBackendUnavailable {
        reason: "binary was built without a pinned guest kit hash (build with AXP_VM_KIT_SHA256_* or set vm_kit_override_sha256 in --env-config)".to_owned(),
        cause: None,
    })
}

/// Manages `<state_root>/store/{images,kits/<arch>}` (RFC 0008 §§3–4).
#[derive(Debug, Clone)]
pub struct VmStore {
    state_root: PathBuf,
    arch: String,
}

impl VmStore {
    /// Open or initialize the VM image and kit store under `state_root` for the host arch.
    pub fn open(state_root: impl AsRef<Path>) -> Result<Self> {
        let arch = host_kit_arch()?;
        Self::open_for_arch(state_root, arch)
    }

    /// Open or initialize the VM image and kit store under `state_root` for an explicit `arch`.
    pub fn open_for_arch(state_root: impl AsRef<Path>, arch: impl Into<String>) -> Result<Self> {
        let state_root = state_root.as_ref().to_path_buf();
        let arch = arch.into();
        if arch != "x86_64" && arch != "aarch64" {
            return Err(Error::InvalidParams {
                reason: format!("unsupported kit arch `{arch}`"),
            });
        }

        let store = Self { state_root, arch };
        for dir in [
            store.state_root.as_path(),
            store.store_root().as_path(),
            store.images_dir().as_path(),
            store.kits_root().as_path(),
            store.kit_dir().as_path(),
        ] {
            std::fs::create_dir_all(dir).map_err(|e| Error::ExecutionFailed {
                reason: format!("failed to create store directory `{}`: {e}", dir.display()),
            })?;
            set_owner_only_dir(dir).map_err(|e| Error::ExecutionFailed {
                reason: format!(
                    "failed to set permissions on store directory `{}`: {e}",
                    dir.display()
                ),
            })?;
        }
        Ok(store)
    }

    /// Return the store root directory (`<state_root>/store`).
    pub fn store_root(&self) -> PathBuf {
        self.state_root.join("store")
    }

    /// Return the image store directory (`<state_root>/store/images`).
    pub fn images_dir(&self) -> PathBuf {
        self.store_root().join("images")
    }

    /// Return the kits root directory (`<state_root>/store/kits`).
    pub fn kits_root(&self) -> PathBuf {
        self.store_root().join("kits")
    }

    /// Return the active architecture's kit directory (`<state_root>/store/kits/<arch>`).
    pub fn kit_dir(&self) -> PathBuf {
        self.kits_root().join(&self.arch)
    }

    /// Return the configured kit architecture (`"x86_64"` or `"aarch64"`).
    pub fn arch(&self) -> &str {
        &self.arch
    }

    /// Copy `src` into `<state_root>/store/images`, computing SHA-256 while streaming,
    /// optionally writing a Fixed VHD (`raw zero-padded to 512 || 512-byte VHD footer`),
    /// and marking store files read-only/immutable.
    pub fn add_image(&self, src: &Path, write_fixed_vhd: bool) -> Result<StoredImage> {
        let mut src_file = File::open(src).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to open source image `{}`: {e}", src.display()),
        })?;

        let token = random_hex_8();
        let tmp_raw = self.images_dir().join(format!(".tmp-{token}.img"));
        let tmp_vhd = self.images_dir().join(format!(".tmp-{token}.vhd"));
        let tmp_meta = self.images_dir().join(format!(".tmp-{token}.json"));

        let res = (|| -> Result<StoredImage> {
            let mut raw_out = create_owner_only_file(&tmp_raw).map_err(store_io_err)?;
            let mut hasher = Sha256::new();
            let mut buf = vec![0u8; IO_CHUNK_SIZE];
            let mut raw_size = 0u64;

            loop {
                let n = read_retry(&mut src_file, &mut buf).map_err(store_io_err)?;
                if n == 0 {
                    break;
                }
                raw_out.write_all(&buf[..n]).map_err(store_io_err)?;
                hasher.update(&buf[..n]);
                raw_size = raw_size.saturating_add(n as u64);
            }
            if raw_size == 0 {
                return Err(Error::InvalidParams {
                    reason: format!("source image `{}` is empty", src.display()),
                });
            }
            sync_file_stable(&raw_out).map_err(store_io_err)?;
            drop(raw_out);

            let raw_sha256 = hex_encode(&hasher.finalize());
            let image_ref = format!("sha256:{raw_sha256}");

            let final_raw = self.images_dir().join(format!("{raw_sha256}.img"));
            let final_vhd = self.images_dir().join(format!("{raw_sha256}.vhd"));
            let final_meta = self.images_dir().join(format!("{raw_sha256}.json"));

            let (vhd_sha256, vhd_size, vhd_path_opt) = if write_fixed_vhd {
                let (vhash, vsize) =
                    write_fixed_vhd_from_raw(&tmp_raw, &tmp_vhd, raw_size).map_err(store_io_err)?;
                (Some(vhash), Some(vsize), Some(final_vhd.clone()))
            } else {
                // Preserve an existing VHD if the image was previously stored with one.
                if final_meta.exists()
                    && let Ok(existing) = read_stored_image_meta(&final_meta)
                    && existing.vhd_sha256.is_some()
                {
                    (existing.vhd_sha256, existing.vhd_size, existing.vhd_path)
                } else {
                    (None, None, None)
                }
            };

            let stored = StoredImage {
                image_ref,
                raw_sha256: raw_sha256.clone(),
                raw_size,
                raw_path: final_raw.clone(),
                vhd_sha256,
                vhd_size,
                vhd_path: vhd_path_opt,
            };

            let meta_bytes =
                serde_json::to_vec_pretty(&stored).map_err(|e| Error::ExecutionFailed {
                    reason: format!("failed to serialize image metadata: {e}"),
                })?;
            {
                let mut mf = create_owner_only_file(&tmp_meta).map_err(store_io_err)?;
                mf.write_all(&meta_bytes).map_err(store_io_err)?;
                sync_file_stable(&mf).map_err(store_io_err)?;
            }

            if !final_raw.exists() {
                std::fs::rename(&tmp_raw, &final_raw).map_err(store_io_err)?;
                set_read_only_immutable(&final_raw).map_err(store_io_err)?;
            } else {
                let _ = std::fs::remove_file(&tmp_raw);
            }

            if write_fixed_vhd {
                if final_vhd.exists() {
                    let _ = clear_immutable_and_remove(&final_vhd);
                }
                std::fs::rename(&tmp_vhd, &final_vhd).map_err(store_io_err)?;
                set_read_only_immutable(&final_vhd).map_err(store_io_err)?;
            }

            if final_meta.exists() {
                let _ = clear_immutable_and_remove(&final_meta);
            }
            std::fs::rename(&tmp_meta, &final_meta).map_err(store_io_err)?;
            set_read_only_immutable(&final_meta).map_err(store_io_err)?;

            Ok(stored)
        })();

        if res.is_err() {
            let _ = std::fs::remove_file(&tmp_raw);
            let _ = std::fs::remove_file(&tmp_vhd);
            let _ = std::fs::remove_file(&tmp_meta);
        }

        res.map_err(|e| match e {
            err @ Error::InvalidParams { .. } => err,
            other => Error::ExecutionFailed {
                reason: other.to_string(),
            },
        })
    }

    /// Open a stored image (`raw` or Fixed `.vhd`), stream its full content through SHA-256
    /// using that exact `File` handle, seek back to `0`, and fail with
    /// `environment_start_failed` on any mismatch or missing file.
    pub fn verify_and_open_image(&self, image_ref: &str, open_vhd: bool) -> Result<File> {
        let hex = parse_image_ref(image_ref).ok_or_else(|| {
            start_failed(format!(
                "invalid image reference `{image_ref}`: expected `sha256:<64 hex chars>`"
            ))
        })?;

        let meta_path = self.images_dir().join(format!("{hex}.json"));
        let meta = read_stored_image_meta(&meta_path).map_err(|e| {
            start_failed(format!(
                "failed to read stored image metadata `{}`: {e}",
                meta_path.display()
            ))
        })?;

        if meta.raw_sha256 != hex || meta.image_ref != format!("sha256:{hex}") {
            return Err(start_failed(format!(
                "stored image metadata mismatch for `{image_ref}`"
            )));
        }

        let (file_path, expected_hash) = if open_vhd {
            let path = meta.vhd_path.ok_or_else(|| {
                start_failed(format!("image `{image_ref}` has no Fixed VHD in store"))
            })?;
            let hash = meta.vhd_sha256.ok_or_else(|| {
                start_failed(format!("image `{image_ref}` missing VHD hash in metadata"))
            })?;
            (path, hash)
        } else {
            (meta.raw_path, meta.raw_sha256)
        };

        let mut file = File::open(&file_path).map_err(|e| {
            start_failed(format!(
                "failed to open store image `{}`: {e}",
                file_path.display()
            ))
        })?;

        let actual_hash = hash_and_rewind(&mut file).map_err(|e| {
            start_failed(format!(
                "failed to read/verify store image `{}`: {e}",
                file_path.display()
            ))
        })?;

        if !constant_time_eq_bytes(actual_hash.as_bytes(), expected_hash.as_bytes()) {
            return Err(start_failed(format!(
                "store image `{}` SHA-256 mismatch (expected {expected_hash}, got {actual_hash})",
                file_path.display()
            )));
        }

        Ok(file)
    }

    /// Install a guest kit from a POSIX ustar/PAX tar archive (`tar_path`),
    /// accepting **exactly four** regular-file entries (`kernel`, `initramfs`,
    /// `manifest.json`, `SHA256SUMS`), verifying all hashes and `expected_sums_sha256`,
    /// and atomically replacing `<state_root>/store/kits/<arch>`.
    pub fn add_kit(&self, tar_path: &Path, expected_sums_sha256: &str) -> Result<KitManifest> {
        let expected_sums_hex =
            normalize_sha256_hex(expected_sums_sha256).ok_or_else(|| Error::InvalidParams {
                reason: format!(
                    "invalid expected_sums_sha256 `{expected_sums_sha256}`: expected 64 hex chars"
                ),
            })?;

        let tar_file = File::open(tar_path).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to open kit tar `{}`: {e}", tar_path.display()),
        })?;
        let mut reader = BufReader::new(tar_file);

        let token = random_hex_8();
        let tmp_dir = self.kits_root().join(format!(".tmp-{}-{token}", self.arch));
        std::fs::create_dir_all(&tmp_dir).map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to create temp kit dir `{}`: {e}", tmp_dir.display()),
        })?;
        let _ = set_owner_only_dir(&tmp_dir);

        let res = self.extract_and_verify_kit(&mut reader, &tmp_dir, &expected_sums_hex);
        match res {
            Ok(manifest) => {
                let target = self.kit_dir();
                let backup = self.kits_root().join(format!(".old-{}-{token}", self.arch));
                if target.exists() {
                    std::fs::rename(&target, &backup).map_err(|e| {
                        remove_kit_dir_tree(&tmp_dir);
                        Error::ExecutionFailed {
                            reason: format!(
                                "failed to rotate existing kit dir `{}`: {e}",
                                target.display()
                            ),
                        }
                    })?;
                }
                if let Err(e) = std::fs::rename(&tmp_dir, &target) {
                    if backup.exists() {
                        let _ = std::fs::rename(&backup, &target);
                    }
                    remove_kit_dir_tree(&tmp_dir);
                    return Err(Error::ExecutionFailed {
                        reason: format!("failed to install kit dir `{}`: {e}", target.display()),
                    });
                }
                for name in KIT_REQUIRED_FILES {
                    if let Err(e) = set_read_only_immutable(&target.join(name)) {
                        return Err(Error::ExecutionFailed {
                            reason: format!("failed to lock kit file `{name}`: {e}"),
                        });
                    }
                }
                if backup.exists() {
                    remove_kit_dir_tree(&backup);
                }
                Ok(manifest)
            }
            Err(err) => {
                remove_kit_dir_tree(&tmp_dir);
                Err(err)
            }
        }
    }

    fn extract_and_verify_kit<R: Read>(
        &self,
        reader: &mut R,
        tmp_dir: &Path,
        expected_sums_hex: &str,
    ) -> Result<KitManifest> {
        let mut seen: HashMap<String, String> = HashMap::with_capacity(4);
        let mut pax_global: PaxOverrides = PaxOverrides::default();
        let mut pax_next: Option<PaxOverrides> = None;

        let mut header = [0u8; 512];
        loop {
            if !read_tar_header_or_eof(reader, &mut header)? {
                break;
            }
            if is_all_zero(&header) {
                // Consume optional second zero block if present, then end archive.
                break;
            }

            verify_tar_checksum(&header)?;
            let typeflag = header[156];

            if typeflag == b'x' || typeflag == b'g' {
                let pax_size = parse_tar_size(&header)?;
                if pax_size > MAX_PAX_HEADER_BYTES as u64 {
                    return Err(Error::InvalidParams {
                        reason: format!("PAX extended header exceeds {MAX_PAX_HEADER_BYTES} bytes"),
                    });
                }
                let mut pax_buf = vec![0u8; pax_size as usize];
                reader
                    .read_exact(&mut pax_buf)
                    .map_err(|e| Error::InvalidParams {
                        reason: format!("truncated PAX header in kit tar: {e}"),
                    })?;
                skip_tar_padding(reader, pax_size)?;
                let parsed = parse_pax_records(&pax_buf)?;
                if parsed.has_linkpath {
                    return Err(Error::InvalidParams {
                        reason: "kit tar rejects PAX linkpath entries".to_owned(),
                    });
                }
                if typeflag == b'g' {
                    pax_global.merge(&parsed);
                } else {
                    pax_next = Some(parsed);
                }
                continue;
            }

            let per_file_pax = pax_next.take();
            if typeflag != b'0' && typeflag != 0 {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "kit tar entry has forbidden typeflag {:?} (only regular files allowed)",
                        typeflag as char
                    ),
                });
            }

            // Reject non-empty linkname even on typeflag '0'.
            let linkname = extract_cstr(&header[157..257]);
            if !linkname.is_empty() {
                return Err(Error::InvalidParams {
                    reason: format!("kit tar rejects entry with linkname `{linkname}`"),
                });
            }

            // Check ustar prefix if magic is ustar.
            let prefix = if &header[257..262] == b"ustar" {
                extract_cstr(&header[345..500])
            } else {
                String::new()
            };
            if !prefix.is_empty() {
                return Err(Error::InvalidParams {
                    reason: format!("kit tar entry prefix `{prefix}` contains path separator"),
                });
            }

            let header_name = extract_cstr(&header[0..100]);
            let name = per_file_pax
                .as_ref()
                .and_then(|p| p.path.as_deref())
                .or(pax_global.path.as_deref())
                .unwrap_or(&header_name)
                .to_owned();

            if name.is_empty() || name.contains('/') || name.contains('\\') {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "kit tar entry `{name}` has forbidden path separator or empty name"
                    ),
                });
            }
            if !KIT_REQUIRED_FILES.contains(&name.as_str()) {
                return Err(Error::InvalidParams {
                    reason: format!("unexpected kit tar entry `{name}`"),
                });
            }
            if seen.contains_key(&name) {
                return Err(Error::InvalidParams {
                    reason: format!("duplicate kit tar entry `{name}`"),
                });
            }

            let size = per_file_pax
                .as_ref()
                .and_then(|p| p.size)
                .or(pax_global.size)
                .unwrap_or(parse_tar_size(&header)?);

            let out_path = tmp_dir.join(&name);
            let mut out = create_owner_only_file(&out_path).map_err(store_io_err)?;
            let mut hasher = Sha256::new();
            let mut remaining = size;
            let mut buf = vec![0u8; IO_CHUNK_SIZE];
            while remaining > 0 {
                let to_read = (remaining as usize).min(buf.len());
                reader
                    .read_exact(&mut buf[..to_read])
                    .map_err(|e| Error::InvalidParams {
                        reason: format!("truncated kit tar entry `{name}`: {e}"),
                    })?;
                out.write_all(&buf[..to_read]).map_err(store_io_err)?;
                hasher.update(&buf[..to_read]);
                remaining -= to_read as u64;
            }
            sync_file_stable(&out).map_err(store_io_err)?;
            drop(out);
            skip_tar_padding(reader, size)?;

            let digest = hex_encode(&hasher.finalize());
            seen.insert(name, digest);
        }

        if pax_next.is_some() {
            return Err(Error::InvalidParams {
                reason: "dangling PAX header at end of kit tar".to_owned(),
            });
        }

        if seen.len() != KIT_REQUIRED_FILES.len() {
            let missing: Vec<&str> = KIT_REQUIRED_FILES
                .iter()
                .copied()
                .filter(|n| !seen.contains_key(*n))
                .collect();
            return Err(Error::InvalidParams {
                reason: format!("kit tar missing required entries: {missing:?}"),
            });
        }

        let actual_sums_hash = &seen["SHA256SUMS"];
        if !constant_time_eq_bytes(actual_sums_hash.as_bytes(), expected_sums_hex.as_bytes()) {
            return Err(Error::InvalidParams {
                reason: format!(
                    "kit SHA256SUMS digest `{actual_sums_hash}` does not match expected `{expected_sums_hex}`"
                ),
            });
        }

        let sums_bytes = read_bounded_file(&tmp_dir.join("SHA256SUMS"), MAX_SMALL_KIT_FILE_BYTES)?;
        let sums_text = std::str::from_utf8(&sums_bytes).map_err(|e| Error::InvalidParams {
            reason: format!("kit SHA256SUMS is not UTF-8: {e}"),
        })?;
        let sums_map = parse_sha256sums(sums_text)?;

        for file_name in KIT_SUMMED_FILES {
            let expected_file_hash = &sums_map[file_name];
            let actual_file_hash = &seen[file_name];
            if !constant_time_eq_bytes(actual_file_hash.as_bytes(), expected_file_hash.as_bytes()) {
                return Err(Error::InvalidParams {
                    reason: format!(
                        "kit `{file_name}` SHA-256 `{actual_file_hash}` does not match SHA256SUMS `{expected_file_hash}`"
                    ),
                });
            }
        }

        let manifest_bytes =
            read_bounded_file(&tmp_dir.join("manifest.json"), MAX_SMALL_KIT_FILE_BYTES)?;
        let manifest: KitManifest =
            serde_json::from_slice(&manifest_bytes).map_err(|e| Error::InvalidParams {
                reason: format!("invalid kit manifest.json: {e}"),
            })?;
        if manifest.arch != self.arch {
            return Err(Error::InvalidParams {
                reason: format!(
                    "kit manifest arch `{}` does not match store arch `{}`",
                    manifest.arch, self.arch
                ),
            });
        }

        Ok(manifest)
    }

    /// Open `SHA256SUMS`, verify against `expected_sums_sha256`, then open and hash
    /// `kernel`, `initramfs`, and `manifest.json` through those exact `File` handles.
    ///
    /// Fails with `environment_start_failed` on any missing file or hash mismatch.
    pub fn verify_and_open_kit(&self, expected_sums_sha256: &str) -> Result<VerifiedKit> {
        let expected_sums_hex = normalize_sha256_hex(expected_sums_sha256).ok_or_else(|| {
            start_failed(format!(
                "invalid expected_sums_sha256 `{expected_sums_sha256}`"
            ))
        })?;

        let kit_dir = self.kit_dir();
        let sums_path = kit_dir.join("SHA256SUMS");
        let mut sums_file = File::open(&sums_path).map_err(|e| {
            start_failed(format!(
                "failed to open kit SHA256SUMS `{}`: {e}",
                sums_path.display()
            ))
        })?;
        let sums_actual = hash_and_rewind(&mut sums_file)
            .map_err(|e| start_failed(format!("failed to hash kit SHA256SUMS: {e}")))?;
        if !constant_time_eq_bytes(sums_actual.as_bytes(), expected_sums_hex.as_bytes()) {
            return Err(start_failed(format!(
                "kit SHA256SUMS digest `{sums_actual}` does not match active hash `{expected_sums_hex}`"
            )));
        }

        let mut sums_raw = Vec::new();
        std::io::Read::by_ref(&mut sums_file)
            .take(MAX_SMALL_KIT_FILE_BYTES + 1)
            .read_to_end(&mut sums_raw)
            .map_err(|e| start_failed(format!("failed to read kit SHA256SUMS: {e}")))?;
        if sums_raw.len() as u64 > MAX_SMALL_KIT_FILE_BYTES {
            return Err(start_failed("kit SHA256SUMS exceeds size limit"));
        }
        let sums_text = std::str::from_utf8(&sums_raw)
            .map_err(|e| start_failed(format!("kit SHA256SUMS is not UTF-8: {e}")))?;
        let sums_map = parse_sha256sums(sums_text).map_err(|e| start_failed(e.to_string()))?;

        let kernel = verify_and_open_kit_member(&kit_dir, "kernel", &sums_map["kernel"])?;
        let initramfs = verify_and_open_kit_member(&kit_dir, "initramfs", &sums_map["initramfs"])?;
        let mut manifest_file =
            verify_and_open_kit_member(&kit_dir, "manifest.json", &sums_map["manifest.json"])?;

        let mut manifest_raw = Vec::new();
        std::io::Read::by_ref(&mut manifest_file)
            .take(MAX_SMALL_KIT_FILE_BYTES + 1)
            .read_to_end(&mut manifest_raw)
            .map_err(|e| start_failed(format!("failed to read kit manifest.json: {e}")))?;
        if manifest_raw.len() as u64 > MAX_SMALL_KIT_FILE_BYTES {
            return Err(start_failed("kit manifest.json exceeds size limit"));
        }
        manifest_file
            .seek(SeekFrom::Start(0))
            .map_err(|e| start_failed(format!("failed to rewind kit manifest.json: {e}")))?;

        let manifest: KitManifest = serde_json::from_slice(&manifest_raw)
            .map_err(|e| start_failed(format!("invalid kit manifest.json: {e}")))?;
        if manifest.arch != self.arch {
            return Err(start_failed(format!(
                "kit manifest arch `{}` does not match store arch `{}`",
                manifest.arch, self.arch
            )));
        }

        Ok(VerifiedKit {
            manifest,
            kernel,
            initramfs,
            manifest_file,
            sums_sha256: sums_actual,
        })
    }
}

fn verify_and_open_kit_member(kit_dir: &Path, name: &str, expected_hex: &str) -> Result<File> {
    let path = kit_dir.join(name);
    let mut file = File::open(&path)
        .map_err(|e| start_failed(format!("failed to open kit file `{}`: {e}", path.display())))?;
    let actual = hash_and_rewind(&mut file)
        .map_err(|e| start_failed(format!("failed to hash kit file `{name}`: {e}")))?;
    if !constant_time_eq_bytes(actual.as_bytes(), expected_hex.as_bytes()) {
        return Err(start_failed(format!(
            "kit file `{name}` SHA-256 mismatch (expected {expected_hex}, got {actual})"
        )));
    }
    Ok(file)
}

fn start_failed(reason: impl Into<String>) -> Error {
    Error::ExecutionFailed {
        reason: format!("environment_start_failed: {}", reason.into()),
    }
}

fn store_io_err(err: io::Error) -> Error {
    start_failed(err.to_string())
}

fn remove_kit_dir_tree(dir: &Path) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                remove_kit_dir_tree(&p);
            } else {
                let _ = clear_immutable_and_remove(&p);
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
}

fn create_owner_only_file(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    set_owner_only_file(path)?;
    Ok(f)
}

fn read_retry(file: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match file.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let f = File::open(path).map_err(|e| Error::ExecutionFailed {
        reason: format!("failed to open `{}`: {e}", path.display()),
    })?;
    let mut buf = Vec::new();
    f.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .map_err(|e| Error::ExecutionFailed {
            reason: format!("failed to read `{}`: {e}", path.display()),
        })?;
    if buf.len() as u64 > max_bytes {
        return Err(Error::InvalidParams {
            reason: format!("file `{}` exceeds {max_bytes} bytes", path.display()),
        });
    }
    Ok(buf)
}

fn hash_and_rewind(file: &mut File) -> io::Result<String> {
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_SIZE];
    loop {
        let n = read_retry(file, &mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    file.seek(SeekFrom::Start(0))?;
    Ok(hex_encode(&hasher.finalize()))
}

fn read_stored_image_meta(path: &Path) -> io::Result<StoredImage> {
    let bytes = std::fs::read(path)?;
    serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

fn write_fixed_vhd_from_raw(
    raw_path: &Path,
    vhd_path: &Path,
    raw_size: u64,
) -> io::Result<(String, u64)> {
    let mut src = File::open(raw_path)?;
    let mut dst = create_owner_only_file(vhd_path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; IO_CHUNK_SIZE];
    let mut copied = 0u64;

    loop {
        let n = read_retry(&mut src, &mut buf)?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        copied += n as u64;
    }

    if copied != raw_size {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "raw image length changed while writing Fixed VHD",
        ));
    }

    let pad_len = ((512 - (raw_size % 512)) % 512) as usize;
    if pad_len > 0 {
        let zeros = vec![0u8; pad_len];
        dst.write_all(&zeros)?;
        hasher.update(&zeros);
    }

    let virtual_size = raw_size + pad_len as u64;
    let footer = build_fixed_vhd_footer(virtual_size);
    dst.write_all(&footer)?;
    hasher.update(footer);
    sync_file_stable(&dst)?;

    let total_vhd_size = virtual_size + 512;
    Ok((hex_encode(&hasher.finalize()), total_vhd_size))
}

/// Build a 512-byte big-endian Microsoft Fixed VHD footer with one's-complement checksum
/// and no parent locator (RFC 0008 §4).
pub fn build_fixed_vhd_footer(virtual_size_bytes: u64) -> [u8; 512] {
    let mut footer = [0u8; 512];
    // Cookie: "conectix"
    footer[0..8].copy_from_slice(b"conectix");
    // Features: 0x00000002 (reserved, always set)
    footer[8..12].copy_from_slice(&0x0000_0002u32.to_be_bytes());
    // File Format Version: 1.0
    footer[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    // Data Offset: 0xFFFFFFFFFFFFFFFF (Fixed disk)
    footer[16..24].copy_from_slice(&u64::MAX.to_be_bytes());
    // Time Stamp: 0 (deterministic)
    footer[24..28].copy_from_slice(&0u32.to_be_bytes());
    // Creator Application: "axp "
    footer[28..32].copy_from_slice(b"axp ");
    // Creator Version: 1.0
    footer[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    // Creator Host OS: "Wi2k"
    footer[36..40].copy_from_slice(b"Wi2k");
    // Original Size & Current Size
    footer[40..48].copy_from_slice(&virtual_size_bytes.to_be_bytes());
    footer[48..56].copy_from_slice(&virtual_size_bytes.to_be_bytes());

    // Disk Geometry (CHS) per VHD specification
    let (cylinders, heads, spt) = compute_vhd_chs(virtual_size_bytes / 512);
    footer[56..58].copy_from_slice(&cylinders.to_be_bytes());
    footer[58] = heads;
    footer[59] = spt;

    // Disk Type: 2 = Fixed hard disk
    footer[60..64].copy_from_slice(&2u32.to_be_bytes());

    // Unique ID (16 bytes random UUID v4)
    let mut uuid = [0u8; 16];
    let _ = getrandom::getrandom(&mut uuid);
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    footer[68..84].copy_from_slice(&uuid);

    // Checksum: one's complement of sum of all 512 bytes with checksum field [64..68] zeroed.
    let sum: u32 = footer.iter().map(|&b| u32::from(b)).sum();
    footer[64..68].copy_from_slice(&(!sum).to_be_bytes());
    footer
}

fn compute_vhd_chs(total_sectors: u64) -> (u16, u8, u8) {
    let max_sectors = 65535u64 * 16 * 255;
    let total = total_sectors.min(max_sectors);

    let (cylinders, heads, spt) = if total >= 65535 * 16 * 63 {
        let spt = 255u64;
        let heads = 16u64;
        let cth = total / spt;
        (cth / heads, heads, spt)
    } else {
        let mut spt = 17u64;
        let mut cth = total / spt;
        let mut heads = cth.div_ceil(1024).max(4);
        if cth >= heads * 1024 || heads > 16 {
            spt = 31;
            heads = 16;
            cth = total / spt;
        }
        if cth >= heads * 1024 {
            spt = 63;
            heads = 16;
            cth = total / spt;
        }
        (cth / heads, heads, spt)
    };

    (
        cylinders.min(u16::MAX as u64) as u16,
        heads as u8,
        spt as u8,
    )
}

fn parse_image_ref(s: &str) -> Option<String> {
    let rest = s.strip_prefix("sha256:")?;
    normalize_sha256_hex(rest)
}

fn normalize_sha256_hex(s: &str) -> Option<String> {
    if s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(s.to_ascii_lowercase())
    } else {
        None
    }
}

fn constant_time_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn random_hex_8() -> String {
    let mut buf = [0u8; 8];
    let _ = getrandom::getrandom(&mut buf);
    hex_encode(&buf)
}

fn parse_sha256sums(text: &str) -> Result<HashMap<String, String>> {
    let mut map = HashMap::new();
    for raw_line in text.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        let (hash_raw, rest) = if let Some((h, r)) = line.split_once("  ") {
            (h, r)
        } else if let Some((h, r)) = line.split_once(" *") {
            (h, r)
        } else {
            return Err(Error::InvalidParams {
                reason: format!("malformed line in SHA256SUMS: `{line}`"),
            });
        };
        let hash = normalize_sha256_hex(hash_raw).ok_or_else(|| Error::InvalidParams {
            reason: format!("invalid SHA-256 hex in SHA256SUMS: `{hash_raw}`"),
        })?;
        let name = rest.trim();
        if !KIT_SUMMED_FILES.contains(&name) {
            return Err(Error::InvalidParams {
                reason: format!("unexpected entry `{name}` in SHA256SUMS"),
            });
        }
        if map.insert(name.to_owned(), hash).is_some() {
            return Err(Error::InvalidParams {
                reason: format!("duplicate entry `{name}` in SHA256SUMS"),
            });
        }
    }

    for required in KIT_SUMMED_FILES {
        if !map.contains_key(required) {
            return Err(Error::InvalidParams {
                reason: format!("SHA256SUMS missing entry `{required}`"),
            });
        }
    }

    Ok(map)
}

#[derive(Default)]
struct PaxOverrides {
    path: Option<String>,
    size: Option<u64>,
    has_linkpath: bool,
}

impl PaxOverrides {
    fn merge(&mut self, other: &Self) {
        if let Some(p) = &other.path {
            self.path = Some(p.clone());
        }
        if let Some(s) = other.size {
            self.size = Some(s);
        }
        self.has_linkpath |= other.has_linkpath;
    }
}

fn parse_pax_records(buf: &[u8]) -> Result<PaxOverrides> {
    let mut out = PaxOverrides::default();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rest = &buf[pos..];
        let Some(sp) = rest.iter().position(|&b| b == b' ') else {
            return Err(Error::InvalidParams {
                reason: "malformed PAX record (missing length space)".to_owned(),
            });
        };
        let len_str = std::str::from_utf8(&rest[..sp]).map_err(|_| Error::InvalidParams {
            reason: "non-UTF-8 PAX record length".to_owned(),
        })?;
        let rec_len: usize = len_str.parse().map_err(|_| Error::InvalidParams {
            reason: format!("invalid PAX record length `{len_str}`"),
        })?;
        if rec_len <= sp + 1 || pos + rec_len > buf.len() {
            return Err(Error::InvalidParams {
                reason: "truncated or invalid PAX record length".to_owned(),
            });
        }
        let rec = &buf[pos + sp + 1..pos + rec_len];
        let rec = rec
            .strip_suffix(b"\n")
            .ok_or_else(|| Error::InvalidParams {
                reason: "PAX record missing trailing newline".to_owned(),
            })?;
        let rec_str = std::str::from_utf8(rec).map_err(|_| Error::InvalidParams {
            reason: "non-UTF-8 PAX record".to_owned(),
        })?;
        let (key, val) = rec_str
            .split_once('=')
            .ok_or_else(|| Error::InvalidParams {
                reason: "PAX record missing `=`".to_owned(),
            })?;
        match key {
            "path" => out.path = Some(val.to_owned()),
            "size" => {
                let s = val.parse::<u64>().map_err(|_| Error::InvalidParams {
                    reason: format!("invalid PAX size `{val}`"),
                })?;
                out.size = Some(s);
            }
            "linkpath" => out.has_linkpath = true,
            _ => {}
        }
        pos += rec_len;
    }
    Ok(out)
}

fn read_tar_header_or_eof<R: Read>(reader: &mut R, buf: &mut [u8; 512]) -> Result<bool> {
    let mut read_total = 0usize;
    while read_total < 512 {
        match reader.read(&mut buf[read_total..]) {
            Ok(0) => {
                if read_total == 0 {
                    return Ok(false);
                }
                return Err(Error::InvalidParams {
                    reason: "truncated tar header block".to_owned(),
                });
            }
            Ok(n) => read_total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                return Err(Error::ExecutionFailed {
                    reason: format!("failed reading tar header: {e}"),
                });
            }
        }
    }
    Ok(true)
}

fn is_all_zero(block: &[u8; 512]) -> bool {
    block.iter().all(|&b| b == 0)
}

fn verify_tar_checksum(header: &[u8; 512]) -> Result<()> {
    let expected = parse_tar_octal(&header[148..156])?;
    let mut sum: u32 = 0;
    for (idx, &b) in header.iter().enumerate() {
        let val = if (148..156).contains(&idx) { b' ' } else { b };
        sum += u32::from(val);
    }
    if u64::from(sum) != expected {
        return Err(Error::InvalidParams {
            reason: format!("tar header checksum mismatch (expected {expected}, got {sum})"),
        });
    }
    Ok(())
}

fn parse_tar_octal(field: &[u8]) -> Result<u64> {
    let trimmed: Vec<u8> = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ')
        .collect();
    if trimmed.is_empty() {
        return Ok(0);
    }
    let s = std::str::from_utf8(&trimmed).map_err(|_| Error::InvalidParams {
        reason: "non-UTF-8 tar octal field".to_owned(),
    })?;
    u64::from_str_radix(s, 8).map_err(|_| Error::InvalidParams {
        reason: format!("invalid tar octal field `{s}`"),
    })
}

fn parse_tar_size(header: &[u8; 512]) -> Result<u64> {
    let field = &header[124..136];
    if (field[0] & 0x80) != 0 {
        if (field[0] & 0x40) != 0 {
            return Err(Error::InvalidParams {
                reason: "negative base-256 tar size".to_owned(),
            });
        }
        let mut val = u64::from(field[0] & 0x7f);
        for &b in &field[1..] {
            val = val.checked_shl(8).ok_or_else(|| Error::InvalidParams {
                reason: "tar size overflows u64".to_owned(),
            })? | u64::from(b);
        }
        Ok(val)
    } else {
        parse_tar_octal(field)
    }
}

fn skip_tar_padding<R: Read>(reader: &mut R, size: u64) -> Result<()> {
    let rem = (size % 512) as usize;
    if rem == 0 {
        return Ok(());
    }
    let pad = 512 - rem;
    let mut discard = vec![0u8; pad];
    reader
        .read_exact(&mut discard)
        .map_err(|e| Error::InvalidParams {
            reason: format!("truncated tar padding: {e}"),
        })
}

fn extract_cstr(field: &[u8]) -> String {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    String::from_utf8_lossy(&field[..end]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn tar_entry_bytes(
        name: &str,
        typeflag: u8,
        linkname: &str,
        prefix: &str,
        data: &[u8],
    ) -> Vec<u8> {
        let mut hdr = [0u8; 512];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_oct = format!("{:011o}\0", data.len());
        hdr[124..136].copy_from_slice(size_oct.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        hdr[157..157 + lb.len().min(100)].copy_from_slice(&lb[..lb.len().min(100)]);
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let pb = prefix.as_bytes();
        hdr[345..345 + pb.len().min(155)].copy_from_slice(&pb[..pb.len().min(155)]);

        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        let chk = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk.as_bytes());

        let mut out = Vec::from(hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.extend(std::iter::repeat_n(0u8, 512 - rem));
        }
        out
    }

    fn build_valid_kit_tar(dir: &Path, arch: &str) -> (PathBuf, String, KitManifest) {
        let kernel = b"linux-kernel-bytes";
        let initramfs = b"cpio-initramfs-bytes";
        let manifest = KitManifest {
            kit_version: "0.7.0".to_owned(),
            arch: arch.to_owned(),
            kernel_format: "Image".to_owned(),
            proc_version: "Linux version 7.1.0-axp (gcc) #1 SMP".to_owned(),
            agent_version: "0.7.0".to_owned(),
        };
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();

        let h_k = hex_encode(&Sha256::digest(kernel));
        let h_i = hex_encode(&Sha256::digest(initramfs));
        let h_m = hex_encode(&Sha256::digest(&manifest_bytes));
        let sums = format!("{h_k}  kernel\n{h_i}  initramfs\n{h_m}  manifest.json\n");
        let sums_hash = hex_encode(&Sha256::digest(sums.as_bytes()));

        let mut tar_bytes = Vec::new();
        tar_bytes.extend_from_slice(&tar_entry_bytes("kernel", b'0', "", "", kernel));
        tar_bytes.extend_from_slice(&tar_entry_bytes("initramfs", b'0', "", "", initramfs));
        tar_bytes.extend_from_slice(&tar_entry_bytes(
            "manifest.json",
            b'0',
            "",
            "",
            &manifest_bytes,
        ));
        tar_bytes.extend_from_slice(&tar_entry_bytes(
            "SHA256SUMS",
            b'0',
            "",
            "",
            sums.as_bytes(),
        ));
        tar_bytes.extend(std::iter::repeat_n(0u8, 1024));

        let tar_path = dir.join("kit.tar");
        std::fs::write(&tar_path, tar_bytes).unwrap();
        (tar_path, sums_hash, manifest)
    }

    #[test]
    fn fixed_vhd_footer_checksum_and_layout() {
        let virtual_size = 4096u64;
        let footer = build_fixed_vhd_footer(virtual_size);
        assert_eq!(&footer[0..8], b"conectix");
        assert_eq!(u32::from_be_bytes(footer[8..12].try_into().unwrap()), 2);
        assert_eq!(
            u64::from_be_bytes(footer[16..24].try_into().unwrap()),
            u64::MAX
        );
        assert_eq!(
            u64::from_be_bytes(footer[40..48].try_into().unwrap()),
            virtual_size
        );
        assert_eq!(
            u64::from_be_bytes(footer[48..56].try_into().unwrap()),
            virtual_size
        );
        assert_eq!(u32::from_be_bytes(footer[60..64].try_into().unwrap()), 2);
        // No parent locator (bytes 85..512 are zero)
        assert!(footer[85..512].iter().all(|&b| b == 0));

        // Verify one's complement checksum: sum of all 512 bytes excluding checksum + checksum == 0xFFFF_FFFF
        let mut zeroed = footer;
        zeroed[64..68].fill(0);
        let sum: u32 = zeroed.iter().map(|&b| u32::from(b)).sum();
        let stored_chk = u32::from_be_bytes(footer[64..68].try_into().unwrap());
        assert_eq!(stored_chk, !sum);
    }

    #[test]
    fn add_and_verify_image_raw_and_vhd_and_detect_tampering() {
        let dir = tempdir().unwrap();
        let store = VmStore::open_for_arch(dir.path(), "x86_64").unwrap();

        let src = dir.path().join("rootfs.erofs");
        // Non-512-byte length to exercise zero-padding in VHD.
        let payload = vec![0xABu8; 700];
        std::fs::write(&src, &payload).unwrap();

        let stored = store.add_image(&src, true).unwrap();
        assert_eq!(stored.raw_size, 700);
        assert_eq!(stored.vhd_size, Some(1024 + 512));

        let mut raw_f = store
            .verify_and_open_image(&stored.image_ref, false)
            .unwrap();
        let mut read_back = Vec::new();
        raw_f.read_to_end(&mut read_back).unwrap();
        assert_eq!(read_back, payload);

        let mut vhd_f = store
            .verify_and_open_image(&stored.image_ref, true)
            .unwrap();
        let mut vhd_bytes = Vec::new();
        vhd_f.read_to_end(&mut vhd_bytes).unwrap();
        assert_eq!(vhd_bytes.len(), 1536);
        assert_eq!(&vhd_bytes[..700], &payload[..]);
        assert!(vhd_bytes[700..1024].iter().all(|&b| b == 0));
        assert_eq!(&vhd_bytes[1024..1032], b"conectix");

        // Tamper with raw store file and verify verify_and_open_image fails with StartFailed.
        let raw_path = stored.raw_path.clone();
        #[cfg(target_os = "macos")]
        {
            clear_immutable_and_remove(&raw_path).unwrap();
            std::fs::write(&raw_path, vec![0xCDu8; 700]).unwrap();
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut perms = std::fs::metadata(&raw_path).unwrap().permissions();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o600);
            }
            #[cfg(not(unix))]
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            std::fs::set_permissions(&raw_path, perms).unwrap();
            std::fs::write(&raw_path, vec![0xCDu8; 700]).unwrap();
        }
        let err = store
            .verify_and_open_image(&stored.image_ref, false)
            .unwrap_err();
        assert!(err.to_string().contains("environment_start_failed"));
    }

    #[test]
    fn kit_tar_strict_four_files_and_rejections() {
        let dir = tempdir().unwrap();
        let store = VmStore::open_for_arch(dir.path(), "x86_64").unwrap();
        let (tar_path, sums_hash, expected_manifest) = build_valid_kit_tar(dir.path(), "x86_64");

        let installed = store.add_kit(&tar_path, &sums_hash).unwrap();
        assert_eq!(installed, expected_manifest);

        let verified = store.verify_and_open_kit(&sums_hash).unwrap();
        assert_eq!(verified.manifest, expected_manifest);
        assert_eq!(verified.sums_sha256, sums_hash);

        // Wrong expected_sums_sha256 must fail and leave no temp dir behind.
        let bad_hash = "f".repeat(64);
        assert!(store.add_kit(&tar_path, &bad_hash).is_err());

        // Symlink inside tar must be rejected.
        let sym_tar = dir.path().join("sym.tar");
        let mut bad_bytes = tar_entry_bytes("kernel", b'2', "/etc/passwd", "", &[]);
        bad_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&sym_tar, bad_bytes).unwrap();
        assert!(store.add_kit(&sym_tar, &sums_hash).is_err());

        // Hardlink inside tar must be rejected.
        let hard_tar = dir.path().join("hard.tar");
        let mut bad_bytes = tar_entry_bytes("kernel", b'1', "initramfs", "", &[]);
        bad_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&hard_tar, bad_bytes).unwrap();
        assert!(store.add_kit(&hard_tar, &sums_hash).is_err());

        // Path separator in entry name or prefix must be rejected.
        let slash_tar = dir.path().join("slash.tar");
        let mut bad_bytes = tar_entry_bytes("sub/kernel", b'0', "", "", b"x");
        bad_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&slash_tar, bad_bytes).unwrap();
        assert!(store.add_kit(&slash_tar, &sums_hash).is_err());

        let prefix_tar = dir.path().join("prefix.tar");
        let mut bad_bytes = tar_entry_bytes("kernel", b'0', "", "sub", b"x");
        bad_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&prefix_tar, bad_bytes).unwrap();
        assert!(store.add_kit(&prefix_tar, &sums_hash).is_err());

        // Extra entry (5 files) or duplicate entry must be rejected.
        let extra_tar = dir.path().join("extra.tar");
        let mut extra_bytes = std::fs::read(&tar_path).unwrap();
        extra_bytes.truncate(extra_bytes.len() - 1024);
        extra_bytes.extend_from_slice(&tar_entry_bytes("extra", b'0', "", "", b"y"));
        extra_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&extra_tar, extra_bytes).unwrap();
        assert!(store.add_kit(&extra_tar, &sums_hash).is_err());

        let dup_tar = dir.path().join("dup.tar");
        let mut dup_bytes = std::fs::read(&tar_path).unwrap();
        dup_bytes.truncate(dup_bytes.len() - 1024);
        dup_bytes.extend_from_slice(&tar_entry_bytes("kernel", b'0', "", "", b"y"));
        dup_bytes.extend(std::iter::repeat_n(0u8, 1024));
        std::fs::write(&dup_tar, dup_bytes).unwrap();
        assert!(store.add_kit(&dup_tar, &sums_hash).is_err());
    }

    #[test]
    fn active_kit_sha256_rejects_unset_compiled_hash_and_validates_override() {
        if compiled_kit_sha256().unwrap().is_none() {
            let err = active_kit_sha256(None).unwrap_err();
            assert!(
                matches!(err, Error::EnvironmentBackendUnavailable { .. }),
                "expected EnvironmentBackendUnavailable, got {err:?}"
            );
        }

        let valid = "a".repeat(64);
        assert_eq!(active_kit_sha256(Some(&valid)).unwrap(), valid);
        assert!(matches!(
            active_kit_sha256(Some("not-hex")).unwrap_err(),
            Error::InvalidParams { .. }
        ));
    }
}
