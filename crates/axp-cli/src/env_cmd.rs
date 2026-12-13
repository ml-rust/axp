//! `axp env` subcommand group (RFC 0008 §3, §5).

use std::path::PathBuf;

use axp_core::environment::EnvironmentConfigFile;
use axp_env_vm::store::{VmStore, active_kit_sha256};

/// Subcommands under `axp env`.
#[derive(Debug, clap::Subcommand)]
pub enum EnvCommand {
    /// Manage VM rootfs images in the local VM store.
    Image {
        #[command(subcommand)]
        command: EnvImageCommand,
    },
    /// Manage guest-kit bundles in the local VM store.
    Kit {
        #[command(subcommand)]
        command: EnvKitCommand,
    },
}

/// Subcommands under `axp env image`.
#[derive(Debug, clap::Subcommand)]
pub enum EnvImageCommand {
    /// Import and hash-verify a VM rootfs image into the store.
    Add(EnvImageAddArgs),
}

/// Arguments for `axp env image add`.
#[derive(Debug, clap::Args)]
pub struct EnvImageAddArgs {
    /// Path to the raw rootfs image file to import.
    pub file: PathBuf,
    /// Override the VM state root directory.
    #[arg(long = "state-root", value_name = "DIR")]
    pub state_root: Option<PathBuf>,
    /// Also write a fixed VHD footer copy (always enabled on Windows).
    #[arg(long)]
    pub vhd: bool,
}

/// Subcommands under `axp env kit`.
#[derive(Debug, clap::Subcommand)]
pub enum EnvKitCommand {
    /// Import and hash-verify a guest-kit tarball into the store.
    Add(EnvKitAddArgs),
}

/// Arguments for `axp env kit add`.
#[derive(Debug, clap::Args)]
pub struct EnvKitAddArgs {
    /// Path to the guest-kit `.tar.gz` (or `.tar`) archive to import.
    pub file: PathBuf,
    /// Path to `--env-config` JSON file (used to read `vm_kit_override_sha256`).
    #[arg(long = "env-config", value_name = "PATH")]
    pub env_config: Option<PathBuf>,
    /// Override the VM state root directory.
    #[arg(long = "state-root", value_name = "DIR")]
    pub state_root: Option<PathBuf>,
}

/// Default VM state root directory matching `axp serve`'s provider defaults.
pub fn default_vm_state_root() -> PathBuf {
    if let Some(root) = std::env::var_os("AXP_VM_STATE_ROOT").filter(|v| !v.is_empty()) {
        return PathBuf::from(root);
    }
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join("axp")
            .join("hcs")
    }
    #[cfg(target_os = "macos")]
    {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("axp")
                    .join("env-vm")
            })
            .unwrap_or_else(|| std::env::temp_dir().join("axp-env-vm"))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        std::env::temp_dir().join("axp-env-vm")
    }
}

/// Execute `axp env` subcommands.
pub fn run(command: EnvCommand) -> std::io::Result<()> {
    match command {
        EnvCommand::Image { command } => match command {
            EnvImageCommand::Add(args) => run_env_image_add(args),
        },
        EnvCommand::Kit { command } => match command {
            EnvKitCommand::Add(args) => run_env_kit_add(args),
        },
    }
}

/// Execute `axp env image add`.
pub fn run_env_image_add(args: EnvImageAddArgs) -> std::io::Result<()> {
    let state_root = args.state_root.unwrap_or_else(default_vm_state_root);
    let store = VmStore::open(&state_root).map_err(|e| std::io::Error::other(e.to_string()))?;
    let write_fixed_vhd = cfg!(target_os = "windows") || args.vhd;
    let stored = store
        .add_image(&args.file, write_fixed_vhd)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    println!("{}", stored.image_ref);
    Ok(())
}

/// Execute `axp env kit add`.
pub fn run_env_kit_add(args: EnvKitAddArgs) -> std::io::Result<()> {
    let state_root = args.state_root.unwrap_or_else(default_vm_state_root);
    let override_hash = if let Some(cfg_path) = &args.env_config {
        let raw = std::fs::read_to_string(cfg_path).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("failed to read --env-config `{}`: {e}", cfg_path.display()),
            )
        })?;
        let cfg: EnvironmentConfigFile = serde_json::from_str(&raw).map_err(|e| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("failed to parse --env-config `{}`: {e}", cfg_path.display()),
            )
        })?;
        cfg.validate()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        cfg.vm_kit_override_sha256
    } else {
        None
    };

    let expected_hash = active_kit_sha256(override_hash.as_deref())
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let store = VmStore::open(&state_root).map_err(|e| std::io::Error::other(e.to_string()))?;
    let manifest = store
        .add_kit(&args.file, &expected_hash)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    println!(
        "installed guest kit {} ({}) sha256:{}",
        manifest.kit_version, manifest.arch, expected_hash
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::io::Write;

    fn sha256_hex(bytes: &[u8]) -> String {
        let digest = Sha256::digest(bytes);
        let mut out = String::with_capacity(64);
        for b in digest {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }

    fn build_test_kit_tar(dir: &std::path::Path, arch: &str) -> (PathBuf, String) {
        let kernel = b"test-kernel-bytes";
        let initramfs = b"test-initramfs-bytes";
        let manifest = serde_json::json!({
            "kit_version": "0.1.0-test",
            "arch": arch,
            "kernel_format": "bzImage",
            "proc_version": "Linux version 7.1.0-axp",
            "agent_version": env!("CARGO_PKG_VERSION"),
        });
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        let sums = format!(
            "{}  kernel\n{}  initramfs\n{}  manifest.json\n",
            sha256_hex(kernel),
            sha256_hex(initramfs),
            sha256_hex(&manifest_bytes),
        );
        let sums_sha256 = sha256_hex(sums.as_bytes());

        let tar_path = dir.join("guest-kit.tar");
        let mut out = Vec::new();
        for (name, data) in [
            ("kernel", kernel.as_slice()),
            ("initramfs", initramfs.as_slice()),
            ("manifest.json", manifest_bytes.as_slice()),
            ("SHA256SUMS", sums.as_bytes()),
        ] {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            let size_oct = format!("{:011o}\0", data.len());
            hdr[124..136].copy_from_slice(size_oct.as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].copy_from_slice(b"        ");
            hdr[156] = b'0';
            hdr[257..263].copy_from_slice(b"ustar\0");
            hdr[263..265].copy_from_slice(b"00");
            let cksum: u32 = hdr.iter().map(|&b| b as u32).sum();
            let cksum_oct = format!("{cksum:06o}\0 ");
            hdr[148..156].copy_from_slice(cksum_oct.as_bytes());
            out.extend_from_slice(&hdr);
            out.extend_from_slice(data);
            let rem = data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
        out.resize(out.len() + 1024, 0);
        std::fs::write(&tar_path, &out).unwrap();
        (tar_path, sums_sha256)
    }

    #[test]
    fn env_image_add_imports_and_hashes_file() {
        let tmp = tempfile::tempdir().unwrap();
        let img_path = tmp.path().join("rootfs.img");
        let mut f = std::fs::File::create(&img_path).unwrap();
        f.write_all(b"ext4-dummy-image-payload").unwrap();
        f.flush().unwrap();

        let state_root = tmp.path().join("state");
        run_env_image_add(EnvImageAddArgs {
            file: img_path,
            state_root: Some(state_root.clone()),
            vhd: false,
        })
        .expect("run_env_image_add should succeed");

        let store = VmStore::open(&state_root).unwrap();
        let expected = sha256_hex(b"ext4-dummy-image-payload");
        assert!(store.images_dir().join(format!("{expected}.img")).exists());
    }

    #[test]
    fn env_kit_add_accepts_valid_override_and_rejects_mismatch() {
        let tmp = tempfile::tempdir().unwrap();
        let arch = axp_env_vm::store::host_kit_arch().unwrap();
        let (tar_path, sums_sha256) = build_test_kit_tar(tmp.path(), arch);
        let state_root = tmp.path().join("state");

        let good_cfg = tmp.path().join("good-env.json");
        std::fs::write(
            &good_cfg,
            serde_json::json!({ "vm_kit_override_sha256": sums_sha256 }).to_string(),
        )
        .unwrap();

        run_env_kit_add(EnvKitAddArgs {
            file: tar_path.clone(),
            env_config: Some(good_cfg),
            state_root: Some(state_root.clone()),
        })
        .expect("run_env_kit_add should succeed with matching override hash");

        let bad_cfg = tmp.path().join("bad-env.json");
        std::fs::write(
            &bad_cfg,
            serde_json::json!({ "vm_kit_override_sha256": "0".repeat(64) }).to_string(),
        )
        .unwrap();

        let err = run_env_kit_add(EnvKitAddArgs {
            file: tar_path,
            env_config: Some(bad_cfg),
            state_root: Some(state_root),
        })
        .expect_err("run_env_kit_add must reject mismatched override hash");
        assert!(!err.to_string().is_empty());
    }
}
