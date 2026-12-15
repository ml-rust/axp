//! HCS compute system JSON document builder, Hyper-V service GUID formatter,
//! and pure-Rust dynamic VHDX v1 disk image builder (RFC 0008 §§2, 4, 5, 6, 8).

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use axp_env_agent::protocol::{HCS_PLAN9_PORT_BASE, hex_encode};
use serde_json::{Map, Value, json};

/// Byte alignment and sector constants.
pub const MIB: u64 = 1024 * 1024;
const VHDX_LOGICAL_SECTOR_SIZE: u32 = 512;
const VHDX_PHYSICAL_SECTOR_SIZE: u32 = 4096;
const VHDX_BLOCK_SIZE: u32 = 32 * 1024 * 1024; // 32 MiB
const VHDX_HEADER_SECTION_SIZE: u64 = MIB;
const VHDX_LOG_OFFSET: u64 = MIB;
const VHDX_LOG_LENGTH: u32 = MIB as u32;
const VHDX_METADATA_OFFSET: u64 = 2 * MIB;
const VHDX_METADATA_LENGTH: u32 = MIB as u32;
const VHDX_BAT_OFFSET: u64 = 3 * MIB;
const VHDX_REGION_ALIGNMENT: u64 = MIB;

/// Plan 9 share flag bit marking a share read-only in HCS.
pub const HCS_PLAN9_FLAG_READ_ONLY: u32 = 0x1;

/// Configuration for a single HCS Plan 9 share entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsPlan9ShareConfig {
    /// Share name exposed to HCS.
    pub name: String,
    /// Access name exposed by HCS Plan 9 server.
    pub access_name: String,
    /// Validated Windows host directory path.
    pub path: PathBuf,
    /// Hyper-V socket port (`HCS_PLAN9_PORT_BASE + index`).
    pub port: u32,
    /// Read-only flag (`true` sets bit `0x1`).
    pub read_only: bool,
}

impl HcsPlan9ShareConfig {
    /// Construct a Plan 9 share entry for share `index` (`port = 0x41586000 + index`).
    pub fn new(index: u32, path: PathBuf, read_only: bool) -> Self {
        let name = format!("axp-share-{index}");
        Self {
            access_name: name.clone(),
            name,
            path,
            port: HCS_PLAN9_PORT_BASE + index,
            read_only,
        }
    }
}

/// Complete HCS v2.1 compute system specification for `LinuxKernelDirect`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HcsComputeSystemConfig {
    /// Host identifier stamped into `Owner` as `"axp-<host_id>"`.
    pub host_id: String,
    /// Host path to the verified Linux kernel image.
    pub kernel_path: PathBuf,
    /// Host path to the per-boot initramfs (`boot.initramfs`).
    pub initramfs_path: PathBuf,
    /// Non-secret Linux kernel command line.
    pub kernel_cmd_line: String,
    /// Virtual CPU count (`>= 1`).
    pub cpus: u32,
    /// Guest RAM in bytes (must be a multiple of 1 MiB, `>= 512 MiB`).
    pub memory_bytes: u64,
    /// Host path to the verified read-only Fixed VHD store file (SCSI LUN 0).
    pub root_vhd_path: PathBuf,
    /// Optional host path to the per-environment dynamic VHDX writable disk (SCSI LUN 1).
    pub writable_vhdx_path: Option<PathBuf>,
    /// Random COM1 named pipe path (`\\.\pipe\axp-con-<random>`).
    pub console_pipe_name: String,
    /// Plan 9 directory shares (up to 16).
    pub shares: Vec<HcsPlan9ShareConfig>,
    /// String SID of the AXP user for `HvSocket.HvSocketConfig.DefaultBindSecurityDescriptor`.
    pub user_sid: String,
}

/// Build the non-secret Linux kernel command line for HCS (`console=ttyS0`).
///
/// The guest kit kernel builds both the virtio and the Hyper-V vsock transports, and
/// Linux registers only one guest-to-host transport. `virtio_vsock_init` registers
/// whether or not a virtio device exists, so on HCS it is skipped with
/// `initcall_blacklist` to let `hv_sock` register (RFC 0008 §5).
pub fn build_hcs_kernel_cmdline(environment_id: &str, generation: u64) -> String {
    format!(
        "console=ttyS0 quiet panic=-1 oops=panic initcall_blacklist=virtio_vsock_init axp_env_id={environment_id} axp_env_gen={generation}"
    )
}

/// Generate a random COM1 named pipe path (`\\.\pipe\axp-con-<16 hex>`).
pub fn generate_console_pipe_name() -> String {
    let mut rand = [0u8; 8];
    let _ = getrandom::getrandom(&mut rand);
    format!(r"\\.\pipe\axp-con-{}", hex_encode(&rand))
}

/// Build a unique, safe HCS compute system identifier for `(environment_id, generation)`.
pub fn build_hcs_compute_system_id(environment_id: &str, generation: u64) -> String {
    let sanitized: String = environment_id
        .chars()
        .take(32)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut rand = [0u8; 4];
    let _ = getrandom::getrandom(&mut rand);
    format!("axp-{sanitized}-{generation}-{}", hex_encode(&rand))
}

/// Build the HCS v2.1 `Owner` tag for `host_id` (`"axp-<host_id>"`).
pub fn hcs_owner_for_host(host_id: &str) -> String {
    format!("axp-{host_id}")
}

/// Build the `HvSocket` `DefaultBindSecurityDescriptor` for `user_sid`:
/// `D:P(A;;FA;;;SY)(A;;FA;;;<user_sid>)`.
pub fn build_hvsock_bind_security_descriptor(user_sid: &str) -> String {
    format!("D:P(A;;FA;;;SY)(A;;FA;;;{user_sid})")
}

/// Build the HCS v2.1 compute system JSON document per RFC 0008 §§2, 5, 6, 8.
///
/// Configures:
/// - `SchemaVersion: { Major: 2, Minor: 1 }`
/// - `Owner: "axp-<host_id>"`
/// - `ShouldTerminateOnLastHandleClosed: true`
/// - `VirtualMachine.StopOnReset: true`
/// - `Chipset.LinuxKernelDirect` (`KernelFilePath`, `InitRdPath`, `KernelCmdLine`)
/// - `ComputeTopology` (`Processor.Count`, `Memory.SizeInMB`)
/// - `Devices.Scsi["0"].Attachments`: LUN `"0"` read-only Fixed VHD, optional LUN `"1"` writable VHDX
/// - `Devices.ComPorts["0"]`: COM1 named pipe
/// - `Devices.Plan9.Shares`: Plan 9 shares on ports `0x41586000 + n` with `Flags = 0x1` for read-only
/// - `Devices.HvSocket.HvSocketConfig.DefaultBindSecurityDescriptor`
/// - No network devices. HCS schema 2.1 has no field that disables integration services
///   (`VirtualMachine.IntegrationServices` fails with `0x8037010d`), so their VMBus
///   devices stay offered and the guest kit builds no driver for them (RFC 0008 §§3, 14).
pub fn build_hcs_compute_system_json(cfg: &HcsComputeSystemConfig) -> Value {
    let mut attachments = Map::new();
    attachments.insert(
        "0".to_owned(),
        json!({
            "Type": "VirtualDisk",
            "Path": cfg.root_vhd_path.to_string_lossy(),
            "ReadOnly": true
        }),
    );
    if let Some(rw_path) = &cfg.writable_vhdx_path {
        attachments.insert(
            "1".to_owned(),
            json!({
                "Type": "VirtualDisk",
                "Path": rw_path.to_string_lossy(),
                "ReadOnly": false
            }),
        );
    }

    let mut devices = Map::new();
    devices.insert(
        "Scsi".to_owned(),
        json!({
            "0": {
                "Attachments": Value::Object(attachments)
            }
        }),
    );
    devices.insert(
        "ComPorts".to_owned(),
        json!({
            "0": {
                "NamedPipe": cfg.console_pipe_name
            }
        }),
    );

    if !cfg.shares.is_empty() {
        let shares_json: Vec<Value> = cfg
            .shares
            .iter()
            .map(|s| {
                let flags = if s.read_only {
                    HCS_PLAN9_FLAG_READ_ONLY
                } else {
                    0
                };
                json!({
                    "Name": s.name,
                    "AccessName": s.access_name,
                    "Path": s.path.to_string_lossy(),
                    "Port": s.port,
                    "Flags": flags
                })
            })
            .collect();
        devices.insert(
            "Plan9".to_owned(),
            json!({
                "Shares": shares_json
            }),
        );
    }

    devices.insert(
        "HvSocket".to_owned(),
        json!({
            "HvSocketConfig": {
                "DefaultBindSecurityDescriptor": build_hvsock_bind_security_descriptor(&cfg.user_sid)
            }
        }),
    );

    let memory_mb = cfg.memory_bytes / MIB;

    json!({
        "SchemaVersion": {
            "Major": 2,
            "Minor": 1
        },
        "Owner": hcs_owner_for_host(&cfg.host_id),
        "ShouldTerminateOnLastHandleClosed": true,
        "VirtualMachine": {
            "StopOnReset": true,
            "Chipset": {
                "LinuxKernelDirect": {
                    "KernelFilePath": cfg.kernel_path.to_string_lossy(),
                    "InitRdPath": cfg.initramfs_path.to_string_lossy(),
                    "KernelCmdLine": cfg.kernel_cmd_line
                }
            },
            "ComputeTopology": {
                "Processor": {
                    "Count": cfg.cpus
                },
                "Memory": {
                    "SizeInMB": memory_mb,
                    "AllowOvercommit": false
                }
            },
            "Devices": Value::Object(devices)
        }
    })
}

/// Format a Hyper-V socket service port into its little-endian Win32 `GUID` byte array
/// corresponding to `<port:08x>-facb-11e6-bd58-64006a7986d3` (RFC 0008 §6).
pub fn hvsock_service_guid(port: u32) -> [u8; 16] {
    let mut guid = [0u8; 16];
    // Data1 (u32 LE) = port
    guid[0..4].copy_from_slice(&port.to_le_bytes());
    // Data2 (u16 LE) = 0xfacb
    guid[4..6].copy_from_slice(&0xfacbu16.to_le_bytes());
    // Data3 (u16 LE) = 0x11e6
    guid[6..8].copy_from_slice(&0x11e6u16.to_le_bytes());
    // Data4 ([u8; 8]) = bd58-64006a7986d3
    guid[8..16].copy_from_slice(&[0xbd, 0x58, 0x64, 0x00, 0x6a, 0x79, 0x86, 0xd3]);
    guid
}

/// Format a Win32 `GUID` byte array (`Data1` LE, `Data2` LE, `Data3` LE, `Data4` BE)
/// as lowercase `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`.
pub fn format_guid(guid: &[u8; 16]) -> String {
    let d1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let d2 = u16::from_le_bytes([guid[4], guid[5]]);
    let d3 = u16::from_le_bytes([guid[6], guid[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        guid[8], guid[9], guid[10], guid[11], guid[12], guid[13], guid[14], guid[15]
    )
}

/// Parse a string GUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, with optional `{}` braces)
/// into its Win32 in-memory `[u8; 16]` representation.
pub fn parse_guid(s: &str) -> Option<[u8; 16]> {
    let trimmed = s.trim().trim_start_matches('{').trim_end_matches('}');
    let mut parts = trimmed.split('-');
    let p1 = parts.next()?;
    let p2 = parts.next()?;
    let p3 = parts.next()?;
    let p4 = parts.next()?;
    let p5 = parts.next()?;
    if parts.next().is_some()
        || p1.len() != 8
        || p2.len() != 4
        || p3.len() != 4
        || p4.len() != 4
        || p5.len() != 12
    {
        return None;
    }
    let d1 = u32::from_str_radix(p1, 16).ok()?;
    let d2 = u16::from_str_radix(p2, 16).ok()?;
    let d3 = u16::from_str_radix(p3, 16).ok()?;
    let d4_hi = u16::from_str_radix(p4, 16).ok()?;
    let d4_lo = u64::from_str_radix(p5, 16).ok()?;

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&d1.to_le_bytes());
    out[4..6].copy_from_slice(&d2.to_le_bytes());
    out[6..8].copy_from_slice(&d3.to_le_bytes());
    out[8..10].copy_from_slice(&d4_hi.to_be_bytes());
    out[10..16].copy_from_slice(&d4_lo.to_be_bytes()[2..8]);
    Some(out)
}

/// Create a minimal valid dynamic VHDX v1 disk image at `path` with virtual size `disk_bytes`
/// and no parent locator (RFC 0008 §4, §5).
///
/// `disk_bytes` must be non-zero and a multiple of `512` bytes.
pub fn create_dynamic_vhdx(path: &Path, disk_bytes: u64) -> io::Result<()> {
    if disk_bytes == 0 || !disk_bytes.is_multiple_of(u64::from(VHDX_LOGICAL_SECTOR_SIZE)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "VHDX disk_bytes ({disk_bytes}) must be non-zero and a multiple of {VHDX_LOGICAL_SECTOR_SIZE}"
            ),
        ));
    }

    let data_blocks = disk_bytes.div_ceil(u64::from(VHDX_BLOCK_SIZE));
    let raw_bat_bytes = data_blocks
        .checked_mul(8)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "VHDX size overflow"))?;
    let bat_region_len = align_up(raw_bat_bytes.max(1), VHDX_REGION_ALIGNMENT);

    // 1 MiB header section + 1 MiB log + 1 MiB metadata + BAT region.
    let mut header_sec = vec![0u8; VHDX_HEADER_SECTION_SIZE as usize];

    // Offset 0x00000: File Type Identifier ("vhdxfile" + UTF-16LE creator)
    header_sec[0..8].copy_from_slice(b"vhdxfile");
    let creator: Vec<u16> = "axp-env-hcs".encode_utf16().collect();
    for (i, ch) in creator.iter().enumerate() {
        let off = 8 + i * 2;
        if off + 2 <= 520 {
            header_sec[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
    }

    let file_write_guid = random_uuid_v4()?;
    let data_write_guid = random_uuid_v4()?;
    let virtual_disk_id = random_uuid_v4()?;

    // Offset 0x10000: Header 1 (seq = 1), Offset 0x20000: Header 2 (seq = 2)
    write_vhdx_header(
        &mut header_sec[0x10000..0x11000],
        1,
        &file_write_guid,
        &data_write_guid,
    );
    write_vhdx_header(
        &mut header_sec[0x20000..0x21000],
        2,
        &file_write_guid,
        &data_write_guid,
    );

    // Offset 0x30000: Region Table 1, Offset 0x40000: Region Table 2 (64 KiB each)
    let bat_len_u32 = u32::try_from(bat_region_len)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "BAT region exceeds u32"))?;
    write_vhdx_region_table(&mut header_sec[0x30000..0x40000], bat_len_u32);
    let (rt1, rt2) = header_sec.split_at_mut(0x40000);
    rt2[..0x10000].copy_from_slice(&rt1[0x30000..0x40000]);

    // Metadata region (1 MiB at 0x200000; table in first 4 KiB, items at offset 0x10000)
    let mut meta_table = [0u8; 4096];
    meta_table[0..8].copy_from_slice(b"metadata");
    meta_table[10..12].copy_from_slice(&5u16.to_le_bytes());

    // Item GUIDs in Win32 little-endian GUID byte layout:
    // File Parameters: {CAA16737-FA36-4D43-B3B6-33F0AA44E76B}
    const GUID_FILE_PARAMS: [u8; 16] = [
        0x37, 0x67, 0xa1, 0xca, 0x36, 0xfa, 0x43, 0x4d, 0xb3, 0xb6, 0x33, 0xf0, 0xaa, 0x44, 0xe7,
        0x6b,
    ];
    // Virtual Disk Size: {2FA54224-CD1B-4876-B211-5DBED83BF4B8}
    const GUID_VIRTUAL_SIZE: [u8; 16] = [
        0x24, 0x42, 0xa5, 0x2f, 0x1b, 0xcd, 0x76, 0x48, 0xb2, 0x11, 0x5d, 0xbe, 0xd8, 0x3b, 0xf4,
        0xb8,
    ];
    // Page 83 Data (Virtual Disk ID): {BECA12AB-B2E6-4523-93EF-C309E000C746}
    const GUID_PAGE83_DATA: [u8; 16] = [
        0xab, 0x12, 0xca, 0xbe, 0xe6, 0xb2, 0x23, 0x45, 0x93, 0xef, 0xc3, 0x09, 0xe0, 0x00, 0xc7,
        0x46,
    ];
    // Logical Sector Size: {8141BF1D-A96F-4709-BA47-F233A8FAAB5F}
    const GUID_LOGICAL_SECTOR: [u8; 16] = [
        0x1d, 0xbf, 0x41, 0x81, 0x6f, 0xa9, 0x09, 0x47, 0xba, 0x47, 0xf2, 0x33, 0xa8, 0xfa, 0xab,
        0x5f,
    ];
    // Physical Sector Size: {CDA348C7-445D-4471-9CC9-E9885251C556}
    const GUID_PHYSICAL_SECTOR: [u8; 16] = [
        0xc7, 0x48, 0xa3, 0xcd, 0x5d, 0x44, 0x71, 0x44, 0x9c, 0xc9, 0xe9, 0x88, 0x52, 0x51, 0xc5,
        0x56,
    ];

    const META_FLAG_IS_VIRTUAL_DISK: u32 = 0x2;
    const META_FLAG_IS_REQUIRED: u32 = 0x4;

    write_metadata_entry(
        &mut meta_table[32..64],
        &GUID_FILE_PARAMS,
        0x10000,
        8,
        META_FLAG_IS_REQUIRED,
    );
    write_metadata_entry(
        &mut meta_table[64..96],
        &GUID_VIRTUAL_SIZE,
        0x10008,
        8,
        META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
    );
    write_metadata_entry(
        &mut meta_table[96..128],
        &GUID_PAGE83_DATA,
        0x10010,
        16,
        META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
    );
    write_metadata_entry(
        &mut meta_table[128..160],
        &GUID_LOGICAL_SECTOR,
        0x10020,
        4,
        META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
    );
    write_metadata_entry(
        &mut meta_table[160..192],
        &GUID_PHYSICAL_SECTOR,
        0x10024,
        4,
        META_FLAG_IS_VIRTUAL_DISK | META_FLAG_IS_REQUIRED,
    );

    let mut meta_items = [0u8; 40];
    // FileParameters: BlockSize (u32), Flags (u32 = 0 -> dynamic, no parent)
    meta_items[0..4].copy_from_slice(&VHDX_BLOCK_SIZE.to_le_bytes());
    meta_items[4..8].copy_from_slice(&0u32.to_le_bytes());
    // VirtualDiskSize
    meta_items[8..16].copy_from_slice(&disk_bytes.to_le_bytes());
    // Page83Data (Virtual Disk ID)
    meta_items[16..32].copy_from_slice(&virtual_disk_id);
    // LogicalSectorSize
    meta_items[32..36].copy_from_slice(&VHDX_LOGICAL_SECTOR_SIZE.to_le_bytes());
    // PhysicalSectorSize
    meta_items[36..40].copy_from_slice(&VHDX_PHYSICAL_SECTOR_SIZE.to_le_bytes());

    let total_size = VHDX_BAT_OFFSET + bat_region_len;
    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(path)?;
    // Write sparse/zero-filled layout cleanly by extending to total_size and writing sections.
    file.set_len(total_size)?;
    file.write_all(&header_sec)?;
    write_at(&mut file, VHDX_METADATA_OFFSET, &meta_table)?;
    write_at(&mut file, VHDX_METADATA_OFFSET + 0x10000, &meta_items)?;
    file.sync_all()?;
    Ok(())
}

fn write_at(file: &mut File, offset: u64, data: &[u8]) -> io::Result<()> {
    use std::io::{Seek, SeekFrom};
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(data)
}

fn write_vhdx_header(
    buf: &mut [u8],
    seq: u64,
    file_write_guid: &[u8; 16],
    data_write_guid: &[u8; 16],
) {
    buf.fill(0);
    buf[0..4].copy_from_slice(b"head");
    // 4..8 Checksum filled after computing CRC-32C
    buf[8..16].copy_from_slice(&seq.to_le_bytes());
    buf[16..32].copy_from_slice(file_write_guid);
    buf[32..48].copy_from_slice(data_write_guid);
    // 48..64 LogGuid = 0 (no active log)
    // 64..66 LogVersion = 0
    buf[66..68].copy_from_slice(&1u16.to_le_bytes()); // Version = 1
    buf[68..72].copy_from_slice(&VHDX_LOG_LENGTH.to_le_bytes());
    buf[72..80].copy_from_slice(&VHDX_LOG_OFFSET.to_le_bytes());
    let crc = crc32c(buf);
    buf[4..8].copy_from_slice(&crc.to_le_bytes());
}

fn write_vhdx_region_table(buf: &mut [u8], bat_region_len: u32) {
    // BAT Region GUID: {2DC27766-F623-4200-9D64-115E9BFD4A08}
    const GUID_BAT: [u8; 16] = [
        0x66, 0x77, 0xc2, 0x2d, 0x23, 0xf6, 0x00, 0x42, 0x9d, 0x64, 0x11, 0x5e, 0x9b, 0xfd, 0x4a,
        0x08,
    ];
    // Metadata Region GUID: {8B7CA206-4790-4B9A-B8FE-575F050F886E}
    const GUID_METADATA: [u8; 16] = [
        0x06, 0xa2, 0x7c, 0x8b, 0x90, 0x47, 0x9a, 0x4b, 0xb8, 0xfe, 0x57, 0x5f, 0x05, 0x0f, 0x88,
        0x6e,
    ];

    buf.fill(0);
    buf[0..4].copy_from_slice(b"regi");
    buf[8..12].copy_from_slice(&2u32.to_le_bytes()); // EntryCount = 2

    // Entry 0: BAT
    buf[16..32].copy_from_slice(&GUID_BAT);
    buf[32..40].copy_from_slice(&VHDX_BAT_OFFSET.to_le_bytes());
    buf[40..44].copy_from_slice(&bat_region_len.to_le_bytes());
    buf[44..48].copy_from_slice(&1u32.to_le_bytes()); // Required = 1

    // Entry 1: Metadata
    buf[48..64].copy_from_slice(&GUID_METADATA);
    buf[64..72].copy_from_slice(&VHDX_METADATA_OFFSET.to_le_bytes());
    buf[72..76].copy_from_slice(&VHDX_METADATA_LENGTH.to_le_bytes());
    buf[76..80].copy_from_slice(&1u32.to_le_bytes()); // Required = 1

    let crc = crc32c(buf);
    buf[4..8].copy_from_slice(&crc.to_le_bytes());
}

fn write_metadata_entry(buf: &mut [u8], item_id: &[u8; 16], offset: u32, length: u32, flags: u32) {
    buf.fill(0);
    buf[0..16].copy_from_slice(item_id);
    buf[16..20].copy_from_slice(&offset.to_le_bytes());
    buf[20..24].copy_from_slice(&length.to_le_bytes());
    buf[24..28].copy_from_slice(&flags.to_le_bytes());
}

fn align_up(val: u64, align: u64) -> u64 {
    val.div_ceil(align) * align
}

fn random_uuid_v4() -> io::Result<[u8; 16]> {
    let mut uuid = [0u8; 16];
    getrandom::getrandom(&mut uuid)
        .map_err(|e| io::Error::other(format!("getrandom failed: {e}")))?;
    uuid[6] = (uuid[6] & 0x0f) | 0x40;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    Ok(uuid)
}

/// Pure-Rust CRC-32C (Castagnoli, reflected polynomial `0x82F63B78`) required by MS-VHDX.
pub fn crc32c(data: &[u8]) -> u32 {
    const POLY: u32 = 0x82F6_3B78;
    let mut crc = !0u32;
    for &byte in data {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (POLY & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use tempfile::tempdir;

    #[test]
    fn hcs_compute_system_json_matches_rfc_0008_schema() {
        let cfg = HcsComputeSystemConfig {
            host_id: "win-host-1".to_owned(),
            kernel_path: PathBuf::from(r"C:\axp\store\kits\x86_64\kernel"),
            initramfs_path: PathBuf::from(r"C:\axp\envs\abc\boot.initramfs"),
            kernel_cmd_line: build_hcs_kernel_cmdline("env_123", 4),
            cpus: 4,
            memory_bytes: 2 * 1024 * 1024 * 1024,
            root_vhd_path: PathBuf::from(r"C:\axp\store\images\deadbeef.vhd"),
            writable_vhdx_path: Some(PathBuf::from(r"C:\axp\envs\abc\disk.vhdx")),
            console_pipe_name: r"\\.\pipe\axp-con-0123456789abcdef".to_owned(),
            shares: vec![
                HcsPlan9ShareConfig::new(0, PathBuf::from(r"C:\work\ro"), true),
                HcsPlan9ShareConfig::new(1, PathBuf::from(r"C:\work\rw"), false),
            ],
            user_sid: "S-1-5-21-100-200-300-1001".to_owned(),
        };

        let doc = build_hcs_compute_system_json(&cfg);

        assert_eq!(doc["SchemaVersion"]["Major"], 2);
        assert_eq!(doc["SchemaVersion"]["Minor"], 1);
        assert_eq!(doc["Owner"], "axp-win-host-1");
        assert_eq!(doc["ShouldTerminateOnLastHandleClosed"], true);

        let vm = &doc["VirtualMachine"];
        assert_eq!(vm["StopOnReset"], true);
        assert_eq!(
            vm["Chipset"]["LinuxKernelDirect"]["KernelFilePath"],
            r"C:\axp\store\kits\x86_64\kernel"
        );
        assert_eq!(
            vm["Chipset"]["LinuxKernelDirect"]["InitRdPath"],
            r"C:\axp\envs\abc\boot.initramfs"
        );
        let cmdline = vm["Chipset"]["LinuxKernelDirect"]["KernelCmdLine"]
            .as_str()
            .unwrap();
        assert!(cmdline.contains("console=ttyS0"));
        assert!(cmdline.contains("quiet panic=-1 oops=panic"));
        assert!(cmdline.contains("initcall_blacklist=virtio_vsock_init"));
        assert!(cmdline.contains("axp_env_id=env_123"));
        assert!(cmdline.contains("axp_env_gen=4"));

        assert_eq!(vm["ComputeTopology"]["Processor"]["Count"], 4);
        assert_eq!(vm["ComputeTopology"]["Memory"]["SizeInMB"], 2048);

        let scsi = &vm["Devices"]["Scsi"]["0"]["Attachments"];
        assert_eq!(scsi["0"]["ReadOnly"], true);
        assert_eq!(scsi["1"]["ReadOnly"], false);

        assert_eq!(
            vm["Devices"]["ComPorts"]["0"]["NamedPipe"],
            r"\\.\pipe\axp-con-0123456789abcdef"
        );

        let shares = vm["Devices"]["Plan9"]["Shares"].as_array().unwrap();
        assert_eq!(shares.len(), 2);
        assert_eq!(shares[0]["Port"], 0x4158_6000);
        assert_eq!(shares[0]["Flags"], 1);
        assert_eq!(shares[1]["Port"], 0x4158_6001);
        assert_eq!(shares[1]["Flags"], 0);

        assert_eq!(
            vm["Devices"]["HvSocket"]["HvSocketConfig"]["DefaultBindSecurityDescriptor"],
            "D:P(A;;FA;;;SY)(A;;FA;;;S-1-5-21-100-200-300-1001)"
        );

        // No network devices; schema 2.1 rejects an `IntegrationServices` field.
        assert!(vm["Devices"].get("NetworkAdapters").is_none());
        assert!(vm.get("IntegrationServices").is_none());
    }

    #[test]
    fn hcs_compute_system_json_omits_writable_disk_and_plan9_when_unused() {
        let cfg = HcsComputeSystemConfig {
            host_id: "h1".to_owned(),
            kernel_path: PathBuf::from(r"C:\k"),
            initramfs_path: PathBuf::from(r"C:\i"),
            kernel_cmd_line: build_hcs_kernel_cmdline("env_ro", 1),
            cpus: 2,
            memory_bytes: 512 * MIB,
            root_vhd_path: PathBuf::from(r"C:\root.vhd"),
            writable_vhdx_path: None,
            console_pipe_name: r"\\.\pipe\axp-con-1".to_owned(),
            shares: Vec::new(),
            user_sid: "S-1-5-18".to_owned(),
        };

        let doc = build_hcs_compute_system_json(&cfg);
        let scsi = &doc["VirtualMachine"]["Devices"]["Scsi"]["0"]["Attachments"];
        assert!(scsi.get("0").is_some());
        assert!(scsi.get("1").is_none());
        assert!(doc["VirtualMachine"]["Devices"].get("Plan9").is_none());
    }

    #[test]
    fn hvsock_service_guid_formats_rfc_ports() {
        for (port, expected) in [
            (0x4158_5001, "41585001-facb-11e6-bd58-64006a7986d3"),
            (0x4158_5002, "41585002-facb-11e6-bd58-64006a7986d3"),
            (0x4158_5003, "41585003-facb-11e6-bd58-64006a7986d3"),
            (0x4158_6000, "41586000-facb-11e6-bd58-64006a7986d3"),
        ] {
            let guid = hvsock_service_guid(port);
            assert_eq!(format_guid(&guid), expected);
            assert_eq!(parse_guid(expected).unwrap(), guid);
        }
    }

    #[test]
    fn create_dynamic_vhdx_writes_valid_headers_regions_and_metadata() {
        let dir = tempdir().unwrap();
        let vhdx_path = dir.path().join("disk.vhdx");
        let disk_bytes = 64 * MIB;
        create_dynamic_vhdx(&vhdx_path, disk_bytes).unwrap();

        let mut bytes = Vec::new();
        File::open(&vhdx_path)
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();

        // 1 MiB header + 1 MiB log + 1 MiB metadata + 1 MiB BAT = 4 MiB
        assert_eq!(bytes.len(), 4 * (MIB as usize));
        assert_eq!(&bytes[0..8], b"vhdxfile");

        // Validate Header 1 & Header 2 signatures, versions, sequences, and CRC-32C
        for (idx, off) in [(1u64, 0x10000usize), (2u64, 0x20000usize)] {
            let mut hdr = bytes[off..off + 4096].to_vec();
            assert_eq!(&hdr[0..4], b"head");
            let stored_crc = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            hdr[4..8].fill(0);
            assert_eq!(crc32c(&hdr), stored_crc);
            assert_eq!(u64::from_le_bytes(hdr[8..16].try_into().unwrap()), idx);
            assert_eq!(u16::from_le_bytes(hdr[66..68].try_into().unwrap()), 1);
            assert_eq!(
                u64::from_le_bytes(hdr[72..80].try_into().unwrap()),
                VHDX_LOG_OFFSET
            );
        }

        // Validate Region Table 1 & Region Table 2 CRC-32C and entry count
        for off in [0x30000usize, 0x40000usize] {
            let mut rt = bytes[off..off + 0x10000].to_vec();
            assert_eq!(&rt[0..4], b"regi");
            let stored_crc = u32::from_le_bytes(rt[4..8].try_into().unwrap());
            rt[4..8].fill(0);
            assert_eq!(crc32c(&rt), stored_crc);
            assert_eq!(u32::from_le_bytes(rt[8..12].try_into().unwrap()), 2);
        }

        // Validate Metadata Table header & VirtualDiskSize item
        let meta_off = VHDX_METADATA_OFFSET as usize;
        assert_eq!(&bytes[meta_off..meta_off + 8], b"metadata");
        assert_eq!(
            u16::from_le_bytes(bytes[meta_off + 10..meta_off + 12].try_into().unwrap()),
            5
        );
        let item_off = meta_off + 0x10000;
        assert_eq!(
            u32::from_le_bytes(bytes[item_off..item_off + 4].try_into().unwrap()),
            VHDX_BLOCK_SIZE
        );
        assert_eq!(
            u64::from_le_bytes(bytes[item_off + 8..item_off + 16].try_into().unwrap()),
            disk_bytes
        );
        assert_eq!(
            u32::from_le_bytes(bytes[item_off + 32..item_off + 36].try_into().unwrap()),
            512
        );
        assert_eq!(
            u32::from_le_bytes(bytes[item_off + 36..item_off + 40].try_into().unwrap()),
            4096
        );
    }

    #[test]
    fn create_dynamic_vhdx_rejects_zero_or_unaligned_size() {
        let dir = tempdir().unwrap();
        assert!(create_dynamic_vhdx(&dir.path().join("z.vhdx"), 0).is_err());
        assert!(create_dynamic_vhdx(&dir.path().join("u.vhdx"), 513).is_err());
    }
}
