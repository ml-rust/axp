//! Guest bus device classes for the V1 device check (RFC 0008 §10).
//!
//! The guest agent reports each bus device by class: the virtio device id from
//! `/sys/bus/virtio/devices/*/device`, or the VMBus interface type from
//! `/sys/bus/vmbus/devices/*/class_id`, lowercase without braces.

/// virtio block device (`VIRTIO_ID_BLOCK`).
pub const VIRTIO_BLOCK: &str = "0x0002";
/// virtio console (`VIRTIO_ID_CONSOLE`).
pub const VIRTIO_CONSOLE: &str = "0x0003";
/// virtio entropy source (`VIRTIO_ID_RNG`).
pub const VIRTIO_ENTROPY: &str = "0x0004";
/// virtio socket (`VIRTIO_ID_VSOCK`).
pub const VIRTIO_SOCKET: &str = "0x0013";
/// virtio file system (`VIRTIO_ID_FS`).
pub const VIRTIO_FS: &str = "0x001a";

/// Hyper-V synthetic SCSI controller (`HV_SCSI_GUID`).
pub const VMBUS_SCSI: &str = "ba6163d9-04a1-4d29-b605-72e2ffb1dc7f";

/// VMBus class of a Hyper-V socket channel to AF_VSOCK `port`.
///
/// Each connection is its own VMBus channel whose interface type is the service GUID
/// of the port: the port in the first field of `00000000-facb-11e6-bd58-64006a7986d3`.
pub fn hv_sock_service_class(port: u32) -> String {
    format!("{port:08x}-facb-11e6-bd58-64006a7986d3")
}

/// Whether `class` is the VMBus class of a Hyper-V socket channel to any port.
pub fn is_hv_sock_service_class(class: &str) -> bool {
    class.len() == 36
        && class.ends_with("-facb-11e6-bd58-64006a7986d3")
        && class[..8].bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hv_sock_service_class_matches_guest_class_id() {
        assert_eq!(
            hv_sock_service_class(0x4158_5001),
            "41585001-facb-11e6-bd58-64006a7986d3"
        );
        assert!(is_hv_sock_service_class(&hv_sock_service_class(
            0x4158_6000
        )));
        assert!(!is_hv_sock_service_class(VMBUS_SCSI));
        assert!(!is_hv_sock_service_class(
            "zz585001-facb-11e6-bd58-64006a7986d3"
        ));
    }
}
