//! VM share count, Windows share path mapping, and case/Unicode-NFD overlap
//! validation (RFC 0008 §8).

use std::path::{Component, Path, PathBuf};

use axp_core::environment::ShareSpec;
use axp_core::{Error, Result};

use unicode_normalization::UnicodeNormalization;

/// Maximum number of host shares permitted on a single VM environment (RFC 0008 §8).
pub const MAX_VM_SHARES: usize = 16;

/// Validated Windows host share path paired with its guest Linux mount path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappedWindowsShare {
    /// Original client-supplied Windows drive-letter path (e.g. `C:\work\app`).
    pub host_path: PathBuf,
    /// Deterministic Linux guest mount path (e.g. `/c/work/app`).
    pub guest_path: String,
    /// Guest path components (`["c", "work", "app"]`).
    pub guest_components: Vec<String>,
}

/// Share path descriptor used for case/normalization overlap checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmSharePath {
    pub raw_path: PathBuf,
    pub guest_components: Vec<String>,
}

impl VmSharePath {
    /// Construct from a Unix host/guest share path.
    pub fn from_unix_path(path: &Path) -> Result<Self> {
        if !path.is_absolute() {
            return Err(path_form_err(path));
        }
        let mut guest_components = Vec::new();
        for comp in path.components() {
            match comp {
                Component::RootDir => {}
                Component::Normal(seg) => {
                    let s = seg.to_str().ok_or_else(|| path_form_err(path))?;
                    if s.is_empty() || s.contains('\0') {
                        return Err(path_form_err(path));
                    }
                    guest_components.push(s.to_owned());
                }
                Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                    return Err(path_form_err(path));
                }
            }
        }
        Ok(Self {
            raw_path: path.to_path_buf(),
            guest_components,
        })
    }

    /// Construct from a Windows share path using [`normalize_windows_share_path`].
    pub fn from_windows_path(raw: &str) -> Result<Self> {
        let mapped = normalize_windows_share_path(raw)?;
        Ok(Self {
            raw_path: mapped.host_path,
            guest_components: mapped.guest_components,
        })
    }
}

/// Validate that `shares.len() <= MAX_VM_SHARES` (16), returning
/// `environment_share_invalid` (`too_many`) otherwise.
pub fn validate_vm_share_count(shares: &[ShareSpec]) -> Result<()> {
    if shares.len() > MAX_VM_SHARES {
        return Err(Error::EnvironmentShareInvalid {
            path: shares[MAX_VM_SHARES].host_path.clone(),
            cause: "too_many".to_owned(),
        });
    }
    Ok(())
}

/// Normalize and validate a Windows share path per RFC 0008 §8:
/// - Rejects UNC (`\\server\share`), `\\?\`, `\\.\`, drive-relative (`C:work`),
///   non-drive paths, `.` / `..` segments, and volume roots (`C:\`) with `path_form`.
/// - Maps `C:\work\app` -> `/c/work/app` preserving client component spelling.
pub fn normalize_windows_share_path(raw: &str) -> Result<MappedWindowsShare> {
    let raw_path = PathBuf::from(raw);
    if raw.is_empty() || raw.contains('\0') {
        return Err(path_form_err(&raw_path));
    }
    if raw.starts_with(r"\\?\")
        || raw.starts_with(r"\\.\")
        || raw.starts_with(r"\\")
        || raw.starts_with("//")
    {
        return Err(path_form_err(&raw_path));
    }

    let bytes = raw.as_bytes();
    if bytes.len() < 3
        || !bytes[0].is_ascii_alphabetic()
        || bytes[1] != b':'
        || (bytes[2] != b'\\' && bytes[2] != b'/')
    {
        return Err(path_form_err(&raw_path));
    }

    let drive = (bytes[0] as char).to_ascii_lowercase();
    let rest = raw[3..].trim_end_matches(['\\', '/']);
    if rest.is_empty() {
        // Volume root (e.g. `C:\` or `C:/`) is forbidden.
        return Err(path_form_err(&raw_path));
    }

    let mut guest_components = Vec::new();
    guest_components.push(drive.to_string());
    for seg in rest.split(['\\', '/']) {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(path_form_err(&raw_path));
        }
        guest_components.push(seg.to_owned());
    }

    let guest_path = format!("/{}/{}", drive, guest_components[1..].join("/"));
    Ok(MappedWindowsShare {
        host_path: raw_path,
        guest_path,
        guest_components,
    })
}

/// Guest mount path of an `hcs` share (RFC 0008 §§2, 8).
///
/// A share whose `container_path` is its `host_path` appears at the mapped path of
/// `mapped`, for example `C:\work\app` at `/c/work/app`. Any other `container_path`,
/// such as the `/workspace` of a server-chosen workspace, must be an absolute guest path
/// with `/` separators and no `.` or `..` component, and the share appears there.
/// Anything else fails with `environment_share_invalid`, `details.cause: path_form`.
pub fn hcs_share_guest_path(share: &ShareSpec, mapped: &MappedWindowsShare) -> Result<String> {
    if share.container_path == share.host_path {
        return Ok(mapped.guest_path.clone());
    }
    let raw = share
        .container_path
        .to_str()
        .ok_or_else(|| path_form_err(&share.container_path))?;
    let rest = raw
        .strip_prefix('/')
        .ok_or_else(|| path_form_err(&share.container_path))?;
    let valid = !rest.is_empty()
        && !raw.contains(['\\', '\0'])
        && rest
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..");
    if !valid {
        return Err(path_form_err(&share.container_path));
    }
    Ok(raw.to_owned())
}

/// Compare a client-supplied Windows share path against the path returned by
/// `GetFinalPathNameByHandleW` without case, rejecting 8.3 short-name aliases or
/// reparse/component mismatches with `environment_share_invalid` (`path_form`).
pub fn verify_windows_final_path_casing(client_raw: &str, final_path: &str) -> Result<()> {
    let client_mapped = normalize_windows_share_path(client_raw)?;
    let stripped_final = final_path
        .strip_prefix(r"\\?\")
        .or_else(|| final_path.strip_prefix(r"//?/"))
        .unwrap_or(final_path);
    let final_mapped = normalize_windows_share_path(stripped_final)
        .map_err(|_| path_form_err(&client_mapped.host_path))?;

    if client_mapped.guest_components.len() != final_mapped.guest_components.len() {
        return Err(path_form_err(&client_mapped.host_path));
    }
    for (c_seg, f_seg) in client_mapped
        .guest_components
        .iter()
        .zip(final_mapped.guest_components.iter())
    {
        if c_seg.to_lowercase() != f_seg.to_lowercase() {
            return Err(path_form_err(&client_mapped.host_path));
        }
    }
    Ok(())
}

/// Check for overlapping share grants whose shared prefix differs in case or Unicode
/// normalization (RFC 0008 §8), failing with `environment_share_invalid` (`path_form`).
///
/// - `case_insensitive`: `true` on `hcs` and case-insensitive `vz` (APFS) volumes.
/// - `nfd_normalize`: `true` on `vz` (APFS) volumes.
pub fn check_vm_share_overlaps(
    shares: &[VmSharePath],
    case_insensitive: bool,
    nfd_normalize: bool,
) -> Result<()> {
    let normalized: Vec<Vec<String>> = shares
        .iter()
        .map(|s| {
            s.guest_components
                .iter()
                .map(|c| normalize_component(c, case_insensitive, nfd_normalize))
                .collect()
        })
        .collect();

    for i in 0..shares.len() {
        for j in (i + 1)..shares.len() {
            let a_norm = &normalized[i];
            let b_norm = &normalized[j];
            let k = a_norm.len().min(b_norm.len());
            if a_norm[..k] == b_norm[..k] {
                let a_guest = &shares[i].guest_components;
                let b_guest = &shares[j].guest_components;
                if a_guest[..k] != b_guest[..k] {
                    return Err(path_form_err(&shares[j].raw_path));
                }
            }
        }
    }

    Ok(())
}

fn normalize_component(comp: &str, case_insensitive: bool, nfd_normalize: bool) -> String {
    let lowered;
    let s = if case_insensitive {
        lowered = comp.to_lowercase();
        lowered.as_str()
    } else {
        comp
    };
    if nfd_normalize {
        s.nfd().collect::<String>()
    } else {
        s.to_owned()
    }
}

fn path_form_err(path: &Path) -> Error {
    Error::EnvironmentShareInvalid {
        path: path.to_path_buf(),
        cause: "path_form".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hcs_share_guest_path_maps_host_path_and_keeps_workspace_path() {
        let share = |container: &str| ShareSpec {
            host_path: PathBuf::from(r"C:\work\app"),
            container_path: PathBuf::from(container),
            writable: false,
            identity_token: String::new(),
        };
        let mapped = normalize_windows_share_path(r"C:\work\app").unwrap();
        assert_eq!(
            hcs_share_guest_path(&share(r"C:\work\app"), &mapped).unwrap(),
            "/c/work/app"
        );
        assert_eq!(
            hcs_share_guest_path(&share("/workspace"), &mapped).unwrap(),
            "/workspace"
        );
        assert_eq!(
            hcs_share_guest_path(&share("/workspace/sub"), &mapped).unwrap(),
            "/workspace/sub"
        );
        for bad in [
            "",
            "/",
            "workspace",
            "/a/../b",
            "/a/./b",
            "/a//b",
            r"/a\b",
            r"D:\other",
        ] {
            assert!(
                hcs_share_guest_path(&share(bad), &mapped).is_err(),
                "{bad:?} accepted"
            );
        }
    }

    fn dummy_share_spec(idx: usize) -> ShareSpec {
        ShareSpec {
            host_path: PathBuf::from(format!("/tmp/share_{idx}")),
            container_path: PathBuf::from(format!("/tmp/share_{idx}")),
            writable: false,
            identity_token: format!("1:{idx}"),
        }
    }

    #[test]
    fn share_count_limit_enforces_max_16() {
        let ok: Vec<ShareSpec> = (0..MAX_VM_SHARES).map(dummy_share_spec).collect();
        assert!(validate_vm_share_count(&ok).is_ok());

        let too_many: Vec<ShareSpec> = (0..=MAX_VM_SHARES).map(dummy_share_spec).collect();
        let err = validate_vm_share_count(&too_many).unwrap_err();
        assert!(matches!(
            err,
            Error::EnvironmentShareInvalid { ref cause, .. } if cause == "too_many"
        ));
    }

    #[test]
    fn windows_share_path_mapping_and_rejections() {
        let mapped = normalize_windows_share_path(r"C:\work\app").unwrap();
        assert_eq!(mapped.guest_path, "/c/work/app");
        assert_eq!(mapped.guest_components, vec!["c", "work", "app"]);

        // Preserves client component casing while lowercasing drive letter.
        let mixed = normalize_windows_share_path(r"D:\MyWork\App\").unwrap();
        assert_eq!(mixed.guest_path, "/d/MyWork/App");

        for invalid in [
            r"\\server\share\dir",
            "//server/share/dir",
            r"\\?\C:\work\app",
            r"\\.\C:\work\app",
            r"C:work\app",
            "C:",
            r"C:\",
            "C:/",
            r"\work\app",
            r"C:\work\..\app",
            r"C:\work\.\app",
            "",
        ] {
            let err = normalize_windows_share_path(invalid).unwrap_err();
            assert!(
                matches!(err, Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"),
                "expected path_form for `{invalid}`, got {err:?}"
            );
        }

        // Case-only difference matches GetFinalPathNameByHandleW; 8.3 short name fails.
        assert!(verify_windows_final_path_casing(r"C:\work\app", r"\\?\C:\Work\App").is_ok());
        let short_err =
            verify_windows_final_path_casing(r"C:\PROGRA~1\app", r"\\?\C:\Program Files\app")
                .unwrap_err();
        assert!(matches!(
            short_err,
            Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"
        ));
    }

    #[test]
    fn case_insensitive_and_nfd_overlap_prefix_spelling_checks() {
        // Case mismatch on overlapping Windows shares: C:\Work and C:\work\app -> path_form.
        let s1 = VmSharePath::from_windows_path(r"C:\Work").unwrap();
        let s2 = VmSharePath::from_windows_path(r"C:\work\app").unwrap();
        let err = check_vm_share_overlaps(&[s1, s2], true, false).unwrap_err();
        assert!(matches!(
            err,
            Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"
        ));

        // Identical prefix casing nests cleanly.
        let ok1 = VmSharePath::from_windows_path(r"C:\Work").unwrap();
        let ok2 = VmSharePath::from_windows_path(r"C:\Work\app").unwrap();
        assert!(check_vm_share_overlaps(&[ok1, ok2], true, false).is_ok());

        // Non-overlapping siblings with arbitrary case are allowed.
        let sib1 = VmSharePath::from_windows_path(r"C:\Work\foo").unwrap();
        let sib2 = VmSharePath::from_windows_path(r"C:\work\bar").unwrap();
        assert!(check_vm_share_overlaps(&[sib1, sib2], true, false).is_ok());

        // Unicode NFC vs NFD overlapping prefix on APFS: /Users/x/é (NFC) and /Users/x/e\u{0301}/app (NFD).
        // `from_unix_path` takes a macOS host path, which is not absolute on Windows.
        #[cfg(unix)]
        unicode_normalization_overlap_checks();
    }

    #[cfg(unix)]
    fn unicode_normalization_overlap_checks() {
        let nfc = VmSharePath::from_unix_path(Path::new("/Users/x/\u{00e9}")).unwrap();
        let nfd_sub = VmSharePath::from_unix_path(Path::new("/Users/x/e\u{0301}/app")).unwrap();
        let nfd_err = check_vm_share_overlaps(&[nfc, nfd_sub], true, true).unwrap_err();
        assert!(matches!(
            nfd_err,
            Error::EnvironmentShareInvalid { ref cause, .. } if cause == "path_form"
        ));

        // Same NFC spelling on both -> ok.
        let nfc1 = VmSharePath::from_unix_path(Path::new("/Users/x/\u{00e9}")).unwrap();
        let nfc2 = VmSharePath::from_unix_path(Path::new("/Users/x/\u{00e9}/app")).unwrap();
        assert!(check_vm_share_overlaps(&[nfc1, nfc2], true, true).is_ok());
    }
}
