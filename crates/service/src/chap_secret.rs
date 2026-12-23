//! CHAP secret of the loopback iSCSI target.
//!
//! A fresh random secret is used on every normal start. After a service crash Windows reconnects to
//! its iSCSI disk with the credentials of the old login, so a restart that lets Windows continue its
//! session must accept the previous secret. The secret in use is therefore kept on disk, protected
//! with DPAPI for the service account (LocalSystem): other accounts cannot decrypt it, even if they
//! can read the file.

use std::path::{Path, PathBuf};

/// The MS initiator requires 12..16 bytes for the CHAP password.
const SECRET_LEN: usize = 14;
const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Hard cap for the protected blob read from disk.
const MAX_BLOB_BYTES: u64 = 4096;

/// `%ProgramData%\OpenWinCache\iscsi-chap.bin`.
pub fn default_path() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("OpenWinCache").join("iscsi-chap.bin")
}

fn random_secret() -> Vec<u8> {
    use rand::Rng;
    let mut rng = rand::thread_rng();
    (0..SECRET_LEN).map(|_| ALPHABET[rng.gen_range(0..ALPHABET.len())]).collect()
}

fn is_valid(secret: &[u8]) -> bool {
    (12..=16).contains(&secret.len()) && secret.iter().all(|c| ALPHABET.contains(c))
}

/// Returns the secret for this start. With `reuse_previous` the one stored by the last start is
/// returned if it can be read; otherwise a new one is created. The returned secret is stored for
/// the next start; a failure to store it is logged and only costs the reconnect after a crash.
pub fn for_start(path: &Path, reuse_previous: bool) -> Vec<u8> {
    if reuse_previous {
        match load(path) {
            Some(s) => return s,
            None => tracing::warn!("previous iSCSI CHAP secret unavailable, Windows has to log in again"),
        }
    }
    let secret = random_secret();
    if let Err(e) = store(path, &secret) {
        tracing::warn!(error = %e, "could not store the iSCSI CHAP secret");
    }
    secret
}

fn load(path: &Path) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut blob = Vec::new();
    std::fs::File::open(path).ok()?.take(MAX_BLOB_BYTES + 1).read_to_end(&mut blob).ok()?;
    if blob.len() as u64 > MAX_BLOB_BYTES {
        return None;
    }
    let secret = dpapi::unprotect(&blob).ok()?;
    is_valid(&secret).then_some(secret)
}

fn store(path: &Path, secret: &[u8]) -> std::io::Result<()> {
    let blob = dpapi::protect(secret)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    std::fs::write(&tmp, &blob)?;
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

mod dpapi {
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };

    fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        if out.pbData.is_null() {
            return Vec::new();
        }
        // SAFETY: DPAPI returned `cbData` bytes at `pbData`, allocated with LocalAlloc.
        let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        unsafe {
            let _ = LocalFree(HLOCAL(out.pbData.cast()));
        }
        v
    }

    fn blob(data: &[u8]) -> std::io::Result<CRYPT_INTEGER_BLOB> {
        let len = u32::try_from(data.len()).map_err(|_| std::io::Error::other("blob too large"))?;
        Ok(CRYPT_INTEGER_BLOB { cbData: len, pbData: data.as_ptr() as *mut u8 })
    }

    /// Encrypts `data` for the current account (no `CRYPTPROTECT_LOCAL_MACHINE`).
    pub fn protect(data: &[u8]) -> std::io::Result<Vec<u8>> {
        let input = blob(data)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: `input` points to `data`, which outlives the call; `out` is freed by `take`.
        unsafe {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        }
        .map_err(std::io::Error::other)?;
        Ok(take(out))
    }

    pub fn unprotect(data: &[u8]) -> std::io::Result<Vec<u8>> {
        let input = blob(data)?;
        let mut out = CRYPT_INTEGER_BLOB::default();
        // SAFETY: as in `protect`.
        unsafe { CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut out) }
            .map_err(std::io::Error::other)?;
        Ok(take(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_survives_a_restart_only_when_reused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iscsi-chap.bin");
        let first = for_start(&path, false);
        assert!(is_valid(&first));
        assert_eq!(for_start(&path, true), first);
        let rotated = for_start(&path, false);
        assert!(is_valid(&rotated));
        assert_eq!(for_start(&path, true), rotated);
    }

    #[test]
    fn missing_or_corrupt_file_yields_a_new_secret() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("iscsi-chap.bin");
        assert!(is_valid(&for_start(&path, true)));
        std::fs::write(&path, b"not a dpapi blob").unwrap();
        let s = for_start(&path, true);
        assert!(is_valid(&s));
        assert_eq!(for_start(&path, true), s);
    }
}
