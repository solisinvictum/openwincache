//! CHAP (RFC 1994 with MD5, as used by iSCSI login, RFC 7143 12.1.3) helpers shared by the
//! target and the built-in initiator.

use md5::{Digest, Md5};

/// `CHAP_A` value for MD5.
pub const CHAP_ALG_MD5: &str = "5";
/// Challenge length in bytes issued by the target.
pub const CHALLENGE_LEN: usize = 16;

/// `MD5(id || secret || challenge)`.
pub fn response(id: u8, secret: &[u8], challenge: &[u8]) -> [u8; 16] {
    let mut h = Md5::new();
    h.update([id]);
    h.update(secret);
    h.update(challenge);
    h.finalize().into()
}

/// Binary value in iSCSI hex notation (`0x...`).
pub fn encode_hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(2 + b.len() * 2);
    s.push_str("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// Decodes an iSCSI binary value in hex notation (`0x...`/`0X...`). Base64 (`0b`) is not used by
/// the initiators we talk to and is rejected.
pub fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    if h.is_empty() || h.len() > 2048 {
        return None;
    }
    // An odd number of digits has an implied leading zero.
    let padded;
    let h = if h.len() % 2 == 1 {
        padded = format!("0{h}");
        padded.as_str()
    } else {
        h
    };
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok())
        .collect()
}

/// Constant-time equality for response comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b) {
        d |= x ^ y;
    }
    d == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_roundtrip_and_odd_digits() {
        assert_eq!(decode_hex(&encode_hex(&[0, 1, 0xab, 0xff])).unwrap(), vec![0, 1, 0xab, 0xff]);
        assert_eq!(decode_hex("0xabc").unwrap(), vec![0x0a, 0xbc]);
        assert!(decode_hex("abc").is_none());
        assert!(decode_hex("0x").is_none());
        assert!(decode_hex("0xzz").is_none());
    }

    #[test]
    fn md5_response_matches_rfc1994_construction() {
        // MD5 of the bytes 0x01 || "secret" || 0x02 0x03 (reference value from Python hashlib).
        let r = response(1, b"secret", &[2, 3]);
        assert_eq!(encode_hex(&r), "0xf506c24f35d1c70e450edb8fdf933478");
        assert!(ct_eq(&r, &r));
        assert!(!ct_eq(&r, &r[..15]));
    }
}
