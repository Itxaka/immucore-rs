//! Minimal TPM2 client. Speaks the raw command protocol on `/dev/tpmrm0`
//! (resource manager) with a fallback to `/dev/tpm0`. We need exactly one
//! command — `TPM2_PCR_Extend` — so we hand-roll it rather than pulling
//! the `tss-esapi` system dependency.
//!
//! Ports `internal/utils/common.go::PCRExtend` from the Go original which
//! uses google/go-tpm.
//!
//! Wire format reference: TCG TPM 2.0 Library, Part 3 (Commands), §22.2
//! `TPM2_PCR_Extend`. Command body for a single SHA-256 digest with
//! password (empty) authorization:
//!
//! ```text
//!   header (10 bytes):
//!     u16  tag             = TPM_ST_SESSIONS (0x8002)
//!     u32  commandSize     (filled in last; total command length)
//!     u32  commandCode     = TPM_CC_PCR_Extend (0x00000182)
//!   body:
//!     u32  pcrHandle       = pcr index (0..=23)
//!     u32  authSize        = size of the authorization area below
//!     authorization area:
//!       u32  sessionHandle = TPM_RS_PW (0x40000009) (password auth)
//!       u16  nonceSize     = 0
//!       u8   sessionAttrs  = 0
//!       u16  hmacSize      = 0   (empty password → no HMAC)
//!     digests TPML_DIGEST_VALUES:
//!       u32  count         = 1
//!       per digest TPMT_HA:
//!         u16  hashAlg     = TPM_ALG_SHA256 (0x000B)
//!         [32]u8 digest    = SHA256(data)
//! ```
//!
//! The response begins with a 10-byte header in the same shape as a command
//! header (tag, size, then a `responseCode` u32). A non-zero response code
//! is a TPM error; we surface it.

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::Path;

use crate::error::{Error, Result};

pub const TPMRM_DEVICE: &str = "/dev/tpmrm0";
pub const TPM_DEVICE: &str = "/dev/tpm0";

// TPM2 protocol constants. Names mirror the TCG spec for grep-ability.
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_CC_PCR_EXTEND: u32 = 0x0000_0182;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_ALG_SHA256: u16 = 0x000B;

/// Compute SHA256(data) and feed it into PCR `pcr` via `TPM2_PCR_Extend`.
///
/// On systems without a TPM (or where the device is non-readable) this
/// returns `Err(Error::Io { … })`; callers should log-and-continue, not
/// abort the boot (matches Go behaviour — every UKI step that calls
/// `UKIExtendPCR` swallows the error and logs it).
pub fn pcr_extend_sha256(pcr: u32, data: &[u8]) -> Result<()> {
    pcr_extend_sha256_on(Path::new(TPMRM_DEVICE), pcr, data)
        .or_else(|_| pcr_extend_sha256_on(Path::new(TPM_DEVICE), pcr, data))
}

/// Same as [`pcr_extend_sha256`] but talks to an explicit device path.
/// Useful for tests against a `/dev/tpm-rm` simulator.
pub fn pcr_extend_sha256_on(dev: &Path, pcr: u32, data: &[u8]) -> Result<()> {
    let digest = sha256(data);
    let cmd = build_pcr_extend_cmd(pcr, &digest);

    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev)
        .map_err(|e| Error::io_at(dev.to_path_buf(), e))?;
    f.write_all(&cmd)
        .map_err(|e| Error::io_at(dev.to_path_buf(), e))?;

    // Linux TPM character devices return the full response in a single
    // read(2). 4 KiB is comfortably larger than any TPM2 response we expect
    // (PCR_Extend's success response is exactly 10 bytes).
    let mut resp = [0u8; 4096];
    let n = f
        .read(&mut resp)
        .map_err(|e| Error::io_at(dev.to_path_buf(), e))?;
    if n < 10 {
        return Err(Error::other(format!("tpm2: short response ({n} bytes)")));
    }
    let rc = u32::from_be_bytes(resp[6..10].try_into().unwrap());
    if rc != 0 {
        return Err(Error::other(format!(
            "tpm2: PCR_Extend failed, rc=0x{rc:08x}"
        )));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// command byte assembly
// ---------------------------------------------------------------------------

fn build_pcr_extend_cmd(pcr: u32, sha256_digest: &[u8; 32]) -> Vec<u8> {
    // Authorization area payload: TPM_RS_PW + empty nonce + attrs + empty HMAC.
    // Size = 4 (sessionHandle) + 2 (nonceSize) + 1 (attrs) + 2 (hmacSize) = 9.
    let mut auth: Vec<u8> = Vec::with_capacity(9);
    auth.extend_from_slice(&TPM_RS_PW.to_be_bytes()); // session handle
    auth.extend_from_slice(&0u16.to_be_bytes()); // nonce size
    auth.push(0u8); // session attributes
    auth.extend_from_slice(&0u16.to_be_bytes()); // hmac size
    debug_assert_eq!(auth.len(), 9);

    // Full command (we leave commandSize at zero, then fix it up at the end).
    let mut buf: Vec<u8> = Vec::with_capacity(10 + 4 + 4 + auth.len() + 4 + 2 + 32);

    // Header.
    buf.extend_from_slice(&TPM_ST_SESSIONS.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // commandSize placeholder
    buf.extend_from_slice(&TPM_CC_PCR_EXTEND.to_be_bytes());

    // Body.
    buf.extend_from_slice(&pcr.to_be_bytes()); // PCR handle
    buf.extend_from_slice(&(auth.len() as u32).to_be_bytes()); // authSize
    buf.extend_from_slice(&auth);

    // Digests TPML_DIGEST_VALUES: count=1, then TPMT_HA { alg, digest }.
    buf.extend_from_slice(&1u32.to_be_bytes()); // count
    buf.extend_from_slice(&TPM_ALG_SHA256.to_be_bytes());
    buf.extend_from_slice(sha256_digest);

    // Fix up commandSize.
    let cmd_size = buf.len() as u32;
    buf[2..6].copy_from_slice(&cmd_size.to_be_bytes());

    buf
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4). Self-contained so we don't pull the `sha2` crate.
// ---------------------------------------------------------------------------

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const SHA256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

fn sha256(data: &[u8]) -> [u8; 32] {
    // 1. Padding: append 0x80, then zeros, until length ≡ 56 (mod 64);
    //    then append 64-bit big-endian bit-length.
    let bit_len: u64 = (data.len() as u64).wrapping_mul(8);
    let mut padded: Vec<u8> = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    // 2. Process each 512-bit (64-byte) block.
    let mut h = SHA256_INIT;
    for block in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes(word.try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let mut a = h[0];
        let mut b = h[1];
        let mut c = h[2];
        let mut d = h[3];
        let mut e = h[4];
        let mut f = h[5];
        let mut g = h[6];
        let mut hh = h[7];

        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{:02x}", b));
        }
        s
    }

    /// Known-good SHA-256 vectors from FIPS 180-4 / NIST CAVS.
    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex(&sha256(b"The quick brown fox jumps over the lazy dog")),
            "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592"
        );
        // 56-byte input exercises the >= 56 mod 64 padding branch.
        assert_eq!(
            hex(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn build_pcr_extend_cmd_layout() {
        let digest = [0xAAu8; 32];
        let cmd = build_pcr_extend_cmd(11, &digest);

        // Total expected size:
        //  header  : 2 + 4 + 4               = 10
        //  pcr     : 4                       = 4
        //  authSize: 4                       = 4
        //  auth    : 4 + 2 + 1 + 2           = 9
        //  digests : 4 (count) + 2 (alg) + 32 = 38
        // -------------------------------------
        //  total                              = 65
        assert_eq!(cmd.len(), 65);

        // Header.
        assert_eq!(u16::from_be_bytes([cmd[0], cmd[1]]), TPM_ST_SESSIONS);
        assert_eq!(
            u32::from_be_bytes(cmd[2..6].try_into().unwrap()),
            cmd.len() as u32
        );
        assert_eq!(
            u32::from_be_bytes(cmd[6..10].try_into().unwrap()),
            TPM_CC_PCR_EXTEND
        );

        // PCR handle.
        assert_eq!(u32::from_be_bytes(cmd[10..14].try_into().unwrap()), 11);

        // Auth size = 9.
        assert_eq!(u32::from_be_bytes(cmd[14..18].try_into().unwrap()), 9);

        // Auth area: session handle, nonce size (0), attrs (0), hmac size (0).
        assert_eq!(
            u32::from_be_bytes(cmd[18..22].try_into().unwrap()),
            TPM_RS_PW
        );
        assert_eq!(u16::from_be_bytes([cmd[22], cmd[23]]), 0); // nonceSize
        assert_eq!(cmd[24], 0); // sessionAttrs
        assert_eq!(u16::from_be_bytes([cmd[25], cmd[26]]), 0); // hmacSize

        // Digests TPML_DIGEST_VALUES: count=1, alg=SHA256, then 32-byte digest.
        assert_eq!(u32::from_be_bytes(cmd[27..31].try_into().unwrap()), 1);
        assert_eq!(u16::from_be_bytes([cmd[31], cmd[32]]), TPM_ALG_SHA256);
        assert_eq!(&cmd[33..65], &digest);
    }

    #[test]
    fn pcr_extend_sha256_on_missing_device_returns_err() {
        let path = std::path::PathBuf::from(format!(
            "/tmp/nonexistent-tpm-device-{}",
            std::process::id()
        ));
        let res = pcr_extend_sha256_on(&path, 11, b"enter-initrd");
        assert!(res.is_err(), "expected Err on missing device, got Ok");
    }
}
