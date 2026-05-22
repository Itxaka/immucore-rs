//! Parser for `/sys/firmware/efi/efivars/*` Secure Boot variables.
//!
//! Mirrors the subset of `github.com/foxboron/go-uefi/efi/signatures` used
//! by the Go original `kairos-sdk/signatures.GetAllFullCerts`. Only handles
//! the variables and signature types immucore actually consumes
//! (PK / KEK / db, EFI_CERT_X509_GUID entries).
//!
//! ## EFI variable file layout
//!
//! Files at `/sys/firmware/efi/efivars/<Name>-<Guid>` start with a 4-byte
//! little-endian UINT32 attribute mask, followed by one or more chained
//! `EFI_SIGNATURE_LIST` envelopes (UEFI spec §32.4.1):
//!
//! ```text
//! EFI_GUID  SignatureType                  (16 bytes)
//! UINT32    SignatureListSize              (4 bytes — total envelope size)
//! UINT32    SignatureHeaderSize            (4 bytes — 0 for X509)
//! UINT32    SignatureSize                  (4 bytes — incl. SignatureOwner GUID)
//! BYTE      SignatureHeader[SignatureHeaderSize]
//! EFI_SIGNATURE_DATA Signatures[N]         (each: 16-byte GUID + (Size-16) bytes data)
//! ```
//!
//! We only emit data from envelopes whose `SignatureType` matches
//! [`CERT_X509_GUID`]; everything else (SHA256 hashes, vendor-defined lists,
//! `dbx` revocation hashes) is silently skipped.

use std::fs;
use std::io;
use std::path::PathBuf;

use crate::error::{Error, Result};

/// `EFI_CERT_X509_GUID` (UEFI spec): `a5c059a1-94e4-4aa7-87b5-ab155c2bf072`,
/// in little-endian mixed-endian on-disk byte order.
pub const CERT_X509_GUID: [u8; 16] = [
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72,
];

/// Vendor-namespaced EFI global variable GUID
/// `8be4df61-93ca-11d2-aa0d-00e098032b8c` (PK, KEK live under this).
pub const EFI_GLOBAL_VARIABLE_GUID: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// `db` lives under the image security database GUID
/// `d719b2cb-3d3a-4596-a3bc-dad00e67656f`.
pub const EFI_IMAGE_SECURITY_DATABASE_GUID: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// Size of an `EFI_SIGNATURE_LIST` header (16-byte GUID + three UINT32s).
const SIGLIST_HEADER_SIZE: usize = 16 + 4 + 4 + 4;

/// Size of the per-signature owner GUID prefix inside `EFI_SIGNATURE_DATA`.
const SIG_OWNER_GUID_SIZE: usize = 16;

/// Size of the leading attribute mask in every efivar file.
const EFIVAR_ATTR_PREFIX_SIZE: usize = 4;

/// All X.509 DER blobs found across PK / KEK / db.
#[derive(Debug, Clone, Default)]
pub struct AllCerts {
    /// Platform Key entries.
    pub pk: Vec<Vec<u8>>,
    /// Key Exchange Key entries.
    pub kek: Vec<Vec<u8>>,
    /// Signature database (`db`) entries.
    pub db: Vec<Vec<u8>>,
}

/// Where `/sys/firmware/efi/efivars` lives. Override for tests by pointing
/// `root` at a tempdir.
#[derive(Debug, Clone)]
pub struct EfiVarPaths {
    pub root: PathBuf,
}

impl Default for EfiVarPaths {
    fn default() -> Self {
        Self::new()
    }
}

impl EfiVarPaths {
    /// Production default: `/sys/firmware/efi/efivars`.
    pub fn new() -> Self {
        Self {
            root: PathBuf::from("/sys/firmware/efi/efivars"),
        }
    }

    /// Construct with a custom root (typically a tempdir in tests).
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Full path to the file backing variable `name` under namespace `guid`.
    fn var_file(&self, name: &str, guid: &str) -> PathBuf {
        self.root.join(format!("{name}-{guid}"))
    }
}

/// Read PK / KEK / db and parse out every X.509 DER blob in each.
///
/// Missing files are treated as "no certs" (matches `go-uefi` semantics —
/// `GetPK` returns an empty database when the variable does not exist).
pub fn get_all_full_certs(paths: &EfiVarPaths) -> Result<AllCerts> {
    let mut out = AllCerts::default();

    if let Some(body) = read_efi_var(paths, "PK", EFI_GLOBAL_VARIABLE_GUID)? {
        out.pk = parse_x509_signature_lists(&body)?;
    }
    if let Some(body) = read_efi_var(paths, "KEK", EFI_GLOBAL_VARIABLE_GUID)? {
        out.kek = parse_x509_signature_lists(&body)?;
    }
    if let Some(body) = read_efi_var(paths, "db", EFI_IMAGE_SECURITY_DATABASE_GUID)? {
        out.db = parse_x509_signature_lists(&body)?;
    }

    Ok(out)
}

/// Read one EFI variable file and return its body (attribute-prefix stripped).
///
/// Returns `Ok(None)` if the file does not exist — caller decides if that is
/// fatal. Other I/O errors propagate.
pub fn read_efi_var(paths: &EfiVarPaths, name: &str, guid: &str) -> Result<Option<Vec<u8>>> {
    let p = paths.var_file(name, guid);
    let raw = match fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(Error::io_at(p, e)),
    };

    if raw.len() < EFIVAR_ATTR_PREFIX_SIZE {
        return Err(Error::Parse(format!(
            "efivar {} too short ({} bytes) to contain attribute prefix",
            p.display(),
            raw.len()
        )));
    }

    Ok(Some(raw[EFIVAR_ATTR_PREFIX_SIZE..].to_vec()))
}

/// Parse a chain of `EFI_SIGNATURE_LIST` envelopes from `body` and return
/// every X.509 DER blob found.
///
/// Non-X509 envelopes (SHA256 hashes, vendor-defined lists, …) are skipped
/// without error so that the same parser can be pointed at `db` (which often
/// contains hash entries in addition to certs). Truncated / inconsistent
/// envelopes produce `Error::Parse`.
pub fn parse_x509_signature_lists(body: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    let mut off = 0usize;

    while off < body.len() {
        // Header.
        if body.len() - off < SIGLIST_HEADER_SIZE {
            return Err(Error::Parse(format!(
                "EFI_SIGNATURE_LIST header truncated: have {} bytes, need {}",
                body.len() - off,
                SIGLIST_HEADER_SIZE
            )));
        }
        let header = &body[off..off + SIGLIST_HEADER_SIZE];
        let sig_type: [u8; 16] = header[0..16].try_into().expect("slice len 16");
        let list_size = u32_le(&header[16..20]) as usize;
        let header_size = u32_le(&header[20..24]) as usize;
        let sig_size = u32_le(&header[24..28]) as usize;

        if list_size < SIGLIST_HEADER_SIZE {
            return Err(Error::Parse(format!(
                "EFI_SIGNATURE_LIST size {list_size} < header size {SIGLIST_HEADER_SIZE}"
            )));
        }
        if body.len() - off < list_size {
            return Err(Error::Parse(format!(
                "EFI_SIGNATURE_LIST truncated: declared {} bytes, have {}",
                list_size,
                body.len() - off
            )));
        }
        if sig_size <= SIG_OWNER_GUID_SIZE {
            return Err(Error::Parse(format!(
                "EFI_SIGNATURE_DATA size {sig_size} <= owner GUID size {SIG_OWNER_GUID_SIZE}"
            )));
        }

        let data_region_size = list_size
            .checked_sub(SIGLIST_HEADER_SIZE)
            .and_then(|v| v.checked_sub(header_size))
            .ok_or_else(|| {
                Error::Parse(format!(
                    "EFI_SIGNATURE_LIST: header_size {header_size} larger than envelope"
                ))
            })?;

        if data_region_size % sig_size != 0 {
            return Err(Error::Parse(format!(
                "EFI_SIGNATURE_LIST: data region {data_region_size} not a multiple of sig size {sig_size}"
            )));
        }

        if sig_type == CERT_X509_GUID {
            // X509 lists have HeaderSize == 0; we still respect a non-zero
            // value if a firmware ever emits one.
            let data_start = off + SIGLIST_HEADER_SIZE + header_size;
            let data_end = off + list_size;
            let mut cur = data_start;
            while cur < data_end {
                // Each EFI_SIGNATURE_DATA: 16-byte SignatureOwner GUID followed
                // by (sig_size - 16) bytes of payload (the DER blob).
                let der_start = cur + SIG_OWNER_GUID_SIZE;
                let der_end = cur + sig_size;
                out.push(body[der_start..der_end].to_vec());
                cur = der_end;
            }
        }
        // else: non-X509 list — skip silently.

        off += list_size;
    }

    Ok(out)
}

/// PEM-encode a DER X.509 blob.
///
/// Matches Go's `encoding/pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE",
/// Bytes: der})` byte-for-byte:
///
/// ```text
/// -----BEGIN CERTIFICATE-----\n
/// <base64, wrapped at 64 chars per line, '\n'-terminated each>\n
/// -----END CERTIFICATE-----\n
/// ```
pub fn pem_encode_certificate(der: &[u8]) -> String {
    let b64 = base64_encode(der);
    let mut s = String::with_capacity(b64.len() + 64);
    s.push_str("-----BEGIN CERTIFICATE-----\n");
    let mut i = 0;
    while i < b64.len() {
        let end = (i + 64).min(b64.len());
        s.push_str(&b64[i..end]);
        s.push('\n');
        i = end;
    }
    s.push_str("-----END CERTIFICATE-----\n");
    s
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

#[inline]
fn u32_le(b: &[u8]) -> u32 {
    debug_assert!(b.len() >= 4);
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Standard RFC 4648 base64 alphabet (no URL-safe twist).
const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Hand-rolled base64 encoder (RFC 4648 standard alphabet, `=` padding) so
/// we don't pull a crate for ~30 lines of code.
fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    let mut chunks = input.chunks_exact(3);
    for c in chunks.by_ref() {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
        out.push(BASE64_ALPHABET[(n & 0x3f) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        0 => {}
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 6) & 0x3f) as usize] as char);
            out.push('=');
        }
        _ => unreachable!(),
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    /// Build an EFI_SIGNATURE_LIST envelope: header + N concatenated
    /// SignatureData entries (each: owner-guid || payload).
    fn build_siglist(sig_type: [u8; 16], entries: &[(u128, &[u8])]) -> Vec<u8> {
        assert!(!entries.is_empty(), "test helper requires >=1 entry");
        // All entries must have the same payload size.
        let payload_size = entries[0].1.len();
        for (_, p) in entries {
            assert_eq!(p.len(), payload_size, "entries must share payload size");
        }
        let sig_size = (SIG_OWNER_GUID_SIZE + payload_size) as u32;
        let list_size = (SIGLIST_HEADER_SIZE + entries.len() * sig_size as usize) as u32;
        let header_size: u32 = 0;

        let mut buf = Vec::with_capacity(list_size as usize);
        buf.extend_from_slice(&sig_type);
        buf.extend_from_slice(&list_size.to_le_bytes());
        buf.extend_from_slice(&header_size.to_le_bytes());
        buf.extend_from_slice(&sig_size.to_le_bytes());
        for (owner, payload) in entries {
            buf.extend_from_slice(&owner.to_le_bytes());
            buf.extend_from_slice(payload);
        }
        buf
    }

    /// A fake X.509 DER blob (NOT a real certificate, just opaque bytes —
    /// the parser does not validate DER content).
    fn fake_der(seed: u8, len: usize) -> Vec<u8> {
        (0..len).map(|i| seed.wrapping_add(i as u8)).collect()
    }

    // ---- base64 / PEM -----------------------------------------------------

    #[test]
    fn base64_encode_matches_standard_alphabet() {
        // RFC 4648 §10 test vectors.
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foob"), "Zm9vYg==");
        assert_eq!(base64_encode(b"fooba"), "Zm9vYmE=");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn pem_encode_certificate_matches_go_format() {
        // Hand-computed: 9-byte DER -> 12 base64 chars (no padding), one line.
        // Cross-checked against `openssl x509 -inform der -outform pem`
        // semantics: `-----BEGIN CERTIFICATE-----\n<b64 wrapped@64>\n-----END CERTIFICATE-----\n`.
        let der = [0x30, 0x82, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0xca];
        let expected = "\
-----BEGIN CERTIFICATE-----
MIIABd6tvu/K
-----END CERTIFICATE-----
";
        assert_eq!(pem_encode_certificate(&der), expected);
    }

    #[test]
    fn pem_encode_wraps_at_64_chars() {
        // 49 bytes -> 68 base64 chars -> "64 chars\nremaining 4 chars\n".
        let mut der: Vec<u8> = vec![0x30, 0x82, 0x00, 0x05, 0xde, 0xad, 0xbe, 0xef, 0xca];
        for i in 1u8..=40 {
            der.push(i);
        }
        assert_eq!(der.len(), 49);

        let pem = pem_encode_certificate(&der);
        // Three header/footer lines bracket the body.
        let body: Vec<&str> = pem
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        assert_eq!(body.len(), 2, "body should wrap to 2 lines, got {body:?}");
        assert_eq!(body[0].len(), 64, "first body line must be 64 chars");
        assert!(body[1].len() <= 64);
        // Last char of the file is '\n' (matches Go pem.EncodeToMemory).
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
    }

    // ---- parse_x509_signature_lists --------------------------------------

    #[test]
    fn parse_single_x509_envelope() {
        let der = fake_der(0xAB, 32);
        let envelope = build_siglist(CERT_X509_GUID, &[(0xdead_beef_cafe_babe_u128, &der)]);

        let got = parse_x509_signature_lists(&envelope).expect("parse");
        assert_eq!(got.len(), 1);
        assert_eq!(got[0], der);
    }

    #[test]
    fn parse_skips_non_x509_envelope() {
        // SHA256 list GUID (826ca512-cf10-4ac9-b187-be01496631bd, just any
        // non-X509 value — the parser only matches CERT_X509_GUID, so the
        // exact identity does not matter).
        let sha256_guid: [u8; 16] = [
            0x12, 0xa5, 0x6c, 0x82, 0x10, 0xcf, 0xc9, 0x4a, 0xb1, 0x87, 0xbe, 0x01, 0x49, 0x66,
            0x31, 0xbd,
        ];
        // Mock SHA256 entry: 16-byte owner GUID + 32-byte hash = 48-byte sig.
        let hash = vec![0u8; 32];
        let envelope = build_siglist(sha256_guid, &[(0u128, &hash)]);

        let got = parse_x509_signature_lists(&envelope).expect("parse must not error");
        assert!(got.is_empty(), "non-X509 list should yield no certs");
    }

    #[test]
    fn parse_two_chained_envelopes() {
        let der_a = fake_der(0x10, 24);
        let der_b = fake_der(0x90, 24);
        let mut buf = build_siglist(CERT_X509_GUID, &[(1u128, &der_a)]);
        buf.extend_from_slice(&build_siglist(CERT_X509_GUID, &[(2u128, &der_b)]));

        let got = parse_x509_signature_lists(&buf).expect("parse");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], der_a);
        assert_eq!(got[1], der_b);
    }

    #[test]
    fn parse_multiple_entries_in_one_envelope() {
        let der_a = fake_der(0x20, 16);
        let der_b = fake_der(0x40, 16);
        let envelope = build_siglist(CERT_X509_GUID, &[(7u128, &der_a), (8u128, &der_b)]);

        let got = parse_x509_signature_lists(&envelope).expect("parse");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], der_a);
        assert_eq!(got[1], der_b);
    }

    #[test]
    fn parse_truncated_header_errors() {
        let buf = vec![0u8; SIGLIST_HEADER_SIZE - 1];
        let err = parse_x509_signature_lists(&buf).expect_err("must fail");
        assert!(matches!(err, Error::Parse(_)));
    }

    #[test]
    fn parse_truncated_body_errors() {
        let der = fake_der(0x55, 32);
        let mut envelope = build_siglist(CERT_X509_GUID, &[(0u128, &der)]);
        // Lop off the last 5 bytes so the declared SignatureListSize > buffer.
        envelope.truncate(envelope.len() - 5);
        let err = parse_x509_signature_lists(&envelope).expect_err("must fail");
        assert!(matches!(err, Error::Parse(_)));
    }

    // ---- read_efi_var -----------------------------------------------------

    #[test]
    fn read_efi_var_strips_attribute_prefix() {
        let td = TempDir::new().unwrap();
        let paths = EfiVarPaths::with_root(td.path());
        let der = fake_der(0xCC, 16);
        let envelope = build_siglist(CERT_X509_GUID, &[(0u128, &der)]);

        // Build the on-disk file: 4-byte attr mask || envelope.
        let attr_mask: u32 = 0x0000_0007;
        let mut file_bytes = attr_mask.to_le_bytes().to_vec();
        file_bytes.extend_from_slice(&envelope);
        let p = td.path().join(format!("PK-{EFI_GLOBAL_VARIABLE_GUID}"));
        fs::write(&p, &file_bytes).unwrap();

        let body = read_efi_var(&paths, "PK", EFI_GLOBAL_VARIABLE_GUID)
            .expect("read")
            .expect("should be Some");
        assert_eq!(body, envelope);
    }

    #[test]
    fn read_efi_var_missing_returns_none() {
        let td = TempDir::new().unwrap();
        let paths = EfiVarPaths::with_root(td.path());
        let got = read_efi_var(&paths, "PK", EFI_GLOBAL_VARIABLE_GUID).expect("must not error");
        assert!(got.is_none());
    }

    // ---- get_all_full_certs ----------------------------------------------

    #[test]
    fn get_all_full_certs_reads_three_vars() {
        let td = TempDir::new().unwrap();
        let paths = EfiVarPaths::with_root(td.path());

        let write_var = |name: &str, guid: &str, ders: &[Vec<u8>]| {
            assert!(!ders.is_empty());
            // All ders must be same length per envelope.
            let entries: Vec<(u128, &[u8])> = ders
                .iter()
                .enumerate()
                .map(|(i, d)| (i as u128, d.as_slice()))
                .collect();
            let env = build_siglist(CERT_X509_GUID, &entries);
            let mut data = 0x7u32.to_le_bytes().to_vec();
            data.extend_from_slice(&env);
            fs::write(td.path().join(format!("{name}-{guid}")), &data).unwrap();
        };

        // PK: 1 cert, KEK: 2 certs, db: 3 certs.
        write_var("PK", EFI_GLOBAL_VARIABLE_GUID, &[fake_der(1, 24)]);
        write_var(
            "KEK",
            EFI_GLOBAL_VARIABLE_GUID,
            &[fake_der(2, 24), fake_der(3, 24)],
        );
        write_var(
            "db",
            EFI_IMAGE_SECURITY_DATABASE_GUID,
            &[fake_der(4, 24), fake_der(5, 24), fake_der(6, 24)],
        );

        let all = get_all_full_certs(&paths).expect("must succeed");
        assert_eq!(all.pk.len(), 1);
        assert_eq!(all.kek.len(), 2);
        assert_eq!(all.db.len(), 3);
        assert_eq!(all.pk[0], fake_der(1, 24));
        assert_eq!(all.db[2], fake_der(6, 24));
    }

    #[test]
    fn get_all_full_certs_tolerates_missing_vars() {
        let td = TempDir::new().unwrap();
        let paths = EfiVarPaths::with_root(td.path());
        // No files at all — should yield an all-empty AllCerts, not an error.
        let all = get_all_full_certs(&paths).expect("must succeed");
        assert!(all.pk.is_empty());
        assert!(all.kek.is_empty());
        assert!(all.db.is_empty());
    }
}
