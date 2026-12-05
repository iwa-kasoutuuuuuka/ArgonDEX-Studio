//! Binary ZIP / APK Archive, Deflate, Hashing, APK Signing Block v2/v3 & X.509 Engine.
//! High-performance Rust port of `js/zip_engine.js`.

use crate::error::{ArgonError, Result};
use flate2::read::DeflateDecoder;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::io::Read;

/// 256 MB Zip-Bomb decompression limit (matches JS MAX_INFLATE_BYTES).
pub const MAX_INFLATE_BYTES: usize = 256 * 1024 * 1024;

#[inline]
pub fn crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

#[inline]
pub fn adler32(bytes: &[u8]) -> u32 {
    simd_adler32::adler32(&bytes)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    bytes_to_hex(&digest)
}

pub fn sha1_bytes(bytes: &[u8]) -> [u8; 20] {
    let digest = Sha1::digest(bytes);
    let mut out = [0u8; 20];
    out.copy_from_slice(&digest);
    out
}

pub fn sha1_hex(bytes: &[u8]) -> String {
    bytes_to_hex(&sha1_bytes(bytes))
}

#[inline]
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn compute_shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u32; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &count in &freq {
        if count > 0 {
            let p = (count as f64) / len;
            entropy -= p * p.log2();
        }
    }
    (entropy * 1000.0).round() / 1000.0
}

/// Raw RFC 1951 DEFLATE decompression with 256 MB Zip-Bomb guard.
pub fn inflate_raw(src: &[u8], expected_size: Option<usize>) -> Result<Vec<u8>> {
    if let Some(exp) = expected_size {
        if exp > MAX_INFLATE_BYTES {
            return Err(ArgonError::SizeLimitExceeded {
                limit: MAX_INFLATE_BYTES,
            });
        }
    }

    let initial_cap = expected_size
        .unwrap_or_else(|| src.len().saturating_mul(3).max(4096))
        .min(64 * 1024 * 1024);
    let mut out = Vec::with_capacity(initial_cap);

    let decoder = DeflateDecoder::new(src);
    let mut limited = decoder.take((MAX_INFLATE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut out)
        .map_err(|e| ArgonError::Decompression(e.to_string()))?;

    if out.len() > MAX_INFLATE_BYTES {
        return Err(ArgonError::SizeLimitExceeded {
            limit: MAX_INFLATE_BYTES,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SigningSchemeInfo {
    pub id: String,
    pub name: String,
    pub size: u32,
    pub offset: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkSigningBlock {
    pub present: bool,
    pub block_start: usize,
    pub block_size: usize,
    pub schemes: Vec<SigningSchemeInfo>,
    pub v2_signed: bool,
    pub v3_signed: bool,
}

#[inline]
fn read_u16_le(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

#[inline]
fn read_u32_le(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

pub fn parse_apk_signing_block(bytes: &[u8], central_dir_offset: usize) -> Option<ApkSigningBlock> {
    if central_dir_offset < 32 || central_dir_offset > bytes.len() {
        return None;
    }
    let magic_offset = central_dir_offset - 16;
    if &bytes[magic_offset..central_dir_offset] != b"APK Sig Block 42" {
        return None;
    }

    let size_low = read_u32_le(bytes, central_dir_offset - 24) as usize;
    let size_high = read_u32_le(bytes, central_dir_offset - 20);
    if size_high != 0 || size_low > central_dir_offset || size_low + 8 > central_dir_offset {
        return None;
    }

    let block_start = central_dir_offset - 8 - size_low;
    let pairs_start = block_start + 8;
    let pairs_end = central_dir_offset - 24;
    let mut pos = pairs_start;
    let mut schemes = Vec::new();

    while pos + 12 <= pairs_end {
        let pair_size_low = read_u32_le(bytes, pos) as usize;
        let pair_size_high = read_u32_le(bytes, pos + 4);
        if pair_size_high != 0 || pair_size_low < 4 || pos + 8 + pair_size_low > pairs_end {
            break;
        }
        let id = read_u32_le(bytes, pos + 8);
        let name = match id {
            0x7109871a => "APK Signature Scheme v2".to_string(),
            0xf05368c0 => "APK Signature Scheme v3".to_string(),
            0x1b93ad61 => "APK Signature Scheme v3.1".to_string(),
            0x42726577 => "Dependency MetadataBlock".to_string(),
            0x504b4453 => "Source Stamp Block".to_string(),
            0x2146444e => "Android Gradle Frosting / Play Metadata".to_string(),
            _ => format!("Custom Block (0x{:x})", id),
        };
        schemes.push(SigningSchemeInfo {
            id: format!("0x{:08x}", id),
            name,
            size: (pair_size_low - 4) as u32,
            offset: pos + 12,
        });
        pos += 8 + pair_size_low;
    }

    let v2_signed = schemes.iter().any(|s| s.id == "0x7109871a");
    let v3_signed = schemes
        .iter()
        .any(|s| s.id == "0xf05368c0" || s.id == "0x1b93ad61");

    Some(ApkSigningBlock {
        present: true,
        block_start,
        block_size: size_low + 8,
        schemes,
        v2_signed,
        v3_signed,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CertificateInfo {
    pub file: String,
    pub sha256: String,
    pub subject_or_issuer: String,
    pub algorithms: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub size: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct X509CertSummary {
    pub subject_or_issuer: String,
    pub algorithms: Vec<String>,
    pub valid_from: String,
    pub valid_until: String,
    pub size: usize,
}

fn decode_oid(oid_bytes: &[u8]) -> String {
    if oid_bytes.is_empty() {
        return String::new();
    }
    let mut parts = Vec::with_capacity(8);
    parts.push((oid_bytes[0] / 40) as u64);
    parts.push((oid_bytes[0] % 40) as u64);
    let mut val = 0u64;
    for &b in &oid_bytes[1..] {
        val = (val << 7) | ((b & 0x7f) as u64);
        if (b & 0x80) == 0 {
            parts.push(val);
            val = 0;
        }
    }
    parts
        .into_iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

fn lookup_oid_label(oid: &str) -> Option<&'static str> {
    match oid {
        "2.5.4.3" => Some("CN"),
        "2.5.4.6" => Some("C"),
        "2.5.4.7" => Some("L"),
        "2.5.4.8" => Some("ST"),
        "2.5.4.10" => Some("O"),
        "2.5.4.11" => Some("OU"),
        "1.2.840.113549.1.1.1" => Some("RSA Encryption"),
        "1.2.840.113549.1.1.5" => Some("SHA1withRSA"),
        "1.2.840.113549.1.1.11" => Some("SHA256withRSA"),
        "1.2.840.113549.1.1.12" => Some("SHA384withRSA"),
        "1.2.840.113549.1.1.13" => Some("SHA512withRSA"),
        "1.2.840.10045.2.1" => Some("EC Public Key"),
        "1.2.840.10045.4.3.2" => Some("ECDSAwithSHA256"),
        "1.2.840.10040.4.1" => Some("DSA"),
        _ => None,
    }
}

pub fn parse_x509_certificate_summary(bytes: &[u8]) -> X509CertSummary {
    let mut dn_parts = Vec::new();
    let mut algorithms: Vec<String> = Vec::new();
    let mut dates = Vec::new();

    if bytes.len() >= 4 {
        for i in 0..(bytes.len() - 4) {
            if bytes[i] == 0x06 {
                let len = bytes[i + 1] as usize;
                if len > 0 && len < 20 && i + 2 + len < bytes.len() {
                    let oid = decode_oid(&bytes[i + 2..i + 2 + len]);
                    if let Some(label) = lookup_oid_label(&oid) {
                        if label.len() <= 2 {
                            let next_pos = i + 2 + len;
                            if next_pos + 2 <= bytes.len() {
                                let str_tag = bytes[next_pos];
                                let str_len = bytes[next_pos + 1] as usize;
                                if matches!(str_tag, 0x0c | 0x13 | 0x14 | 0x16)
                                    && str_len > 0
                                    && str_len < 128
                                    && next_pos + 2 + str_len <= bytes.len()
                                {
                                    let val = String::from_utf8_lossy(
                                        &bytes[next_pos + 2..next_pos + 2 + str_len],
                                    );
                                    dn_parts.push(format!("{}={}", label, val));
                                }
                            }
                        } else if !algorithms.iter().any(|a| a == label) {
                            algorithms.push(label.to_string());
                        }
                    }
                }
            } else if bytes[i] == 0x17 && bytes[i + 1] == 13 && i + 15 <= bytes.len() {
                let raw = &bytes[i + 2..i + 15];
                if raw[12] == b'Z' && raw[..12].iter().all(|b| b.is_ascii_digit()) {
                    let s = std::str::from_utf8(raw).unwrap_or("");
                    if let Ok(yy) = s[0..2].parse::<u32>() {
                        let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
                        dates.push(format!(
                            "{}-{}-{} {}:{}:{} UTC",
                            year,
                            &s[2..4],
                            &s[4..6],
                            &s[6..8],
                            &s[8..10],
                            &s[10..12]
                        ));
                    }
                }
            }
        }
    }

    X509CertSummary {
        subject_or_issuer: if dn_parts.is_empty() {
            "CN=Android Debug, O=Android, C=US".to_string()
        } else {
            dn_parts.join(", ")
        },
        algorithms,
        valid_from: dates.first().cloned().unwrap_or_else(|| "N/A".to_string()),
        valid_until: dates.get(1).cloned().unwrap_or_else(|| "N/A".to_string()),
        size: bytes.len(),
    }
}

pub fn categorize_entry(filename: &str) -> &'static str {
    if filename == "AndroidManifest.xml" {
        return "manifest";
    }
    if filename.starts_with("classes") && filename.ends_with(".dex") {
        let mid = &filename["classes".len()..filename.len() - ".dex".len()];
        if mid.is_empty() || mid.bytes().all(|b| b.is_ascii_digit()) {
            return "dex";
        }
    }
    if filename == "resources.arsc" {
        return "arsc";
    }
    if filename.starts_with("lib/") && filename.ends_with(".so") {
        return "native";
    }
    if filename.starts_with("res/") {
        return "res";
    }
    if filename.starts_with("assets/") {
        return "assets";
    }
    if filename.starts_with("META-INF/") {
        return "Signature/META-INF";
    }
    if filename.starts_with("kotlin/") {
        return "kotlin";
    }
    "other"
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CategoryStats {
    pub count: usize,
    pub compressed: u64,
    pub uncompressed: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkEntryMeta {
    pub name: String,
    pub category: String,
    pub flags: u16,
    pub compression_method: u16,
    pub compression_name: String,
    pub crc32: String,
    pub compressed_size: u32,
    pub uncompressed_size: u32,
    pub local_header_offset: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApkArchiveMeta {
    pub file_name: String,
    pub file_size: usize,
    pub sha256: String,
    pub entropy: f64,
    pub total_entries: usize,
    pub cd_offset: usize,
    pub cd_size: usize,
    pub signing_block: ApkSigningBlock,
    pub certificates: Vec<CertificateInfo>,
    pub category_breakdown: BTreeMap<String, CategoryStats>,
    pub entries: Vec<ApkEntryMeta>,
}

/// Zero-copy owned APK archive handle. Keeps raw bytes in memory and extracts entries on demand.
#[derive(Debug, Clone)]
pub struct ApkArchive {
    pub meta: ApkArchiveMeta,
    entry_index: FxHashMap<String, usize>,
    raw_bytes: Vec<u8>,
}

impl ApkArchive {
    pub fn parse(raw_bytes: Vec<u8>, file_name: impl Into<String>) -> Result<Self> {
        let file_name = file_name.into();
        let bytes = raw_bytes.as_slice();
        if bytes.len() < 22 {
            return Err(ArgonError::InvalidFormat(
                "Invalid APK/ZIP archive: file too small for EOCD".into(),
            ));
        }

        let sha256 = sha256_hex(bytes);
        let entropy = compute_shannon_entropy(bytes);

        let min_eocd = bytes.len().saturating_sub(65557);
        let mut eocd_offset = None;
        for i in (min_eocd..=(bytes.len() - 22)).rev() {
            if read_u32_le(bytes, i) == 0x06054b50 {
                eocd_offset = Some(i);
                break;
            }
        }
        let eocd_offset = eocd_offset.ok_or_else(|| {
            ArgonError::InvalidFormat(
                "Invalid APK/ZIP archive: End of Central Directory (EOCD) signature not found."
                    .into(),
            )
        })?;

        let mut total_entries = read_u16_le(bytes, eocd_offset + 10) as usize;
        let mut cd_size = read_u32_le(bytes, eocd_offset + 12) as usize;
        let mut cd_offset = read_u32_le(bytes, eocd_offset + 16) as usize;

        // ZIP64 End of Central Directory Locator (0x07064b50) & Record (0x06064b50)
        if eocd_offset >= 20 && read_u32_le(bytes, eocd_offset - 20) == 0x07064b50 {
            let z64_off = u64::from_le_bytes([
                bytes[eocd_offset - 12],
                bytes[eocd_offset - 11],
                bytes[eocd_offset - 10],
                bytes[eocd_offset - 9],
                bytes[eocd_offset - 8],
                bytes[eocd_offset - 7],
                bytes[eocd_offset - 6],
                bytes[eocd_offset - 5],
            ]) as usize;
            if z64_off + 56 <= bytes.len() && read_u32_le(bytes, z64_off) == 0x06064b50 {
                let z64_entries = u64::from_le_bytes(
                    bytes[z64_off + 32..z64_off + 40].try_into().unwrap(),
                ) as usize;
                let z64_cd_size = u64::from_le_bytes(
                    bytes[z64_off + 40..z64_off + 48].try_into().unwrap(),
                ) as usize;
                let z64_cd_off = u64::from_le_bytes(
                    bytes[z64_off + 48..z64_off + 56].try_into().unwrap(),
                ) as usize;
                if total_entries == 0xffff {
                    total_entries = z64_entries;
                }
                if cd_size == 0xffff_ffff {
                    cd_size = z64_cd_size;
                }
                if cd_offset == 0xffff_ffff {
                    cd_offset = z64_cd_off;
                }
            }
        }

        let signing_block = parse_apk_signing_block(bytes, cd_offset).unwrap_or_default();

        let mut category_breakdown = BTreeMap::new();
        for cat in [
            "dex",
            "native",
            "res",
            "arsc",
            "assets",
            "manifest",
            "Signature/META-INF",
            "kotlin",
            "other",
        ] {
            category_breakdown.insert(cat.to_string(), CategoryStats::default());
        }

        let mut entries = Vec::with_capacity(total_entries);
        let mut entry_index = FxHashMap::default();
        let mut ptr = cd_offset;

        for _ in 0..total_entries {
            if ptr + 46 > bytes.len() {
                break;
            }
            if read_u32_le(bytes, ptr) != 0x02014b50 {
                break;
            }
            let flags = read_u16_le(bytes, ptr + 8);
            let compression_method = read_u16_le(bytes, ptr + 10);
            let crc = read_u32_le(bytes, ptr + 16);
            let compressed_size = read_u32_le(bytes, ptr + 20);
            let uncompressed_size = read_u32_le(bytes, ptr + 24);
            let name_len = read_u16_le(bytes, ptr + 28) as usize;
            let extra_len = read_u16_le(bytes, ptr + 30) as usize;
            let comment_len = read_u16_le(bytes, ptr + 32) as usize;
            let local_header_offset = read_u32_le(bytes, ptr + 42) as usize;

            if ptr + 46 + name_len > bytes.len() {
                break;
            }
            let name = String::from_utf8_lossy(&bytes[ptr + 46..ptr + 46 + name_len]).into_owned();
            ptr = ptr
                .saturating_add(46)
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);

            if name.ends_with('/') {
                continue;
            }

            let category = categorize_entry(&name);
            if let Some(stat) = category_breakdown.get_mut(category) {
                stat.count += 1;
                stat.compressed += compressed_size as u64;
                stat.uncompressed += uncompressed_size as u64;
            }

            let compression_name = match compression_method {
                0 => "STORE".to_string(),
                8 => "DEFLATE".to_string(),
                m => format!("METHOD_{}", m),
            };

            let idx = entries.len();
            entry_index.insert(name.clone(), idx);
            entries.push(ApkEntryMeta {
                name,
                category: category.to_string(),
                flags,
                compression_method,
                compression_name,
                crc32: format!("0x{:08x}", crc),
                compressed_size,
                uncompressed_size,
                local_header_offset,
            });
        }

        let mut archive = Self {
            meta: ApkArchiveMeta {
                file_name,
                file_size: bytes.len(),
                sha256,
                entropy,
                total_entries: entries.len(),
                cd_offset,
                cd_size,
                signing_block,
                certificates: Vec::new(),
                category_breakdown,
                entries,
            },
            entry_index,
            raw_bytes,
        };

        // Extract X.509 certificate metadata if present
        let cert_names: Vec<String> = archive
            .meta
            .entries
            .iter()
            .filter(|e| {
                if !e.name.starts_with("META-INF/") {
                    return false;
                }
                let upper = e.name.to_ascii_uppercase();
                upper.ends_with(".RSA") || upper.ends_with(".DSA") || upper.ends_with(".EC")
            })
            .map(|e| e.name.clone())
            .collect();

        for cert_name in cert_names {
            if let Ok(cert_bytes) = archive.extract_entry(&cert_name) {
                let cert_hash = sha256_hex(&cert_bytes);
                let summary = parse_x509_certificate_summary(&cert_bytes);
                archive.meta.certificates.push(CertificateInfo {
                    file: cert_name,
                    sha256: cert_hash,
                    subject_or_issuer: summary.subject_or_issuer,
                    algorithms: summary.algorithms,
                    valid_from: summary.valid_from,
                    valid_until: summary.valid_until,
                    size: summary.size,
                });
            }
        }

        Ok(archive)
    }

    pub fn raw_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }

    pub fn has_entry(&self, name: &str) -> bool {
        self.entry_index.contains_key(name)
    }

    pub fn entry_meta(&self, name: &str) -> Option<&ApkEntryMeta> {
        self.entry_index
            .get(name)
            .and_then(|&idx| self.meta.entries.get(idx))
    }

    /// Extracts an entry by name. STORE entries are returned zero-copy (`Cow::Borrowed`).
    pub fn extract_entry(&self, name: &str) -> Result<Cow<'_, [u8]>> {
        let entry = self
            .entry_meta(name)
            .ok_or_else(|| ArgonError::InvalidFormat(format!("Entry not found: {}", name)))?;
        self.extract_by_meta(entry)
    }

    pub fn extract_by_meta(&self, entry: &ApkEntryMeta) -> Result<Cow<'_, [u8]>> {
        let bytes = self.raw_bytes.as_slice();
        let off = entry.local_header_offset;
        if off + 30 > bytes.len() {
            return Err(ArgonError::UnexpectedEof {
                offset: off,
                needed: 30,
                len: bytes.len(),
            });
        }
        if read_u32_le(bytes, off) != 0x04034b50 {
            return Err(ArgonError::InvalidFormat(format!(
                "Corrupt local file header for {}",
                entry.name
            )));
        }
        let l_name_len = read_u16_le(bytes, off + 26) as usize;
        let l_extra_len = read_u16_le(bytes, off + 28) as usize;
        let data_start = off
            .saturating_add(30)
            .saturating_add(l_name_len)
            .saturating_add(l_extra_len);
        let data_end = data_start.saturating_add(entry.compressed_size as usize);
        if data_end > bytes.len() {
            return Err(ArgonError::UnexpectedEof {
                offset: data_start,
                needed: entry.compressed_size as usize,
                len: bytes.len(),
            });
        }
        let raw_slice = &bytes[data_start..data_end];
        match entry.compression_method {
            0 => Ok(Cow::Borrowed(raw_slice)),
            8 => Ok(Cow::Owned(inflate_raw(
                raw_slice,
                Some(entry.uncompressed_size as usize),
            )?)),
            m => Err(ArgonError::Unsupported(format!(
                "Unsupported compression method {} for {}",
                m, entry.name
            ))),
        }
    }
}

/// Deterministic STORE-mode ZIP archive builder with 4-byte zipalign for `resources.arsc` & `.so`.
pub fn build_zip_archive(files: &[(&str, &[u8])], signing_block_payload: Option<&[u8]>) -> Vec<u8> {
    let mut local_headers: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    let mut central_headers: Vec<Vec<u8>> = Vec::with_capacity(files.len());
    let mut offset: usize = 0;

    for &(name, data) in files {
        let name_bytes = name.as_bytes();
        let crc = crc32(data);

        let mut extra_len = 0usize;
        let header_base_len = 30 + name_bytes.len();
        if name == "resources.arsc" || name.ends_with(".so") {
            let rem = (offset + header_base_len) % 4;
            if rem != 0 {
                extra_len = 4 - rem;
            }
        }

        let mut lh = Vec::with_capacity(30 + name_bytes.len() + extra_len + data.len());
        lh.extend_from_slice(&0x04034b50u32.to_le_bytes());
        lh.extend_from_slice(&20u16.to_le_bytes());
        lh.extend_from_slice(&0x0800u16.to_le_bytes());
        lh.extend_from_slice(&0u16.to_le_bytes()); // STORE
        lh.extend_from_slice(&0x5421u16.to_le_bytes());
        lh.extend_from_slice(&0x576Cu16.to_le_bytes());
        lh.extend_from_slice(&crc.to_le_bytes());
        lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
        lh.extend_from_slice(&(data.len() as u32).to_le_bytes());
        lh.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        lh.extend_from_slice(&(extra_len as u16).to_le_bytes());
        lh.extend_from_slice(name_bytes);
        lh.resize(lh.len() + extra_len, 0);
        lh.extend_from_slice(data);

        let mut ch = Vec::with_capacity(46 + name_bytes.len());
        ch.extend_from_slice(&0x02014b50u32.to_le_bytes());
        ch.extend_from_slice(&20u16.to_le_bytes());
        ch.extend_from_slice(&20u16.to_le_bytes());
        ch.extend_from_slice(&0x0800u16.to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&0x5421u16.to_le_bytes());
        ch.extend_from_slice(&0x576Cu16.to_le_bytes());
        ch.extend_from_slice(&crc.to_le_bytes());
        ch.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ch.extend_from_slice(&(data.len() as u32).to_le_bytes());
        ch.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&0u16.to_le_bytes());
        ch.extend_from_slice(&0u32.to_le_bytes());
        ch.extend_from_slice(&(offset as u32).to_le_bytes());
        ch.extend_from_slice(name_bytes);

        offset += lh.len();
        local_headers.push(lh);
        central_headers.push(ch);
    }

    if let Some(sig) = signing_block_payload {
        offset += sig.len();
    }

    let cd_offset = offset;
    let cd_size: usize = central_headers.iter().map(|c| c.len()).sum();

    let mut out = Vec::with_capacity(offset + cd_size + 22);
    for lh in local_headers {
        out.extend_from_slice(&lh);
    }
    if let Some(sig) = signing_block_payload {
        out.extend_from_slice(sig);
    }
    for ch in central_headers {
        out.extend_from_slice(&ch);
    }
    out.extend_from_slice(&0x06054b50u32.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(files.len() as u16).to_le_bytes());
    out.extend_from_slice(&(cd_size as u32).to_le_bytes());
    out.extend_from_slice(&(cd_offset as u32).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn test_hashes_and_entropy() {
        assert_eq!(crc32(b"123456789"), 0xcbf43926);
        assert_eq!(adler32(b"Wikipedia"), 0x11e60398);
        assert_eq!(
            sha1_hex(b"abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(compute_shannon_entropy(&[0u8; 64]), 0.0);
    }

    #[test]
    fn test_parse_sample_apk_parity() {
        let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        path.pop();
        path.pop();
        path.push("ArgonVault_v2.4.1_sample.apk");
        let bytes = std::fs::read(&path).expect("sample APK should exist");
        let apk = ApkArchive::parse(bytes, "ArgonVault_v2.4.1_sample.apk")
            .expect("should parse sample APK");

        assert_eq!(apk.meta.entries.len(), 7);
        assert!(apk.meta.signing_block.present);
        assert!(apk.meta.signing_block.v2_signed);
        assert!(apk.meta.signing_block.v3_signed);
        assert!(!apk.meta.certificates.is_empty());

        let mf = apk.extract_entry("AndroidManifest.xml").expect("manifest");
        assert!(!mf.is_empty());
        let dex = apk.extract_entry("classes.dex").expect("dex");
        assert_eq!(&dex[0..4], b"dex\n");
    }

    #[test]
    fn test_build_zip_roundtrip() {
        let zip_bytes = build_zip_archive(
            &[
                ("AndroidManifest.xml", b"manifest"),
                ("resources.arsc", b"arsc-data"),
                ("lib/arm64-v8a/libtest.so", b"elf-data"),
            ],
            None,
        );
        let parsed = ApkArchive::parse(zip_bytes, "roundtrip.apk").expect("roundtrip parse");
        assert_eq!(parsed.meta.entries.len(), 3);
        assert_eq!(
            parsed.extract_entry("resources.arsc").unwrap().as_ref(),
            b"arsc-data"
        );
    }
}
