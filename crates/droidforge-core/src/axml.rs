//! Minimal, bounds-checked pure-Rust parser for Android binary XML (AXML).

use std::collections::BTreeSet;

const RES_XML_TYPE: u16 = 0x0003;
const RES_STRING_POOL_TYPE: u16 = 0x0001;
const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
const UTF8_FLAG: u32 = 1 << 8;

const TYPE_STRING: u8 = 0x03;
const TYPE_INT_DEC: u8 = 0x10;
const TYPE_INT_HEX: u8 = 0x11;
const TYPE_INT_BOOLEAN: u8 = 0x12;
const TYPE_REFERENCE: u8 = 0x01;

#[derive(Debug, Clone, Default)]
pub struct DecodedManifest {
    pub package_name: Option<String>,
    pub version_code: Option<u64>,
    pub version_name: Option<String>,
    pub min_sdk: Option<u32>,
    pub target_sdk: Option<u32>,
    pub application_label: Option<String>,
    pub debuggable: Option<bool>,
    pub uses_cleartext_traffic: Option<bool>,
    pub permissions: Vec<String>,
    pub activities: Vec<String>,
    pub services: Vec<String>,
    pub receivers: Vec<String>,
    pub providers: Vec<String>,
}

pub fn parse_axml_manifest(data: &[u8]) -> Result<DecodedManifest, String> {
    if data.len() < 8 {
        return Err("AXML buffer too small".to_string());
    }
    let root_type = read_u16(data, 0)?;
    if root_type != RES_XML_TYPE {
        return Err(format!(
            "unexpected AXML root chunk type: 0x{root_type:04x}"
        ));
    }
    let root_hdr_size = read_u16(data, 2)? as usize;
    if root_hdr_size < 8 || root_hdr_size > data.len() {
        return Err("invalid AXML root header size".to_string());
    }

    let mut offset = root_hdr_size;
    let mut strings: Vec<String> = Vec::new();
    let mut manifest = DecodedManifest::default();
    let mut permissions = BTreeSet::new();
    let mut activities = BTreeSet::new();
    let mut services = BTreeSet::new();
    let mut receivers = BTreeSet::new();
    let mut providers = BTreeSet::new();

    while offset + 8 <= data.len() {
        let chunk_type = read_u16(data, offset)?;
        let hdr_size = read_u16(data, offset + 2)? as usize;
        let chunk_size = read_u32(data, offset + 4)? as usize;

        if chunk_size < 8 || hdr_size < 8 || offset.saturating_add(chunk_size) > data.len() {
            break;
        }

        let chunk = &data[offset..offset + chunk_size];
        match chunk_type {
            RES_STRING_POOL_TYPE => {
                strings = parse_string_pool(chunk)?;
            }
            RES_XML_START_ELEMENT_TYPE => {
                parse_start_element(
                    chunk,
                    hdr_size,
                    &strings,
                    &mut manifest,
                    &mut permissions,
                    &mut activities,
                    &mut services,
                    &mut receivers,
                    &mut providers,
                );
            }
            _ => {}
        }

        offset = offset.saturating_add(chunk_size);
    }

    manifest.permissions = permissions.into_iter().collect();
    manifest.activities = activities.into_iter().collect();
    manifest.services = services.into_iter().collect();
    manifest.receivers = receivers.into_iter().collect();
    manifest.providers = providers.into_iter().collect();

    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn parse_start_element(
    chunk: &[u8],
    hdr_size: usize,
    strings: &[String],
    manifest: &mut DecodedManifest,
    permissions: &mut BTreeSet<String>,
    activities: &mut BTreeSet<String>,
    services: &mut BTreeSet<String>,
    receivers: &mut BTreeSet<String>,
    providers: &mut BTreeSet<String>,
) {
    // Standard ResXMLTree_node header (16 bytes) + ResXMLTree_attrExt (20 bytes)
    if hdr_size < 16 || chunk.len() < hdr_size + 20 {
        return;
    }
    let ext = &chunk[hdr_size..];
    let elem_name_idx = read_u32(ext, 4).unwrap_or(u32::MAX) as usize;
    let attr_start = read_u16(ext, 8).unwrap_or(0) as usize;
    let attr_size = read_u16(ext, 10).unwrap_or(20) as usize;
    let attr_count = read_u16(ext, 12).unwrap_or(0) as usize;

    let Some(elem_name) = strings.get(elem_name_idx).map(String::as_str) else {
        return;
    };

    if attr_size < 20 {
        return;
    }

    let mut attr_off = hdr_size + attr_start;
    for _ in 0..attr_count.min(256) {
        if attr_off + attr_size > chunk.len() {
            break;
        }
        let attr = &chunk[attr_off..attr_off + attr_size];
        let name_idx = read_u32(attr, 4).unwrap_or(u32::MAX) as usize;
        let raw_val_idx = read_u32(attr, 8).unwrap_or(u32::MAX) as usize;
        let data_type = attr[15];
        let data_val = read_u32(attr, 16).unwrap_or(0);

        let attr_name = strings.get(name_idx).map(String::as_str).unwrap_or("");
        let str_val = if raw_val_idx != u32::MAX as usize {
            strings.get(raw_val_idx).cloned()
        } else if data_type == TYPE_STRING {
            strings.get(data_val as usize).cloned()
        } else {
            None
        };

        match (elem_name, attr_name) {
            ("manifest", "package") => manifest.package_name = str_val,
            ("manifest", "versionCode") => {
                if matches!(data_type, TYPE_INT_DEC | TYPE_INT_HEX) {
                    manifest.version_code = Some(data_val as u64);
                } else if let Some(s) = str_val
                    && let Ok(v) = s.parse::<u64>()
                {
                    manifest.version_code = Some(v);
                }
            }
            ("manifest", "versionName") => {
                manifest.version_name = str_val.or_else(|| Some(data_val.to_string()));
            }
            ("uses-sdk", "minSdkVersion") => {
                if matches!(data_type, TYPE_INT_DEC | TYPE_INT_HEX) {
                    manifest.min_sdk = Some(data_val);
                }
            }
            ("uses-sdk", "targetSdkVersion") => {
                if matches!(data_type, TYPE_INT_DEC | TYPE_INT_HEX) {
                    manifest.target_sdk = Some(data_val);
                }
            }
            ("application", "label") => {
                if let Some(s) = str_val {
                    manifest.application_label = Some(s);
                } else if data_type == TYPE_REFERENCE {
                    manifest.application_label = Some(format!("@0x{data_val:08x}"));
                }
            }
            ("application", "debuggable") => {
                if data_type == TYPE_INT_BOOLEAN {
                    manifest.debuggable = Some(data_val != 0);
                }
            }
            ("application", "usesCleartextTraffic") => {
                if data_type == TYPE_INT_BOOLEAN {
                    manifest.uses_cleartext_traffic = Some(data_val != 0);
                }
            }
            ("uses-permission", "name") | ("uses-permission-sdk-23", "name") => {
                if let Some(s) = str_val {
                    permissions.insert(s);
                }
            }
            ("activity", "name") | ("activity-alias", "name") => {
                if let Some(s) = str_val {
                    activities.insert(s);
                }
            }
            ("service", "name") => {
                if let Some(s) = str_val {
                    services.insert(s);
                }
            }
            ("receiver", "name") => {
                if let Some(s) = str_val {
                    receivers.insert(s);
                }
            }
            ("provider", "name") => {
                if let Some(s) = str_val {
                    providers.insert(s);
                }
            }
            _ => {}
        }

        attr_off += attr_size;
    }
}

fn parse_string_pool(chunk: &[u8]) -> Result<Vec<String>, String> {
    if chunk.len() < 28 {
        return Err("string pool chunk too small".to_string());
    }
    let string_count = read_u32(chunk, 8)? as usize;
    let flags = read_u32(chunk, 16)?;
    let strings_start = read_u32(chunk, 20)? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;

    if string_count > 100_000 {
        return Err("excessive AXML string pool count".to_string());
    }
    let offsets_end = 28usize
        .checked_add(string_count.saturating_mul(4))
        .ok_or_else(|| "string pool offset overflow".to_string())?;
    if offsets_end > chunk.len() || strings_start > chunk.len() {
        return Err("invalid string pool offsets".to_string());
    }

    let mut out = Vec::with_capacity(string_count);
    for i in 0..string_count {
        let rel = read_u32(chunk, 28 + i * 4)? as usize;
        let pos = strings_start.saturating_add(rel);
        if pos >= chunk.len() {
            out.push(String::new());
            continue;
        }
        let s = if is_utf8 {
            decode_utf8_pool_entry(&chunk[pos..])
        } else {
            decode_utf16_pool_entry(&chunk[pos..])
        };
        out.push(s);
    }
    Ok(out)
}

fn decode_utf8_pool_entry(slice: &[u8]) -> String {
    let mut idx = 0;
    // Skip utf16 char len
    if idx < slice.len() {
        if (slice[idx] & 0x80) != 0 {
            idx += 2;
        } else {
            idx += 1;
        }
    }
    if idx >= slice.len() {
        return String::new();
    }
    let byte_len = if (slice[idx] & 0x80) != 0 {
        if idx + 1 >= slice.len() {
            return String::new();
        }
        let hi = (slice[idx] & 0x7F) as usize;
        let lo = slice[idx + 1] as usize;
        idx += 2;
        (hi << 8) | lo
    } else {
        let len = slice[idx] as usize;
        idx += 1;
        len
    };
    let end = idx.saturating_add(byte_len).min(slice.len());
    String::from_utf8_lossy(&slice[idx..end]).into_owned()
}

fn decode_utf16_pool_entry(slice: &[u8]) -> String {
    if slice.len() < 2 {
        return String::new();
    }
    let first = u16::from_le_bytes([slice[0], slice[1]]);
    let (char_len, mut idx) = if (first & 0x8000) != 0 {
        if slice.len() < 4 {
            return String::new();
        }
        let second = u16::from_le_bytes([slice[2], slice[3]]);
        ((((first & 0x7FFF) as usize) << 16) | (second as usize), 4)
    } else {
        (first as usize, 2)
    };
    let mut units = Vec::with_capacity(char_len.min(4096));
    for _ in 0..char_len.min(4096) {
        if idx + 2 > slice.len() {
            break;
        }
        units.push(u16::from_le_bytes([slice[idx], slice[idx + 1]]));
        idx += 2;
    }
    String::from_utf16_lossy(&units)
}

fn read_u16(data: &[u8], off: usize) -> Result<u16, String> {
    data.get(off..off + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| "unexpected EOF reading u16".to_string())
}

fn read_u32(data: &[u8], off: usize) -> Result<u32, String> {
    data.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "unexpected EOF reading u32".to_string())
}
