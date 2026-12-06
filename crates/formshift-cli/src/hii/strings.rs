// SPDX-License-Identifier: BSD-3-Clause

// N6 ← UEFI 2.10 §33.3.6 and Unicode Technical Standard #6.
use super::scsu;
use crate::{
    Result,
    bytes::{Reader, cstr, u32_at},
    invalid,
};
use std::rc::Rc;

// An empty slot denotes an undefined string ID. Duplicates share their text.
#[derive(Default)]
pub(super) struct Strings(Vec<Option<Rc<str>>>);

impl Strings {
    pub(super) fn get(&self, id: u16) -> &str {
        self.0
            .get(usize::from(id))
            .and_then(Option::as_deref)
            .unwrap_or_default()
    }
}

pub(super) fn language(package: &[u8]) -> Result<&str> {
    let header_size = u32_at(package, 4)? as usize;
    let language = package
        .get(46..header_size)
        .ok_or_else(|| invalid("invalid HII string header size"))?;
    let language = cstr(language)?;
    if language.is_empty() || !language.is_ascii() {
        return Err(invalid("invalid HII language tag").into());
    }
    Ok(language)
}

pub(super) fn decode(package: &[u8]) -> Result<Strings> {
    let offset = u32_at(package, 8)? as usize;
    if offset < u32_at(package, 4)? as usize {
        return Err(invalid("HII string blocks overlap their header").into());
    }
    let mut input = Reader(
        package
            .get(offset..)
            .ok_or_else(|| invalid("HII string block offset is outside package"))?,
    );
    let mut header = Reader(
        package
            .get(12..44)
            .ok_or_else(|| invalid("truncated HII language windows"))?,
    );
    let mut windows = [0; 16];
    for window in &mut windows {
        *window = u32::from(header.u16()?);
    }

    let mut strings = vec![None];
    loop {
        match input.byte()? {
            0x00 => {
                // Real-world UEFI/AMI string packages may pad to 4-byte alignment with NUL bytes after SIBT_END.
                if !input.0.iter().all(|&byte| byte == 0) {
                    return Err(invalid("non-zero bytes after HII string end block").into());
                }
                return Ok(Strings(strings));
            }
            block @ 0x10..=0x17 => {
                if block & 1 != 0 {
                    input.byte()?; // Font identifier
                }
                let count = if block & 2 == 0 { 1 } else { input.u16()? };
                check_ids(strings.len(), count)?;
                for _ in 0..count {
                    let text = if block & 4 == 0 {
                        scsu::decode(&mut input, windows)?
                    } else {
                        ucs2(&mut input)?
                    };
                    strings.push(Some(Rc::from(text)));
                }
            }
            0x20 => {
                check_ids(strings.len(), 1)?;
                let id = input.u16()?;
                let source = strings
                    .get(usize::from(id))
                    .and_then(Option::as_ref)
                    .ok_or_else(|| invalid(format!("undefined duplicate string ID {id}")))?;
                strings.push(Some(Rc::clone(source)));
            }
            block @ (0x21 | 0x22) => {
                let count = if block == 0x21 {
                    input.u16()?
                } else {
                    u16::from(input.byte()?)
                };
                check_ids(strings.len(), count)?;
                strings.resize(strings.len() + usize::from(count), None);
            }
            block @ 0x30..=0x32 => {
                let subtype = input.byte()?;
                let (length, header_size) = match block {
                    0x30 => (usize::from(input.byte()?), 3),
                    0x31 => (usize::from(input.u16()?), 4),
                    _ => (input.u32()? as usize, 6),
                };
                let payload = length
                    .checked_sub(header_size)
                    .ok_or_else(|| invalid("invalid extended HII string block length"))?;
                let mut body = Reader(input.take(payload)?);
                // FONT (0x40) is the secondary opcode in an EXT2 block.
                if subtype == 0x40 {
                    if block != 0x31 {
                        return Err(invalid("HII font block requires an EXT2 header").into());
                    }
                    body.take(7)?; // Font ID, size, and style
                    ucs2(&mut body)?;
                    if !body.0.is_empty() {
                        return Err(invalid("bytes after HII font name").into());
                    }
                }
            }
            block => return Err(invalid(format!("unknown HII string block 0x{block:02x}")).into()),
        }
    }
}

fn check_ids(next: usize, count: u16) -> Result<()> {
    if next + usize::from(count) > usize::from(u16::MAX) + 1 {
        return Err(invalid("HII string identifier overflow").into());
    }
    Ok(())
}

fn ucs2(input: &mut Reader<'_>) -> Result<String> {
    let mut units = Vec::new();
    loop {
        match input.u16()? {
            0 => return decode_text(units),
            unit => units.push(unit),
        }
    }
}

pub(super) fn decode_text(mut units: Vec<u16>) -> Result<String> {
    // Strip UEFI HII inline width/font formatting controls while tolerating OEM PUA glyphs or lossy UTF-16.
    units.retain(|unit| !matches!(unit, 0xf620..=0xf62b | 0xf700..=0xf8ff | 0xfff0..=0xfff1));
    Ok(String::from_utf16_lossy(&units))
}
