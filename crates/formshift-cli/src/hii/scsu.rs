// SPDX-License-Identifier: BSD-3-Clause

// N6 ← Unicode Technical Standard #6 §§6–7, with UEFI 2.10 §33.3.6.3 windows
// and §33.2.6.2.4 display control codes.
use crate::{Result, bytes::Reader, invalid};

pub(super) fn decode(input: &mut Reader<'_>, windows: [u32; 16]) -> Result<String> {
    let (fixed, initial) = windows.split_at(8);
    let mut dynamic = [0; 8];
    dynamic.copy_from_slice(initial);
    let mut active = 0;
    let mut unicode = false;
    let mut out = Vec::new();

    loop {
        let tag = input.byte()?;
        if unicode {
            match tag {
                0xe0..=0xe7 => {
                    active = usize::from(tag - 0xe0);
                    unicode = false;
                }
                0xe8..=0xef => {
                    active = usize::from(tag - 0xe8);
                    dynamic[active] = offset(input.byte()?)?;
                    unicode = false;
                }
                0xf0 => out.push(u16::from_be_bytes(input.array()?)),
                0xf1 => {
                    active = extended(input, &mut dynamic)?;
                    unicode = false;
                }
                0xf2 => return Err(invalid("reserved SCSU Unicode command").into()),
                high => {
                    let unit = u16::from_be_bytes([high, input.byte()?]);
                    if unit == 0 {
                        break;
                    }
                    out.push(unit);
                }
            }
            continue;
        }

        match tag {
            0 => break,
            0x01..=0x08 => {
                let window = usize::from(tag - 1);
                let byte = input.byte()?;
                let point = if byte < 0x80 {
                    fixed[window] + u32::from(byte)
                } else {
                    dynamic[window] + u32::from(byte - 0x80)
                };
                push(&mut out, point)?;
            }
            0x0b => active = extended(input, &mut dynamic)?,
            0x0e => out.push(u16::from_be_bytes(input.array()?)),
            0x0f => unicode = true,
            0x10..=0x17 => active = usize::from(tag - 0x10),
            0x18..=0x1f => {
                active = usize::from(tag - 0x18);
                dynamic[active] = offset(input.byte()?)?;
            }
            0x09 | 0x0a | 0x0d | 0x20..=0x7e => out.push(u16::from(tag)),
            0x7f => match input.byte()? {
                0x00 | 0x01 => {
                    input.byte()?;
                }
                0x20..=0x2b => {}
                _ => return Err(invalid("unknown HII SCSU display control").into()),
            },
            0x80..=0xff => push(&mut out, dynamic[active] + u32::from(tag - 0x80))?,
            _ => return Err(invalid("reserved SCSU single-byte command").into()),
        }
    }

    super::strings::decode_text(out)
}

fn push(out: &mut Vec<u16>, point: u32) -> Result<()> {
    let ch = char::from_u32(point).ok_or_else(|| invalid("invalid SCSU window character"))?;
    out.extend_from_slice(ch.encode_utf16(&mut [0; 2]));
    Ok(())
}

fn offset(index: u8) -> Result<u32> {
    match index {
        0x01..=0x67 => Ok(u32::from(index) * 0x80),
        0x68..=0xa7 => Ok(u32::from(index) * 0x80 + 0xac00),
        0xf9..=0xff => {
            Ok([0xc0, 0x250, 0x370, 0x530, 0x3040, 0x30a0, 0xff60][usize::from(index - 0xf9)])
        }
        _ => Err(invalid("reserved SCSU window index").into()),
    }
}

fn extended(input: &mut Reader<'_>, dynamic: &mut [u32; 8]) -> Result<usize> {
    let [high, low] = input.array()?;
    let window = usize::from(high >> 5);
    dynamic[window] = 0x10000 + u32::from(u16::from_be_bytes([high & 0x1f, low])) * 0x80;
    Ok(window)
}
