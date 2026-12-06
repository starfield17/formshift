// SPDX-License-Identifier: BSD-3-Clause

mod ifr;
mod scsu;
mod strings;

use crate::{Result, bytes::Reader, invalid};
use formshift_common::Guid;
use serde::{Deserialize, Serialize};

// N6 ← UEFI 2.10 §§33.3.2–33.3.3, 34.8 (ExportPackageLists).
pub fn parse(bytes: &[u8]) -> Result<Vec<FormSet>> {
    let mut input = Reader(bytes);
    let mut sets = Vec::new();
    let mut list_index = 0;
    while !input.0.is_empty() {
        let guid = Guid(input.array()?).to_string();
        let length = (input.u32()? as usize)
            .checked_sub(20)
            .ok_or_else(|| invalid("invalid HII package list length"))?;
        parse_list(input.take(length)?, &guid, list_index, &mut sets)
            .map_err(|error| invalid(format!("HII package list {list_index} ({guid}): {error}")))?;
        list_index += 1;
    }
    Ok(sets)
}

fn parse_list(bytes: &[u8], guid: &str, list_index: usize, sets: &mut Vec<FormSet>) -> Result<()> {
    let mut input = Reader(bytes);
    let mut forms = Vec::new();
    let mut selected = None;
    loop {
        let [lo, mid, hi, kind] = crate::bytes::at(input.0, 0)?;
        let length = u32::from_le_bytes([lo, mid, hi, 0]) as usize;
        if length < 4 {
            return Err(invalid("invalid HII package length").into());
        }
        let package = input.take(length)?;
        match kind {
            0x02 => forms.push(&package[4..]),
            0x04 => {
                let language = strings::language(package)?;
                let priority = language
                    .split(';')
                    .map(|tag| {
                        if tag.eq_ignore_ascii_case("en-US") {
                            2
                        } else {
                            u8::from(tag.eq_ignore_ascii_case("eng"))
                        }
                    })
                    .max()
                    .unwrap_or_default();
                if selected.is_none_or(|(rank, _, _)| priority > rank) {
                    selected = Some((priority, language, package));
                }
            }
            0xdf => {
                if length != 4 || !input.0.is_empty() {
                    return Err(invalid("invalid HII end package").into());
                }
                break;
            }
            _ => {}
        }
    }
    let (language, strings) = match selected {
        Some((_, language, package)) => (Some(language), strings::decode(package)?),
        None => (None, strings::Strings::default()),
    };
    let first_set = sets.len();
    for (index, opcodes) in forms.into_iter().enumerate() {
        ifr::parse(opcodes, &strings, guid, language, list_index, sets)
            .map_err(|error| invalid(format!("forms package {index}: {error}")))?;
    }
    ifr::bind_stores(&mut sets[first_set..], &strings);
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
pub struct FormSet {
    pub package_list_guid: String,
    pub guid: String,
    pub language: Option<String>,
    pub title: String,
    pub help: String,
    pub varstores: Vec<VarStore>,
    pub forms: Vec<Form>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Form {
    pub form_id: u16,
    pub title: String,
    pub questions: Vec<Question>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StoreKind {
    Buffer,
    Efi,
    LegacyEfi,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct VarStore {
    pub varstore_id: u16,
    pub kind: StoreKind,
    pub guid: String,
    pub name: Option<String>,
    pub size: Option<u16>,
    pub attributes: Option<u32>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Question {
    pub question_id: String,
    pub ifr_question_id: u16,
    pub prompt: String,
    pub help: String,
    pub varstore_id: u16,
    pub varstore_info: u16,
    pub varstore_guid: Option<String>,
    pub varstore_name: Option<String>,
    pub var_offset: Option<u16>,
    pub read_only: bool,
    pub flags: u8,
    #[serde(flatten)]
    pub visibility: Visibility,
    #[serde(flatten)]
    pub kind: QuestionKind,
    pub width: Option<usize>,
    pub options: Vec<Choice>,
    pub current_bytes_hex: Option<String>,
    pub current_value: Option<u64>,
    pub current_option_label: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize)]
pub struct Visibility {
    pub suppressed: bool,
    pub grayed_out: bool,
    pub disabled: bool,
}

impl Visibility {
    pub fn hidden(self) -> bool {
        self.suppressed || self.grayed_out || self.disabled
    }

    pub fn labels(self) -> impl Iterator<Item = &'static str> {
        [
            (self.suppressed, "suppressed"),
            (self.grayed_out, "grayed out"),
            (self.disabled, "disabled"),
        ]
        .into_iter()
        .filter_map(|(flag, label)| flag.then_some(label))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum QuestionKind {
    OneOf,
    Checkbox,
    Numeric {
        min: u64,
        max: u64,
        step: u64,
        display: DisplayFormat,
    },
    String {
        min_size: u8,
        max_size: u8,
    },
    OrderedList {
        max_containers: u8,
    },
    BitField,
}

impl QuestionKind {
    pub fn scalar(self) -> bool {
        matches!(self, Self::OneOf | Self::Checkbox | Self::Numeric { .. })
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DisplayFormat {
    SignedDecimal,
    UnsignedDecimal,
    Hex,
    Reserved,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Choice {
    pub label: String,
    pub value: Option<u64>,
    pub width: Option<usize>,
    pub flags: u8,
}

#[cfg(test)]
pub(crate) mod tests;
