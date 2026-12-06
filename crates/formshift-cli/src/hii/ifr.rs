// SPDX-License-Identifier: BSD-3-Clause

// N6 ← UEFI 2.10 §33.3.8.
use super::{
    Choice, DisplayFormat, Form, FormSet, Question, QuestionKind, StoreKind, VarStore, Visibility,
    strings::Strings,
};
use crate::{
    Result,
    bytes::{Reader, at, cstr, number, u16_at},
    invalid,
};
use formshift_common::Guid;

// The EDK II bit-varstore GUID wraps questions whose offsets are in bits.
const BIT_VARSTORE: [u8; 16] = [
    0x8b, 0xd6, 0xdd, 0x82, 0x63, 0x91, 0x87, 0x41, 0x9b, 0x27, 0x20, 0xa8, 0xfd, 0x60, 0xa7, 0x1d,
];

#[derive(Clone, Copy, Default)]
struct Scope {
    formset: Option<usize>,
    form: Option<usize>,
    question: Option<usize>,
    visibility: Visibility,
    bit_field: bool,
}

pub(super) fn parse(
    bytes: &[u8],
    strings: &Strings,
    package_guid: &str,
    language: Option<&str>,
    list_index: usize,
    sets: &mut Vec<FormSet>,
) -> Result<()> {
    let mut input = Reader(bytes);
    let mut scopes = Vec::new();
    while !input.0.is_empty() {
        let offset = bytes.len() - input.0.len();
        let [opcode, header] = at(input.0, 0)?;
        let length = usize::from(header & 0x7f);
        let opens = header & 0x80 != 0;
        if length < 2 || length > input.0.len() {
            return Err(invalid(format!("invalid IFR length {length} at byte {offset:#x}")).into());
        }
        let body = &input.take(length)?[2..];
        if opcode == 0x29 {
            if opens || !body.is_empty() || scopes.pop().is_none() {
                return Err(invalid(format!(
                    "unmatched or malformed IFR END at byte {offset:#x}"
                ))
                .into());
            }
            continue;
        }

        let mut scope = scopes.last().copied().unwrap_or_default();
        let result = match opcode {
            0x0e => {
                let mut fields = Reader(body);
                let guid = Guid(fields.array()?).to_string();
                let title = strings.get(fields.u16()?).into();
                let help = strings.get(fields.u16()?).into();
                scope = Scope {
                    formset: Some(sets.len()),
                    ..Scope::default()
                };
                sets.push(FormSet {
                    package_list_guid: package_guid.into(),
                    guid,
                    language: language.map(str::to_owned),
                    title,
                    help,
                    varstores: Vec::new(),
                    forms: Vec::new(),
                });
                Ok(())
            }
            0x01 | 0x5d => {
                let set = formset(sets, scope)?;
                let form_id = u16_at(body, 0)?;
                let title = if opcode == 0x01 {
                    strings.get(u16_at(body, 2)?)
                } else {
                    let methods = &body[2..];
                    if methods.is_empty() || methods.len() % 18 != 0 {
                        return Err(invalid("invalid IFR FORM_MAP method list").into());
                    }
                    strings.get(u16_at(methods, 0)?)
                };
                scope.form = Some(set.forms.len());
                scope.question = None;
                set.forms.push(Form {
                    form_id,
                    title: title.into(),
                    questions: Vec::new(),
                });
                Ok(())
            }
            0x24 | 0x26 => {
                let set = formset(sets, scope)?;
                let store = varstore(opcode, body)?;
                if store.varstore_id == 0
                    || set
                        .varstores
                        .iter()
                        .any(|v| v.varstore_id == store.varstore_id)
                {
                    return Err(invalid(format!(
                        "invalid or duplicate IFR varstore ID {}",
                        store.varstore_id
                    ))
                    .into());
                }
                set.varstores.push(store);
                Ok(())
            }
            0x0a | 0x19 | 0x1e if !opens => Err(invalid("IFR conditional requires a scope").into()),
            0x0a => {
                scope.visibility.suppressed = true;
                Ok(())
            }
            0x19 => {
                scope.visibility.grayed_out = true;
                Ok(())
            }
            0x1e => {
                scope.visibility.disabled = true;
                Ok(())
            }
            0x5f if opens && body.starts_with(&BIT_VARSTORE) => {
                scope.bit_field = true;
                Ok(())
            }
            0x05..=0x07 | 0x1c | 0x23 => {
                let set_index = scope
                    .formset
                    .ok_or_else(|| invalid("question outside IFR form set"))?;
                let form = form(sets, scope)?;
                let mut question = question(opcode, body, strings, scope)?;
                question.question_id =
                    format!("{list_index}:{set_index}:{:04x}", question.ifr_question_id);
                scope.question = Some(form.questions.len());
                form.questions.push(question);
                Ok(())
            }
            0x09 if scope.question.is_some() => {
                let index = scope
                    .question
                    .ok_or_else(|| invalid("missing IFR question scope"))?;
                form(sets, scope)?.questions[index]
                    .options
                    .push(option(body, strings)?);
                Ok(())
            }
            _ => Ok(()),
        };
        result.map_err(|error: Box<dyn std::error::Error>| {
            invalid(format!(
                "IFR opcode {opcode:#04x} at byte {offset:#x}: {error}"
            ))
        })?;
        if opens {
            scopes.push(scope);
        }
    }
    if !scopes.is_empty() {
        return Err(invalid("unclosed IFR scope").into());
    }
    Ok(())
}

fn formset(sets: &mut [FormSet], scope: Scope) -> Result<&mut FormSet> {
    scope
        .formset
        .and_then(|index| sets.get_mut(index))
        .ok_or_else(|| invalid("IFR opcode outside a form set").into())
}

fn form(sets: &mut [FormSet], scope: Scope) -> Result<&mut Form> {
    let set = formset(sets, scope)?;
    scope
        .form
        .and_then(|index| set.forms.get_mut(index))
        .ok_or_else(|| invalid("IFR opcode outside a form").into())
}

fn varstore(opcode: u8, body: &[u8]) -> Result<VarStore> {
    let mut fields = Reader(body);
    let (id, guid, attributes) = if opcode == 0x24 {
        let guid = Guid(fields.array()?);
        (fields.u16()?, guid, None)
    } else {
        (fields.u16()?, Guid(fields.array()?), Some(fields.u32()?))
    };
    let (kind, name, size) = if opcode == 0x26 && fields.0.is_empty() {
        // UEFI 2.3: the question's VarStoreInfo is a name ID with implicit offset zero.
        (StoreKind::LegacyEfi, None, None)
    } else {
        let size = fields.u16()?;
        let name = cstr(fields.0)?;
        if name.is_empty() || name.len() + 1 != fields.0.len() {
            return Err(invalid("invalid IFR varstore name").into());
        }
        let kind = if opcode == 0x24 {
            StoreKind::Buffer
        } else {
            StoreKind::Efi
        };
        (kind, Some(name.into()), Some(size))
    };
    Ok(VarStore {
        varstore_id: id,
        kind,
        guid: guid.to_string(),
        name,
        size,
        attributes,
    })
}

fn question(opcode: u8, body: &[u8], strings: &Strings, scope: Scope) -> Result<Question> {
    let mut fields = Reader(body);
    let prompt = strings.get(fields.u16()?).into();
    let help = strings.get(fields.u16()?).into();
    let ifr_question_id = fields.u16()?;
    let varstore_id = fields.u16()?;
    let varstore_info = fields.u16()?;
    let read_only = fields.byte()? & 1 != 0;
    let (kind, flags, width) = if scope.bit_field {
        (QuestionKind::BitField, fields.byte()?, None)
    } else {
        match opcode {
            0x05 | 0x07 => {
                let flags = fields.byte()?;
                let width = 1 << (flags & 3);
                let min = integer(&mut fields, width)?;
                let max = integer(&mut fields, width)?;
                let step = integer(&mut fields, width)?;
                let display = match flags & 0x30 {
                    0x00 => DisplayFormat::SignedDecimal,
                    0x10 => DisplayFormat::UnsignedDecimal,
                    0x20 => DisplayFormat::Hex,
                    _ => DisplayFormat::Reserved,
                };
                let kind = if opcode == 0x05 {
                    QuestionKind::OneOf
                } else {
                    QuestionKind::Numeric {
                        min,
                        max,
                        step,
                        display,
                    }
                };
                (kind, flags, Some(width))
            }
            0x06 => (QuestionKind::Checkbox, fields.byte()?, Some(1)),
            0x1c => {
                let min_size = fields.byte()?;
                let max_size = fields.byte()?;
                (
                    QuestionKind::String { min_size, max_size },
                    fields.byte()?,
                    Some(usize::from(max_size) * 2),
                )
            }
            _ => {
                let max_containers = fields.byte()?;
                (
                    QuestionKind::OrderedList { max_containers },
                    fields.byte()?,
                    None,
                )
            }
        }
    };
    Ok(Question {
        question_id: String::new(),
        ifr_question_id,
        prompt,
        help,
        varstore_id,
        varstore_info,
        varstore_guid: None,
        varstore_name: None,
        var_offset: None,
        read_only,
        flags,
        visibility: scope.visibility,
        kind,
        width,
        options: Vec::new(),
        current_bytes_hex: None,
        current_value: None,
        current_option_label: None,
    })
}

fn integer(fields: &mut Reader<'_>, width: usize) -> Result<u64> {
    number(fields.take(width)?).ok_or_else(|| invalid("invalid IFR integer width").into())
}

fn option(body: &[u8], strings: &Strings) -> Result<Choice> {
    let mut fields = Reader(body);
    let label = strings.get(fields.u16()?).into();
    let flags = fields.byte()?;
    let width = match fields.byte()? {
        kind @ 0..=3 => Some(1 << kind),
        4 => Some(1),
        _ => None,
    };
    let value = width.map(|size| integer(&mut fields, size)).transpose()?;
    Ok(Choice {
        label,
        value,
        width,
        flags,
    })
}

pub(super) fn bind_stores(sets: &mut [FormSet], strings: &Strings) {
    for set in sets {
        for question in set.forms.iter_mut().flat_map(|form| &mut form.questions) {
            if let QuestionKind::OrderedList { max_containers } = question.kind
                && let Some(width) = question.options.first().and_then(|option| option.width)
                && question
                    .options
                    .iter()
                    .all(|option| option.width == Some(width))
            {
                question.width = Some(width * usize::from(max_containers));
            }
            if let Some(store) = set
                .varstores
                .iter()
                .find(|store| store.varstore_id == question.varstore_id)
            {
                let (name, offset) = if store.kind == StoreKind::LegacyEfi {
                    let name = strings.get(question.varstore_info);
                    ((!name.is_empty()).then(|| name.to_owned()), 0)
                } else {
                    (store.name.clone(), question.varstore_info)
                };
                question.varstore_guid = Some(store.guid.clone());
                question.varstore_name = name;
                if !matches!(question.kind, QuestionKind::BitField) {
                    question.var_offset = Some(offset);
                }
            }
        }
    }
}
