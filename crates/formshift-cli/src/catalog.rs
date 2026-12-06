// SPDX-License-Identifier: BSD-3-Clause

use crate::{
    Result,
    bytes::{fixed_hex, hex, number},
    hii::{self, Form, FormSet, Question, QuestionKind},
    invalid, read,
};
use formshift_common::{BiosIdentity, Guid, VarEntry, VarsArchive};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Write, path::Path};

#[derive(Debug, Deserialize, Serialize)]
pub struct Metadata {
    bios_vendor: String,
    bios_version: String,
    bios_release_date: String,
    system_manufacturer: String,
    system_product: String,
    fingerprint_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hii_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    variable_count: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    variables_skipped: Option<usize>,
}

impl Metadata {
    // F1 ← D1, D3
    pub fn fingerprint(&self) -> Result<[u8; 32]> {
        let actual = BiosIdentity {
            bios_vendor: self.bios_vendor.clone(),
            bios_version: self.bios_version.clone(),
            bios_release_date: self.bios_release_date.clone(),
            system_manufacturer: self.system_manufacturer.clone(),
            system_product: self.system_product.clone(),
        }
        .fingerprint_sha256();
        if actual != fixed_hex(&self.fingerprint_sha256)? {
            return Err(invalid("meta.json BIOS fingerprint mismatch").into());
        }
        Ok(actual)
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Variable {
    pub guid: String,
    pub name: String,
    pub attributes: u32,
    pub size: usize,
}

impl From<&VarEntry> for Variable {
    fn from(entry: &VarEntry) -> Self {
        Self {
            guid: entry.guid.to_string(),
            name: String::from_utf16_lossy(&entry.name),
            attributes: entry.attrs,
            size: entry.data.len(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Catalog {
    pub meta: Metadata,
    pub formsets: Vec<FormSet>,
    pub variables: Vec<Variable>,
}

pub struct Snapshot {
    pub catalog: Catalog,
    pub archive: VarsArchive,
    pub fingerprint: [u8; 32],
}

impl Snapshot {
    pub fn load(dir: &Path) -> Result<Self> {
        let (meta, fingerprint, archive) = load_variable_snapshot(dir)?;
        let hii_bytes = read(dir.join("hii.bin"))?;
        let mut formsets = hii::parse(&hii_bytes)?;
        let entries = var_index(&archive)?;
        for set in &mut formsets {
            for question in set.forms.iter_mut().flat_map(|form| &mut form.questions) {
                let declared_size = set
                    .varstores
                    .iter()
                    .find(|store| store.varstore_id == question.varstore_id)
                    .and_then(|store| store.size);
                if let Some(bytes) = current_bytes(question, declared_size, &entries) {
                    question.current_bytes_hex = Some(hex(bytes));
                    if question.kind.scalar() {
                        question.current_value = number(bytes);
                    }
                    if matches!(question.kind, QuestionKind::OneOf) {
                        question.current_option_label = question
                            .options
                            .iter()
                            .find(|choice| {
                                choice.value.is_some() && choice.value == question.current_value
                            })
                            .map(|choice| choice.label.clone());
                    }
                }
            }
        }
        let catalog = Catalog {
            meta,
            variables: archive.entries.iter().map(Variable::from).collect(),
            formsets,
        };
        Ok(Self {
            catalog,
            archive,
            fingerprint,
        })
    }
}

pub fn load_variable_snapshot(dir: &Path) -> Result<(Metadata, [u8; 32], VarsArchive)> {
    let mut meta: Metadata = serde_json::from_slice(&read(dir.join("meta.json"))?)?;
    let fingerprint = meta.fingerprint()?;
    meta.fingerprint_sha256 = hex(&fingerprint);
    let archive = VarsArchive::decode(&read(dir.join("vars.bin"))?)?;
    Ok((meta, fingerprint, archive))
}

pub type VarIndex<'a> = BTreeMap<(Guid, &'a [u16]), &'a VarEntry>;

pub fn var_index(archive: &VarsArchive) -> Result<VarIndex<'_>> {
    let mut entries = BTreeMap::new();
    for entry in &archive.entries {
        if entries
            .insert((entry.guid, entry.name.as_slice()), entry)
            .is_some()
        {
            return Err(invalid(format!(
                "duplicate {} variable {:?} in snapshot",
                entry.guid,
                String::from_utf16_lossy(&entry.name)
            ))
            .into());
        }
    }
    Ok(entries)
}

fn current_bytes<'a>(
    question: &Question,
    size: Option<u16>,
    entries: &VarIndex<'a>,
) -> Option<&'a [u8]> {
    let guid = question.varstore_guid.as_ref()?.parse().ok()?;
    let name: Vec<_> = question.varstore_name.as_ref()?.encode_utf16().collect();
    let offset = usize::from(question.var_offset?);
    let width = question.width?;
    let end = offset.checked_add(width)?;
    if width == 0 || size.is_some_and(|size| end > usize::from(size)) {
        return None;
    }
    entries.get(&(guid, name.as_slice()))?.data.get(offset..end)
}

#[derive(Serialize)]
pub struct SearchMatch<'a> {
    formset_guid: &'a str,
    formset_title: &'a str,
    form_id: u16,
    form_title: &'a str,
    #[serde(flatten)]
    question: &'a Question,
}

impl Catalog {
    pub fn questions(&self) -> impl Iterator<Item = (&FormSet, &Form, &Question)> {
        self.formsets.iter().flat_map(|set| {
            set.forms.iter().flat_map(move |form| {
                form.questions
                    .iter()
                    .map(move |question| (set, form, question))
            })
        })
    }

    pub fn search(&self, query: &str, hidden_only: bool) -> Vec<SearchMatch<'_>> {
        let tokens: Vec<_> = query.split_whitespace().map(str::to_lowercase).collect();
        self.questions()
            .filter(|(_, _, q)| !hidden_only || q.visibility.hidden())
            .filter(|(set, form, q)| {
                let fields: Vec<_> = [
                    set.title.as_str(),
                    form.title.as_str(),
                    q.prompt.as_str(),
                    q.help.as_str(),
                    q.varstore_name.as_deref().unwrap_or_default(),
                ]
                .into_iter()
                .chain(q.options.iter().map(|option| option.label.as_str()))
                .map(str::to_lowercase)
                .collect();
                tokens
                    .iter()
                    .all(|token| fields.iter().any(|field| field.contains(token)))
            })
            .map(|(set, form, question)| SearchMatch {
                formset_guid: &set.guid,
                formset_title: &set.title,
                form_id: form.form_id,
                form_title: &form.title,
                question,
            })
            .collect()
    }

    pub fn markdown(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "# Firmware catalog\n\n{} {} ({})\n\nBIOS fingerprint `{}`\n\n{} form sets, {} questions, {} variables.",
            markdown_text(&self.meta.bios_vendor),
            markdown_text(&self.meta.bios_version),
            markdown_text(&self.meta.system_product),
            self.meta.fingerprint_sha256,
            self.formsets.len(),
            self.questions().count(),
            self.variables.len()
        );
        for set in &self.formsets {
            let _ = writeln!(out, "\n## {} ({})", markdown_text(&set.title), set.guid);
            if !set.help.is_empty() {
                let _ = writeln!(out, "\n{}", markdown_text(&set.help));
            }
            for form in &set.forms {
                let _ = writeln!(
                    out,
                    "\n### {} (0x{:04x})",
                    markdown_text(&form.title),
                    form.form_id
                );
                for q in &form.questions {
                    let _ = writeln!(
                        out,
                        "\n- `{}` **{}**{} — {}",
                        q.question_id,
                        markdown_text(&q.prompt),
                        visibility_suffix(q),
                        markdown_text(&current(q))
                    );
                    if let (Some(name), Some(offset)) = (&q.varstore_name, q.var_offset) {
                        let _ = writeln!(out, "  - {} at 0x{offset:x}", markdown_text(name));
                    }
                    if !q.help.is_empty() {
                        let _ = writeln!(out, "  - {}", markdown_text(&q.help));
                    }
                    if !q.options.is_empty() {
                        let labels: Vec<_> = q
                            .options
                            .iter()
                            .map(|c| {
                                let label = markdown_text(&c.label);
                                c.value.map_or_else(
                                    || label.clone(),
                                    |value| format!("{label} ({value})"),
                                )
                            })
                            .collect();
                        let _ = writeln!(out, "  - Options — {}", labels.join(", "));
                    }
                }
            }
        }
        out.push_str(
            "\n## Variables\n\n| Name | GUID | Attributes | Bytes |\n| --- | --- | --- | ---: |\n",
        );
        for v in &self.variables {
            let _ = writeln!(
                out,
                "| {} | `{}` | 0x{:x} | {} |",
                markdown_text(&v.name),
                v.guid,
                v.attributes,
                v.size
            );
        }
        out
    }
}

pub fn search_table(matches: &[SearchMatch<'_>]) -> String {
    if matches.is_empty() {
        return "No matching questions.\n".into();
    }
    let mut out = String::from("QUESTION ID\tFORM SET / FORM\tPROMPT\tCURRENT\tCONDITIONS\n");
    for m in matches {
        let q = m.question;
        let _ = writeln!(
            out,
            "{}\t{} / {}\t{}\t{}\t{}",
            one_line(&q.question_id),
            one_line(m.formset_title),
            one_line(m.form_title),
            one_line(&q.prompt),
            one_line(&current(q)),
            visibility_suffix(q).trim()
        );
    }
    out
}

pub fn sign_extend(value: u64, width: usize) -> i64 {
    let shift = (8 - width) * 8;
    ((value << shift) as i64) >> shift
}

fn current(q: &Question) -> String {
    if let Some(label) = &q.current_option_label {
        return label.clone();
    }
    if let (Some(value), Some(width)) = (q.current_value, q.width) {
        use hii::DisplayFormat::{Hex, SignedDecimal};
        return match q.kind {
            QuestionKind::Numeric { display: Hex, .. } => format!("0x{value:x}"),
            QuestionKind::Numeric {
                display: SignedDecimal,
                ..
            } if (1..=8).contains(&width) => sign_extend(value, width).to_string(),
            _ => value.to_string(),
        };
    }
    q.current_bytes_hex
        .as_ref()
        .map_or_else(|| "unavailable".into(), |bytes| format!("0x{bytes}"))
}

fn visibility_suffix(q: &Question) -> String {
    let labels = q.visibility.labels().collect::<Vec<_>>().join(", ");
    if labels.is_empty() {
        labels
    } else {
        format!(" [{labels}]")
    }
}

fn markdown_text(text: &str) -> String {
    let mut escaped = String::new();
    for ch in one_line(text).chars() {
        if matches!(
            ch,
            '\\' | '`' | '*' | '_' | '{' | '}' | '[' | ']' | '<' | '>' | '#' | '|' | '&'
        ) {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

pub fn one_line(text: &str) -> String {
    text.chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}
