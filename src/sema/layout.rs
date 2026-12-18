use std::collections::{HashMap, HashSet};

use crate::ir::{demangle_leaf, Diagnostic, FieldType, FileId, FileTable, Span, StructDecl};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldLayout {
    pub name: String,
    pub ty: FieldType,
    pub offset: usize,
    pub size: usize,
    pub align: usize,
}

impl FieldLayout {
    pub fn elem_stride(&self) -> Option<usize> {
        match &self.ty {
            FieldType::Array(_, len) if *len > 0 => Some(self.size / *len),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructLayout {
    pub name: String,
    pub size: usize,
    pub align: usize,
    pub fields: Vec<FieldLayout>,
    pub field_index: HashMap<String, usize>,
}

impl StructLayout {
    pub fn field(&self, name: &str) -> Option<&FieldLayout> {
        self.field_index.get(name).map(|&idx| &self.fields[idx])
    }
}

/// Computes C-ABI (AAPCS64) struct layouts as the single source of truth shared across
/// sema, optimizer, reference VM, and ARM64 backend.
pub fn compute_struct_layouts(
    structs: &[StructDecl],
) -> Result<HashMap<String, StructLayout>, Vec<Diagnostic>> {
    compute_struct_layouts_with_files(structs, &FileTable::new())
}

/// Computes C-ABI (AAPCS64) struct layouts, attaching exact `"file"` + `"line"` spans
/// from `file_table` to any emitted diagnostics.
pub fn compute_struct_layouts_with_files(
    structs: &[StructDecl],
    file_table: &FileTable,
) -> Result<HashMap<String, StructLayout>, Vec<Diagnostic>> {
    let mut diags = Vec::new();
    let mut decls: HashMap<&str, &StructDecl> = HashMap::new();
    for s in structs {
        let disp_name = demangle_leaf(&s.name);
        if decls.insert(s.name.as_str(), s).is_some() {
            diags.push(
                Diagnostic::new(
                    "E_DUP_SYMBOL",
                    s.line,
                    format!("duplicate struct `@{}`", disp_name),
                    "Give each struct declaration a unique `@Name`.",
                )
                .with_span(file_table, Span::new(FileId(s.file_id), s.line)),
            );
        }
        if s.fields.is_empty() {
            diags.push(
                Diagnostic::new(
                    "E_STRUCT_EMPTY",
                    s.line,
                    format!("struct `@{}` must declare at least one field", disp_name),
                    "Add at least one `field:type` line inside `struct @Name { ... }`.",
                )
                .with_span(file_table, Span::new(FileId(s.file_id), s.line)),
            );
        }
        let mut seen_fields: HashSet<&str> = HashSet::new();
        for f in &s.fields {
            if !seen_fields.insert(f.name.as_str()) {
                diags.push(
                    Diagnostic::new(
                        "E_DUP_FIELD",
                        f.line,
                        format!("duplicate field `{}` in struct `@{}`", f.name, disp_name),
                        "Give every field in a struct a unique name.",
                    )
                    .with_span(file_table, Span::new(FileId(s.file_id), f.line)),
                );
            }
        }
    }

    let mut resolved: HashMap<String, StructLayout> = HashMap::new();
    let mut visiting: HashSet<&str> = HashSet::new();

    fn resolve_one<'a>(
        name: &'a str,
        decls: &HashMap<&'a str, &'a StructDecl>,
        file_table: &FileTable,
        resolved: &mut HashMap<String, StructLayout>,
        visiting: &mut HashSet<&'a str>,
        diags: &mut Vec<Diagnostic>,
    ) -> Option<(usize, usize)> {
        if let Some(l) = resolved.get(name) {
            return Some((l.size, l.align));
        }
        let s = *decls.get(name)?;
        let disp_owner = demangle_leaf(name);
        if !visiting.insert(name) {
            diags.push(
                Diagnostic::new(
                    "E_STRUCT_CYCLE",
                    s.line,
                    format!("recursive struct layout cycle involving `@{}`", disp_owner),
                    "Break the cycle or store an `i64` pointer instead of embedding the struct by value.",
                )
                .with_span(file_table, Span::new(FileId(s.file_id), s.line)),
            );
            return None;
        }

        let mut off = 0usize;
        let mut max_align = 1usize;
        let mut field_layouts = Vec::with_capacity(s.fields.len());
        let mut field_index = HashMap::with_capacity(s.fields.len());
        let mut ok = true;

        #[allow(clippy::too_many_arguments)]
        fn resolve_field_ty<'a>(
            owner_disp: &str,
            owner_file_id: u16,
            f_line: usize,
            f_name: &str,
            fty: &'a FieldType,
            decls: &HashMap<&'a str, &'a StructDecl>,
            file_table: &FileTable,
            resolved: &mut HashMap<String, StructLayout>,
            visiting: &mut HashSet<&'a str>,
            diags: &mut Vec<Diagnostic>,
        ) -> Option<(usize, usize)> {
            let span = Span::new(FileId(owner_file_id), f_line);
            match fty {
                FieldType::I8 | FieldType::U8 | FieldType::Bool => Some((1, 1)),
                FieldType::I16 | FieldType::U16 => Some((2, 2)),
                FieldType::I32 | FieldType::U32 | FieldType::F32 => Some((4, 4)),
                FieldType::I64 | FieldType::F64 => Some((8, 8)),
                FieldType::V128 => Some((16, 16)),
                FieldType::Struct(nested) => {
                    let disp_nested = demangle_leaf(nested);
                    if !decls.contains_key(nested.as_str()) {
                        diags.push(
                            Diagnostic::new(
                                "E_UNKNOWN_STRUCT",
                                f_line,
                                format!("field `{}` references unknown struct `@{}`", f_name, disp_nested),
                                format!(
                                    "Declare `struct @{} {{ ... }}` or import the module defining it.",
                                    disp_nested
                                ),
                            )
                            .with_span(file_table, span),
                        );
                        return None;
                    }
                    if visiting.contains(nested.as_str()) {
                        diags.push(
                            Diagnostic::new(
                                "E_STRUCT_CYCLE",
                                f_line,
                                format!("recursive struct cycle: `@{}` embeds `@{}`", owner_disp, disp_nested),
                                "Break the cycle or store an `i64` pointer instead of embedding by value.",
                            )
                            .with_span(file_table, span),
                        );
                        return None;
                    }
                    resolve_one(nested.as_str(), decls, file_table, resolved, visiting, diags)
                }
                FieldType::Array(elem, count) => {
                    if *count == 0 {
                        diags.push(
                            Diagnostic::new(
                                "E_ARRAY_LEN",
                                f_line,
                                format!(
                                    "array field `{}` in struct `@{}` must have length >= 1",
                                    f_name, owner_disp
                                ),
                                "Use a positive constant array length such as `u8[8]`.",
                            )
                            .with_span(file_table, span),
                        );
                        return None;
                    }
                    let (esize, ealign) = resolve_field_ty(
                        owner_disp,
                        owner_file_id,
                        f_line,
                        f_name,
                        elem,
                        decls,
                        file_table,
                        resolved,
                        visiting,
                        diags,
                    )?;
                    match esize.checked_mul(*count) {
                        Some(total) if total <= 268_435_456 => Some((total, ealign)),
                        _ => {
                            diags.push(
                                Diagnostic::new(
                                    "E_STRUCT_SIZE",
                                    f_line,
                                    format!(
                                        "array field `{}` in struct `@{}` exceeds maximum size",
                                        f_name, owner_disp
                                    ),
                                    "Reduce the inline array element count.",
                                )
                                .with_span(file_table, span),
                            );
                            None
                        }
                    }
                }
            }
        }

        for f in &s.fields {
            let Some((fsize, falign)) = resolve_field_ty(
                disp_owner,
                s.file_id,
                f.line,
                &f.name,
                &f.ty,
                decls,
                file_table,
                resolved,
                visiting,
                diags,
            ) else {
                ok = false;
                continue;
            };
            off = (off + falign - 1) & !(falign - 1);
            let idx = field_layouts.len();
            field_index.insert(f.name.clone(), idx);
            field_layouts.push(FieldLayout {
                name: f.name.clone(),
                ty: f.ty.clone(),
                offset: off,
                size: fsize,
                align: falign,
            });
            off += fsize;
            if falign > max_align {
                max_align = falign;
            }
        }

        visiting.remove(name);

        if !ok {
            return None;
        }
        let total_size = (off + max_align - 1) & !(max_align - 1);
        resolved.insert(
            s.name.clone(),
            StructLayout {
                name: s.name.clone(),
                size: total_size,
                align: max_align,
                fields: field_layouts,
                field_index,
            },
        );
        Some((total_size, max_align))
    }

    for s in structs {
        if !resolved.contains_key(&s.name) {
            let _ = resolve_one(
                s.name.as_str(),
                &decls,
                file_table,
                &mut resolved,
                &mut visiting,
                &mut diags,
            );
        }
    }

    if diags.is_empty() {
        Ok(resolved)
    } else {
        Err(diags)
    }
}
