//! The names PostgreSQL gives indexes and constraints it is not told a name
//! for, following `ChooseIndexColumnNames`, `ChooseIndexNameAddition`,
//! `makeObjectName`, `ChooseRelationName` and `ChooseConstraintName`.

use alloc::{
    borrow::ToOwned,
    format,
    string::{String, ToString},
    vec::Vec,
};

use sqlparser::ast::{CreateIndex, CreateTable, Ident, IndexColumn};

use super::{ParserDBBuilder, SchemaQualifier, relation_name_holder, table_schema_qualifier};
use crate::{
    impls::ParserDialect,
    structs::Node,
    traits::{TableLike, ViewLike},
    utils::{
        figured_names::{Figure, figure},
        identifier_resolution::{MAX_NAME_BYTES, clipped, stored_identifier},
    },
};

/// The name PostgreSQL stores for a written identifier, owned.
fn stored(value: &str, quoted: bool) -> String {
    stored_identifier(value, quoted).into_owned()
}

/// Whether `value` reads back as itself when written bare: lowercase letters,
/// digits and underscores, starting with a letter or an underscore.
///
/// Keywords are not considered, since no generated name spells one.
pub(super) fn bare_spelling(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes.next().is_some_and(|byte| byte.is_ascii_lowercase() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// An identifier reaching exactly the stored name `value`, bare only when
/// folding leaves it unchanged.
pub(super) fn spelled(value: String) -> Ident {
    if bare_spelling(&value) { Ident::new(value) } else { Ident::with_quote('"', value) }
}

/// The column part of the name of an index over `columns` and `include`, or
/// [`None`] when a key column is an expression whose name is not modeled.
pub(super) fn index_columns_part(columns: &[IndexColumn], include: &[Ident]) -> Option<String> {
    let mut names: Vec<String> = Vec::with_capacity(columns.len() + include.len());
    let figured = columns.iter().map(|column| {
        match figure(&column.column.expr) {
            Figure::Strong(name, quoted) | Figure::Weak(name, quoted) => {
                Some(stored(&name, quoted))
            }
            Figure::Unnamed => Some("expr".to_owned()),
            Figure::Unknown => None,
        }
    });
    let included =
        include.iter().map(|ident| Some(stored(&ident.value, ident.quote_style.is_some())));
    for name in figured.chain(included) {
        let name = name?;
        let mut renamed: Option<String> = None;
        let mut counter = 0u32;
        while names.iter().any(|held| *held == renamed.as_deref().unwrap_or(&name)) {
            counter += 1;
            let suffix = counter.to_string();
            renamed = Some(format!("{}{suffix}", clipped(&name, MAX_NAME_BYTES - suffix.len())));
        }
        names.push(renamed.unwrap_or(name));
    }

    let mut part = String::new();
    for name in &names {
        if !part.is_empty() {
            part.push('_');
        }
        part.push_str(name);
        // The rest would be cut anyway.
        if part.len() > MAX_NAME_BYTES {
            break;
        }
    }
    Some(part)
}

/// The column part of the name of the index behind a key one column declares
/// inline.
pub(super) fn column_part(column: &Ident) -> String {
    stored(&column.value, column.quote_style.is_some())
}

/// `name1`, the optional `name2` and the optional `label` joined by `_`,
/// omitting a part and its underscore when it is [`None`], the longer name
/// giving up a byte at a time until the whole fits.
pub(super) fn object_name(name1: &str, name2: Option<&str>, label: Option<&str>) -> String {
    let label_len = label.map_or(0, str::len);
    let overhead = usize::from(name2.is_some()) + usize::from(label.is_some()) + label_len;
    let available = MAX_NAME_BYTES.saturating_sub(overhead);
    let mut name1_bytes = name1.len();
    let mut name2_bytes = name2.map_or(0, str::len);
    while name1_bytes + name2_bytes > available {
        if name1_bytes > name2_bytes {
            name1_bytes -= 1;
        } else {
            name2_bytes -= 1;
        }
    }

    let mut name = String::with_capacity(MAX_NAME_BYTES);
    name.push_str(clipped(name1, name1_bytes));
    if let Some(name2) = name2 {
        name.push('_');
        name.push_str(clipped(name2, name2_bytes));
    }
    if let Some(label) = label {
        name.push('_');
        name.push_str(label);
    }
    name
}

/// The first name for an index on the relation `relation` names, in the
/// schema `schema` names, that no relation there holds and `also_taken` does
/// not report.
pub(super) fn index_name_on<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    (relation, relation_quoted): (&str, bool),
    schema: SchemaQualifier<'_>,
    columns: Option<&str>,
    label: &str,
    mut also_taken: impl FnMut(&Ident) -> bool,
) -> Ident {
    let relation_name = stored(relation, relation_quoted);
    let mut pass = 0u32;
    loop {
        let candidate = if pass == 0 {
            spelled(object_name(&relation_name, columns, Some(label)))
        } else {
            spelled(object_name(&relation_name, columns, Some(&format!("{label}{pass}"))))
        };
        if relation_name_holder(builder, &candidate, schema, None).is_none()
            && !also_taken(&candidate)
        {
            return candidate;
        }
        pass += 1;
    }
}

/// The first name for an index on `table` that no relation in its schema holds
/// and `also_taken` does not report.
pub(super) fn index_name_on_table<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &Node<CreateTable, D>,
    columns: Option<&str>,
    label: &str,
    also_taken: impl FnMut(&Ident) -> bool,
) -> Ident {
    index_name_on(
        builder,
        (table.table_name(), table.table_name_is_quoted()),
        table_schema_qualifier(table),
        columns,
        label,
        also_taken,
    )
}

/// The first name for a constraint on `table` that `taken` does not report,
/// numbering the label the way `ChooseConstraintName` does.
pub(super) fn constraint_name_on<D: ParserDialect>(
    table: &Node<CreateTable, D>,
    columns: Option<&str>,
    label: &str,
    taken: impl FnMut(&Ident) -> bool,
) -> Ident {
    constraint_name(
        &stored(table.table_name(), table.table_name_is_quoted()),
        columns,
        label,
        taken,
    )
}

/// Chooses a numbered constraint name with PostgreSQL's identifier truncation.
pub(super) fn constraint_name(
    owner: &str,
    columns: Option<&str>,
    label: &str,
    mut taken: impl FnMut(&Ident) -> bool,
) -> Ident {
    let mut pass = 0u32;
    loop {
        let candidate = if pass == 0 {
            spelled(object_name(owner, columns, Some(label)))
        } else {
            spelled(object_name(owner, columns, Some(&format!("{label}{pass}"))))
        };
        if !taken(&candidate) {
            return candidate;
        }
        pass += 1;
    }
}

/// The name of the index `create_index` creates on `table` without naming it,
/// or [`None`] when an index expression's name is not modeled.
pub(super) fn create_index_name<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &Node<CreateTable, D>,
    create_index: &CreateIndex,
) -> Option<Ident> {
    let columns = index_columns_part(&create_index.columns, &create_index.include)?;
    Some(index_name_on_table(builder, table, Some(&columns), "idx", |_| false))
}

/// The name of the index `create_index` creates on the materialized view
/// `view` without naming it, or [`None`] when an index expression's name is
/// not modeled.
pub(super) fn create_index_name_on_view<V: ViewLike, D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    view: &V,
    create_index: &CreateIndex,
) -> Option<Ident> {
    let columns = index_columns_part(&create_index.columns, &create_index.include)?;
    Some(index_name_on(
        builder,
        (view.view_name(), view.view_name_is_quoted()),
        view.view_schema().map(|schema| (schema, view.view_schema_is_quoted())),
        Some(&columns),
        "idx",
        |_| false,
    ))
}
