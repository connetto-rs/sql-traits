//! The columns and checks a table takes from a parent.
//!
//! PostgreSQL gives an `INHERITS` child every column of every parent, and a
//! `PARTITION OF` child every column of the table it partitions, before the
//! columns the child declares itself. Both spellings record the same kind of
//! edge, so both resolve here.
//!
//! Resolution runs while the `CREATE TABLE` statement is applied, and every
//! later change to a parent is walked down to its descendants one edge at a
//! time. Parents are complete before children, which makes a grandchild pick
//! up an already complete parent.

use alloc::{
    borrow::Cow,
    format,
    string::{String, ToString},
    sync::Arc,
    vec::Vec,
};
use core::ops::ControlFlow;

use sqlparser::ast::{
    ArrayElemTypeDef, CharacterLength, CheckConstraint, ColumnDef, ColumnOption, ColumnOptionDef,
    CreateTable, DataType, ExactNumberInfo, Expr, Ident, ObjectName, TableConstraint, TimezoneInfo,
    Value, VisitorMut,
};

use super::{
    ParserDBBuilder, StoredTable, column_copy::copy_column,
    constraint_validity::unvalidated_copies, generated_names, table_qualifiers::TableQualifiers,
};
use crate::{
    errors::Error,
    impls::ParserDialect,
    structs::{IdentifierCase, Node},
    traits::TableLike,
    utils::{
        identifier_resolution::stored_ident_name,
        is_identity,
        walk::{walk_expressions_mut, walk_mut},
    },
};

/// Which spelling links a child to a table it takes its shape from.
///
/// PostgreSQL records both in `pg_inherits`, but a partition and its root are
/// one table where keys are concerned, so the two pass down different amounts
/// of the parent's declaration.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum ParentKind {
    /// `INHERITS (parent)`, which passes down columns and checks.
    Inherits,
    /// `PARTITION OF root`, which passes down the whole shape.
    PartitionOf,
}

/// The tables a table takes its shape from, in the order they are written,
/// each under the spelling that links it.
///
/// `INHERITS` names any number of parents and `PARTITION OF` names exactly
/// one.
pub(super) fn parents_with_kind(
    create_table: &CreateTable,
) -> impl Iterator<Item = (ParentKind, &ObjectName)> {
    create_table
        .inherits
        .iter()
        .flatten()
        .map(|name| (ParentKind::Inherits, name))
        .chain(create_table.partition_of.iter().map(|name| (ParentKind::PartitionOf, name)))
}

/// The tables a table takes its shape from, in the order they are written.
pub(super) fn parent_names(create_table: &CreateTable) -> impl Iterator<Item = &ObjectName> {
    parents_with_kind(create_table).map(|(_, name)| name)
}

/// The tables a table takes its shape from, for a node being rewritten.
fn parent_names_mut(create_table: &mut CreateTable) -> impl Iterator<Item = &mut ObjectName> {
    create_table.inherits.iter_mut().flatten().chain(create_table.partition_of.iter_mut())
}

/// Whether the table names `renamed` as a parent.
pub(super) fn names_parent(node: &CreateTable, renamed: &StoredTable) -> bool {
    parent_names(node).any(|name| renamed.named_by(name))
}

/// Rewrites the parent names a table lists when they name the renamed table.
///
/// PostgreSQL keeps the edge across a rename because it records the parent by
/// identity rather than by spelling, so the spelling follows the parent here.
pub(super) fn rewrite_parent_names(
    node: &mut CreateTable,
    renamed: &StoredTable,
    target: &super::RenameTarget,
) {
    for name in parent_names_mut(node) {
        if renamed.named_by(name) {
            target.rewrite(name);
        }
    }
}

/// Every table that inherits from `parent`, directly or through another.
///
/// Ordered children first so that dropping them in order never leaves a child
/// naming a parent that has already gone.
pub(super) fn descendants<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parent: &StoredTable,
) -> Vec<StoredTable> {
    let mut found: Vec<StoredTable> = Vec::new();
    let mut frontier: Vec<StoredTable> = alloc::vec![parent.clone()];

    while let Some(current) = frontier.pop() {
        for (table, _, _) in builder.tables_holding(&current.name) {
            if !names_parent(table, &current) {
                continue;
            }
            let child = StoredTable::of(table);
            if found.contains(&child) || child == *parent {
                continue;
            }
            found.push(child.clone());
            frontier.push(child);
        }
    }

    found
}

/// The first table below `table` that inherits through `INHERITS`, which only
/// `CASCADE` may drop, whereas PostgreSQL drops a partition along with its
/// partitioned table on its own.
pub(super) fn first_inheritor_below<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
) -> Option<StoredTable> {
    let mut frontier = alloc::vec![table.clone()];
    while let Some(current) = frontier.pop() {
        for (kind, child) in direct_children(builder, &current) {
            if kind == ParentKind::Inherits {
                return Some(child);
            }
            frontier.push(child);
        }
    }
    None
}

/// The first foreign table among the partitions below `table`, at any depth,
/// which a unique index on `table` would have to reach.
pub(super) fn first_foreign_partition_below<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
) -> Option<StoredTable> {
    let case = builder.identifier_case();
    let mut frontier = alloc::vec![table.clone()];
    while let Some(current) = frontier.pop() {
        for (kind, child) in direct_children(builder, &current) {
            if kind != ParentKind::PartitionOf {
                continue;
            }
            let foreign = builder.tables().any(|(stored, metadata, _)| {
                child.matches(stored, case) && metadata.foreign_source().is_some()
            });
            if foreign {
                return Some(child);
            }
            frontier.push(child);
        }
    }
    None
}

/// The tables linked directly to `parent`, each under the spelling that links
/// it.
///
/// A change to a parent is walked down one edge at a time rather than over the
/// whole descendant set, because how much of the change a table receives
/// depends on the spelling of the edge it arrives through.
pub(super) fn direct_children<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parent: &StoredTable,
) -> Vec<(ParentKind, StoredTable)> {
    builder
        .tables()
        .filter_map(|(table, _, _)| {
            parents_with_kind(table)
                .find(|(_, name)| parent.named_by(name))
                .map(|(kind, _)| (kind, StoredTable::of(table)))
        })
        .collect()
}

/// The tables below `dropped` that lose `column` when it drops it.
///
/// A table keeps its copy when it declared the column itself or a parent that
/// keeps the column still passes it, which PostgreSQL records by lowering
/// `attinhcount` instead of dropping, and a table keeping its copy passes
/// nothing further down.
pub(super) fn losing_column<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    dropped: &StoredTable,
    column: &super::NamedColumn,
) -> Vec<StoredTable> {
    losing_tables(
        builder,
        dropped,
        |metadata| metadata.inherited_column_names().contains(&column.name),
        |parent| column.declared_by(parent),
    )
}

/// The tables below `dropped` that lose the `NOT NULL` of `column` when it
/// drops its own, by the rule [`losing_column`] follows: a table that states
/// it itself, or still receives it from a parent keeping it, keeps it.
pub(super) fn losing_not_null<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    dropped: &StoredTable,
    column: &super::NamedColumn,
) -> Vec<StoredTable> {
    losing_tables(
        builder,
        dropped,
        |metadata| metadata.inherited_not_null().contains(&column.name),
        |parent| {
            parent
                .columns
                .iter()
                .any(|declared| column.matches(&declared.name) && super::states_not_null(declared))
                || super::table_not_null(parent, &column.ident(), column.case).is_some()
        },
    )
}

/// The tables below `dropped` that lose what `dropped` drops: of those that
/// only `receive` it, the ones no parent outside the losing set still `holds`
/// it for. Solved as the largest set closed under that rule, so a table reached
/// through two losing parents loses it whichever path is walked first.
fn losing_tables<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    dropped: &StoredTable,
    receives: impl Fn(&super::TableMetadata<Node<CreateTable, D>>) -> bool,
    holds: impl Fn(&CreateTable) -> bool,
) -> Vec<StoredTable> {
    let case = builder.identifier_case();
    let mut losing: Vec<StoredTable> = descendants(builder, dropped)
        .into_iter()
        .filter(|table| {
            builder
                .tables_named(&table.name)
                .any(|(stored, metadata, _)| table.matches(stored, case) && receives(metadata))
        })
        .collect();
    loop {
        let kept: Vec<StoredTable> = losing
            .iter()
            .filter(|table| {
                super::ParserDB::stored_node(builder, table).is_ok_and(|node| {
                    parent_names(node)
                        .filter_map(|name| builder.resolve_bound_table_name(name).ok().flatten())
                        .any(|parent| {
                            !dropped.matches(parent, case)
                                && !losing.iter().any(|lost| lost.matches(parent, case))
                                && holds(parent)
                        })
                })
            })
            .cloned()
            .collect();
        if kept.is_empty() {
            return losing;
        }
        losing.retain(|table| !kept.contains(table));
    }
}

/// Records whether the table receives the `NOT NULL` of `column` rather than
/// stating it itself.
pub(super) fn mark_inherited_not_null<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    column: &str,
    received: bool,
) {
    for (_, metadata, _) in builder.stored_table_metadata_mut(table) {
        let mut columns: Vec<String> =
            metadata.inherited_not_null().iter().filter(|name| *name != column).cloned().collect();
        if received {
            columns.push(column.to_string());
        }
        Arc::make_mut(metadata).set_inherited_not_null(columns);
    }
}

/// Marks a column a table has just received from a parent as inherited.
pub(super) fn mark_inherited<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    column: &str,
) {
    if let Some((_, metadata, _)) = builder.stored_table_metadata_mut(table).next() {
        let mut names = metadata.inherited_column_names().to_vec();
        names.push(column.to_string());
        Arc::make_mut(metadata).set_inherited_column_names(names);
    }
}

/// Records that a column a table received is now its own, which is what an
/// `ONLY` drop on the parent leaves behind.
pub(super) fn unmark_inherited<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    column: &str,
) {
    if let Some((_, metadata, _)) = builder.stored_table_metadata_mut(table).next() {
        let names: Vec<String> = metadata
            .inherited_column_names()
            .iter()
            .filter(|name| name.as_str() != column)
            .cloned()
            .collect();
        Arc::make_mut(metadata).set_inherited_column_names(names);
        let not_null: Vec<String> =
            metadata.inherited_not_null().iter().filter(|name| *name != column).cloned().collect();
        Arc::make_mut(metadata).set_inherited_not_null(not_null);
    }
}

/// Follows a parent's column rename in the record of what a child inherits.
pub(super) fn rename_inherited<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    from: &str,
    to: &Ident,
) {
    if let Some((_, metadata, _)) = builder.stored_table_metadata_mut(table).next() {
        let rename = |names: &[String]| -> Vec<String> {
            names
                .iter()
                .map(|name| if name == from { to.value.clone() } else { name.clone() })
                .collect()
        };
        let names = rename(metadata.inherited_column_names());
        Arc::make_mut(metadata).set_inherited_column_names(names);
        let not_null = rename(metadata.inherited_not_null());
        Arc::make_mut(metadata).set_inherited_not_null(not_null);
    }
}

/// Whether an `INHERITS` child receives the option along with the column.
///
/// PostgreSQL passes down what describes the column itself and withholds what
/// would create a constraint or an index of its own: a primary key, a unique
/// constraint, a foreign key, and an identity all stay with the parent.
fn is_inherited_option(option: &ColumnOption) -> bool {
    !matches!(
        option,
        ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_) | ColumnOption::ForeignKey(_)
    ) && !is_identity(option)
}

/// Whether a parent linked by this spelling writes the option onto the copy.
///
/// A check written `NO INHERIT` stays with the table declaring it, which is
/// the attribute's entire meaning, so it never joins the copy. Foreign-data
/// wrapper options stay there too, since PostgreSQL records them for the
/// declaring column alone.
pub(super) fn option_passes_down(kind: ParentKind, option: &ColumnOption) -> bool {
    if stays_with_declaring_column(option) {
        return false;
    }
    kind == ParentKind::PartitionOf || is_inherited_option(option)
}

/// Whether the option stays with the column declaring it whatever links a
/// child to it: a `NO INHERIT` check, and foreign-data wrapper options.
pub(super) fn stays_with_declaring_column(option: &ColumnOption) -> bool {
    matches!(option, ColumnOption::Check(check) if check.no_inherit)
        || matches!(option, ColumnOption::GenericOptions(_))
}

/// The option with the name a copy would have been given stripped away.
///
/// A partition's copy of a key differs from the root's only in that name, for
/// the same reason a copy written as a table constraint does, and a copied
/// `NOT NULL` is named by the child, so recognising either has to look past
/// it.
fn without_generated_option_name(option: &ColumnOptionDef) -> ColumnOptionDef {
    let mut bare = option.clone();
    match &mut bare.option {
        ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_) | ColumnOption::NotNull => {
            bare.name = None;
        }
        ColumnOption::Check(check) => {
            stored_check(check);
            bare.name = bare.name.as_ref().map(stored_name);
        }
        _ => {}
    }
    bare
}

/// The name as PostgreSQL stores it, spelled so that two spellings storing the
/// same name compare equal.
fn stored_name(name: &Ident) -> Ident {
    Ident::with_quote('"', stored_ident_name(name).into_owned())
}

/// Rewrites a check into the form PostgreSQL compares: its name as stored and
/// its expression as [`stored_expr`] gives it.
fn stored_check(check: &mut CheckConstraint) {
    check.name = check.name.as_ref().map(stored_name);
    *check.expr = stored_expr(&check.expr);
}

/// The expression as PostgreSQL stores it, which keeps no parentheses the tree
/// already implies and holds every column folded and without the table a check
/// can only qualify it with.
///
/// Two checks are the same check when these agree, so moving parentheses that
/// change the tree still tells them apart.
pub(super) fn stored_expr(expr: &Expr) -> Expr {
    let mut stored = parsed_expr(expr);
    let _: ControlFlow<()> = walk_expressions_mut(&mut stored, |expr| {
        if let Expr::CompoundIdentifier(parts) = expr
            && let Some(column) = parts.pop()
        {
            *expr = Expr::Identifier(column);
        }
        ControlFlow::Continue(())
    });
    stored
}

/// The expression tree PostgreSQL's parser builds.
pub(super) fn parsed_expr(expr: &Expr) -> Expr {
    let mut parsed = expr.clone();
    let _: ControlFlow<()> = walk_mut(&mut parsed, &mut ParsedExpression);
    parsed
}

/// Identifier folding and parentheses omitted by PostgreSQL's grammar.
struct ParsedExpression;

impl VisitorMut for ParsedExpression {
    type Break = ();

    fn post_visit_ident(&mut self, ident: &mut Ident) -> ControlFlow<()> {
        *ident = stored_name(ident);
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<()> {
        if let Expr::Nested(inner) = expr {
            *expr = core::mem::replace(inner.as_mut(), Expr::Value(Value::Null.into()));
        }
        ControlFlow::Continue(())
    }
}

/// Whether the option a table holds is its copy of the one a parent writes.
pub(super) fn is_copy_of_option(held: &ColumnOptionDef, written: &ColumnOptionDef) -> bool {
    without_generated_option_name(held) == without_generated_option_name(written)
}

/// Whether a parent supplies a constraint written on the child's column.
pub(super) fn receives_column_constraint<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    written_on: &Ident,
    option: &ColumnOptionDef,
) -> bool {
    let case = builder.identifier_case();
    if matches!(option.option, ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_)) {
        return super::attach_partition::table_form(written_on, option)
            .is_some_and(|held| receives_partition_key(builder, child, &held, true));
    }
    // Only a parent supplies one, so a table with none is answered before any
    // option is compared.
    if parents_with_kind(child).next().is_none() {
        return false;
    }
    parents_with_kind(child).any(|(kind, name)| {
        option_passes_down(kind, &option.option)
            && builder.resolve_bound_table_name(name).ok().flatten().is_some_and(|parent| {
                parent.columns.iter().any(|declared| {
                    super::case_idents_match(&declared.name, written_on, case)
                        && declared.options.iter().any(|held| is_copy_of_option(option, held))
                })
            })
    }) || super::constraint_names::slots(child).into_iter().any(|slot| {
        matches!(slot, super::constraint_names::Slot::Column { def, held, .. }
            if super::case_idents_match(&def.name, written_on, case) && held == option)
            && super::constraint_names::receives_check(builder, child, slot)
    })
}

/// Whether a parent requires the column to hold a value, so that only the
/// parent may lift the requirement.
///
/// Read from the parents, the way the other inherited facts are. A parent that
/// states it explicitly, one whose key covers the column, and one whose column
/// is an identity all require it, because each is recorded as a requirement in
/// its own right once the parent's node is stored.
pub(super) fn requires_a_value<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &CreateTable,
    column: &Ident,
) -> bool {
    let case = builder.identifier_case();
    parents_with_kind(child).any(|(_, name)| {
        builder.resolve_bound_table_name(name).ok().flatten().is_some_and(|parent| {
            parent.columns.iter().any(|declared| {
                super::case_idents_match(&declared.name, column, case)
                    && declared
                        .options
                        .iter()
                        .any(|option| matches!(option.option, ColumnOption::NotNull))
            }) || parent.constraints.iter().any(|constraint| {
                matches!(constraint, TableConstraint::NotNull(not_null)
                if !not_null.no_inherit && super::case_idents_match(&not_null.column, column, case))
            })
        })
    })
}

/// Rewrites a parent column into the column the child receives.
///
/// A partition withholds nothing, because PostgreSQL enforces the root's keys
/// across every partition, but a key written inline still needs a name of its
/// own for the same reason one written as a table constraint does. The
/// `NOT NULL` an option implies is added back either way, which is what the
/// catalog holds too: a partition of an identity column carries a not-null
/// constraint of its own. The copied `NOT NULL` carries no name, because the
/// child names it when its constraints are named, keeping the parent's name
/// unless the child already uses it.
fn inherited_column<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    kind: ParentKind,
    child: &Node<CreateTable, D>,
    column: &ColumnDef,
    taken: &mut Vec<Ident>,
) -> ColumnDef {
    let mut copy = copy_column(column, |option| option_passes_down(kind, option));

    for option in &mut copy.options {
        if matches!(option.option, ColumnOption::NotNull) {
            option.name = None;
        } else if kind == ParentKind::PartitionOf {
            name_partition_key(builder, child, &copy.name, option, taken);
        }
    }

    copy
}

/// Gives a partition's copy of a key written on `column` the name of its own
/// that its index needs.
pub(super) fn name_partition_key<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    column: &Ident,
    option: &mut ColumnOptionDef,
    taken: &mut Vec<Ident>,
) {
    let unique_columns = generated_names::column_part(column);
    let (columns, label) = match option.option {
        ColumnOption::PrimaryKey(_) => (None, "pkey"),
        ColumnOption::Unique(_) => (Some(unique_columns.as_str()), "key"),
        _ => return,
    };
    option.name = Some(generated_key_name(builder, child, columns, label, taken));
}

/// The name PostgreSQL resolves the type to, or [`None`] when the spelling is
/// not one this crate can place.
///
/// Only used to refuse a child that redeclares an inherited column with a
/// different type. An unplaceable spelling answers [`None`] and is accepted,
/// because wrongly refusing a legal schema costs more than missing a conflict
/// the parser cannot see.
fn type_identity<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    data_type: &DataType,
) -> Option<String> {
    let exact = |name: &str, info: &ExactNumberInfo| {
        match info {
            ExactNumberInfo::None => name.to_string(),
            ExactNumberInfo::Precision(p) => format!("{name}({p})"),
            ExactNumberInfo::PrecisionAndScale(p, s) => format!("{name}({p},{s})"),
        }
    };
    let sized = |name: &str, size: Option<u64>| {
        size.map_or_else(|| name.to_string(), |size| format!("{name}({size})"))
    };
    let charlen = |name: &str, length: Option<CharacterLength>| {
        match length {
            None => name.to_string(),
            Some(CharacterLength::Max) => format!("{name}(max)"),
            Some(CharacterLength::IntegerLength { length, .. }) => format!("{name}({length})"),
        }
    };

    Some(match data_type {
        DataType::Int(size) | DataType::Integer(size) | DataType::Int4(size) => {
            sized("int4", *size)
        }
        DataType::SmallInt(size) | DataType::Int2(size) => sized("int2", *size),
        DataType::BigInt(size) | DataType::Int8(size) => sized("int8", *size),
        DataType::Bool | DataType::Boolean => "bool".to_string(),
        DataType::Real | DataType::Float4 => "float4".to_string(),
        DataType::DoublePrecision | DataType::Float8 => "float8".to_string(),
        DataType::Numeric(info) | DataType::Decimal(info) | DataType::Dec(info) => {
            exact("numeric", info)
        }
        DataType::Text => "text".to_string(),
        DataType::Uuid => "uuid".to_string(),
        DataType::JSON => "json".to_string(),
        DataType::JSONB => "jsonb".to_string(),
        DataType::Date => "date".to_string(),
        DataType::Bytea => "bytea".to_string(),
        DataType::Varchar(length)
        | DataType::CharacterVarying(length)
        | DataType::CharVarying(length)
        | DataType::NationalCharacterVarying(length)
        | DataType::NationalCharVarying(length)
        | DataType::NcharVarying(length) => charlen("varchar", *length),
        DataType::Char(length)
        | DataType::Character(length)
        | DataType::NationalCharacter(length)
        | DataType::NationalChar(length)
        | DataType::Nchar(length) => charlen("bpchar", *length),
        DataType::Timestamp(precision, timezone) => {
            let base = match timezone {
                TimezoneInfo::Tz | TimezoneInfo::WithTimeZone => "timestamptz",
                TimezoneInfo::None | TimezoneInfo::WithoutTimeZone => "timestamp",
            };
            sized(base, *precision)
        }
        // An array type is its element's whatever the dimensions written.
        DataType::Array(
            ArrayElemTypeDef::AngleBracket(element)
            | ArrayElemTypeDef::SquareBracket(element, _)
            | ArrayElemTypeDef::Parenthesis(element),
        ) => {
            let mut element = element.as_ref();
            while let DataType::Array(
                ArrayElemTypeDef::AngleBracket(inner)
                | ArrayElemTypeDef::SquareBracket(inner, _)
                | ArrayElemTypeDef::Parenthesis(inner),
            ) = element
            {
                element = inner;
            }
            format!("{}[]", type_identity(builder, element)?)
        }
        DataType::Custom(..) => {
            format!("domain {}", super::domains::named_domain(builder, data_type)?)
        }
        _ => return None,
    })
}

/// Whether the two spellings name types PostgreSQL would refuse to merge.
///
/// Answers `false` whenever either spelling cannot be placed, so an unfamiliar
/// type never blocks a schema PostgreSQL accepts.
pub(super) fn types_conflict<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parent: &DataType,
    child: &DataType,
) -> bool {
    match (type_identity(builder, parent), type_identity(builder, child)) {
        (Some(parent), Some(child)) => parent != child,
        _ => false,
    }
}

/// Whether a parent linked by this spelling passes the constraint down.
///
/// A check passes down whichever way it is written, so one attached to a
/// column arrives with the column and one written on its own arrives here,
/// unless it is written `NO INHERIT`, which is the one spelling that keeps a
/// check with the table declaring it. A partition also receives the root's
/// keys, unique constraints and foreign keys, because PostgreSQL enforces
/// those across the whole hierarchy rather than one table at a time.
pub(super) fn passes_down(kind: ParentKind, constraint: &TableConstraint) -> bool {
    match constraint {
        TableConstraint::Check(check) => !check.no_inherit,
        TableConstraint::NotNull(not_null) => !not_null.no_inherit,
        _ => kind == ParentKind::PartitionOf,
    }
}

/// The name PostgreSQL gives a partition's copy of a key, which `taken` then
/// holds as well.
///
/// A key is also an index, and two indexes in one schema cannot share a name,
/// which is why a partition's copy of the root's key cannot simply keep the
/// root's name.
fn generated_key_name<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    columns: Option<&str>,
    label: &str,
    taken: &mut Vec<Ident>,
) -> Ident {
    let name = generated_names::index_name_on_table(builder, child, columns, label, |candidate| {
        taken.iter().any(|held| super::idents_match(held, candidate))
            || super::constraint_names::constraint_name_held(builder, child, &candidate.value)
    });
    taken.push(name.clone());
    name
}

/// The copy of a parent's constraint the child holds, or [`None`] when the
/// spelling of the edge keeps it with the parent.
///
/// A partition's copy of a key is given a name of its own, because the name of
/// a key is the name of an index. A check and a foreign key take no index
/// name, so their copies keep the parent's, which is what makes one of them
/// recognisable across a whole hierarchy.
pub(super) fn received_constraint<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    kind: ParentKind,
    child: &Node<CreateTable, D>,
    constraint: &TableConstraint,
    taken: &mut Vec<Ident>,
) -> Option<TableConstraint> {
    passes_down(kind, constraint).then(|| partition_copy(builder, child, constraint, taken))
}

/// A partition's copy of a constraint, with a key renamed for the index behind
/// it.
pub(super) fn partition_copy<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    constraint: &TableConstraint,
    taken: &mut Vec<Ident>,
) -> TableConstraint {
    let mut copy = constraint.clone();
    match &mut copy {
        TableConstraint::PrimaryKey(primary_key) => {
            primary_key.name = Some(generated_key_name(builder, child, None, "pkey", taken));
            primary_key.index_name = None;
        }
        TableConstraint::Unique(unique) => {
            unique.name = generated_names::index_columns_part(&unique.columns, &unique.include)
                .map(|columns| generated_key_name(builder, child, Some(&columns), "key", taken));
            unique.index_name = None;
        }
        TableConstraint::Exclude(exclusion) => {
            let keys: Vec<_> =
                exclusion.elements.iter().map(|element| element.column.clone()).collect();
            exclusion.name = generated_names::index_columns_part(&keys, &exclusion.include)
                .map(|columns| generated_key_name(builder, child, Some(&columns), "excl", taken));
        }
        _ => {}
    }
    copy
}

/// The constraint with the name a copy would have been given stripped away.
///
/// A partition's copy of a key differs from the root's only in that name, so
/// recognising the copy has to look past it. A check is compared in the form
/// PostgreSQL stores it, and every other kind is compared whole.
fn without_generated_name(constraint: &TableConstraint) -> TableConstraint {
    let mut bare = constraint.clone();
    match &mut bare {
        TableConstraint::PrimaryKey(primary_key) => {
            primary_key.name = None;
            primary_key.index_name = None;
        }
        TableConstraint::Unique(unique) => {
            unique.name = None;
            unique.index_name = None;
        }
        TableConstraint::Exclude(exclusion) => exclusion.name = None,
        TableConstraint::Check(check) => stored_check(check),
        TableConstraint::NotNull(not_null) => not_null.name = None,
        _ => {}
    }
    bare
}

/// Whether the constraint a table holds is its copy of the one a parent passes
/// down.
pub(super) fn is_copy_of(held: &TableConstraint, passed: &TableConstraint) -> bool {
    without_generated_name(held) == without_generated_name(passed)
}

/// Primary and unique keys with their positions in either constraint location.
pub(super) fn partition_keys(
    node: &CreateTable,
) -> impl Iterator<Item = (super::constraint_names::Position, Cow<'_, TableConstraint>)> {
    use super::constraint_names::Position;
    let columns = node.columns.iter().enumerate().flat_map(|(column, declared)| {
        declared.options.iter().enumerate().filter_map(move |(position, option)| {
            if !matches!(option.option, ColumnOption::PrimaryKey(_) | ColumnOption::Unique(_)) {
                return None;
            }
            super::attach_partition::table_form(&declared.name, option)
                .map(|key| (Position::Column(column, position), Cow::Owned(key)))
        })
    });
    let constraints = node.constraints.iter().enumerate().filter_map(|(position, constraint)| {
        matches!(constraint, TableConstraint::PrimaryKey(_) | TableConstraint::Unique(_))
            .then_some((Position::Table(position), Cow::Borrowed(constraint)))
    });
    columns.chain(constraints)
}

/// Whether the partition's parent supplies this key in either constraint
/// location, `recorded` saying whether the partition records receiving it,
/// or the key was attached to a key of the parent.
fn receives_partition_key<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    held: &TableConstraint,
    recorded: bool,
) -> bool {
    child.partition_of.as_ref().is_some_and(|name| {
        builder.resolve_bound_table_name(name).ok().flatten().is_some_and(|parent| {
            (recorded
                && partition_keys(parent)
                    .any(|(_, passed)| super::attach_partition::same_key(builder, held, &passed)))
                || super::partition_indexes::attached_to_key(builder, child, parent, held)
        })
    })
}

/// The name the constraint is declared under, when the kind writes one.
pub(super) fn declared_name(constraint: &TableConstraint) -> Option<&Ident> {
    match constraint {
        TableConstraint::Check(check) => check.name.as_ref(),
        TableConstraint::Unique(unique) => unique.name.as_ref(),
        TableConstraint::PrimaryKey(primary_key) => primary_key.name.as_ref(),
        TableConstraint::ForeignKey(foreign_key) => foreign_key.name.as_ref(),
        TableConstraint::NotNull(not_null) => not_null.name.as_ref(),
        _ => None,
    }
}

/// Whether the table already carries its copy of the constraint.
fn holds_constraint(create_table: &CreateTable, candidate: &TableConstraint) -> bool {
    create_table.constraints.iter().any(|existing| is_copy_of(existing, candidate))
}

/// Whether a parent still passes the table its copy of the constraint.
///
/// Read from the parents rather than counted, so a table with two parents
/// keeps the constraint until the last of them has dropped it, and a table
/// that redeclared it is still refused the right to drop it.
pub(super) fn receives_constraint<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    child: &Node<CreateTable, D>,
    held: &TableConstraint,
) -> bool {
    if matches!(held, TableConstraint::PrimaryKey(_) | TableConstraint::Unique(_)) {
        // A key the partition added itself stays its own until it is attached.
        let recorded = records_inherited_constraint(builder, &StoredTable::of(child), held);
        return receives_partition_key(builder, child, held, recorded);
    }
    parents_with_kind(child).any(|(kind, name)| {
        builder.resolve_bound_table_name(name).ok().flatten().is_some_and(|parent| {
            parent
                .constraints
                .iter()
                .any(|passed| passes_down(kind, passed) && is_copy_of(held, passed))
        })
    }) || super::constraint_names::slots(child).into_iter().any(|slot| {
        matches!(slot, super::constraint_names::Slot::Table(_, constraint) if constraint == held)
            && super::constraint_names::receives_check(builder, child, slot)
    })
}

/// Records that a table has just received a constraint from a parent.
pub(super) fn mark_inherited_constraint<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    constraint: &TableConstraint,
) {
    if let Some((_, metadata, _)) = builder.stored_table_metadata_mut(table).next() {
        let mut held = metadata.inherited_constraints().to_vec();
        held.push(constraint.to_string());
        Arc::make_mut(metadata).set_inherited_constraints(held);
    }
}

/// Records that a constraint a table received is now its own, which is what an
/// `ONLY` drop on the parent leaves behind.
pub(super) fn unmark_inherited_constraint<D: ParserDialect>(
    builder: &mut ParserDBBuilder<D>,
    table: &StoredTable,
    constraint: &TableConstraint,
) {
    if let Some((_, metadata, _)) = builder.stored_table_metadata_mut(table).next() {
        let rendered = constraint.to_string();
        let held: Vec<String> = metadata
            .inherited_constraints()
            .iter()
            .filter(|recorded| **recorded != rendered)
            .cloned()
            .collect();
        Arc::make_mut(metadata).set_inherited_constraints(held);
    }
}

/// Whether the table received the constraint from a parent rather than
/// declaring it.
pub(super) fn records_inherited_constraint<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &StoredTable,
    constraint: &TableConstraint,
) -> bool {
    let rendered = constraint.to_string();
    builder
        .tables_named(&table.name)
        .find(|(stored, _, _)| table.matches(stored, builder.identifier_case()))
        .is_some_and(|(_, metadata, _)| metadata.inherited_constraints().contains(&rendered))
}

/// Carries a record kept per table constraint, such as which ones a table
/// received or which it holds unvalidated, across a rebuild of its node.
///
/// An edit that rewrites the list in place, which is what a column rename
/// reaching into a check expression does, keeps its length and its order, so
/// the record follows position. An edit that adds or removes one leaves the
/// survivors untouched, so those are recognised by their rendering.
pub(super) fn follow_constraint_rewrite(
    recorded: &[String],
    previous: &[TableConstraint],
    replacement: &[TableConstraint],
) -> Vec<String> {
    let inherited = |index: usize, constraint: &TableConstraint| {
        if previous.len() == replacement.len() {
            previous
                .get(index)
                .is_some_and(|before| recorded.iter().any(|held| *held == before.to_string()))
        } else {
            recorded.iter().any(|held| *held == constraint.to_string())
        }
    };

    replacement
        .iter()
        .enumerate()
        .filter(|(index, constraint)| inherited(*index, constraint))
        .map(|(_, constraint)| constraint.to_string())
        .collect()
}

/// Whether the two columns hold collations PostgreSQL refuses to merge.
pub(super) fn collations_conflict<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    (parent, parent_column): (&CreateTable, &ColumnDef),
    (child, child_column): (&CreateTable, &ColumnDef),
) -> bool {
    let case = builder.identifier_case();
    let metadata = |table: &CreateTable, column: &ColumnDef| {
        builder
            .columns()
            .iter()
            .find(|(stored, _, _)| {
                stored.table().as_ref() == table
                    && super::case_idents_match(&stored.attribute().name, &column.name, case)
            })
            .map(|(_, metadata, _)| metadata)
    };
    matches!(
        (metadata(parent, parent_column), metadata(child, child_column)),
        (Some(parent), Some(child)) if parent.postgres_collation_matches(child) == Some(false)
    )
}

fn inherited_column_metadata<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parent: &CreateTable,
    source: &ColumnDef,
    copy: &ColumnDef,
) -> Option<super::PreservedColumnMetadata<D>> {
    builder
        .columns()
        .iter()
        .find(|(stored, _, _)| {
            stored.table().as_ref() == parent
                && super::case_idents_match(
                    &stored.attribute().name,
                    &source.name,
                    builder.identifier_case(),
                )
        })
        .map(|(_, metadata, _)| {
            super::PreservedColumnMetadata {
                column_name: copy.name.value.clone(),
                column_name_quoted: copy.name.quote_style.is_some(),
                collation: super::stored_column_collation_name(copy).cloned(),
                metadata: metadata.as_ref().clone(),
                identity: None,
            }
        })
}

fn inherited_column_metadata_for<'a, D: ParserDialect>(
    column: &Ident,
    metadata: &'a [super::PreservedColumnMetadata<D>],
    case: IdentifierCase,
) -> Option<&'a super::PreservedColumnMetadata<D>> {
    metadata.iter().find(|metadata| {
        case.identifiers_match(
            &metadata.column_name,
            metadata.column_name_quoted,
            &column.value,
            column.quote_style.is_some(),
        )
    })
}

struct ParentApplication<'a, D: ParserDialect> {
    builder: &'a ParserDBBuilder<D>,
    parents: &'a [(ParentKind, ObjectName)],
    child_name: &'a str,
    child_object_name: &'a ObjectName,
    collations: &'a [super::CreatedCollationMetadata],
    catalog: &'a super::PostgresCatalog,
    search_path: &'a [(String, bool)],
}

impl<'a, D: ParserDialect> ParentApplication<'a, D> {
    fn new(
        builder: &'a ParserDBBuilder<D>,
        parents: &'a [(ParentKind, ObjectName)],
        child_name: &'a str,
        child_object_name: &'a ObjectName,
        collations: &'a [super::CreatedCollationMetadata],
        catalog: &'a super::PostgresCatalog,
        search_path: &'a [(String, bool)],
    ) -> Self {
        Self { builder, parents, child_name, child_object_name, collations, catalog, search_path }
    }
}

fn local_collation_conflict<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    column: &ColumnDef,
    inherited_metadata: &super::PreservedColumnMetadata<D>,
) -> Result<Option<Error>, Error> {
    let local_collation = super::stored_column_collation_name(column);
    let local_metadata = super::column_metadata_for_collations(
        context.builder,
        column,
        context.collations,
        context.catalog,
        context.search_path,
        &[],
    )?;
    if inherited_metadata.metadata.postgres_collation_matches(&local_metadata) != Some(false) {
        return Ok(None);
    }
    Ok(Some(Error::InheritedColumnCollationConflict {
        column_name: context.builder.variant().stored_name(&column.name).into_boxed_str(),
        child_table: context.child_name.to_string().into_boxed_str(),
        child_collation: local_collation
            .map_or_else(
                || "default".to_string(),
                |name| context.builder.variant().stored_object_name(name),
            )
            .into_boxed_str(),
        parent_table: parent_owning(context.builder, context.parents, &column.name)
            .unwrap_or_else(|| "a parent".to_string())
            .into_boxed_str(),
        parent_collation: inherited_metadata
            .collation
            .as_ref()
            .map_or_else(
                || "default".to_string(),
                |name| context.builder.variant().stored_object_name(name),
            )
            .into_boxed_str(),
        origin: crate::errors::InheritedColumnConflict::Declaration,
    }))
}

fn inherited_collation_conflict<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    column: &Ident,
    inherited_metadata: &super::PreservedColumnMetadata<D>,
    incoming_metadata: &super::PreservedColumnMetadata<D>,
) -> Option<Error> {
    if inherited_metadata.metadata.postgres_collation_matches(&incoming_metadata.metadata)
        != Some(false)
    {
        return None;
    }
    Some(Error::InheritedColumnCollationConflict {
        column_name: context.builder.variant().stored_name(column).into_boxed_str(),
        child_table: context.child_name.to_string().into_boxed_str(),
        child_collation: incoming_metadata
            .collation
            .as_ref()
            .map_or_else(
                || "default".to_string(),
                |name| context.builder.variant().stored_object_name(name),
            )
            .into_boxed_str(),
        parent_table: parent_owning(context.builder, context.parents, column)
            .unwrap_or_else(|| "a parent".to_string())
            .into_boxed_str(),
        parent_collation: inherited_metadata
            .collation
            .as_ref()
            .map_or_else(
                || "default".to_string(),
                |name| context.builder.variant().stored_object_name(name),
            )
            .into_boxed_str(),
        origin: crate::errors::InheritedColumnConflict::Parents,
    })
}

fn merge_local_columns<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    local_columns: &[ColumnDef],
    columns: &mut Vec<ColumnDef>,
    column_metadata: &[super::PreservedColumnMetadata<D>],
) -> Result<(), Error> {
    let case = context.builder.identifier_case();
    let same_column = |left: &Ident, right: &Ident| super::case_idents_match(left, right, case);
    for (index, column) in local_columns.iter().enumerate() {
        // Merging would fold a repeated entry into one column, which
        // PostgreSQL refuses before it reaches any parent.
        if local_columns[..index].iter().any(|earlier| same_column(&earlier.name, &column.name)) {
            return Err(Error::ColumnAlreadyExists {
                table_name: context
                    .builder
                    .variant()
                    .stored_object_name_last(context.child_object_name),
                column_name: context.builder.variant().stored_name(&column.name),
                declaration: true,
            });
        }
        if let Some(position) =
            columns.iter().position(|held| same_column(&held.name, &column.name))
        {
            if types_conflict(context.builder, &columns[position].data_type, &column.data_type) {
                return Err(Error::InheritedColumnTypeConflict {
                    column_name: context.builder.variant().stored_name(&column.name).into(),
                    child_table: context.child_name.into(),
                    child_type: column.data_type.to_string().into(),
                    parent_table: parent_owning(context.builder, context.parents, &column.name)
                        .unwrap_or_else(|| "a parent".to_string())
                        .into(),
                    parent_type: columns[position].data_type.to_string().into(),
                    origin: crate::errors::InheritedColumnConflict::Declaration,
                });
            }
            if !is_options_only(column)
                && let Some(inherited_metadata) =
                    inherited_column_metadata_for(&column.name, column_metadata, case)
                && let Some(error) = local_collation_conflict(context, column, inherited_metadata)?
            {
                return Err(error);
            }
            refuse_generation_kind(context, &columns[position], column)?;
            refuse_default_on_generated(context, &columns[position], column)?;
            columns[position] = merge_declarations(&columns[position], column);
        } else if let Some((_, root)) =
            context.parents.iter().find(|(kind, _)| *kind == ParentKind::PartitionOf)
        {
            // A partition declares no column of its own, only options on the
            // columns its root passes down.
            return Err(crate::errors::LookupError::ColumnNotFound {
                table_name: context.builder.variant().stored_object_name_last(
                    &resolve_parent(context.builder, root, context.child_name)?.name,
                ),
                column_name: context.builder.variant().stored_name(&column.name),
                site: crate::errors::ColumnLookupSite::Column,
            }
            .into());
        } else {
            columns.push(column.clone());
        }
    }
    Ok(())
}

/// Refuses a `DEFAULT` on an inherited generated column without a local
/// generation expression.
fn refuse_default_on_generated<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    received: &ColumnDef,
    written: &ColumnDef,
) -> Result<(), Error> {
    let generated = |column: &ColumnDef| {
        column.options.iter().any(|option| {
            matches!(option.option, ColumnOption::Generated { generation_expr: Some(_), .. })
        })
    };
    let defaulted =
        written.options.iter().any(|option| matches!(option.option, ColumnOption::Default(_)));
    if generated(received) && defaulted && !generated(written) {
        return Err(Error::DefaultOnInheritedGeneratedColumn {
            table_name: context
                .builder
                .variant()
                .stored_object_name_last(context.child_object_name),
            column_name: context.builder.variant().stored_name(&written.name),
        });
    }
    Ok(())
}

/// Refuses incompatible generated storage kinds in a child's declaration.
fn refuse_generation_kind<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    received: &ColumnDef,
    written: &ColumnDef,
) -> Result<(), Error> {
    if matches!(context.builder.variant(), crate::impls::SqlparserDialect::PostgreSql)
        && let Some(parent_mode) =
            crate::impls::generation_storage(received, context.builder.variant())
        && let Some(child_mode) =
            crate::impls::generation_storage(written, context.builder.variant())
        && parent_mode != child_mode
    {
        return Err(Error::InheritedGeneratedKindConflict {
            table_name: context.child_name.to_string(),
            column_name: context.builder.variant().stored_name(&written.name),
        });
    }
    Ok(())
}

/// What a table took from its parents rather than declaring itself.
#[derive(Default)]
pub(super) struct Inherited<D: ParserDialect> {
    /// The names of the columns received.
    pub(super) columns: Vec<String>,
    /// The rendering of each table constraint received.
    pub(super) constraints: Vec<String>,
    /// The rendering of each table constraint received unvalidated.
    pub(super) unvalidated_constraints: Vec<String>,
    /// Metadata copied with inherited columns.
    pub(super) column_metadata: Vec<super::PreservedColumnMetadata<D>>,
}

/// Copies the constraints a parent passes down into the child's list.
///
/// A requirement the child states on its own column is the child's own, and
/// the parent's spelling of it adds nothing. A check's copy drops the
/// qualifier naming the parent, and is still recognised as the parent's in
/// the form PostgreSQL stores, which drops it too. The other kinds are
/// compared whole and copied as written.
///
/// # Errors
///
/// Returns `Error::InheritedConstraintConflict` when a copy's name, if it
/// carries one, is already taken by a constraint it cannot merge with, which
/// PostgreSQL refuses.
fn copy_parent_constraints<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    kind: ParentKind,
    create_table: &Node<CreateTable, D>,
    parent: &CreateTable,
    taken: &mut Vec<Ident>,
    constraints: &mut Vec<TableConstraint>,
    child_name: &str,
) -> Result<(), Error> {
    let parent_qualifiers = TableQualifiers::dropped(builder, &parent.name);
    for constraint in &parent.constraints {
        if let TableConstraint::NotNull(not_null) = constraint
            && create_table.columns.iter().any(|declared| {
                super::case_idents_match(
                    &declared.name,
                    &not_null.column,
                    builder.identifier_case(),
                ) && super::states_not_null(declared)
            })
        {
            continue;
        }
        if holds_constraint(create_table, constraint)
            || constraints.iter().any(|held| is_copy_of(held, constraint))
        {
            continue;
        }
        let Some(mut copy) = received_constraint(builder, kind, create_table, constraint, taken)
        else {
            continue;
        };
        // A child holding an exact copy was merged above, so a name still
        // taken here belongs to a constraint the arriving one cannot merge
        // with.
        if let Some(name) = declared_name(&copy)
            && (create_table
                .constraints
                .iter()
                .any(|held| super::table_constraint_has_name(held, name))
                || constraints.iter().any(|held| super::table_constraint_has_name(held, name)))
        {
            return Err(Error::InheritedConstraintConflict {
                table_name: child_name.to_string(),
                constraint_name: builder.variant().stored_name(name),
                reason: if let Some(held) =
                    constraints.iter().find(|held| super::table_constraint_has_name(held, name))
                {
                    match (held, &copy) {
                        (TableConstraint::NotNull(_), TableConstraint::NotNull(_)) => {
                            crate::errors::InheritedConstraintConflictKind::NotNullNameReuse
                        }
                        (TableConstraint::NotNull(_), _) | (_, TableConstraint::NotNull(_)) => {
                            crate::errors::InheritedConstraintConflictKind::CatalogName
                        }
                        _ => crate::errors::InheritedConstraintConflictKind::Parents,
                    }
                } else {
                    constraint_conflict_reason(builder, create_table, &copy, true)
                },
            });
        }
        if let TableConstraint::Check(check) = &mut copy {
            parent_qualifiers.rewrite(check);
        }
        constraints.push(copy);
    }
    Ok(())
}

/// The refusal when an incoming check cannot merge with the child's check.
pub(super) fn constraint_conflict_reason<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &CreateTable,
    incoming: &TableConstraint,
    creating: bool,
) -> crate::errors::InheritedConstraintConflictKind {
    use crate::errors::InheritedConstraintConflictKind;
    if let TableConstraint::NotNull(incoming) = incoming {
        let no_inherit = table.constraints.iter().any(|held| {
            matches!(held, TableConstraint::NotNull(held) if held.no_inherit
                && super::case_idents_match(&held.column, &incoming.column, builder.identifier_case()))
        });
        return match (creating, no_inherit) {
            (true, true) => {
                InheritedConstraintConflictKind::NotNullNoInherit {
                    column_name: builder.variant().stored_name(&incoming.column),
                }
            }
            (false, true) => InheritedConstraintConflictKind::NotNullStatus,
            (true, false) => InheritedConstraintConflictKind::NotNullNameReuse,
            (false, false) => InheritedConstraintConflictKind::Definition,
        };
    }
    if creating
        && table.constraints.iter().any(|held| {
            matches!(held, TableConstraint::NotNull(_))
                && declared_name(held) == declared_name(incoming)
        })
    {
        return InheritedConstraintConflictKind::CatalogName;
    }
    let TableConstraint::Check(incoming) = incoming else {
        return InheritedConstraintConflictKind::Definition;
    };
    let inherited_expression = stored_expr(&incoming.expr);
    let no_inherit = table.constraints.iter().any(|constraint| {
        matches!(constraint, TableConstraint::Check(held)
            if held.no_inherit && held.name.as_ref().map(stored_name) == incoming.name.as_ref().map(stored_name)
                && stored_expr(&held.expr) == inherited_expression)
    });
    if no_inherit {
        if creating {
            InheritedConstraintConflictKind::InheritedNoInherit
        } else {
            InheritedConstraintConflictKind::LocalNoInherit
        }
    } else {
        InheritedConstraintConflictKind::Definition
    }
}

/// A `NOT NULL` a parent writes on the table states a requirement on the
/// child's column, which the child's copy of it carries the way a column
/// option would.
///
/// # Errors
///
/// Returns [`Error::ParentTableNotFound`] when a parent was never created.
fn apply_not_null_options<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parents: &[(ParentKind, ObjectName)],
    child_name: &str,
    columns: &mut [ColumnDef],
) -> Result<(), Error> {
    let case = builder.identifier_case();
    for (kind, parent_name) in parents {
        let parent = resolve_parent(builder, parent_name, child_name)?;
        for constraint in &parent.constraints {
            let TableConstraint::NotNull(not_null) = constraint else {
                continue;
            };
            if !passes_down(*kind, constraint) {
                continue;
            }
            for column in columns.iter_mut() {
                if super::case_idents_match(&column.name, &not_null.column, case)
                    && !column
                        .options
                        .iter()
                        .any(|held| matches!(held.option, ColumnOption::NotNull))
                {
                    column
                        .options
                        .push(ColumnOptionDef { name: None, option: ColumnOption::NotNull });
                }
            }
        }
    }
    Ok(())
}

/// Gives the node the columns and constraints its parents pass down, answering
/// what it took from a parent rather than declaring itself.
///
/// Runs while the `CREATE TABLE` statement is applied, which is when
/// PostgreSQL copies the parent's shape into the child. The parent's own node
/// is already complete by then, because a parent has to exist before the
/// table naming it, so a grandparent's columns arrive through the parent and
/// no separate walk up the chain is needed.
///
/// # Errors
///
/// Returns [`Error::ParentTableNotFound`] when a parent was never created and
/// [`Error::InheritedColumnTypeConflict`] when the child redeclares an
/// inherited column with a different type.
pub(super) fn apply_parents<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    create_table: &mut Node<CreateTable, D>,
    collations: &[super::CreatedCollationMetadata],
    catalog: &super::PostgresCatalog,
) -> Result<Inherited<D>, Error> {
    let child_name = builder.variant().stored_object_name_last(&create_table.name);
    bind_parents(builder, create_table)?;
    let parents: Vec<(ParentKind, ObjectName)> =
        parents_with_kind(create_table).map(|(kind, name)| (kind, name.clone())).collect();
    if parents.is_empty() {
        return Ok(Inherited::default());
    }

    let local_collations = locally_collated(create_table);

    let local = locally_declared(create_table);
    // The child is not in the stores yet, so the names it introduces itself
    // have to be spoken for before a generated one is built beside them.
    let mut taken: Vec<Ident> =
        super::relation_names_of(create_table).into_iter().map(|(_, name)| name.clone()).collect();
    let search_path: Vec<_> =
        builder.search_path().map(|(schema, quoted)| (schema.to_string(), quoted)).collect();

    let mut columns: Vec<ColumnDef> = Vec::new();
    let mut column_metadata: Vec<super::PreservedColumnMetadata<D>> = Vec::new();
    let mut constraints: Vec<TableConstraint> = Vec::new();
    let mut conflicting_defaults: Vec<Ident> = Vec::new();

    let context = ParentApplication::new(
        builder,
        &parents,
        &child_name,
        &create_table.name,
        collations,
        catalog,
        &search_path,
    );
    let case = builder.identifier_case();

    for (kind, parent_name) in &parents {
        let parent = resolve_parent(builder, parent_name, &child_name)?;
        let parent_qualifiers = TableQualifiers::dropped(builder, &parent.name);

        for column in &parent.columns {
            let Some(position) = columns
                .iter()
                .position(|held| super::case_idents_match(&held.name, &column.name, case))
            else {
                let mut inherited =
                    inherited_column(builder, *kind, create_table, column, &mut taken);
                parent_qualifiers.rewrite(&mut inherited);
                if let Some(metadata) =
                    inherited_column_metadata(builder, parent, column, &inherited)
                {
                    column_metadata.push(metadata);
                }
                columns.push(inherited);
                continue;
            };
            // A second parent declaring the same column merges into the one
            // already taken, keeping the position the first parent gave it.
            let mut incoming = inherited_column(builder, *kind, create_table, column, &mut taken);
            parent_qualifiers.rewrite(&mut incoming);
            merge_parent_column(
                &context,
                (parent, column),
                incoming,
                &mut columns[position],
                &column_metadata,
                &mut conflicting_defaults,
            )?;
        }

        copy_parent_constraints(
            builder,
            *kind,
            create_table,
            parent,
            &mut taken,
            &mut constraints,
            &child_name,
        )?;
    }

    merge_local_columns(&context, &create_table.columns, &mut columns, &column_metadata)?;
    refuse_unsettled_defaults(&context, &create_table.columns, &columns, &conflicting_defaults)?;
    apply_not_null_options(builder, &parents, &child_name, &mut columns)?;

    column_metadata.retain(|metadata| {
        !local_collations.iter().any(|local| {
            case.identifiers_match(
                &metadata.column_name,
                metadata.column_name_quoted,
                &local.value,
                local.quote_style.is_some(),
            )
        })
    });

    // Which columns and constraints came from a parent is not spelled by the
    // node once they join it, so the caller records it beside them, the way
    // `pg_attribute.attislocal` and `pg_constraint.conislocal` do.
    let inherited = Inherited {
        columns: columns
            .iter()
            .map(|column| &column.name)
            .filter(|name| {
                !local.iter().any(|declared| super::case_idents_match(declared, name, case))
            })
            .map(|name| name.value.clone())
            .collect(),
        constraints: constraints.iter().map(TableConstraint::to_string).collect(),
        unvalidated_constraints: unvalidated_copies(builder, &parents, &constraints),
        column_metadata,
    };

    create_table.columns = columns;
    create_table.constraints.extend(constraints);

    Ok(inherited)
}

/// The columns a table being created declares itself rather than receives.
///
/// Every column of a partition comes from its root, even one the partition
/// writes options on, as `pg_attribute.attislocal` records, so a partition
/// declares none.
fn locally_declared(create_table: &CreateTable) -> Vec<Ident> {
    if create_table.partition_of.is_some() {
        return Vec::new();
    }
    create_table.columns.iter().map(|column| column.name.clone()).collect()
}

/// The columns of a table being created that carry a collation of their own.
///
/// A `COLLATE` on an entry that names no type is ignored, so only a typed
/// column keeps one.
fn locally_collated(create_table: &CreateTable) -> Vec<Ident> {
    create_table
        .columns
        .iter()
        .filter(|column| {
            !is_options_only(column) && super::stored_column_collation_name(column).is_some()
        })
        .map(|column| column.name.clone())
        .collect()
}

/// Whether the option is one a column may state only once.
///
/// A check may be written any number of times, each becoming a constraint of
/// its own, so several stand together. Everything else describes the column and
/// a second one would contradict the first.
fn stated_once(option: &ColumnOption) -> bool {
    !matches!(option, ColumnOption::Check(_))
}

/// Merges the column a parent passes down with the child's redeclaration of it.
///
/// A redeclared column follows the same rule as an inherited one, because the
/// copy handed in here has already been filtered to what the link passes down.
/// The child's declaration wins on anything that can be stated only once, which
/// is what PostgreSQL leaves: a parent's default gives way to the child's,
/// while both checks stand under their own names.
///
/// An entry naming no type, as a `PARTITION OF` column entry does, keeps the
/// type and collation it receives, and PostgreSQL ignores a `COLLATE` written
/// on it.
fn merge_declarations(received: &ColumnDef, child: &ColumnDef) -> ColumnDef {
    let mut merged = child.clone();
    if is_options_only(child) {
        merged.data_type = received.data_type.clone();
        merged.options.retain(|option| !matches!(option.option, ColumnOption::Collation(_)));
    }

    for option in &received.options {
        let already_stated = if stated_once(&option.option) {
            merged.options.iter().any(|held| {
                core::mem::discriminant(&held.option) == core::mem::discriminant(&option.option)
            })
        } else {
            merged.options.iter().any(|held| held.option == option.option)
        };
        if !already_stated {
            merged.options.push(option.clone());
        }
    }

    merged
}

/// Refuses a column whose parents gave it different defaults or generation
/// expressions when the child states none of its own to settle them.
///
/// # Errors
///
/// Returns `Error::InheritedConflictingDefaults` for the first such column.
fn refuse_unsettled_defaults<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    local_columns: &[ColumnDef],
    columns: &[ColumnDef],
    conflicting_defaults: &[Ident],
) -> Result<(), Error> {
    let case = context.builder.identifier_case();
    let settles = |option: &ColumnOptionDef| {
        matches!(
            option.option,
            ColumnOption::Default(_) | ColumnOption::Generated { generation_expr: Some(_), .. }
        )
    };
    let Some(unsettled) = columns.iter().find(|column| {
        conflicting_defaults.iter().any(|name| super::case_idents_match(name, &column.name, case))
            && !local_columns.iter().any(|local| {
                super::case_idents_match(&local.name, &column.name, case)
                    && local.options.iter().any(settles)
            })
    }) else {
        return Ok(());
    };
    Err(Error::InheritedConflictingDefaults {
        table_name: context.child_name.to_string(),
        column_name: context.builder.variant().stored_name(&unsettled.name),
        generated: crate::impls::generation_storage(unsettled, context.builder.variant()).is_some(),
    })
}

/// Merges `column`, which `parent` passes down as `incoming`, into `held`,
/// the copy an earlier parent passed down, adding the `NOT NULL`, the checks
/// and the default `incoming` carries.
///
/// PostgreSQL merges two checks by name, so a check both parents name alike
/// is one check when its expressions agree. Two different defaults or
/// generation expressions leave the column's name in `conflicting_defaults`,
/// because the child may still settle them by stating its own.
///
/// # Errors
///
/// Returns the type, collation and generation conflicts PostgreSQL refuses,
/// and `Error::InheritedConstraintConflict` when the two parents give a check
/// the same name and different expressions.
fn merge_parent_column<D: ParserDialect>(
    context: &ParentApplication<'_, D>,
    (parent, column): (&CreateTable, &ColumnDef),
    incoming: ColumnDef,
    held: &mut ColumnDef,
    column_metadata: &[super::PreservedColumnMetadata<D>],
    conflicting_defaults: &mut Vec<Ident>,
) -> Result<(), Error> {
    let dialect = context.builder.variant();
    if types_conflict(context.builder, &held.data_type, &incoming.data_type) {
        return Err(Error::InheritedColumnTypeConflict {
            column_name: dialect.stored_name(&column.name).into(),
            child_table: context.child_name.into(),
            child_type: incoming.data_type.to_string().into(),
            parent_table: dialect.stored_object_name_last(&parent.name).into(),
            parent_type: held.data_type.to_string().into(),
            origin: crate::errors::InheritedColumnConflict::Parents,
        });
    }
    let case = context.builder.identifier_case();
    if let Some(inherited_metadata) =
        inherited_column_metadata_for(&column.name, column_metadata, case)
        && let Some(incoming_metadata) =
            inherited_column_metadata(context.builder, parent, column, column)
        && let Some(error) = inherited_collation_conflict(
            context,
            &column.name,
            inherited_metadata,
            &incoming_metadata,
        )
    {
        return Err(error);
    }
    if crate::impls::generation_storage(held, dialect)
        != crate::impls::generation_storage(&incoming, dialect)
    {
        return Err(Error::InheritedColumnGenerationConflict {
            table_name: context.child_name.to_string(),
            column_name: dialect.stored_name(&column.name),
        });
    }
    for option in incoming.options {
        let merged = match &option.option {
            ColumnOption::Default(expr)
            | ColumnOption::Generated { generation_expr: Some(expr), .. } => {
                let held_expr = held.options.iter().find_map(|held| {
                    match &held.option {
                        ColumnOption::Default(held_expr)
                        | ColumnOption::Generated { generation_expr: Some(held_expr), .. } => {
                            Some(held_expr)
                        }
                        _ => None,
                    }
                });
                if let Some(held_expr) = held_expr
                    && stored_expr(held_expr) != stored_expr(expr)
                    && !conflicting_defaults.contains(&held.name)
                {
                    conflicting_defaults.push(held.name.clone());
                }
                held_expr.is_some()
            }
            ColumnOption::NotNull => {
                held.options.iter().any(|held| matches!(held.option, ColumnOption::NotNull))
            }
            ColumnOption::Check(_) => {
                if let Some(name) = column_check_name(&option)
                    && let Some(same_name) = held.options.iter().find(|held| {
                        column_check_name(held)
                            .is_some_and(|held| stored_name(held) == stored_name(name))
                    })
                {
                    if !is_copy_of_option(same_name, &option) {
                        return Err(Error::InheritedConstraintConflict {
                            table_name: context.child_name.to_string(),
                            constraint_name: context.builder.variant().stored_name(name),
                            reason: crate::errors::InheritedConstraintConflictKind::Parents,
                        });
                    }
                    true
                } else {
                    held.options.iter().any(|held| is_copy_of_option(held, &option))
                }
            }
            _ => true,
        };
        if !merged {
            held.options.push(option);
        }
    }
    Ok(())
}

/// The name written on a check option of a column.
fn column_check_name(option: &ColumnOptionDef) -> Option<&Ident> {
    match &option.option {
        ColumnOption::Check(check) => option.name.as_ref().or(check.name.as_ref()),
        _ => None,
    }
}

/// Whether a column entry names no type, so it only adds options to a column
/// it receives, as the column entries of `PARTITION OF` do.
fn is_options_only(column: &ColumnDef) -> bool {
    matches!(column.data_type, DataType::Unspecified)
}

/// Names the parent a column reaches the child from, for the conflict message.
fn parent_owning<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    parents: &[(ParentKind, ObjectName)],
    column: &Ident,
) -> Option<String> {
    parents
        .iter()
        .filter_map(|(_, name)| builder.resolve_bound_table_name(name).ok().flatten())
        .find(|parent| {
            parent
                .columns
                .iter()
                .any(|held| super::case_idents_match(&held.name, column, builder.identifier_case()))
        })
        .map(|parent| builder.variant().stored_object_name_last(&parent.name))
}

/// Resolves a parent's written name through the current search path, for
/// the table `child_name` names.
pub(super) fn resolve_unbound_parent<'builder, D: ParserDialect>(
    builder: &'builder ParserDBBuilder<D>,
    parent_name: &ObjectName,
    child_name: &ObjectName,
) -> Result<&'builder Node<CreateTable, D>, Error> {
    builder.resolve_table_object_name(parent_name)?.ok_or_else(|| {
        if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, parent_name)
        {
            return Error::SchemaNotFound { schema_name };
        }
        match builder.relation_reached(parent_name) {
            Some((object_kind, _)) => {
                Error::InheritsFromNonTable {
                    table_name: builder.variant().stored_object_name_last(child_name),
                    parent_name: builder.variant().stored_object_name_last(parent_name),
                    object_kind,
                }
            }
            None => {
                Error::ParentTableNotFound {
                    parent_table: builder.variant().stored_object_name(parent_name),
                    child_table: builder.variant().stored_object_name_last(child_name),
                }
            }
        }
    })
}

/// Binds every parent a table being created names to the table it reaches
/// through the session's path, refusing an absent one, one PostgreSQL will
/// not link across temporary and permanent storage, a `PARTITION OF` parent
/// without a partition key, an `INHERITS` parent that has one or is itself a
/// partition, and one named twice. A partitioned table takes no `INHERITS`
/// parent at all.
fn bind_parents<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    create_table: &mut Node<CreateTable, D>,
) -> Result<(), Error> {
    if create_table.partition_by.is_some()
        && create_table.inherits.iter().flatten().next().is_some()
    {
        return Err(Error::PartitionedTableInherits {
            table_name: builder.variant().stored_object_name_last(&create_table.name),
        });
    }
    let child_temporary = create_table.is_temporary();
    let create_table: &mut CreateTable = create_table;
    let stored_child_name = || builder.variant().stored_object_name_last(&create_table.name);
    let case = builder.identifier_case();
    let mut bound: Vec<StoredTable> = Vec::new();
    let parents =
        create_table.inherits.iter_mut().flatten().map(|name| (ParentKind::Inherits, name)).chain(
            create_table.partition_of.iter_mut().map(|name| (ParentKind::PartitionOf, name)),
        );
    for (kind, parent_name) in parents {
        let parent = resolve_unbound_parent(builder, parent_name, &create_table.name)?;
        if parent.is_temporary() && !child_temporary {
            return Err(Error::PermanentRelationInheritsTemporary {
                table_name: stored_child_name(),
                parent_name: builder.variant().stored_object_name_last(&parent.name),
                partition: (kind == ParentKind::PartitionOf).then_some(false),
            });
        }
        if !parent.is_temporary() && child_temporary && kind == ParentKind::PartitionOf {
            return Err(Error::TemporaryPartitionOfPermanent {
                table_name: stored_child_name(),
                parent_name: builder.variant().stored_object_name_last(&parent.name),
                attach: false,
            });
        }
        match kind {
            ParentKind::PartitionOf if parent.partition_by.is_none() => {
                return Err(Error::ParentNotPartitioned {
                    table_name: stored_child_name(),
                    parent_name: builder.variant().stored_object_name_last(&parent.name),
                });
            }
            ParentKind::Inherits if parent.partition_by.is_some() => {
                return Err(Error::InheritsFromPartitionedTable {
                    table_name: stored_child_name(),
                    parent_name: builder.variant().stored_object_name_last(&parent.name),
                });
            }
            ParentKind::Inherits if parent.partition_of.is_some() => {
                return Err(Error::InheritsFromPartition {
                    table_name: stored_child_name(),
                    parent_name: builder.variant().stored_object_name_last(&parent.name),
                    altering: false,
                });
            }
            ParentKind::PartitionOf | ParentKind::Inherits => {}
        }
        if bound.iter().any(|earlier| earlier.matches(parent, case)) {
            return Err(Error::ParentRepeated {
                table_name: stored_child_name(),
                parent_name: builder.variant().stored_object_name_last(&parent.name),
            });
        }
        bound.push(StoredTable::of(parent));
        builder.bind_relation_reference(parent_name, super::stored_qualifier(&parent.name));
    }
    Ok(())
}

/// Resolves one parent name the child already bound.
fn resolve_parent<'builder, D: ParserDialect>(
    builder: &'builder ParserDBBuilder<D>,
    parent_name: &ObjectName,
    child_name: &str,
) -> Result<&'builder Node<CreateTable, D>, Error> {
    builder.resolve_bound_table_name(parent_name)?.ok_or_else(|| {
        if let Some(schema_name) = super::missing_schema::missing_schema_name(builder, parent_name)
        {
            return Error::SchemaNotFound { schema_name };
        }
        Error::ParentTableNotFound {
            parent_table: builder.variant().stored_object_name(parent_name),
            child_table: child_name.to_string(),
        }
    })
}

/// Whether the table receives the column from a parent rather than declaring
/// it.
pub(super) fn is_inherited_column<D: ParserDialect>(
    builder: &ParserDBBuilder<D>,
    table: &CreateTable,
    column: &Ident,
) -> bool {
    parent_names(table)
        .filter_map(|name| builder.resolve_bound_table_name(name).ok().flatten())
        .any(|parent| {
            parent
                .columns
                .iter()
                .any(|held| super::case_idents_match(&held.name, column, builder.identifier_case()))
        })
}
