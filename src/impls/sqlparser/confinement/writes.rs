//! Writes that invalidate trigger-row facts.

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::{convert::Infallible, ops::ControlFlow, ptr, slice};

use sqlparser::ast::{
    Action, Assignment, AssignmentTarget, CopySource, DoUpdate, FromTable, FunctionSecurity,
    MergeAction, MergeUpdateExpr, MergeUpdateKind, ObjectName, OnConflict, OnConflictAction,
    OnInsert, ReferentialAction, Statement, TableFactor, TableObject, TriggerEvent, TriggerPeriod,
    Visitor,
};

use super::{keys::key_pairs, record::fires_per_row, sites::Kinds, terms::unreadable_body};
use crate::{
    errors::LookupError,
    impls::sqlparser::{
        callee_path::calls_path_changer,
        data_statement::{
            BodyPath, BodyWalk, RunTimeBody, reads_on_path, resolve_on_body_path, walk_body,
        },
        function_body::{SqlBody, hex_strings_may_be_integers, run_time_path, sql_body},
    },
    structs::{ActingRole, EmbeddedSql, WrittenRelation},
    traits::{
        ColumnGrantLike, ColumnLike, DatabaseLike, ForeignKeyLike, FunctionLike, GrantLike,
        Relation, RoleLike, RuleLike, TableGrantLike, TableLike, TriggerLike, ViewLike,
        role::privilege_holders,
    },
    utils::{
        identifier_resolution::normalize_identifier,
        object_name::resolve_bound_relation_object_name,
        walk::{Walk, walk},
    },
};

/// Whether definer chains can write a table, including chains owned by another
/// role.
#[derive(Default)]
pub(super) struct DefinerWrites {
    pub(super) any: bool,
    pub(super) foreign: bool,
}

/// The strongest ownership boundary a write path crosses.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Reach {
    None,
    Direct,
    Foreign,
}

/// Collects transitive partition and inheritance relatives while borrowing a
/// standalone table.
pub(super) fn table_family<'db, 'table, DB: DatabaseLike>(
    database: &'db DB,
    table: &'table &'db DB::Table,
) -> Result<Cow<'table, [&'db DB::Table]>, LookupError> {
    let mut family: Cow<'table, [&'db DB::Table]> = Cow::Borrowed(slice::from_ref(table));
    let mut position = 0;
    while position < family.len() {
        let member: &'db DB::Table = family[position];
        let relatives = member
            .partition_root(database)?
            .into_iter()
            .chain(member.inherits_from(database)?)
            .chain(member.partitions(database)?)
            .chain(member.inheritors(database)?);
        for relative in relatives {
            if !family.iter().any(|seen| ptr::eq(*seen, relative)) {
                family.to_mut().push(relative);
            }
        }
        position += 1;
    }
    Ok(family)
}

/// Whether a key can issue an owner-run write to its referencing table.
fn has_writing_action<DB: DatabaseLike>(key: &DB::ForeignKey, database: &DB) -> bool {
    [key.on_delete(database), key.on_update(database)].into_iter().any(|action| {
        matches!(
            action,
            ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
        )
    })
}

/// Finds definer roots whose transitive writes can reach `table`.
pub(super) fn definer_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
) -> Result<DefinerWrites, LookupError> {
    let mut writes = DefinerWrites::default();
    for function in database.functions() {
        if function.security_mode() != FunctionSecurity::Definer {
            continue;
        }
        let same_owner = match role {
            ActingRole::Declared(role) => {
                function.owner(database)?.is_some_and(|owner| owner == role.stored_name())
            }
            ActingRole::Public => false,
        };
        if writes.foreign {
            break;
        }
        let reached = chain_writes(database, table, function, false, &mut Vec::new());
        writes.any |= reached != Reach::None;
        writes.foreign |= reached == Reach::Foreign || (!same_owner && reached == Reach::Direct);
    }
    if !writes.foreign {
        let mut visited = Vec::new();
        for trigger in database.triggers() {
            if !cascade_fired(database, trigger)? {
                continue;
            }
            let reached = trigger.function(database).map_or(Reach::Foreign, |function| {
                chain_writes(database, table, function, true, &mut visited)
            });
            if reached != Reach::None {
                writes.any = true;
                writes.foreign = true;
                break;
            }
        }
    }
    Ok(writes)
}

/// Whether `trigger` fires on a table a referential action writes, and so
/// runs as the table owner.
fn cascade_fired<DB: DatabaseLike>(
    database: &DB,
    trigger: &DB::Trigger,
) -> Result<bool, LookupError> {
    let Relation::Table(fired) = trigger.relation(database)? else { return Ok(false) };
    for member in table_family(database, &fired)?.iter() {
        if member.foreign_keys(database)?.any(|key| has_writing_action::<DB>(key, database)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What the statements of a body do to the rows of one table they write.
struct Effect {
    /// Whether they may insert rows.
    inserts: bool,
    /// The stored names of the columns their updates assign, `None` for
    /// every column.
    assigned: Option<Vec<String>>,
}

/// One function of a write chain.
enum ChainStep<'s, 'db, DB: DatabaseLike> {
    /// The function's body, or a call or trigger it reaches, cannot be read.
    Unreadable,
    /// The function's own writes.
    Writes {
        /// The tables its statements write.
        tables: &'s [&'db DB::Table],
        /// What its statements do to each table they insert into or update.
        effects: &'s [(&'db DB::Table, Effect)],
        /// The tables the referential actions of those writes reach.
        referencing: &'s [&'db DB::Table],
        /// Whether a referential action started the chain to this function.
        cascaded: bool,
    },
}

/// One function of a write chain as [`walk_chain`] reads it.
struct ChainLink<'db, DB: DatabaseLike> {
    /// The tables its statements write.
    tables: Vec<&'db DB::Table>,
    /// What its statements do to each table they insert into or update.
    effects: Vec<(&'db DB::Table, Effect)>,
    /// The tables the referential actions of those writes reach.
    referencing: Vec<&'db DB::Table>,
    /// The functions it calls and those of the triggers its writes fire,
    /// each with whether a referential action fires it.
    next: Vec<(&'db DB::Function, bool)>,
}

/// Reads `function` as one link of a write chain, or `None` when its body,
/// a call or a trigger its writes fire cannot be read.
fn chain_link<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
) -> Option<ChainLink<'db, DB>> {
    let (tables, effects) = function_writes(database, function)?;
    let referencing = cascade_tables(database, &tables).ok()?;
    let mut next: Vec<_> = function
        .referenced_functions(database)
        .ok()?
        .into_iter()
        .filter(|callee| callee.target_name().schema() != Some("pg_catalog"))
        .map(|callee| (callee, false))
        .collect();
    for trigger in database.triggers() {
        let Relation::Table(fired) = trigger.relation(database).ok()? else { continue };
        let cascade = referencing.iter().any(|written| ptr::eq(*written, fired));
        if cascade || tables.iter().any(|written| ptr::eq(*written, fired)) {
            next.push((trigger.function(database)?, cascade));
        }
    }
    Some(ChainLink { tables, effects, referencing, next })
}

/// Visits `function` and each function its calls and the triggers its writes
/// fire reach, once for each of `cascaded`, until `visit` breaks.
fn walk_chain<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
    visit: &mut impl FnMut(ChainStep<'_, 'db, DB>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if visited.iter().any(|(seen, foreign)| ptr::eq(*seen, function) && *foreign == cascaded) {
        return ControlFlow::Continue(());
    }
    visited.push((function, cascaded));
    let Some(link) = chain_link(database, function) else {
        return visit(ChainStep::Unreadable);
    };
    visit(ChainStep::Writes {
        tables: &link.tables,
        effects: &link.effects,
        referencing: &link.referencing,
        cascaded,
    })?;
    for (next, cascade) in link.next {
        walk_chain(database, next, cascaded || cascade, visited, visit)?;
    }
    ControlFlow::Continue(())
}

/// The tables the statements of `function` write and what they do to the
/// rows of each, or `None` when the body or a target cannot be read.
#[expect(clippy::type_complexity, reason = "a pair of the two lists a body walk collects")]
fn function_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
) -> Option<(Vec<&'db DB::Table>, Vec<(&'db DB::Table, Effect)>)> {
    let body = sql_body(function, database).ok()?;
    let path = run_time_path(function, database).ok()?;
    let bound = matches!(
        &body,
        SqlBody::Atomic(_) | SqlBody::Return(_) | SqlBody::Expression(_) | SqlBody::Select(_)
    );
    let mut targets = Targets::new(database, path, bound);
    let result = match &body {
        SqlBody::Statements(statements) | SqlBody::Atomic(statements) => {
            walk_body(
                &function.stored_name(),
                RunTimeBody::Sql(statements),
                &mut targets,
                hex_strings_may_be_integers(database),
            )
        }
        SqlBody::PlPgSql(block) => {
            walk_body(
                &function.stored_name(),
                RunTimeBody::PlPgSql(block),
                &mut targets,
                hex_strings_may_be_integers(database),
            )
        }
        SqlBody::Expression(expression) => {
            targets.scan(*expression);
            Ok(())
        }
        SqlBody::Return(expression) => {
            targets.scan(expression.as_ref());
            Ok(())
        }
        SqlBody::Select(select) => {
            targets.scan(*select);
            Ok(())
        }
    };
    (result.is_ok() && !targets.uncertain).then_some((targets.tables, targets.effects))
}

/// Follows calls and triggers fired by writes, refusing unreadable chains.
fn chain_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
) -> Reach {
    let mut reached = Reach::None;
    let (ControlFlow::Continue(()) | ControlFlow::Break(())) =
        walk_chain(database, function, cascaded, visited, &mut |step| {
            reached = reached.max(match step {
                ChainStep::Unreadable => Reach::Foreign,
                ChainStep::Writes { tables, referencing, cascaded, .. } => {
                    if referencing.iter().any(|written| ptr::eq(*written, table)) {
                        Reach::Foreign
                    } else if tables.iter().any(|written| ptr::eq(*written, table)) {
                        if cascaded { Reach::Foreign } else { Reach::Direct }
                    } else {
                        Reach::None
                    }
                }
            });
            if reached == Reach::Foreign {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
    reached
}

/// Adds to `changed` the columns of `table` the updates of the chain
/// `function` starts assign, and sets `inserts` when one of its statements
/// may insert into it. An unreadable step changes every column and may
/// insert.
fn chain_effects<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
    changed: &mut Option<Vec<String>>,
    inserts: &mut bool,
) {
    let (ControlFlow::Continue(()) | ControlFlow::Break(())) =
        walk_chain(database, function, cascaded, visited, &mut |step| {
            let ChainStep::Writes { effects, .. } = step else {
                *changed = None;
                *inserts = true;
                return ControlFlow::Break(());
            };
            for (written, effect) in effects {
                if !ptr::eq(*written, table) {
                    continue;
                }
                *inserts |= effect.inserts;
                assign(changed, effect.assigned.as_deref());
            }
            if changed.is_none() && *inserts {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
}

/// Adds `assigned` to `changed`, `None` standing for every column.
fn assign(changed: &mut Option<Vec<String>>, assigned: Option<&[String]>) {
    let (Some(fields), Some(assigned)) = (changed.as_mut(), assigned) else {
        *changed = None;
        return;
    };
    for column in assigned {
        if !fields.contains(column) {
            fields.push(column.clone());
        }
    }
}

/// Collects referencing tables reachable through writing referential actions.
fn cascade_tables<'db, DB: DatabaseLike>(
    database: &'db DB,
    written: &[&'db DB::Table],
) -> Result<Vec<&'db DB::Table>, LookupError> {
    let mut cascades = Vec::new();
    let mut position = 0;
    while position < written.len() + cascades.len() {
        let parent = if position < written.len() {
            written[position]
        } else {
            cascades[position - written.len()]
        };
        position += 1;
        for child in database.tables() {
            if cascades.iter().any(|seen| ptr::eq(*seen, child)) {
                continue;
            }
            for key in child.foreign_keys(database)? {
                if has_writing_action::<DB>(key, database)
                    && ptr::eq(key.referenced_table(database)?, parent)
                {
                    cascades.extend(table_family(database, &child)?.iter().copied());
                    break;
                }
            }
        }
    }
    Ok(cascades)
}

/// Whether foreign-owner views bypass policies or let the acting role
/// rewrite or insert rows of the table.
#[derive(Default)]
pub(super) struct ViewWrites {
    pub(super) bypasses: bool,
    pub(super) rewrites: bool,
    pub(super) inserts: bool,
}

/// Finds owner-run views reaching `table` and the acting role's write grants on
/// them.
pub(super) fn view_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
) -> Result<ViewWrites, LookupError> {
    let holders: Vec<_> = match role {
        ActingRole::Declared(role) => privilege_holders(role, database).collect(),
        ActingRole::Public => Vec::new(),
    };
    let mut writes = ViewWrites::default();
    for view in owner_views(database, table, role)? {
        writes.bypasses = true;
        let granted = |command: fn(&Action) -> bool| {
            database.table_grants().any(|grant| {
                grants_command(grant, database, &holders, command)
                    && grant.relations(database).any(|relation| matches!(relation, Relation::View(granted) if ptr::eq(granted, view)))
            }) || database.column_grants().any(|grant| {
                grants_command(grant, database, &holders, command)
                    && matches!(grant.relation(database), Some(Relation::View(granted)) if ptr::eq(granted, view))
            })
        };
        writes.rewrites |=
            granted(|action| matches!(action, Action::Update { .. } | Action::Delete));
        writes.inserts |= granted(|action| matches!(action, Action::Insert { .. }));
    }
    Ok(writes)
}

/// The views `role` does not own that run as their owner, over definitions
/// reading `table`.
fn owner_views<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
) -> Result<Vec<&'db DB::View>, LookupError> {
    let mut views = Vec::new();
    for view in database.views() {
        if view.is_security_invoker() {
            continue;
        }
        let owner = view.owner(database)?;
        if matches!(role, ActingRole::Declared(role) if owner.is_some_and(|owner| owner == role.stored_name()))
        {
            continue;
        }
        let reads = reads_on_path(view.definition(), database, None)?;
        if reads.tables.iter().any(|read| ptr::eq(*read, table)) {
            views.push(view);
        }
    }
    Ok(views)
}

/// Whether a grant gives a privilege holder or `PUBLIC` a command `command`
/// accepts.
fn grants_command<DB: DatabaseLike>(
    grant: &impl GrantLike<DB = DB>,
    database: &DB,
    holders: &[&DB::Role],
    command: fn(&Action) -> bool,
) -> bool {
    (grant.applies_to_public() || holders.iter().any(|holder| grant.applies_to_role(holder)))
        && (grant.is_all_privileges() || grant.privileges(database).any(command))
}

/// Each column, or with `None` the deletion of rows, of a table a search for
/// reachable writes has asked about, so that a cycle of referential actions
/// ends.
pub(super) type Unsettled<'db, DB> =
    Vec<(&'db <DB as DatabaseLike>::Table, Option<&'db <DB as DatabaseLike>::Column>)>;

/// Whether a write past `role`'s own grants may reach `table`: an owner-run
/// definer chain, a rewrite rule, or an owner-run view the role may write
/// through.
fn owner_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
) -> Result<bool, LookupError> {
    if rule_writes(database, table) || definer_writes(database, table, role)?.any {
        return Ok(true);
    }
    let views = view_writes(database, table, role)?;
    Ok(views.rewrites || views.inserts)
}

/// What writes past `role`'s own grants may do to the stored rows of a
/// table: rewrite rules, owner-run definer chains and the chains referential
/// actions start, and owner-run views the role may write through.
pub(super) struct OwnerEffects {
    /// The stored names of the columns they may change, `None` for every
    /// column.
    changed: Option<Vec<String>>,
    /// Whether they may insert rows.
    pub(super) inserts: bool,
}

impl OwnerEffects {
    /// What writes past `role`'s own grants may do to the stored rows of
    /// `table`. A rewrite rule writing the table, an unreadable chain and a
    /// view over another view may change every column and insert.
    pub(super) fn of<'db, DB: DatabaseLike>(
        database: &'db DB,
        table: &'db DB::Table,
        role: ActingRole<'db, DB::Role>,
    ) -> Result<Self, LookupError> {
        if rule_writes(database, table) {
            return Ok(Self { changed: None, inserts: true });
        }
        let mut changed = Some(Vec::new());
        let mut inserts = false;
        for function in database.functions() {
            if function.security_mode() == FunctionSecurity::Definer {
                chain_effects(
                    database,
                    table,
                    function,
                    false,
                    &mut Vec::new(),
                    &mut changed,
                    &mut inserts,
                );
            }
        }
        let mut visited = Vec::new();
        for trigger in database.triggers() {
            if !cascade_fired(database, trigger)? {
                continue;
            }
            if let Some(function) = trigger.function(database) {
                chain_effects(
                    database,
                    table,
                    function,
                    true,
                    &mut visited,
                    &mut changed,
                    &mut inserts,
                );
            } else {
                changed = None;
                inserts = true;
            }
        }
        for view in owner_views(database, table, role)? {
            let privileges = view.privileges(role, database)?;
            match view.updatable_base(database)?.map(|base| base.relation) {
                Some(WrittenRelation::Table { table: written, columns, .. })
                    if ptr::eq(written, table) =>
                {
                    inserts |= privileges.insert.on_any_column();
                    let assigned: Vec<String> = columns
                        .iter()
                        .enumerate()
                        .filter(|(position, _)| privileges.update.on_column(*position))
                        .filter_map(|(_, column)| {
                            column.map(|column| column.stored_column_name().into_owned())
                        })
                        .collect();
                    assign(&mut changed, Some(&assigned));
                }
                Some(WrittenRelation::View { .. })
                    if privileges.insert.on_any_column() || privileges.update.on_any_column() =>
                {
                    changed = None;
                    inserts = true;
                }
                _ => {}
            }
        }
        Ok(Self { changed, inserts })
    }

    /// Whether they may change `column`.
    fn changes<C: ColumnLike>(&self, column: &C) -> bool {
        rewrites(self.changed.as_deref(), column)
    }

    /// Whether they may update a row at all.
    fn updates(&self) -> bool {
        self.changed.as_ref().is_none_or(|changed| !changed.is_empty())
    }
}

/// Whether `column` is among `fields`, `None` standing for every column.
fn rewrites<C: ColumnLike>(fields: Option<&[String]>, column: &C) -> bool {
    fields.is_none_or(|fields| fields.iter().any(|field| *field == column.stored_column_name()))
}

/// Whether a write `role` reaches may change one of `columns` of a stored
/// row of `table`: the role's own `UPDATE` of the column, a write past its
/// grants, a `BEFORE UPDATE` row trigger rewriting the column of a row a
/// write may update, or a referential action of `table` writing the column
/// when a reachable write changes the referenced column it copies or
/// deletes the referenced row. A table with partitions or inheritance
/// relatives counts as changed.
pub(super) fn changes_columns<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    columns: &[&'db DB::Column],
    role: ActingRole<'db, DB::Role>,
    unsettled: &mut Unsettled<'db, DB>,
) -> Result<bool, LookupError> {
    let mut fresh = Vec::new();
    for &column in columns {
        if !unsettled.iter().any(|(seen, held)| {
            ptr::eq(*seen, table) && held.is_some_and(|held| ptr::eq(held, column))
        }) {
            unsettled.push((table, Some(column)));
            fresh.push(column);
        }
    }
    if fresh.is_empty() {
        return Ok(false);
    }
    if table_family(database, &table)?.len() > 1 {
        return Ok(true);
    }
    let owner = OwnerEffects::of(database, table, role)?;
    let privileges = table.privileges(role, database)?;
    if fresh.iter().any(|column| privileges.update.on_column(*column) || owner.changes(*column)) {
        return Ok(true);
    }
    let rewritten = trigger_rewrites(database, table)?;
    if fresh.iter().any(|column| rewrites(rewritten.as_deref(), *column))
        && (privileges.update.on_any_column()
            || owner.updates()
            || updated_by_keys(database, table, role, unsettled)?)
    {
        return Ok(true);
    }
    for key in table.foreign_keys(database)? {
        let pairs = key_pairs(database, key)?;
        let written: Vec<_> = pairs
            .iter()
            .filter(|(host, _)| fresh.iter().any(|column| ptr::eq(*column, *host)))
            .map(|(_, referenced)| *referenced)
            .collect();
        if written.is_empty() {
            continue;
        }
        let parent = key.referenced_table(database)?;
        let copied = match key.on_update(database) {
            ReferentialAction::Cascade => written,
            ReferentialAction::SetNull | ReferentialAction::SetDefault => {
                pairs.iter().map(|(_, referenced)| *referenced).collect()
            }
            _ => Vec::new(),
        };
        if !copied.is_empty() && changes_columns(database, parent, &copied, role, unsettled)? {
            return Ok(true);
        }
        if matches!(
            key.on_delete(database),
            ReferentialAction::SetNull | ReferentialAction::SetDefault
        ) && deletes_rows(database, parent, role, unsettled)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// The stored names of the columns of `table` its `BEFORE UPDATE` row
/// triggers may rewrite, `None` for every column: a trigger whose function
/// is no readable PL/pgSQL body, writes `NEW` as a whole or returns another
/// row rewrites every column.
fn trigger_rewrites<DB: DatabaseLike>(
    database: &DB,
    table: &DB::Table,
) -> Result<Option<Vec<String>>, LookupError> {
    let mut rewritten = Vec::new();
    for trigger in database.triggers() {
        if trigger.timing() != Some(TriggerPeriod::Before)
            || !fires_per_row(trigger.orientation())
            || !trigger.events().iter().any(|event| matches!(event, TriggerEvent::Update(_)))
            || !matches!(trigger.relation(database)?, Relation::Table(fired) if ptr::eq(fired, table))
        {
            continue;
        }
        let Some(function) = trigger.function(database) else { return Ok(None) };
        let body = match function.plpgsql_sites(database) {
            Ok(body) => body,
            Err(error) if unreadable_body(&error) => return Ok(None),
            Err(error) => return Err(error),
        };
        let Some(kinds) = body.block().map(Kinds::of) else { return Ok(None) };
        let (true, Some(fields)) = (kinds.returns_new, kinds.rewritten) else { return Ok(None) };
        rewritten.extend(fields);
    }
    Ok(Some(rewritten))
}

/// Whether a referential action of `table` may update one of its rows: an
/// `ON UPDATE` action when a write `role` reaches changes a referenced
/// column, or an `ON DELETE SET NULL` or `SET DEFAULT` when one deletes a
/// referenced row.
fn updated_by_keys<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
    unsettled: &mut Unsettled<'db, DB>,
) -> Result<bool, LookupError> {
    for key in table.foreign_keys(database)? {
        let parent = key.referenced_table(database)?;
        if matches!(
            key.on_update(database),
            ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
        ) {
            let referenced: Vec<_> =
                key_pairs(database, key)?.iter().map(|(_, referenced)| *referenced).collect();
            if changes_columns(database, parent, &referenced, role, unsettled)? {
                return Ok(true);
            }
        }
        if matches!(
            key.on_delete(database),
            ReferentialAction::SetNull | ReferentialAction::SetDefault
        ) && deletes_rows(database, parent, role, unsettled)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a write `role` reaches may delete a stored row of `table`: the
/// role's own `DELETE` or `TRUNCATE`, a write past its grants, or an
/// `ON DELETE CASCADE` of `table` when a reachable write deletes the
/// referenced row. A table with partitions or inheritance relatives counts
/// as deleted from.
pub(super) fn deletes_rows<'db, DB: DatabaseLike>(
    database: &'db DB,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
    unsettled: &mut Unsettled<'db, DB>,
) -> Result<bool, LookupError> {
    if unsettled.iter().any(|(seen, held)| ptr::eq(*seen, table) && held.is_none()) {
        return Ok(false);
    }
    unsettled.push((table, None));
    if table_family(database, &table)?.len() > 1 || owner_writes(database, table, role)? {
        return Ok(true);
    }
    let privileges = table.privileges(role, database)?;
    if privileges.delete || privileges.truncate {
        return Ok(true);
    }
    for key in table.foreign_keys(database)? {
        if key.on_delete(database) == ReferentialAction::Cascade
            && deletes_rows(database, key.referenced_table(database)?, role, unsettled)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a rewrite rule may write `table`.
pub(super) fn rule_writes<DB: DatabaseLike>(database: &DB, table: &DB::Table) -> bool {
    for rule in database.rules() {
        let mut targets = Targets::new(database, BodyPath::Database, true);
        targets.scan(rule.action());
        if targets.uncertain || targets.tables.iter().any(|written| ptr::eq(*written, table)) {
            return true;
        }
    }
    false
}

/// Resolves mutation targets under the path in force at each statement.
struct Targets<'db, 'path, DB: DatabaseLike> {
    database: &'db DB,
    path: BodyPath<'path>,
    bound: bool,
    tables: Vec<&'db DB::Table>,
    /// What the statements do to each table they insert into or update.
    effects: Vec<(&'db DB::Table, Effect)>,
    uncertain: bool,
}

impl<'db, 'path, DB: DatabaseLike> Targets<'db, 'path, DB> {
    /// Targets resolved under `path`, as bound at creation when `bound`.
    fn new(database: &'db DB, path: BodyPath<'path>, bound: bool) -> Self {
        Self { database, path, bound, tables: Vec::new(), effects: Vec::new(), uncertain: false }
    }

    /// Walks every mutation target without an early exit.
    fn scan<N: Walk + ?Sized>(&mut self, node: &N) {
        match walk(node, self) {
            ControlFlow::Continue(()) => {}
            ControlFlow::Break(never) => match never {},
        }
    }

    /// Records a target with what the statement does to its rows, or
    /// refuses a target whose effects are unknown.
    fn target(&mut self, name: &ObjectName, effect: Option<&Effect>) {
        let resolved = if self.bound {
            resolve_bound_relation_object_name(name, self.database)
        } else {
            resolve_on_body_path(name, self.database, &self.path)
        };
        let family = match &resolved {
            Ok(Some(Relation::Table(table))) => table_family(self.database, table).ok(),
            _ => None,
        };
        let Some(tree) = family else {
            self.uncertain = true;
            return;
        };
        for member in tree.iter() {
            if !self.tables.iter().any(|seen| ptr::eq(*seen, *member)) {
                self.tables.push(*member);
            }
            let Some(effect) = effect else { continue };
            if let Some((_, held)) =
                self.effects.iter_mut().find(|(seen, _)| ptr::eq(*seen, *member))
            {
                held.inserts |= effect.inserts;
                assign(&mut held.assigned, effect.assigned.as_deref());
            } else {
                self.effects.push((
                    *member,
                    Effect { inserts: effect.inserts, assigned: effect.assigned.clone() },
                ));
            }
        }
    }

    /// Records the named table of a mutation target.
    fn factor(&mut self, factor: &TableFactor, effect: Option<&Effect>) {
        if let TableFactor::Table { name, .. } = factor {
            self.target(name, effect);
        } else {
            self.uncertain = true;
        }
    }
}

/// The stored names of the columns `assignments` assign, `None` when one
/// target cannot be read.
fn assigned_columns(assignments: &[Assignment]) -> Option<Vec<String>> {
    let mut columns = Vec::new();
    for assignment in assignments {
        let names = match &assignment.target {
            AssignmentTarget::ColumnName(name) => slice::from_ref(name),
            AssignmentTarget::Tuple(names) => names.as_slice(),
        };
        for name in names {
            let column = name.0.last()?.as_ident()?;
            columns.push(
                normalize_identifier(&column.value, column.quote_style.is_some()).into_owned(),
            );
        }
    }
    Some(columns)
}

impl<DB: DatabaseLike> Visitor for Targets<'_, '_, DB> {
    type Break = Infallible;

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        match statement {
            Statement::Insert(insert) => {
                let assigned = match &insert.on {
                    Some(
                        OnInsert::DuplicateKeyUpdate(assignments)
                        | OnInsert::OnConflict(OnConflict {
                            action: OnConflictAction::DoUpdate(DoUpdate { assignments, .. }),
                            ..
                        }),
                    ) => assigned_columns(assignments),
                    _ => Some(Vec::new()),
                };
                match &insert.table {
                    TableObject::TableName(name) => {
                        self.target(name, Some(&Effect { inserts: true, assigned }));
                    }
                    _ => self.uncertain = true,
                }
            }
            Statement::Update(update) => {
                let effect =
                    Effect { inserts: false, assigned: assigned_columns(&update.assignments) };
                self.factor(&update.table.relation, Some(&effect));
            }
            Statement::Delete(delete) => {
                if delete.tables.is_empty() {
                    let (FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables)) =
                        &delete.from;
                    for table in tables {
                        self.factor(&table.relation, None);
                    }
                } else {
                    for table in &delete.tables {
                        self.target(table, None);
                    }
                }
            }
            Statement::Merge(merge) => {
                let mut effect = Effect { inserts: false, assigned: Some(Vec::new()) };
                for clause in &merge.clauses {
                    match &clause.action {
                        MergeAction::Insert(_) => effect.inserts = true,
                        MergeAction::Update(MergeUpdateExpr {
                            kind: MergeUpdateKind::Set(assignments),
                            ..
                        }) => {
                            assign(&mut effect.assigned, assigned_columns(assignments).as_deref());
                        }
                        MergeAction::Update(_) => effect.assigned = None,
                        _ => {}
                    }
                }
                self.factor(&merge.table, Some(&effect));
            }
            Statement::Copy { to: false, source: CopySource::Table { table_name, .. }, .. } => {
                self.target(
                    table_name,
                    Some(&Effect { inserts: true, assigned: Some(Vec::new()) }),
                );
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

impl<'path, DB: DatabaseLike> BodyWalk<'path> for Targets<'_, 'path, DB> {
    type SavedPath = BodyPath<'path>;

    fn save_path(&self) -> Self::SavedPath {
        self.path.clone()
    }

    fn restore_path(&mut self, saved: Self::SavedPath) {
        self.path = saved;
    }

    fn set_path(&mut self, path: BodyPath<'path>) {
        self.path = path;
    }

    fn walk(&mut self, sql: EmbeddedSql<'_>) -> Result<(), LookupError> {
        self.scan(&sql);
        Ok(())
    }

    fn calls_path_changer(&self, sql: EmbeddedSql<'_>) -> bool {
        calls_path_changer(&sql, self.database)
    }
}
