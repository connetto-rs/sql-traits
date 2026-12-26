//! Writes that invalidate trigger-row facts.

use alloc::{borrow::Cow, string::String, vec::Vec};
use core::{cell::RefCell, convert::Infallible, ops::ControlFlow, ptr, slice};

use sqlparser::ast::{
    Action, Assignment, AssignmentTarget, CascadeOption, CopySource, DoUpdate, FromTable,
    FunctionSecurity, MergeAction, MergeUpdateExpr, MergeUpdateKind, ObjectName, OnConflict,
    OnConflictAction, OnInsert, ReferentialAction, Statement, TableFactor, TableObject,
    TriggerEvent, Visitor,
};

use super::{assigned::update_fires, keys::key_pairs};
use crate::{
    errors::LookupError,
    impls::sqlparser::{
        callee_path::{PathTrust, calls_path_changer},
        data_statement::{
            BodyPath, BodyWalk, RunTimeBody, reads_on_path, resolve_on_body_path, walk_body,
        },
        function_body::{body_calls, hex_strings_may_be_integers, run_time_path},
    },
    structs::{
        ActingRole, Deployment, EmbeddedSql, ParsedBody, RowWrite, WriteEffect, WriteLink,
        WrittenRelation,
    },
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

/// Whether the statements of definer chains can write a table, including
/// chains owned by another role.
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
    key.on_delete(database) == ReferentialAction::Cascade || updates_host::<DB>(key, database)
}

/// Whether an action of a key can update rows of its referencing table.
pub(super) fn updates_host<DB: DatabaseLike>(key: &DB::ForeignKey, database: &DB) -> bool {
    matches!(key.on_delete(database), ReferentialAction::SetNull | ReferentialAction::SetDefault)
        || matches!(
            key.on_update(database),
            ReferentialAction::Cascade | ReferentialAction::SetNull | ReferentialAction::SetDefault
        )
}

/// Finds definer roots whose statements, followed through calls and the
/// triggers their writes and referential actions fire, can write `table`.
///
/// What the actions of the foreign keys of `table` do to its rows is for the
/// caller to read from those keys.
pub(super) fn definer_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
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
        let reached = chain_writes(database, deployment, table, function, false, &mut Vec::new());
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
                chain_writes(database, deployment, table, function, true, &mut visited)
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

/// Whether a referential action fires `trigger`, which so runs as the table
/// owner.
fn cascade_fired<DB: DatabaseLike>(
    database: &DB,
    trigger: &DB::Trigger,
) -> Result<bool, LookupError> {
    let Relation::Table(fired) = trigger.relation(database)? else { return Ok(false) };
    let family = table_family(database, &fired)?;
    let mut writes = TableWrites { inserts: false, deletes: false, truncates: false, set: None };
    for member in family.iter() {
        for key in member.foreign_keys(database)? {
            writes.deletes |= key.on_delete(database) == ReferentialAction::Cascade;
            if updates_host::<DB>(key, database) {
                writes.set.get_or_insert_default().extend(key.host_columns(database)?);
            }
        }
    }
    writes.fire(database, trigger, &family)
}

/// Whether the statements that do `effect` to `fired` fire `trigger` of that
/// table.
fn statement_fired<DB: DatabaseLike>(
    database: &DB,
    trigger: &DB::Trigger,
    fired: &DB::Table,
    effect: &WriteEffect,
) -> Result<bool, LookupError> {
    let assigned = effect.assigned.as_deref();
    let set = if assigned.is_some_and(<[String]>::is_empty) {
        None
    } else {
        Some(fired.columns(database)?.filter(|column| rewrites(assigned, *column)).collect())
    };
    TableWrites {
        inserts: effect.inserts,
        deletes: effect.deletes,
        truncates: effect.truncates,
        set,
    }
    .fire(database, trigger, &table_family(database, &fired)?)
}

/// What writes do to a table family.
struct TableWrites<'db, DB: DatabaseLike> {
    inserts: bool,
    deletes: bool,
    truncates: bool,
    /// The columns their updates set, `None` without an update.
    set: Option<Vec<&'db DB::Column>>,
}

impl<DB: DatabaseLike> TableWrites<'_, DB> {
    /// Whether they fire `trigger` of a table of `family`. An update of a
    /// partitioned table may move a row to another partition, deleting it
    /// from one and inserting it into the other.
    fn fire(
        &self,
        database: &DB,
        trigger: &DB::Trigger,
        family: &[&DB::Table],
    ) -> Result<bool, LookupError> {
        let moves = self.set.is_some() && family.iter().copied().any(TableLike::is_partitioned);
        for event in trigger.events() {
            let fires = match event {
                TriggerEvent::Insert => self.inserts || moves,
                TriggerEvent::Delete => self.deletes || moves,
                TriggerEvent::Update(listed) => {
                    match &self.set {
                        Some(set) => update_fires(database, family, listed, set)?,
                        None => false,
                    }
                }
                TriggerEvent::Truncate => self.truncates,
            };
            if fires {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// One function of a write chain.
enum ChainStep<'s, 'db, DB: DatabaseLike> {
    /// The function's body, or a call or trigger it reaches, cannot be read.
    Unreadable,
    /// The function's own writes.
    Writes {
        /// What it writes.
        link: &'s WriteLink<'db, DB>,
        /// Whether a referential action started the chain to this function.
        cascaded: bool,
    },
}

/// Reads `function` anew as one link of a write chain, as
/// [`DatabaseLike::write_link`] describes.
pub(crate) fn write_link<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
) -> Option<WriteLink<'db, DB>> {
    read_link(database, function, PathTrust::Nothing).or_else(|| {
        let trusted = RefCell::default();
        let link = read_link(database, function, PathTrust::Recording(&trusted))?;
        Some(WriteLink { trusted: Cow::Owned(trusted.into_inner()), ..link })
    })
}

/// Reads `function` as one link of a write chain, with the functions `trust`
/// covers keeping the path of its body.
fn read_link<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
    trust: PathTrust<'_>,
) -> Option<WriteLink<'db, DB>> {
    let (tables, effects) = function_writes(database, function, trust)?;
    let referencing = referencing_tables(database, &tables, has_writing_action::<DB>).ok()?;
    let mut next: Vec<_> = body_calls(function, database, trust)
        .ok()?
        .into_iter()
        .filter(|callee| callee.target_name().schema() != Some("pg_catalog"))
        .map(|callee| (callee, false))
        .collect();
    for trigger in database.triggers() {
        let Relation::Table(fired) = trigger.relation(database).ok()? else { continue };
        let cascade = referencing.iter().any(|written| ptr::eq(*written, fired))
            && cascade_fired(database, trigger).ok()?;
        let started = cascade
            || match effects.iter().find(|(written, _)| ptr::eq(*written, fired)) {
                Some((_, effect)) => statement_fired(database, trigger, fired, effect).ok()?,
                None => false,
            };
        if started {
            next.push((trigger.function(database)?, cascade));
        }
    }
    let effects = effects.into_iter().map(|(table, effect)| (table, Cow::Owned(effect))).collect();
    Some(WriteLink { tables, effects, referencing, next, trusted: Cow::Borrowed(&[]) })
}

/// Visits `function` and each function its calls and the triggers its writes
/// fire reach, once for each of `cascaded`, until `visit` breaks. A function
/// `deployment` declares to touch no table is no step, and a link trusting
/// one it does not declare is unreadable.
fn walk_chain<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
    visit: &mut impl FnMut(ChainStep<'_, 'db, DB>) -> ControlFlow<()>,
) -> ControlFlow<()> {
    if deployment.declares_touching_no_table(function)
        || visited.iter().any(|(seen, foreign)| ptr::eq(*seen, function) && *foreign == cascaded)
    {
        return ControlFlow::Continue(());
    }
    visited.push((function, cascaded));
    let Some(link) = database.write_link(function).filter(|link| {
        link.trusted.iter().all(|name| deployment.declares_name_touching_no_table(name))
    }) else {
        return visit(ChainStep::Unreadable);
    };
    visit(ChainStep::Writes { link: &link, cascaded })?;
    for (next, cascade) in link.next {
        walk_chain(database, deployment, next, cascaded || cascade, visited, visit)?;
    }
    ControlFlow::Continue(())
}

/// The tables the statements of `function` write and what they do to the
/// rows of each, with the functions `trust` covers keeping the path, or
/// `None` when the body or a target cannot be read.
#[expect(clippy::type_complexity, reason = "a pair of the two lists a body walk collects")]
fn function_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    function: &'db DB::Function,
    trust: PathTrust<'_>,
) -> Option<(Vec<&'db DB::Table>, Vec<(&'db DB::Table, WriteEffect)>)> {
    let body = function.parsed_body(database).ok()?;
    let path = run_time_path(function, database).ok()?;
    let bound = matches!(
        &body,
        ParsedBody::Atomic(_)
            | ParsedBody::Return(_)
            | ParsedBody::Expression(_)
            | ParsedBody::Select(_)
    );
    let mut targets = Targets { trust, ..Targets::new(database, path, bound) };
    let result = match &body {
        ParsedBody::Statements(statements) | ParsedBody::Atomic(statements) => {
            walk_body(
                &function.stored_name(),
                RunTimeBody::Sql(statements),
                &mut targets,
                hex_strings_may_be_integers(database),
            )
        }
        ParsedBody::PlPgSql(block) => {
            walk_body(
                &function.stored_name(),
                RunTimeBody::PlPgSql(block),
                &mut targets,
                hex_strings_may_be_integers(database),
            )
        }
        ParsedBody::Expression(expression) | ParsedBody::Return(expression) => {
            targets.scan(expression.as_ref());
            Ok(())
        }
        ParsedBody::Select(select) => {
            targets.scan(select.as_ref());
            Ok(())
        }
    };
    (result.is_ok() && !targets.uncertain).then_some((targets.tables, targets.effects))
}

/// The strongest reach of a statement writing `table` among those of
/// `function`, the functions it calls and the triggers its writes and their
/// referential actions fire. An unreadable chain counts as
/// [`Reach::Foreign`].
fn chain_writes<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    table: &'db DB::Table,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
) -> Reach {
    let mut reached = Reach::None;
    let (ControlFlow::Continue(()) | ControlFlow::Break(())) =
        walk_chain(database, deployment, function, cascaded, visited, &mut |step| {
            reached = reached.max(match step {
                ChainStep::Unreadable => Reach::Foreign,
                ChainStep::Writes { link, cascaded } => {
                    if link.tables.iter().any(|written| ptr::eq(*written, table)) {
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

/// Adds to `effects` what the chain `function` starts does to the rows of
/// `table`. An unreadable step may do anything.
fn chain_effects<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
    table: &'db DB::Table,
    function: &'db DB::Function,
    cascaded: bool,
    visited: &mut Vec<(&'db DB::Function, bool)>,
    effects: &mut OwnerEffects,
) {
    let (ControlFlow::Continue(()) | ControlFlow::Break(())) =
        walk_chain(database, deployment, function, cascaded, visited, &mut |step| {
            let ChainStep::Writes { link, .. } = step else {
                *effects = OwnerEffects::unknown();
                return ControlFlow::Break(());
            };
            for (written, effect) in &link.effects {
                if !ptr::eq(*written, table) {
                    continue;
                }
                effects.inserts |= effect.inserts;
                assign(&mut effects.changed, effect.assigned.as_deref());
            }
            if effects.changed.is_none() && effects.inserts {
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

/// Collects the tables reaching `written` through foreign keys `follows`
/// accepts, with their partition and inheritance relatives.
fn referencing_tables<'db, DB: DatabaseLike>(
    database: &'db DB,
    written: &[&'db DB::Table],
    follows: impl Fn(&DB::ForeignKey, &DB) -> bool,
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
                if follows(key, database) && ptr::eq(key.referenced_table(database)?, parent) {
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
    deployment: &Deployment,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
) -> Result<bool, LookupError> {
    if rule_writes(database, table) || definer_writes(database, deployment, table, role)?.any {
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
    /// What a write that cannot be read may do.
    fn unknown() -> Self {
        Self { changed: None, inserts: true }
    }

    /// What writes past `role`'s own grants may do to the stored rows of
    /// `table`. A rewrite rule writing the table, an unreadable chain and a
    /// view over another view may change every column and insert.
    pub(super) fn of<'db, DB: DatabaseLike>(
        database: &'db DB,
        deployment: &Deployment,
        table: &'db DB::Table,
        role: ActingRole<'db, DB::Role>,
    ) -> Result<Self, LookupError> {
        if rule_writes(database, table) {
            return Ok(Self::unknown());
        }
        let mut effects = Self { changed: Some(Vec::new()), inserts: false };
        for function in database.functions() {
            if function.security_mode() == FunctionSecurity::Definer {
                chain_effects(
                    database,
                    deployment,
                    table,
                    function,
                    false,
                    &mut Vec::new(),
                    &mut effects,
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
                    deployment,
                    table,
                    function,
                    true,
                    &mut visited,
                    &mut effects,
                );
            } else {
                effects = Self::unknown();
            }
        }
        for view in owner_views(database, table, role)? {
            let privileges = view.privileges(role, database)?;
            match view.updatable_base(database)?.map(|base| base.relation) {
                Some(WrittenRelation::Table { table: written, columns, .. })
                    if ptr::eq(written, table) =>
                {
                    effects.inserts |= privileges.insert.on_any_column();
                    let assigned: Vec<String> = columns
                        .iter()
                        .enumerate()
                        .filter(|(position, _)| privileges.update.on_column(*position))
                        .filter_map(|(_, column)| {
                            column.map(|column| column.stored_column_name().into_owned())
                        })
                        .collect();
                    assign(&mut effects.changed, Some(&assigned));
                }
                Some(WrittenRelation::View { .. })
                    if privileges.insert.on_any_column() || privileges.update.on_any_column() =>
                {
                    effects = Self::unknown();
                }
                _ => {}
            }
        }
        Ok(effects)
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
    deployment: &Deployment,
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
    let owner = OwnerEffects::of(database, deployment, table, role)?;
    let privileges = table.privileges(role, database)?;
    if fresh.iter().any(|column| privileges.update.on_column(*column) || owner.changes(*column)) {
        return Ok(true);
    }
    let every: Vec<&DB::Column> = table.columns(database)?.collect();
    let rewritten = table.trigger_assigned_columns(RowWrite::Update(&every), database)?;
    if fresh.iter().any(|column| rewritten.as_ref().is_none_or(|assigned| assigned.assigns(column)))
        && (privileges.update.on_any_column()
            || owner.updates()
            || updated_by_keys(database, deployment, table, role, unsettled)?)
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
        if !copied.is_empty()
            && changes_columns(database, deployment, parent, &copied, role, unsettled)?
        {
            return Ok(true);
        }
        if matches!(
            key.on_delete(database),
            ReferentialAction::SetNull | ReferentialAction::SetDefault
        ) && deletes_rows(database, deployment, parent, role, unsettled)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether a referential action of `table` may update one of its rows: an
/// `ON UPDATE` action when a write `role` reaches changes a referenced
/// column, or an `ON DELETE SET NULL` or `SET DEFAULT` when one deletes a
/// referenced row.
fn updated_by_keys<'db, DB: DatabaseLike>(
    database: &'db DB,
    deployment: &Deployment,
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
            if changes_columns(database, deployment, parent, &referenced, role, unsettled)? {
                return Ok(true);
            }
        }
        if matches!(
            key.on_delete(database),
            ReferentialAction::SetNull | ReferentialAction::SetDefault
        ) && deletes_rows(database, deployment, parent, role, unsettled)?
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
    deployment: &Deployment,
    table: &'db DB::Table,
    role: ActingRole<'db, DB::Role>,
    unsettled: &mut Unsettled<'db, DB>,
) -> Result<bool, LookupError> {
    if unsettled.iter().any(|(seen, held)| ptr::eq(*seen, table) && held.is_none()) {
        return Ok(false);
    }
    unsettled.push((table, None));
    if table_family(database, &table)?.len() > 1 || owner_writes(database, deployment, table, role)?
    {
        return Ok(true);
    }
    let privileges = table.privileges(role, database)?;
    if privileges.delete || privileges.truncate {
        return Ok(true);
    }
    for key in table.foreign_keys(database)? {
        if key.on_delete(database) == ReferentialAction::Cascade
            && deletes_rows(database, deployment, key.referenced_table(database)?, role, unsettled)?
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
    /// Which functions with an unreadable body keep the path.
    trust: PathTrust<'path>,
    bound: bool,
    tables: Vec<&'db DB::Table>,
    /// What the statements do to each of `tables`.
    effects: Vec<(&'db DB::Table, WriteEffect)>,
    uncertain: bool,
}

impl<'db, 'path, DB: DatabaseLike> Targets<'db, 'path, DB> {
    /// Targets resolved under `path`, as bound at creation when `bound`.
    fn new(database: &'db DB, path: BodyPath<'path>, bound: bool) -> Self {
        Self {
            database,
            path,
            trust: PathTrust::Nothing,
            bound,
            tables: Vec::new(),
            effects: Vec::new(),
            uncertain: false,
        }
    }

    /// Walks every mutation target without an early exit.
    fn scan<N: Walk + ?Sized>(&mut self, node: &N) {
        match walk(node, self) {
            ControlFlow::Continue(()) => {}
            ControlFlow::Break(never) => match never {},
        }
    }

    /// Records a target with what the statement does to it, or refuses a
    /// target that cannot be resolved.
    fn target(&mut self, name: &ObjectName, effect: &WriteEffect) {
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
            self.record(member, effect);
        }
    }

    /// Adds `effect` to what the statements do to `table`.
    fn record(&mut self, table: &'db DB::Table, effect: &WriteEffect) {
        if !self.tables.iter().any(|seen| ptr::eq(*seen, table)) {
            self.tables.push(table);
        }
        if let Some((_, held)) = self.effects.iter_mut().find(|(seen, _)| ptr::eq(*seen, table)) {
            held.inserts |= effect.inserts;
            held.deletes |= effect.deletes;
            held.truncates |= effect.truncates;
            assign(&mut held.assigned, effect.assigned.as_deref());
        } else {
            self.effects.push((table, effect.clone()));
        }
    }

    /// Records the truncation of every table referencing a truncated one, as
    /// `TRUNCATE ... CASCADE` does whatever the actions of the keys.
    fn truncate_referencing(&mut self, effect: &WriteEffect) -> Result<(), LookupError> {
        let truncated: Vec<_> = self
            .effects
            .iter()
            .filter(|(_, held)| held.truncates)
            .map(|(table, _)| *table)
            .collect();
        for table in referencing_tables(self.database, &truncated, |_, _| true)? {
            self.record(table, effect);
        }
        Ok(())
    }

    /// Records the named table of a mutation target.
    fn factor(&mut self, factor: &TableFactor, effect: &WriteEffect) {
        if let TableFactor::Table { name, .. } = factor {
            self.target(name, effect);
        } else {
            self.uncertain = true;
        }
    }
}

/// The stored names of the columns `assignments` assign, `None` when one
/// target cannot be read. A target of several parts, such as a field of a
/// composite column, counts as assigning each.
fn assigned_columns(assignments: &[Assignment]) -> Option<Vec<String>> {
    let mut columns = Vec::new();
    for assignment in assignments {
        let names = match &assignment.target {
            AssignmentTarget::ColumnName(name) => slice::from_ref(name),
            AssignmentTarget::Tuple(names) => names.as_slice(),
        };
        for name in names {
            for part in &name.0 {
                let part = part.as_ident()?;
                columns.push(
                    normalize_identifier(&part.value, part.quote_style.is_some()).into_owned(),
                );
            }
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
                        self.target(
                            name,
                            &WriteEffect {
                                inserts: true,
                                deletes: insert.replace_into,
                                truncates: false,
                                assigned,
                            },
                        );
                    }
                    _ => self.uncertain = true,
                }
            }
            Statement::Update(update) => {
                let effect = WriteEffect {
                    assigned: assigned_columns(&update.assignments),
                    ..WriteEffect::none()
                };
                self.factor(&update.table.relation, &effect);
            }
            Statement::Delete(delete) => {
                let effect = WriteEffect { deletes: true, ..WriteEffect::none() };
                if delete.tables.is_empty() {
                    let (FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables)) =
                        &delete.from;
                    for table in tables {
                        self.factor(&table.relation, &effect);
                    }
                } else {
                    for table in &delete.tables {
                        self.target(table, &effect);
                    }
                }
            }
            Statement::Truncate(truncate) => {
                let effect = WriteEffect { truncates: true, ..WriteEffect::none() };
                for table in &truncate.table_names {
                    self.target(&table.name, &effect);
                }
                if truncate.cascade == Some(CascadeOption::Cascade) {
                    self.uncertain |= self.truncate_referencing(&effect).is_err();
                }
            }
            Statement::Merge(merge) => {
                let mut effect = WriteEffect::none();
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
                        MergeAction::Delete { .. } => effect.deletes = true,
                        MergeAction::DoNothing { .. } => {}
                    }
                }
                self.factor(&merge.table, &effect);
            }
            Statement::Copy { to: false, source: CopySource::Table { table_name, .. }, .. } => {
                self.target(table_name, &WriteEffect { inserts: true, ..WriteEffect::none() });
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
        calls_path_changer(&sql, self.database, self.trust)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

    use super::OwnerEffects;
    use crate::{
        structs::{ActingRole, Deployment, ParserDB},
        traits::{DatabaseLike, ParserDialect, TableLike},
    };

    /// Asserts whether the writes past the grants of `PUBLIC` leave the rows
    /// of `runs` in `sql` alone, or may do anything to them.
    #[expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]
    fn assert_untouched(
        dialect: &'static dyn ParserDialect<ParserDB>,
        sql: &str,
        deployment: &Deployment,
        untouched: bool,
    ) {
        let database = ParserDB::parse(dialect, sql).expect("the schema parses");
        let runs = database.tables().find(|table| table.table_name() == "runs").expect("a table");
        let effects = OwnerEffects::of(&database, deployment, runs, ActingRole::Public)
            .expect("the schema reads");
        assert_eq!(effects.changed, untouched.then(Vec::new), "{sql}");
        assert_eq!(effects.inserts, !untouched, "{sql}");
    }

    /// A definer function that cannot be read may do anything to a table
    /// unless the deployment declares that it touches none.
    #[test]
    #[expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]
    fn an_unreadable_definer_does_anything_unless_declared() {
        let sql = "CREATE TABLE runs (id INT);
             CREATE FUNCTION same_unit(TEXT, TEXT) RETURNS BOOLEAN
                 LANGUAGE c SECURITY DEFINER AS 'units', 'same_unit';";
        let deployment = Deployment::new("app", ["app"], []).expect("a valid deployment");
        assert_untouched(&PostgreSqlDialect {}, sql, &deployment, false);
        let declaring = deployment.with_functions_touching_no_table(["same_unit"]);
        assert_untouched(&PostgreSqlDialect {}, sql, &declaring, true);
    }

    /// A trigger running statements of its own may do anything to a table
    /// when a referential action fires it.
    #[test]
    #[expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]
    fn a_cascaded_trigger_without_a_function_does_anything() {
        let deployment = Deployment::new("app", ["app"], []).expect("a valid deployment");
        for (action, untouched) in [("ON DELETE CASCADE", false), ("", true)] {
            let sql = alloc::format!(
                "CREATE TABLE runs (id INT PRIMARY KEY);
                 CREATE TABLE steps (run_id INT REFERENCES runs (id) {action});
                 CREATE TRIGGER logged AFTER DELETE ON steps BEGIN SELECT 1; END;"
            );
            assert_untouched(&SQLiteDialect {}, &sql, &deployment, untouched);
        }
    }
}
