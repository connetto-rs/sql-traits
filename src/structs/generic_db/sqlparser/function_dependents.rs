//! The objects of the schema holding a stored function, an operator or a
//! collation, which PostgreSQL names when it refuses to drop it and takes
//! along under `CASCADE`.

use alloc::{
    string::{String, ToString},
    sync::Arc,
};
use core::{convert::Infallible, ops::ControlFlow};

use sqlparser::ast::{ColumnOption, CreateFunction, CreatePolicy, CreateTrigger, Ident};

use super::{
    IndexSlot, ParserDBBuilder, StoredTable,
    collations::{self, Collation},
    constraint_names::{self, Position},
    function_argument_types, inheritance, partition_keys, rules, views,
};
use crate::{
    errors::{Error, ObjectKind},
    impls::SqlparserDialect,
    structs::{
        OperatorRow, TableAttribute,
        metadata::{ExpressionCalls, operator_node_count},
    },
    traits::{DomainLike, IndexLike, UserDefinedTypeLike},
    utils::{
        call_sites::{call_reaches, for_each_call},
        walk::Walk,
    },
};

/// An object holding a function or an operator, by its kind and the name a
/// refusal gives it.
pub(super) type Dependent = (ObjectKind, String);

/// Where an object holding a function or an operator sits, which is what
/// taking it along under `CASCADE` needs.
pub(super) enum Held {
    /// The default of the column of the table.
    ColumnDefault(StoredTable, Ident),
    /// The column of the table, declared by the table itself, whose generation
    /// expression or collation holds what is dropped.
    Column(StoredTable, Ident),
    /// The check at the position in the table, its own rather than one a
    /// parent passes down.
    Check(StoredTable, Position),
    /// The index stored at the slot.
    Index(IndexSlot),
    /// The exclusion constraint at the position of the table's constraint
    /// list.
    Exclusion(StoredTable, usize),
    /// The unique constraint at the position of the table's constraint list,
    /// whose key calls the function.
    UniqueKey(StoredTable, usize),
    /// The table whose partition key calls the function.
    PartitionedTable(StoredTable),
    /// A view, a materialized view, a rule or a calling function, which goes
    /// with what reads it.
    Reader(views::Dependent),
    /// The policy.
    Policy(Arc<CreatePolicy>),
    /// The trigger.
    Trigger(Arc<CreateTrigger>),
    /// The check at the position of the constraint list of the domain at the
    /// position among the stored domains.
    DomainCheck(usize, usize),
    /// The domain at the position among the stored domains, whose default or
    /// collation holds what is dropped.
    Domain(usize),
    /// The attribute of the composite type at the position.
    Attribute(usize, Ident),
    /// The user-defined type at the position, which runs the function.
    Type(usize),
}

/// The first object holding a function, with the name a refusal gives it.
pub(super) struct Holder {
    /// How a refusal names the object.
    pub(super) named: Dependent,
    /// Where the object sits.
    pub(super) held: Held,
}

impl Holder {
    /// The holder `held`, named `name` of `kind`.
    const fn new(kind: ObjectKind, name: String, held: Held) -> Self {
        Self { named: (kind, name), held }
    }

    /// The reader `reader`, named as `dialect`'s engine stores it.
    fn reader(reader: views::Dependent, dialect: SqlparserDialect) -> Self {
        Self::new(reader.kind(), reader.stored_name(dialect), Held::Reader(reader))
    }
}

/// What a statement drops that a stored expression may hold.
pub(super) enum Dropped<'d> {
    /// The function `function`, the statement dropping every function of
    /// `dropping` with it.
    Function { function: &'d CreateFunction, dropping: &'d [Arc<CreateFunction>] },
    /// The operators of these rows.
    Operators(&'d [OperatorRow]),
    /// The collation.
    Collation(&'d Collation),
}

/// How far a walk over the parts of a node has come, in calls and in
/// operator nodes.
#[derive(Default)]
struct Cursor {
    calls: usize,
    operators: usize,
}

impl Dropped<'_> {
    /// Whether `node`, whose record is `calls`, holds what is dropped, a
    /// function compared by node.
    fn is_held_by<N: Walk + ?Sized>(
        &self,
        calls: &ExpressionCalls<CreateFunction>,
        node: &N,
    ) -> bool {
        match self {
            Self::Function { function, .. } => {
                calls.functions().any(|called| core::ptr::eq(called, *function))
            }
            Self::Operators(rows) => calls.applies(rows),
            Self::Collation(collation) => collation.is_written_in(node),
        }
    }

    /// Whether `part`, the next part of the node whose record is `calls`
    /// past `cursor`, holds what is dropped, `cursor` moving past it.
    fn is_held_in<N: Walk + ?Sized>(
        &self,
        calls: &ExpressionCalls<CreateFunction>,
        cursor: &mut Cursor,
        part: &N,
    ) -> bool {
        match self {
            Self::Function { function, .. } => {
                let count = call_count(part);
                let held = calls.sites().skip(cursor.calls).take(count).any(|reached| {
                    reached.iter().any(|called| core::ptr::eq(Arc::as_ptr(called), *function))
                });
                cursor.calls += count;
                held
            }
            Self::Operators(rows) => {
                let count = operator_node_count(part);
                let held = calls.applies_in(cursor.operators..cursor.operators + count, rows);
                cursor.operators += count;
                held
            }
            Self::Collation(collation) => collation.is_written_in(part),
        }
    }
}

impl ParserDBBuilder {
    /// The first object, but the functions in `dropping` the same statement
    /// drops, that still calls or runs the stored function `dropped`.
    ///
    /// Every call PostgreSQL binds holds the function it reached when it was
    /// written, so the comparison is by node, and a body calling its own
    /// function does not hold it in place. A trigger holds the name of the
    /// function it runs, which reaches a function taking no arguments.
    pub(super) fn function_dependent(
        &self,
        dropped: &CreateFunction,
        dropping: &[Arc<CreateFunction>],
    ) -> Option<Dependent> {
        self.function_holder(dropped, dropping).map(|holder| holder.named)
    }

    /// The first object, but the functions in `dropping`, that still calls
    /// or runs the stored function `dropped`, with where it sits.
    pub(super) fn function_holder(
        &self,
        dropped: &CreateFunction,
        dropping: &[Arc<CreateFunction>],
    ) -> Option<Holder> {
        self.holder(&Dropped::Function { function: dropped, dropping })
    }

    /// The first object applying an operator of `rows`, with where it sits.
    ///
    /// An expression holds the operators its applications selected when it
    /// was stored, which a later operator matching better leaves in place.
    pub(super) fn operator_holder(&self, rows: &[OperatorRow]) -> Option<Holder> {
        if rows.is_empty() {
            return None;
        }
        self.holder(&Dropped::Operators(rows))
    }

    /// The first object whose stored definition names `collation`, with where
    /// it sits.
    pub(super) fn collation_holder(&self, collation: &Collation) -> Option<Holder> {
        // A table goes with a column its partition key reads, which dropping
        // the column would refuse.
        let keyed = self.columns().iter().find_map(|(column, metadata, _)| {
            let table = TableAttribute::table(column.as_ref());
            (metadata.postgres_resolution().is_some_and(|named| collation.is_target(&named))
                && partition_keys::reads_column(
                    table,
                    &column.attribute().name,
                    self.identifier_case(),
                ))
            .then(|| {
                Holder::new(
                    ObjectKind::Table,
                    self.dialect().stored_object_name(&table.name),
                    Held::PartitionedTable(StoredTable::of(table)),
                )
            })
        });
        keyed.or_else(|| self.holder(&Dropped::Collation(collation)))
    }

    /// The first object holding what `dropped` names, with where it sits.
    fn holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        self.table_holder(dropped).or_else(|| self.object_holder(dropped))
    }

    /// The first part of a table holding `dropped`, among its checks, its
    /// columns' defaults and generation expressions, its indexes, its unique
    /// and exclusion constraints and its partition key.
    ///
    /// A check or a generated column a parent passes down goes with the
    /// parent's, so only a table's own are holders.
    fn table_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        for (check, metadata) in self.check_constraints() {
            let table = TableAttribute::table(check.as_ref());
            let own = dropped
                .is_held_by(metadata.calls(), check.attribute().expr.as_ref())
                .then(|| constraint_names::check_slot(table, check.attribute()))
                .flatten()
                .filter(|slot| !constraint_names::receives_check(self, table, *slot));
            let Some(slot) = own else {
                continue;
            };
            // A dialect giving unnamed constraints no name leaves the check
            // known by how it is written.
            let name = constraint_names::check_name(self, table, check.attribute())
                .unwrap_or_else(|| check.attribute().to_string());
            return Some(Holder::new(
                ObjectKind::CheckConstraint,
                alloc::format!("{}.{name}", self.dialect().stored_object_name(&table.name)),
                Held::Check(StoredTable::of(table), slot.position()),
            ));
        }
        self.column_holder(dropped)
            .or_else(|| self.index_holder(dropped))
            .or_else(|| self.unique_key_holder(dropped))
            .or_else(|| self.exclusion_or_key_holder(dropped))
    }

    /// The first column holding `dropped`, in its collation, its default or
    /// its generation expression.
    fn column_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        for (column, metadata, _) in self.columns() {
            let table = TableAttribute::table(column.as_ref());
            let declared = column.attribute();
            let name = || {
                alloc::format!(
                    "{}.{}",
                    self.dialect().stored_object_name(&table.name),
                    self.dialect().stored_name(&declared.name)
                )
            };
            if let Dropped::Collation(collation) = dropped
                && metadata.postgres_resolution().is_some_and(|named| collation.is_target(&named))
                && !inheritance::is_inherited_column(self, table, &declared.name)
            {
                return Some(Holder::new(
                    ObjectKind::Column,
                    name(),
                    Held::Column(StoredTable::of(table), declared.name.clone()),
                ));
            }
            let mut cursor = Cursor::default();
            for option in &declared.options {
                let held = dropped.is_held_in(metadata.calls(), &mut cursor, &option.option);
                let holder = match option.option {
                    // A column's check is a constraint of its own.
                    ColumnOption::Check(_) => continue,
                    ColumnOption::Default(_) => {
                        Holder::new(
                            ObjectKind::ColumnDefault,
                            name(),
                            Held::ColumnDefault(StoredTable::of(table), declared.name.clone()),
                        )
                    }
                    _ if inheritance::is_inherited_column(self, table, &declared.name) => continue,
                    _ => {
                        Holder::new(
                            ObjectKind::Column,
                            name(),
                            Held::Column(StoredTable::of(table), declared.name.clone()),
                        )
                    }
                };
                if held {
                    return Some(holder);
                }
            }
        }
        None
    }

    /// The first exclusion constraint or partition key holding `dropped`.
    fn exclusion_or_key_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        for (table, metadata, _) in self.tables() {
            let held_exclusion =
                table.constraints.iter().enumerate().find_map(|(position, constraint)| {
                    let sqlparser::ast::TableConstraint::Exclude(exclusion) = constraint else {
                        return None;
                    };
                    self.exclusion_indices()
                        .iter()
                        .any(|(index, metadata)| {
                            core::ptr::eq(index.constraint().attribute(), exclusion)
                                && dropped.is_held_by(metadata.calls(), exclusion)
                        })
                        .then_some((exclusion, position))
                });
            if let Some((exclusion, position)) = held_exclusion {
                // An exclusion constraint is backed by an index of its name.
                let name = constraint_names::exclusion_name(self, table, exclusion)
                    .unwrap_or_else(|| exclusion.to_string());
                return Some(Holder::new(
                    ObjectKind::Index,
                    name,
                    Held::Exclusion(StoredTable::of(table), position),
                ));
            }
            if partition_keys::key_entries(table)
                .is_some_and(|key| dropped.is_held_by(metadata.partition_key_calls(), key))
            {
                return Some(Holder::new(
                    ObjectKind::Table,
                    self.dialect().stored_object_name(&table.name),
                    Held::PartitionedTable(StoredTable::of(table)),
                ));
            }
        }
        None
    }

    /// The first index built by `CREATE INDEX`, on a table or on a
    /// materialized view, whose key or predicate holds `dropped`.
    fn index_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        let on_tables =
            self.indices().iter().enumerate().find_map(|(position, (index, metadata))| {
                dropped.is_held_by(metadata.calls(), index.attribute()).then(|| {
                    let name = IndexLike::name(index.as_ref()).map_or_else(
                        || index.attribute().to_string(),
                        |name| {
                            self.dialect()
                                .stored_spelling(name, IndexLike::name_is_quoted(index.as_ref()))
                        },
                    );
                    Holder::new(ObjectKind::Index, name, Held::Index(IndexSlot::Table(position)))
                })
            });
        on_tables.or_else(|| {
            self.materialized_view_indices().iter().enumerate().find_map(
                |(position, (index, metadata))| {
                    dropped.is_held_by(metadata.calls(), index.index()).then(|| {
                        let name = IndexLike::name(index.as_ref()).map_or_else(
                            || index.index().to_string(),
                            |name| {
                                self.dialect().stored_spelling(
                                    name,
                                    IndexLike::name_is_quoted(index.as_ref()),
                                )
                            },
                        );
                        let slot = IndexSlot::MaterializedView(position);
                        Holder::new(ObjectKind::Index, name, Held::Index(slot))
                    })
                },
            )
        })
    }

    /// The first unique key written among a table's constraints that holds
    /// `dropped`.
    fn unique_key_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        self.unique_indices().iter().find_map(|(unique_key, metadata)| {
            if !dropped.is_held_by(metadata.calls(), unique_key.attribute()) {
                return None;
            }
            let table = TableAttribute::table(unique_key.as_ref());
            let position = table.constraints.iter().position(|constraint| {
                matches!(
                    constraint,
                    sqlparser::ast::TableConstraint::Unique(held) if held == unique_key.attribute()
                )
            })?;
            let name = IndexLike::name(unique_key.as_ref()).map_or_else(
                || unique_key.attribute().to_string(),
                |name| {
                    self.dialect()
                        .stored_spelling(name, IndexLike::name_is_quoted(unique_key.as_ref()))
                },
            );
            Some(Holder::new(
                ObjectKind::UniqueIndex,
                name,
                Held::UniqueKey(StoredTable::of(table), position),
            ))
        })
    }

    /// The first view or materialized view whose definition holds `dropped`.
    fn view_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        let (namespaces, dialect, case) =
            (self.namespaces(), self.dialect().variant(), self.identifier_case());
        let reader = if let Some((view, _, _)) = self.views().iter().find(|(view, metadata, _)| {
            dropped.is_held_by(metadata.calls(), view.declaration().query())
        }) {
            views::Dependent::view(namespaces, dialect, ObjectKind::View, view.as_ref(), case)
        } else {
            let (view, _, _) = self.materialized_views().iter().find(|(view, metadata, _)| {
                dropped.is_held_by(metadata.calls(), view.declaration().query())
            })?;
            views::Dependent::view(
                namespaces,
                dialect,
                ObjectKind::MaterializedView,
                view.as_ref(),
                case,
            )
        };
        Some(Holder::reader(reader, dialect))
    }

    /// The first object outside a table's own parts holding `dropped`, but
    /// the functions a function's statement drops with it.
    fn object_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        if let Some(holder) = self.view_holder(dropped) {
            return Some(holder);
        }
        if let Some((policy, _)) = self.policies().iter().find(|(policy, metadata)| {
            dropped.is_held_by(metadata.using_calls(), &policy.using)
                || dropped.is_held_by(metadata.check_calls(), &policy.with_check)
        }) {
            return Some(Holder::new(
                ObjectKind::Policy,
                self.dialect().stored_name(&policy.name),
                Held::Policy(Arc::clone(policy)),
            ));
        }
        if let Some((rule, _)) =
            self.rules().iter().find(|(rule, calls)| dropped.is_held_by(calls, rule.as_ref()))
        {
            return Some(Holder::new(
                ObjectKind::Rule,
                self.dialect().stored_name(&rule.name),
                Held::Reader(rules::dependent(
                    self.namespaces(),
                    self.dialect().variant(),
                    rule,
                    self.identifier_case(),
                )),
            ));
        }
        let runs_dropped = |trigger: &CreateTrigger| {
            match dropped {
                Dropped::Function { function, .. } => {
                    trigger.exec_body.as_ref().is_some_and(|body| {
                        // A bound name left bare is one in the default schema.
                        call_reaches(
                            *function,
                            &body.func_desc.name,
                            0,
                            || [("public", false)].into_iter(),
                            self.identifier_case(),
                        ) && function_argument_types(function.args.as_deref()).is_empty()
                    })
                }
                Dropped::Operators(_) | Dropped::Collation(_) => false,
            }
        };
        if let Some((trigger, _)) = self.triggers().iter().find(|(trigger, metadata)| {
            dropped.is_held_by(metadata.calls(), &trigger.condition) || runs_dropped(trigger)
        }) {
            return Some(Holder::new(
                ObjectKind::Trigger,
                self.dialect().stored_object_name_last(&trigger.name),
                Held::Trigger(Arc::clone(trigger)),
            ));
        }
        // A body calling its own function does not hold it in place.
        let dropping_too = |caller: &Arc<CreateFunction>| {
            match dropped {
                Dropped::Function { function, dropping } => {
                    core::ptr::eq(caller.as_ref(), *function)
                        || dropping.iter().any(|other| Arc::ptr_eq(other, caller))
                }
                Dropped::Operators(_) | Dropped::Collation(_) => false,
            }
        };
        if let Some((caller, _)) = self.functions().iter().find(|(caller, metadata)| {
            !dropping_too(caller)
                && match dropped {
                    Dropped::Collation(collation) => {
                        collations::parsed_body(caller)
                            .is_some_and(|body| collation.is_written_in(body))
                    }
                    _ => dropped.is_held_by(metadata.body_calls(), &caller.function_body),
                }
        }) {
            return Some(Holder::reader(
                views::Dependent::Function(Arc::clone(caller)),
                self.dialect().variant(),
            ));
        }
        if let Some(holder) = self.domain_holder(dropped) {
            return Some(holder);
        }
        self.user_defined_types().iter().enumerate().find_map(|(position, (type_, metadata))| {
            let name = self.dialect().stored_spelling(type_.name(), type_.name_is_quoted());
            let runs = match dropped {
                Dropped::Function { function, .. } => {
                    metadata.calls().functions().any(|called| core::ptr::eq(called, *function))
                }
                Dropped::Operators(rows) => metadata.calls().applies(rows),
                Dropped::Collation(collation) => {
                    if let Some(attribute) = collation.attribute_of(type_) {
                        return Some(Holder::new(
                            ObjectKind::Column,
                            alloc::format!("{name}.{}", self.dialect().stored_name(attribute)),
                            Held::Attribute(position, attribute.clone()),
                        ));
                    }
                    collation.orders_range(type_)
                }
            };
            runs.then(|| Holder::new(ObjectKind::Type, name, Held::Type(position)))
        })
    }

    /// The first domain whose collation, default or check holds `dropped`.
    fn domain_holder(&self, dropped: &Dropped<'_>) -> Option<Holder> {
        self.domains().iter().enumerate().find_map(|(position, (domain, metadata))| {
            let calls = metadata.calls();
            let mut cursor = Cursor::default();
            let declared_with = matches!(dropped, Dropped::Collation(collation)
                if metadata.collation().is_some_and(|named| collation.is_target(named)));
            let held = if declared_with || dropped.is_held_in(calls, &mut cursor, &domain.default) {
                Held::Domain(position)
            } else {
                let check = domain
                    .constraints
                    .iter()
                    .position(|check| dropped.is_held_in(calls, &mut cursor, check))?;
                Held::DomainCheck(position, check)
            };
            Some(Holder::new(
                ObjectKind::Domain,
                self.dialect().stored_spelling(domain.name(), domain.name_is_quoted()),
                held,
            ))
        })
    }
}

/// The refusal to drop `function`, which `dependent` still holds.
pub(super) fn referenced(
    builder: &ParserDBBuilder,
    function: &CreateFunction,
    procedure: bool,
    dropping_object: Option<crate::errors::FunctionOwner>,
    (kind, name): Dependent,
) -> Error {
    Error::FunctionReferenced {
        function_name: builder.dialect().stored_object_name_last(&function.name),
        signature: super::procedures::diagnostic_definition(builder, function),
        procedure,
        dropping_object,
        dependent_kind: kind,
        dependent_name: name,
    }
}

/// How many calls a walk of `node` meets, which is how many sites of the
/// record of the node holding it `node` takes.
pub(super) fn call_count<N: Walk + ?Sized>(node: &N) -> usize {
    let mut count = 0;
    let ControlFlow::<Infallible>::Continue(()) = for_each_call(node, |_| {
        count += 1;
        ControlFlow::Continue(())
    });
    count
}
