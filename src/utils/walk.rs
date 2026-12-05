//! Walks the syntax tree through one visitor type per traversal kind, so
//! sqlparser's traversal compiles once for [`Visit`] and once for
//! [`VisitMut`], whatever visitor or break type walks it. Each node type a
//! walk starts from, a [`Walk`] or [`WalkMut`], enters the traversal through a
//! function of this crate that is not generic, so those two copies are
//! compiled here and nowhere else, whichever crate calls these functions.
//!
//! ```
//! use core::ops::ControlFlow;
//!
//! use sql_traits::utils::walk::walk_relations;
//! use sqlparser::{dialect::GenericDialect, parser::Parser};
//!
//! let statements =
//!     Parser::parse_sql(&GenericDialect {}, "SELECT * FROM a JOIN b ON a.x = b.x").unwrap();
//! let mut relations = Vec::new();
//! let flow = walk_relations(&statements, |relation| {
//!     relations.push(relation.to_string());
//!     ControlFlow::<()>::Continue(())
//! });
//!
//! assert_eq!(flow, ControlFlow::Continue(()));
//! assert_eq!(relations, ["a", "b"]);
//! ```

use alloc::{boxed::Box, vec::Vec};
use core::ops::ControlFlow;

use sqlparser::ast::{
    self, Expr, GroupByExpr, Ident, ObjectName, OrderBy, OrderByExpr, Query, Select, Statement,
    TableFactor, ValueWithSpan, Visit, VisitMut, Visitor, VisitorMut,
};

use crate::structs::EmbeddedSql;

/// Walks `node` with `visitor`, stopping at the first hook that breaks and
/// returning the value it breaks with.
pub fn walk<N: Walk + ?Sized, B>(node: &N, visitor: &mut dyn Visitor<Break = B>) -> ControlFlow<B> {
    let mut held = Held { visitor, broke: None };
    let _ = node.walk_erased(&mut held);
    held.into_flow()
}

/// Walks `node` with `visitor`, which may rewrite what it meets, stopping at
/// the first hook that breaks and returning the value it breaks with.
pub fn walk_mut<N: WalkMut + ?Sized, B>(
    node: &mut N,
    visitor: &mut dyn VisitorMut<Break = B>,
) -> ControlFlow<B> {
    let mut held = Held { visitor, broke: None };
    let _ = node.walk_erased_mut(&mut held);
    held.into_flow()
}

/// A syntax tree node [`walk`] and the helpers reading the tree start from.
pub trait Walk: sealed::Root {}

/// A syntax tree node [`walk_mut`] and the helpers rewriting the tree start
/// from.
pub trait WalkMut: sealed::RootMut {}

mod sealed {
    use core::ops::ControlFlow;

    use sqlparser::ast::{Visitor, VisitorMut};

    /// Enters sqlparser's traversal at one node.
    pub trait Root {
        /// Walks the node with the erased visitor.
        fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()>;
    }

    /// Enters sqlparser's rewriting traversal at one node.
    pub trait RootMut {
        /// Walks the node with the erased rewriting visitor.
        fn walk_erased_mut(&mut self, visitor: &mut dyn VisitorMut<Break = ()>) -> ControlFlow<()>;
    }
}

impl<T: Walk> Walk for Option<T> {}

impl<T: Walk> sealed::Root for Option<T> {
    fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
        self.as_ref().map_or(ControlFlow::Continue(()), |node| node.walk_erased(visitor))
    }
}

impl<T: WalkMut> WalkMut for Option<T> {}

impl<T: WalkMut> sealed::RootMut for Option<T> {
    fn walk_erased_mut(&mut self, visitor: &mut dyn VisitorMut<Break = ()>) -> ControlFlow<()> {
        self.as_mut().map_or(ControlFlow::Continue(()), |node| node.walk_erased_mut(visitor))
    }
}

impl<T: Walk> Walk for Vec<T> {}

impl<T: Walk> sealed::Root for Vec<T> {
    fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
        self.iter().try_for_each(|node| node.walk_erased(visitor))
    }
}

impl<T: WalkMut> WalkMut for Vec<T> {}

impl<T: WalkMut> sealed::RootMut for Vec<T> {
    fn walk_erased_mut(&mut self, visitor: &mut dyn VisitorMut<Break = ()>) -> ControlFlow<()> {
        self.iter_mut().try_for_each(|node| node.walk_erased_mut(visitor))
    }
}

impl<T: Walk> Walk for Box<T> {}

impl<T: Walk> sealed::Root for Box<T> {
    fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
        (**self).walk_erased(visitor)
    }
}

impl<T: WalkMut> WalkMut for Box<T> {}

impl<T: WalkMut> sealed::RootMut for Box<T> {
    fn walk_erased_mut(&mut self, visitor: &mut dyn VisitorMut<Break = ()>) -> ControlFlow<()> {
        (**self).walk_erased_mut(visitor)
    }
}

impl Walk for EmbeddedSql<'_> {}

impl sealed::Root for EmbeddedSql<'_> {
    fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
        match self {
            Self::Statement(statement) => statement.walk_erased(visitor),
            Self::Expression(query) => query.walk_erased(visitor),
        }
    }
}

/// Makes each node type a [`Walk`] and a [`WalkMut`], entering sqlparser's
/// traversal through the erased visitors.
macro_rules! roots {
    ($($node:ty),* $(,)?) => {$(
        impl Walk for $node {}

        impl sealed::Root for $node {
            #[expect(
                clippy::disallowed_methods,
                reason = "the one place the traversal is instantiated, for the erased visitor"
            )]
            fn walk_erased(&self, visitor: &mut dyn Visitor<Break = ()>) -> ControlFlow<()> {
                Visit::visit(self, &mut Erased(visitor))
            }
        }

        impl WalkMut for $node {}

        impl sealed::RootMut for $node {
            #[expect(
                clippy::disallowed_methods,
                reason = "the one place the rewriting traversal is instantiated, for the erased visitor"
            )]
            fn walk_erased_mut(
                &mut self,
                visitor: &mut dyn VisitorMut<Break = ()>,
            ) -> ControlFlow<()> {
                VisitMut::visit(self, &mut ErasedMut(visitor))
            }
        }
    )*};
}

roots! {
    ast::CheckConstraint,
    ast::ColumnDef,
    ast::ColumnOption,
    ast::ConditionalStatements,
    ast::ConnectByKind,
    ast::CreateDomain,
    ast::CreateFunctionBody,
    ast::CreateIndex,
    ast::CreatePolicy,
    ast::CreateRule,
    ast::CreateRuleAction,
    ast::CreateTable,
    ast::CreateTrigger,
    ast::Delete,
    ast::Distinct,
    ast::ExcludeConstraint,
    ast::Expr,
    ast::Fetch,
    ast::ForClause,
    ast::FormatClause,
    ast::FromTable,
    ast::Function,
    ast::FunctionArg,
    ast::FunctionArgExpr,
    ast::FunctionArguments,
    ast::GroupByExpr,
    ast::GroupByWithModifier,
    ast::IndexColumn,
    ast::Insert,
    ast::Interpolate,
    ast::JoinConstraint,
    ast::JoinOperator,
    ast::LateralView,
    ast::LimitClause,
    ast::LockClause,
    ast::MergeInsertKind,
    ast::NamedWindowDefinition,
    ast::ObjectName,
    ast::Offset,
    ast::OnInsert,
    ast::OrderBy,
    ast::OrderByExpr,
    ast::OutputClause,
    ast::PipeOperator,
    ast::Query,
    ast::Select,
    ast::SelectItem,
    ast::SetExpr,
    ast::Setting,
    ast::Statement,
    ast::Table,
    ast::TableConstraint,
    ast::TableFactor,
    ast::TableFunctionArgs,
    ast::TableWithJoins,
    ast::Top,
    ast::UniqueConstraint,
    ast::Update,
    ast::UpdateTableFromKind,
    ast::Values,
    ast::With,
    ast::WithFill,
}

/// Hands every expression in `node` to `each` before its subexpressions,
/// until `each` breaks.
pub fn walk_expressions<N: Walk + ?Sized, B>(
    node: &N,
    mut each: impl FnMut(&Expr) -> ControlFlow<B>,
) -> ControlFlow<B> {
    walk(node, &mut Expressions(&mut each))
}

/// Hands every expression in `node` to `each` after its subexpressions, so
/// `each` may replace it, until `each` breaks.
pub fn walk_expressions_mut<N: WalkMut + ?Sized, B>(
    node: &mut N,
    mut each: impl FnMut(&mut Expr) -> ControlFlow<B>,
) -> ControlFlow<B> {
    walk_mut(node, &mut ExpressionsMut(&mut each))
}

/// Hands every relation name in `node` to `each`, until `each` breaks.
pub fn walk_relations<N: Walk + ?Sized, B>(
    node: &N,
    mut each: impl FnMut(&ObjectName) -> ControlFlow<B>,
) -> ControlFlow<B> {
    walk(node, &mut Relations(&mut each))
}

/// Hands every relation name in `node` to `each` once the walk has met it, so
/// `each` may replace it, until `each` breaks.
pub fn walk_relations_mut<N: WalkMut + ?Sized, B>(
    node: &mut N,
    mut each: impl FnMut(&mut ObjectName) -> ControlFlow<B>,
) -> ControlFlow<B> {
    walk_mut(node, &mut RelationsMut(&mut each))
}

/// Hands every statement in `node` to `each` after its nested statements, so
/// `each` may replace it, until `each` breaks.
pub fn walk_statements_mut<N: WalkMut + ?Sized, B>(
    node: &mut N,
    mut each: impl FnMut(&mut Statement) -> ControlFlow<B>,
) -> ControlFlow<B> {
    walk_mut(node, &mut StatementsMut(&mut each))
}

/// Hands each expression the walk meets to a borrowed closure.
struct Expressions<'f, B>(&'f mut dyn FnMut(&Expr) -> ControlFlow<B>);

impl<B> Visitor for Expressions<'_, B> {
    type Break = B;

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<B> {
        (self.0)(expr)
    }
}

/// Hands each expression the walk leaves to a borrowed closure.
struct ExpressionsMut<'f, B>(&'f mut dyn FnMut(&mut Expr) -> ControlFlow<B>);

impl<B> VisitorMut for ExpressionsMut<'_, B> {
    type Break = B;

    fn post_visit_expr(&mut self, expr: &mut Expr) -> ControlFlow<B> {
        (self.0)(expr)
    }
}

/// Hands each relation name the walk meets to a borrowed closure.
struct Relations<'f, B>(&'f mut dyn FnMut(&ObjectName) -> ControlFlow<B>);

impl<B> Visitor for Relations<'_, B> {
    type Break = B;

    fn pre_visit_relation(&mut self, relation: &ObjectName) -> ControlFlow<B> {
        (self.0)(relation)
    }
}

/// Hands each relation name the rewriting walk leaves to a borrowed closure.
struct RelationsMut<'f, B>(&'f mut dyn FnMut(&mut ObjectName) -> ControlFlow<B>);

impl<B> VisitorMut for RelationsMut<'_, B> {
    type Break = B;

    fn post_visit_relation(&mut self, relation: &mut ObjectName) -> ControlFlow<B> {
        (self.0)(relation)
    }
}

/// Hands each statement the rewriting walk leaves to a borrowed closure.
struct StatementsMut<'f, B>(&'f mut dyn FnMut(&mut Statement) -> ControlFlow<B>);

impl<B> VisitorMut for StatementsMut<'_, B> {
    type Break = B;

    fn post_visit_statement(&mut self, statement: &mut Statement) -> ControlFlow<B> {
        (self.0)(statement)
    }
}

/// The one visitor type sqlparser's traversal is compiled for.
struct Erased<'v>(&'v mut dyn Visitor<Break = ()>);

/// The one visitor type sqlparser's rewriting traversal is compiled for.
struct ErasedMut<'v>(&'v mut dyn VisitorMut<Break = ()>);

/// Keeps the value the caller's visitor breaks with, which the erased walk
/// carries back only as `()`.
struct Held<'v, V: ?Sized, B> {
    visitor: &'v mut V,
    broke: Option<B>,
}

impl<V: ?Sized, B> Held<'_, V, B> {
    /// Keeps the value `flow` breaks with and hands the walk a bare break.
    fn hold(&mut self, flow: ControlFlow<B>) -> ControlFlow<()> {
        flow.map_break(|value| self.broke = Some(value))
    }

    /// The flow the caller's visitor ended the walk with.
    fn into_flow(self) -> ControlFlow<B> {
        self.broke.map_or(ControlFlow::Continue(()), ControlFlow::Break)
    }
}

/// Overrides every `Visitor` and `VisitorMut` hook on [`Erased`],
/// [`ErasedMut`] and [`Held`], each forwarding to the visitor it borrows. A
/// hook left to its default would never reach that visitor.
macro_rules! forward_hooks {
    ($($hook:ident: $node:ty),* $(,)?) => {
        impl Visitor for Erased<'_> {
            type Break = ();
            $(fn $hook(&mut self, node: &$node) -> ControlFlow<()> {
                self.0.$hook(node)
            })*
        }

        impl VisitorMut for ErasedMut<'_> {
            type Break = ();
            $(fn $hook(&mut self, node: &mut $node) -> ControlFlow<()> {
                self.0.$hook(node)
            })*
        }

        impl<B> Visitor for Held<'_, dyn Visitor<Break = B> + '_, B> {
            type Break = ();
            $(fn $hook(&mut self, node: &$node) -> ControlFlow<()> {
                let flow = self.visitor.$hook(node);
                self.hold(flow)
            })*
        }

        impl<B> VisitorMut for Held<'_, dyn VisitorMut<Break = B> + '_, B> {
            type Break = ();
            $(fn $hook(&mut self, node: &mut $node) -> ControlFlow<()> {
                let flow = self.visitor.$hook(node);
                self.hold(flow)
            })*
        }
    };
}

forward_hooks! {
    pre_visit_query: Query,
    post_visit_query: Query,
    pre_visit_select: Select,
    post_visit_select: Select,
    pre_visit_relation: ObjectName,
    post_visit_relation: ObjectName,
    pre_visit_table_factor: TableFactor,
    post_visit_table_factor: TableFactor,
    pre_visit_expr: Expr,
    post_visit_expr: Expr,
    pre_visit_statement: Statement,
    post_visit_statement: Statement,
    pre_visit_value: ValueWithSpan,
    post_visit_value: ValueWithSpan,
    pre_visit_ident: Ident,
    post_visit_ident: Ident,
    pre_visit_order_by: OrderBy,
    post_visit_order_by: OrderBy,
    pre_visit_order_by_expr: OrderByExpr,
    post_visit_order_by_expr: OrderByExpr,
    pre_visit_group_by: GroupByExpr,
    post_visit_group_by: GroupByExpr,
}

#[cfg(test)]
#[expect(
    clippy::disallowed_methods,
    reason = "the direct walks are the oracle the adaptors are checked against"
)]
mod tests {
    //! A hook the adaptors fail to forward is silently skipped, and a break
    //! they fail to carry lets the walk run on, so a walk through them has to
    //! meet the same nodes, in the same order, and end with the same flow as
    //! a direct walk does.

    use alloc::{
        boxed::Box,
        format,
        string::{String, ToString},
        vec::Vec,
    };
    use core::ops::ControlFlow;

    use sqlparser::{
        ast::{
            Expr, GroupByExpr, Ident, ObjectName, ObjectNamePart, OrderBy, OrderByExpr, Query,
            Select, SetExpr, Statement, TableFactor, ValueWithSpan, Visit, VisitMut, Visitor,
            VisitorMut, visit_relations_mut, visit_statements_mut,
        },
        dialect::GenericDialect,
        parser::Parser,
    };

    use super::{Walk, WalkMut, walk, walk_mut, walk_relations_mut, walk_statements_mut};

    const SQL: &str = "SELECT a + 1 FROM t JOIN u ON t.x = u.x WHERE b IN (SELECT c FROM v) \
                       GROUP BY a ORDER BY a DESC";

    const LIMITS: [Option<usize>; 4] = [None, Some(1), Some(9), Some(40)];

    /// Records each hook it is handed, with the node it meets, and breaks
    /// with the number of records once it holds `limit` of them.
    struct Log {
        entries: Vec<String>,
        limit: Option<usize>,
    }

    impl Log {
        fn new(limit: Option<usize>) -> Self {
            Self { entries: Vec::new(), limit }
        }

        fn record(&mut self, hook: &str, node: &impl ToString) -> ControlFlow<usize> {
            self.entries.push(format!("{hook} {}", node.to_string()));
            let met = self.entries.len();
            if self.limit == Some(met) {
                ControlFlow::Break(met)
            } else {
                ControlFlow::Continue(())
            }
        }
    }

    /// Spells out one `Visitor` and one `VisitorMut` override per hook, all
    /// recording into the [`Log`].
    macro_rules! logging_hooks {
        ($($hook:ident: $node:ty),* $(,)?) => {
            impl Visitor for Log {
                type Break = usize;
                $(fn $hook(&mut self, node: &$node) -> ControlFlow<usize> {
                    self.record(stringify!($hook), node)
                })*
            }

            impl VisitorMut for Log {
                type Break = usize;
                $(fn $hook(&mut self, node: &mut $node) -> ControlFlow<usize> {
                    self.record(stringify!($hook), node)
                })*
            }
        };
    }

    logging_hooks! {
        pre_visit_query: Query,
        post_visit_query: Query,
        pre_visit_select: Select,
        post_visit_select: Select,
        pre_visit_relation: ObjectName,
        post_visit_relation: ObjectName,
        pre_visit_table_factor: TableFactor,
        post_visit_table_factor: TableFactor,
        pre_visit_expr: Expr,
        post_visit_expr: Expr,
        pre_visit_statement: Statement,
        post_visit_statement: Statement,
        pre_visit_value: ValueWithSpan,
        post_visit_value: ValueWithSpan,
        pre_visit_ident: Ident,
        post_visit_ident: Ident,
        pre_visit_order_by: OrderBy,
        post_visit_order_by: OrderBy,
        pre_visit_order_by_expr: OrderByExpr,
        post_visit_order_by_expr: OrderByExpr,
        pre_visit_group_by: GroupByExpr,
        post_visit_group_by: GroupByExpr,
    }

    /// The distinct hooks a log records.
    fn hooks(log: &Log) -> Vec<&str> {
        let mut hooks: Vec<&str> =
            log.entries.iter().filter_map(|entry| entry.split(' ').next()).collect();
        hooks.sort_unstable();
        hooks.dedup();
        hooks
    }

    #[test]
    fn walk_meets_what_a_direct_walk_meets() {
        let statements = Parser::parse_sql(&GenericDialect {}, SQL).expect("the query parses");
        for limit in LIMITS {
            let mut direct = Log::new(limit);
            let direct_flow = Visit::visit(&statements, &mut direct);
            let mut walked = Log::new(limit);
            let walked_flow = walk(&statements, &mut walked);

            if limit.is_none() {
                assert_eq!(hooks(&direct).len(), 22, "the query reaches every hook");
            } else {
                assert!(direct_flow.is_break(), "the direct walk breaks after {limit:?}");
            }
            assert_eq!((walked_flow, walked.entries), (direct_flow, direct.entries));
        }
    }

    #[test]
    fn walk_mut_meets_what_a_direct_walk_meets() {
        let statements = Parser::parse_sql(&GenericDialect {}, SQL).expect("the query parses");
        for limit in LIMITS {
            let mut direct_statements = statements.clone();
            let mut direct = Log::new(limit);
            let direct_flow = VisitMut::visit(&mut direct_statements, &mut direct);
            let mut walked_statements = statements.clone();
            let mut walked = Log::new(limit);
            let walked_flow = walk_mut(&mut walked_statements, &mut walked);

            if limit.is_none() {
                assert_eq!(hooks(&direct).len(), 22, "the query reaches every hook");
            } else {
                assert!(direct_flow.is_break(), "the direct walk breaks after {limit:?}");
            }
            assert_eq!((walked_flow, walked.entries), (direct_flow, direct.entries));
        }
    }

    /// Checks that reading and rewriting walks from `node` meet what direct
    /// walks meet, and returns what an unbroken direct walk records.
    fn assert_walks_meet_what_direct_walks_meet<N>(node: &N) -> Vec<String>
    where
        N: Walk + WalkMut + Visit + VisitMut + Clone,
    {
        let mut unbroken = Vec::new();
        for limit in LIMITS {
            let mut direct = Log::new(limit);
            let direct_flow = Visit::visit(node, &mut direct);
            let mut walked = Log::new(limit);
            let walked_flow = walk(node, &mut walked);
            assert_eq!((walked_flow, &walked.entries), (direct_flow, &direct.entries));
            if limit.is_none() {
                unbroken = direct.entries;
            }

            let mut direct_node = node.clone();
            let mut direct = Log::new(limit);
            let direct_flow = VisitMut::visit(&mut direct_node, &mut direct);
            let mut walked_node = node.clone();
            let mut walked = Log::new(limit);
            let walked_flow = walk_mut(&mut walked_node, &mut walked);
            assert_eq!((walked_flow, walked.entries), (direct_flow, direct.entries));
        }
        unbroken
    }

    /// The expressions a log records meeting them, outermost first.
    fn expressions(entries: &[String]) -> Vec<&str> {
        entries.iter().filter_map(|entry| entry.strip_prefix("pre_visit_expr ")).collect()
    }

    #[test]
    fn walks_through_option_and_box_meet_what_a_direct_walk_meets() {
        let expression = Parser::new(&GenericDialect {})
            .try_with_sql("a + 1 IN (SELECT b FROM t ORDER BY b)")
            .and_then(|mut parser| parser.parse_expr())
            .expect("the expression parses");
        for node in [Some(Box::new(expression)), None] {
            assert_walks_meet_what_direct_walks_meet(&node);
        }
    }

    #[test]
    fn walks_from_a_join_operator_and_distinct_meet_what_a_direct_walk_meets() {
        let statements = Parser::parse_sql(
            &GenericDialect {},
            "SELECT DISTINCT ON (a.x) a.x FROM a JOIN b ON a.x = b.x",
        )
        .expect("the query parses");
        let Statement::Query(query) = &statements[0] else { panic!("expected a query") };
        let SetExpr::Select(select) = query.body.as_ref() else { panic!("expected a select") };

        let distinct = assert_walks_meet_what_direct_walks_meet(&select.distinct);
        assert_eq!(expressions(&distinct), ["a.x"]);
        let join = assert_walks_meet_what_direct_walks_meet(&select.from[0].joins[0].join_operator);
        assert_eq!(expressions(&join), ["a.x = b.x", "a.x", "b.x"]);
    }

    /// Records each node it is handed, then rewrites it with `rewrite`, and
    /// breaks with the number of records once it holds `limit` of them.
    fn rewriting<T: ToString>(
        limit: Option<usize>,
        seen: &mut Vec<String>,
        rewrite: impl Fn(&mut T),
    ) -> impl FnMut(&mut T) -> ControlFlow<usize> {
        move |node| {
            seen.push(node.to_string());
            rewrite(node);
            if limit == Some(seen.len()) {
                ControlFlow::Break(seen.len())
            } else {
                ControlFlow::Continue(())
            }
        }
    }

    #[test]
    fn walk_relations_mut_rewrites_what_visit_relations_mut_rewrites() {
        let statements = Parser::parse_sql(&GenericDialect {}, SQL).expect("the query parses");
        let rename = |relation: &mut ObjectName| {
            relation.0.push(ObjectNamePart::Identifier(Ident::new("renamed")));
        };
        for limit in [None, Some(1), Some(2)] {
            let mut direct_statements = statements.clone();
            let mut direct = Vec::new();
            let direct_flow =
                visit_relations_mut(&mut direct_statements, rewriting(limit, &mut direct, rename));
            let mut walked_statements = statements.clone();
            let mut walked = Vec::new();
            let walked_flow =
                walk_relations_mut(&mut walked_statements, rewriting(limit, &mut walked, rename));

            assert_eq!(direct.len(), limit.unwrap_or(3), "the query names three relations");
            assert_eq!(
                (walked_flow, walked, walked_statements),
                (direct_flow, direct, direct_statements)
            );
        }
    }

    #[test]
    fn walk_statements_mut_rewrites_what_visit_statements_mut_rewrites() {
        let statements = Parser::parse_sql(
            &GenericDialect {},
            "SELECT a FROM t ORDER BY a; SELECT 1 ORDER BY 1",
        )
        .expect("the statements parse");
        let unordered = |statement: &mut Statement| {
            if let Statement::Query(query) = statement {
                query.order_by = None;
            }
        };
        for limit in [None, Some(1)] {
            let mut direct_statements = statements.clone();
            let mut direct = Vec::new();
            let direct_flow = visit_statements_mut(
                &mut direct_statements,
                rewriting(limit, &mut direct, unordered),
            );
            let mut walked_statements = statements.clone();
            let mut walked = Vec::new();
            let walked_flow = walk_statements_mut(
                &mut walked_statements,
                rewriting(limit, &mut walked, unordered),
            );

            assert_eq!(direct.len(), limit.unwrap_or(2), "two statements are written");
            assert_eq!(
                (walked_flow, walked, walked_statements),
                (direct_flow, direct, direct_statements)
            );
        }
    }
}
