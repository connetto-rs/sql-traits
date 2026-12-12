//! Submodule defining the forms a function body is written in.

use alloc::borrow::Cow;

use sqlparser::ast::{Expr, Select, Statement};
use sqlparser_plpgsql::embedded::Block;

/// The body of a function as it is written, before any text it is handed
/// over in is parsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FunctionBody<'f> {
    /// Text read again each time the function runs, as `AS '<body>'` and
    /// `AS $$<body>$$` write it. A body in a language other than SQL is text
    /// as well, and the function's language says how it reads.
    Text(&'f str),
    /// An expression read each time the function runs, as BigQuery's
    /// `AS (<expression>)` and SQL Server's `AS RETURN <expression>` write it.
    Expression(&'f Expr),
    /// A query read each time the function runs, as SQL Server's
    /// `AS RETURN SELECT` writes it.
    Select(&'f Select),
    /// Statements read each time the function runs, one after another, as SQL
    /// Server's `AS BEGIN ... END` writes them.
    Statements(&'f [Statement]),
    /// The expression of `RETURN <expression>`, which PostgreSQL binds when
    /// the function is created.
    Return(&'f Expr),
    /// The statements of a `BEGIN ATOMIC ... END` block, which PostgreSQL
    /// binds when the function is created.
    Atomic(&'f [Statement]),
    /// The `CREATE FUNCTION` statement a catalog prints for a body PostgreSQL
    /// bound when the function was created, as `pg_get_functiondef` prints
    /// the `RETURN <expression>` or `BEGIN ATOMIC` body `pg_proc.prosqlbody`
    /// stores as a node tree.
    ///
    /// The readers parse the statement under the database's dialect when they
    /// need the body, and read it as [`Return`](Self::Return) or
    /// [`Atomic`](Self::Atomic) from there, so a statement the parser cannot
    /// read fails only the readers that parse it, for this function alone.
    /// Each relation the body names is resolved as
    /// [`DatabaseLike::resolve_bound_relation`](crate::traits::DatabaseLike::resolve_bound_relation)
    /// resolves a stored definition's names.
    BoundDefinition(&'f str),
}

impl FunctionBody<'_> {
    /// Returns whether PostgreSQL bound the body when the function was
    /// created, which only `RETURN <expression>` and `BEGIN ATOMIC` do.
    #[must_use]
    #[inline]
    pub fn is_bound(&self) -> bool {
        matches!(self, Self::Return(_) | Self::Atomic(_) | Self::BoundDefinition(_))
    }
}

/// The SQL a function runs, parsed from its [`FunctionBody`].
#[derive(Debug, Clone, PartialEq)]
#[expect(
    clippy::large_enum_variant,
    reason = "one value lives on the stack per reader call, so boxing would only add an allocation"
)]
pub enum ParsedBody<'b> {
    /// Statements read one after another each time the function runs.
    Statements(Cow<'b, [Statement]>),
    /// The block of a PL/pgSQL body, read each time the function runs.
    PlPgSql(Cow<'b, Block>),
    /// An expression read each time the function runs.
    Expression(Cow<'b, Expr>),
    /// A query read each time the function runs.
    Select(Cow<'b, Select>),
    /// A `RETURN` expression bound at creation.
    Return(Cow<'b, Expr>),
    /// The statements of a `BEGIN ATOMIC` block bound at creation.
    Atomic(Cow<'b, [Statement]>),
}

impl ParsedBody<'_> {
    /// The body owning every node it holds.
    pub(crate) fn into_owned(self) -> ParsedBody<'static> {
        match self {
            Self::Statements(statements) => {
                ParsedBody::Statements(Cow::Owned(statements.into_owned()))
            }
            Self::PlPgSql(block) => ParsedBody::PlPgSql(Cow::Owned(block.into_owned())),
            Self::Expression(expression) => {
                ParsedBody::Expression(Cow::Owned(expression.into_owned()))
            }
            Self::Select(select) => ParsedBody::Select(Cow::Owned(select.into_owned())),
            Self::Return(expression) => ParsedBody::Return(Cow::Owned(expression.into_owned())),
            Self::Atomic(statements) => ParsedBody::Atomic(Cow::Owned(statements.into_owned())),
        }
    }

    /// The body borrowing every node from this one.
    pub(crate) fn borrowed(&self) -> ParsedBody<'_> {
        match self {
            Self::Statements(statements) => ParsedBody::Statements(Cow::Borrowed(statements)),
            Self::PlPgSql(block) => ParsedBody::PlPgSql(Cow::Borrowed(block)),
            Self::Expression(expression) => ParsedBody::Expression(Cow::Borrowed(expression)),
            Self::Select(select) => ParsedBody::Select(Cow::Borrowed(select)),
            Self::Return(expression) => ParsedBody::Return(Cow::Borrowed(expression)),
            Self::Atomic(statements) => ParsedBody::Atomic(Cow::Borrowed(statements)),
        }
    }
}
