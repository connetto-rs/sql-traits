//! Per-query resolution of column references and definitions.

use core::fmt;

use sqlparser::ast::{
    DataType, Expr, FunctionArg, Ident, Join, ObjectName, Query, Select, SetExpr, SetOperator,
    SetQuantifier, Statement, TableFactor, TableWithJoins,
};

use crate::{
    errors::LookupError,
    impls::dql::{
        ColumnOrigin, RelationSlot, build_definition_graph, build_stored_definition_graph,
        definition_graph::{
            DefinitionGraph, DefinitionId, MergedSides, QueryId, ScopeCursor, SetOperands,
            StoredQuery,
            reference_sites::{SiteRule, SiteRules, UnheldName},
            table_graph,
        },
        scoped_roots::{ScopedRoot, scoped_graph},
    },
    structs::{ExpressionScope, IdentifierCase, PlPgSqlVariable, TargetName},
    traits::{DatabaseLike, StructuredField},
};

/// The definition that determines one resolved column's declared type.
#[derive(Debug)]
pub enum ColumnDefinition<'scope, 'query, 'db, DB: DatabaseLike> {
    /// A stored table column and its table.
    Base {
        /// The table declaring the column.
        table: &'scope DB::Table,
        /// The declared column.
        column: &'scope DB::Column,
        /// The database holding the table, which for a column the query of a
        /// `CREATE TABLE … AS` read is the catalog as that statement saw it.
        database: &'scope DB,
    },
    /// A projection expression and its defining scope.
    Expression {
        /// The expression defining the column.
        expression: &'scope Expr,
        /// The scope in which the expression was declared.
        scope: ColumnDefinitionScope<'scope, 'query, 'db, DB>,
    },
    /// An element of the array a function in `FROM` expands, the column of
    /// `unnest(array)`, which holds values of the array's element type.
    ArrayElement {
        /// The array argument the column expands.
        array: &'scope Expr,
        /// The scope the argument is read in, the one the `FROM` item sees.
        scope: ColumnDefinitionScope<'scope, 'query, 'db, DB>,
    },
    /// The `bigint` row number `WITH ORDINALITY` adds after the columns of a
    /// function in `FROM`, counting from 1.
    Ordinality,
    /// A column of the result a function called in `FROM` returns, which
    /// PostgreSQL builds from the function's declaration or, for a `record`
    /// result, from the column definition list the call writes.
    FunctionResult {
        /// The function the call reaches.
        function: &'scope DB::Function,
        /// What declares the column's type.
        data_type: FunctionResultType<'scope, 'query, 'db, DB>,
    },
    /// The definitions combined by an ordinary set operation.
    SetOperation {
        /// The operation combining the definitions.
        operator: SetOperator,
        /// Whether the operation keeps duplicate rows, as `ALL` writes.
        quantifier: SetQuantifier,
        /// The left definition.
        left: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
        /// The right definition.
        right: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    },
    /// The anchor and recursive definitions of a recursive union.
    RecursiveUnion {
        /// The nonrecursive anchor definition.
        anchor: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
        /// The recursive definition.
        recursive: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    },
    /// A column of a `VALUES` list, whose type PostgreSQL resolves across
    /// every row the way it resolves the arms of a set operation.
    Values {
        /// The definition of the cell each row holds at the column's
        /// position, in row order.
        rows: ColumnDefinitionList<'scope, 'query, 'db, DB>,
    },
    /// An input parameter of the function whose body holds the reference,
    /// read by name where no column of the same name is in reach.
    Parameter {
        /// The function the parameter belongs to.
        function: &'scope DB::Function,
        /// The parameter's position among the function's input parameters,
        /// from 0, the one `$1` names first.
        ordinal: usize,
    },
    /// A PL/pgSQL variable the function body holding the reference reaches,
    /// read by name where no column of the same name is in reach.
    Variable(PlPgSqlVariable<'db>),
    /// A field of a PL/pgSQL row or record variable, written after the
    /// variable's name.
    VariableField(PlPgSqlVariable<'db>),
    /// A column a `USING` or `NATURAL` join merged, which PostgreSQL reads
    /// at the type its two sides meet at, as `select_common_type` picks it.
    Merged {
        /// The join merging the column.
        join: &'scope Join,
        /// The column of the join's left side, which for a name an earlier
        /// join of the same tree merged is that join's merged column.
        left: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
        /// The column of the join's right side.
        right: ColumnDefinitionRef<'scope, 'query, 'db, DB>,
    },
    /// A relation exposes the name without an inspectable definition.
    Opaque,
}

/// What declares the type of a column of the result a function called in
/// `FROM` returns.
#[derive(Debug)]
pub enum FunctionResultType<'scope, 'query, 'db, DB: DatabaseLike> {
    /// A type the function's signature names for a column among two or more
    /// outputs, as its `RETURNS TABLE` columns or its output arguments
    /// declare it. PostgreSQL drops the modifier a signature writes, so the
    /// name carries none, and gives the column the type's default collation.
    Signature(&'scope str),
    /// The type the function's signature names for its only output, its
    /// scalar result, its single output argument or its one-column `RETURNS
    /// TABLE`, the name carrying no modifier. PostgreSQL gives the column the
    /// collation of the call, which it derives from the arguments.
    Scalar {
        /// The declared type's name.
        name: &'scope str,
        /// The arguments the call writes, in the order it writes them.
        arguments: &'scope [FunctionArg],
        /// The scope the arguments are read in, the one the `FROM` item sees.
        scope: ColumnDefinitionScope<'scope, 'query, 'db, DB>,
    },
    /// The type of a column of the relation whose row type the function
    /// returns, as that column's own definition declares it.
    RowType(ColumnDefinitionRef<'scope, 'query, 'db, DB>),
    /// An attribute of the composite type the function returns.
    Attribute {
        /// The attribute, with its declared type and the collation it
        /// declares.
        field: &'scope StructuredField<'db, DB::DataType>,
        /// The database holding the composite type.
        database: &'scope DB,
    },
    /// A type the column definition list of a call of a function returning
    /// `record` declares, as `AS t(id INT, label TEXT)` does.
    DefinitionList(&'scope DataType),
}

/// One entry of a query's ordered output list.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "an output is yielded one at a time by an iterator and moved, so boxing the column \
              would add a heap allocation to every output"
)]
pub enum QueryOutput<'scope, 'query, 'db, DB: DatabaseLike> {
    /// One output column.
    Column {
        /// The output name and whether it is quoted, named the way PostgreSQL
        /// names the column, or `None` when that name is not modeled.
        name: Option<(&'scope str, bool)>,
        /// The definition that determines the column's type.
        definition: ColumnDefinition<'scope, 'query, 'db, DB>,
        /// The position, counted from zero, of the item of the leading
        /// `SELECT`'s list that produced the column, the wildcard for a column
        /// a wildcard expanded into, or of the column in a leading `VALUES`
        /// list.
        item: usize,
        /// For a column a wildcard expanded into, the binding a reference
        /// reaches it through, which [`ColumnScope::resolve_column_binding`]
        /// answers for `relation.exposed`, or for the bare `exposed` name of
        /// a column a `USING` or `NATURAL` join merged. A column of an
        /// anonymous subquery has no relation. `None` for a column an
        /// expression produced.
        wildcard: Option<ColumnBinding<'scope>>,
    },
    /// A wildcard whose columns cannot be enumerated, such as one over an
    /// opaque relation or one reshaped by `EXCLUDE`, `REPLACE` or `RENAME`.
    /// It stands for an unknown number of columns, possibly none.
    Unexpanded {
        /// The position, counted from zero, of the wildcard among the items
        /// of the leading `SELECT`'s list, or `None` when the entry stands
        /// for the whole output of a leading operand that is not modeled,
        /// such as a `VALUES` list whose rows differ in length.
        item: Option<usize>,
    },
}

/// The relation and exposed column names matched by a resolved reference or
/// clause key.
#[derive(Debug, Clone, Copy)]
pub struct ColumnBinding<'scope> {
    relation: Option<(&'scope str, bool)>,
    exposed: Option<(&'scope str, bool)>,
    origin: ColumnOrigin,
    entry: Option<RangeTableEntry<'scope>>,
    merge: Option<MergedColumn<'scope>>,
    reached: Option<RelationSlot>,
}

impl<'scope> ColumnBinding<'scope> {
    pub(crate) fn new(
        relation: Option<(&'scope str, bool)>,
        exposed: Option<(&'scope str, bool)>,
        origin: ColumnOrigin,
        entry: Option<RangeTableEntry<'scope>>,
        merge: Option<MergedColumn<'scope>>,
    ) -> Self {
        Self { relation, exposed, origin, entry, merge, reached: None }
    }

    /// The binding, reaching the relation `reached` names.
    pub(crate) fn reaching(self, reached: Option<RelationSlot>) -> Self {
        Self { reached, ..self }
    }

    /// The relation of its scope the reference reached, `None` for a merged,
    /// opaque or ambiguous match and for a select-list output.
    pub(crate) fn reached(&self) -> Option<RelationSlot> {
        self.reached
    }

    /// The `FROM` item and column the binding reached.
    pub(crate) fn origin(&self) -> ColumnOrigin {
        self.origin
    }

    /// Returns the `FROM` item and column the reference reached, or `None`
    /// for a column a `USING` or `NATURAL` join merged, which [`Self::merge`]
    /// names, a select-list output a clause key named, and an uncertain
    /// binding.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, SetExpr, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE docs(id INT, title TEXT);")?;
    /// let parsed = Parser::parse_sql(&GenericDialect {}, "SELECT d.title FROM docs AS d")?;
    /// let Statement::Query(query) = parsed.into_iter().next().unwrap() else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let reference = Expr::CompoundIdentifier(vec![Ident::new("d"), Ident::new("title")]);
    /// let (_, binding) = scope.resolve_column_binding(&reference)?.expect("column resolves");
    /// let entry = binding.entry().expect("one FROM item");
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// assert!(core::ptr::eq(entry.factor(), &select.from[0].relation));
    /// assert_eq!(entry.ordinal(), 1);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn entry(&self) -> Option<RangeTableEntry<'scope>> {
        self.entry
    }

    /// Returns the join and column of a column a `USING` or `NATURAL` join
    /// merged, reached unqualified or through the alias `USING (…) AS` gives
    /// the join, or `None` for every other binding.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE a(k INT, v INT); CREATE TABLE b(k INT, w INT);",
    /// )?;
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, "SELECT k FROM a JOIN b USING (k)")?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let (_, binding) =
    ///     scope.resolve_column_binding(&Expr::Identifier(Ident::new("k")))?.expect("k resolves");
    /// let merge = binding.merge().expect("k is merged");
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// assert!(core::ptr::eq(merge.from(), &select.from[0]));
    /// assert_eq!((merge.join(), merge.ordinal()), (0, 0));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn merge(&self) -> Option<MergedColumn<'scope>> {
        self.merge
    }

    /// Returns the relation name, or `None` for a merged, anonymous or opaque
    /// binding and for a clause key matching a select-list output name.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&SQLiteDialect {}, "SELECT [D].[ID] FROM docs AS [d]")?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let reference =
    ///     Expr::CompoundIdentifier(vec![Ident::with_quote('[', "D"), Ident::with_quote('[', "ID")]);
    /// let (_, binding) = scope.resolve_column_binding(&reference)?.expect("column resolves");
    /// assert_eq!(binding.relation(), Some(("d", true)));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn relation(&self) -> Option<(&'scope str, bool)> {
        self.relation
    }

    /// Returns the exposed column name, or the select-list output name a
    /// clause key matched, or `None` for an opaque binding.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let sql = "WITH c([VaLuE]) AS (SELECT id FROM docs) SELECT [VALUE] FROM c";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let reference = Expr::Identifier(Ident::with_quote('[', "VALUE"));
    /// let (_, binding) = scope.resolve_column_binding(&reference)?.expect("column resolves");
    /// assert_eq!(binding.exposed(), Some(("VaLuE", true)));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn exposed(&self) -> Option<(&'scope str, bool)> {
        self.exposed
    }
}

/// One column of one `FROM` item of the query a scope was built from, what
/// PostgreSQL's `Var` names by range-table index and attribute number.
///
/// Two entries are equal when they name the same column of the same node, so
/// a table read twice yields distinct entries.
#[derive(Debug, Clone, Copy)]
pub struct RangeTableEntry<'scope> {
    factor: &'scope TableFactor,
    ordinal: usize,
}

impl<'scope> RangeTableEntry<'scope> {
    pub(crate) fn new(factor: &'scope TableFactor, ordinal: usize) -> Self {
        Self { factor, ordinal }
    }

    /// Returns the `FROM` item, borrowed from the query or from the
    /// definition of a view it reads.
    #[must_use]
    pub fn factor(&self) -> &'scope TableFactor {
        self.factor
    }

    /// Returns the position of the column among the item's output columns,
    /// counted from zero before an alias column list renames them.
    #[must_use]
    pub fn ordinal(&self) -> usize {
        self.ordinal
    }
}

impl PartialEq for RangeTableEntry<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.factor, other.factor) && self.ordinal == other.ordinal
    }
}

impl Eq for RangeTableEntry<'_> {}

/// One column a `USING` or `NATURAL` join merged, what PostgreSQL's `Var`
/// names by the join's range-table index and attribute number.
///
/// Two merged columns are equal when they name the same column of the same
/// join of the same join tree, so a name the subquery's own `FROM` merges
/// stays apart from the one the outer `FROM` merges.
#[derive(Debug, Clone, Copy)]
pub struct MergedColumn<'scope> {
    from: &'scope TableWithJoins,
    join: usize,
    ordinal: usize,
}

impl<'scope> MergedColumn<'scope> {
    pub(crate) fn new(from: &'scope TableWithJoins, join: usize, ordinal: usize) -> Self {
        Self { from, join, ordinal }
    }

    /// Returns the join tree holding the join, a `FROM` item or the inside
    /// of a parenthesized join, borrowed from the query or from the
    /// definition of a view it reads.
    #[must_use]
    pub fn from(&self) -> &'scope TableWithJoins {
        self.from
    }

    /// Returns the position of the join that merged the column among the
    /// joins of [`Self::from`], the latest of them to merge the name.
    #[must_use]
    pub fn join(&self) -> usize {
        self.join
    }

    /// Returns the position of the column among the columns the join merged,
    /// in the order its `USING` list names them or, for `NATURAL`, the order
    /// of the left side's columns, which leads the join's output columns.
    #[must_use]
    pub fn ordinal(&self) -> usize {
        self.ordinal
    }
}

impl PartialEq for MergedColumn<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.from, other.from)
            && self.join == other.join
            && self.ordinal == other.ordinal
    }
}

impl Eq for MergedColumn<'_> {}

/// The relation a qualifier with no column, such as a qualified wildcard's,
/// matched.
#[derive(Debug, Clone, Copy)]
pub struct RelationBinding<'scope> {
    relation: Option<(&'scope str, bool)>,
}

impl<'scope> RelationBinding<'scope> {
    pub(crate) fn new(relation: Option<(&'scope str, bool)>) -> Self {
        Self { relation }
    }

    /// Returns the alias, or the declared name of a relation referenced
    /// without one, or `None` for an opaque relation.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{ObjectName, SelectItem, SelectItemQualifiedWildcardKind, SetExpr, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let sql = "SELECT [MIXED].*, [G].* FROM docs AS [MiXeD], generate_series(1, 2) AS [g]";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let qualifiers = select.projection.iter().map(|item| {
    ///     let SelectItem::QualifiedWildcard(SelectItemQualifiedWildcardKind::ObjectName(name), _) =
    ///         item
    ///     else {
    ///         unreachable!()
    ///     };
    ///     name
    /// });
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let relations = qualifiers
    ///     .map(|name| scope.resolve_relation_binding(name).map(|binding| binding.relation()))
    ///     .collect::<Vec<_>>();
    /// assert_eq!(relations, [Some(Some(("MiXeD", true))), Some(None)]);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn relation(&self) -> Option<(&'scope str, bool)> {
        self.relation
    }
}

/// A borrowed handle to one immutable definition node.
///
/// ```compile_fail
/// use sql_traits::{prelude::ParserDB, structs::ColumnDefinitionRef};
/// let _ = ColumnDefinitionRef::<ParserDB> {};
/// ```
pub struct ColumnDefinitionRef<'scope, 'query, 'db, DB: DatabaseLike> {
    graph: &'scope DefinitionGraph<'query, 'db, DB>,
    id: DefinitionId,
}

impl<'scope, 'query, 'db, DB: DatabaseLike> ColumnDefinitionRef<'scope, 'query, 'db, DB> {
    pub(crate) fn new(graph: &'scope DefinitionGraph<'query, 'db, DB>, id: DefinitionId) -> Self {
        Self { graph, id }
    }

    /// Returns this node's definition view.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT); CREATE TABLE b(id INT);")?;
    /// let sql = "SELECT u.id FROM (SELECT id FROM a UNION ALL SELECT id FROM b) AS u";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let reference = Expr::CompoundIdentifier(vec![Ident::new("u"), Ident::new("id")]);
    /// let Some(ColumnDefinition::SetOperation { left, right, .. }) =
    ///     scope.resolve_column_definition(&reference)?
    /// else {
    ///     unreachable!()
    /// };
    /// for (side, expected) in [(left, "a"), (right, "b")] {
    ///     let ColumnDefinition::Base { table, .. } = side.definition() else { unreachable!() };
    ///     assert_eq!(table.table_name(), expected);
    /// }
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn definition(self) -> ColumnDefinition<'scope, 'query, 'db, DB> {
        self.graph.definition(self.id)
    }
}

impl<DB: DatabaseLike> Copy for ColumnDefinitionRef<'_, '_, '_, DB> {}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for ColumnDefinitionRef<'_, '_, '_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> fmt::Debug for ColumnDefinitionRef<'_, '_, '_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ColumnDefinitionRef").field(&self.id).finish()
    }
}

/// A borrowed, ordered list of definition nodes.
pub struct ColumnDefinitionList<'scope, 'query, 'db, DB: DatabaseLike> {
    graph: &'scope DefinitionGraph<'query, 'db, DB>,
    ids: &'scope [DefinitionId],
}

impl<'scope, 'query, 'db, DB: DatabaseLike> ColumnDefinitionList<'scope, 'query, 'db, DB> {
    pub(crate) fn new(
        graph: &'scope DefinitionGraph<'query, 'db, DB>,
        ids: &'scope [DefinitionId],
    ) -> Self {
        Self { graph, ids }
    }

    /// Returns the listed nodes in order.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT);")?;
    /// let sql = "SELECT v.x FROM a, LATERAL (VALUES (NULL), (a.id)) AS v(x)";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let scope = ColumnScope::from_query(query, &db, IdentifierCase::AsWritten)?;
    /// let reference = Expr::CompoundIdentifier(vec![Ident::new("v"), Ident::new("x")]);
    /// let definition = scope.resolve_column_definition(&reference)?;
    /// let Some(ColumnDefinition::Values { rows }) = definition else { unreachable!() };
    /// let rows: Vec<_> = rows.iter().map(|row| row.definition()).collect();
    /// assert_eq!(rows.len(), 2);
    /// let ColumnDefinition::Expression { expression, .. } = &rows[0] else { unreachable!() };
    /// assert_eq!(expression.to_string(), "NULL");
    /// let ColumnDefinition::Base { column, .. } = &rows[1] else { unreachable!() };
    /// assert_eq!(column.column_name(), "id");
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn iter(
        self,
    ) -> impl ExactSizeIterator<Item = ColumnDefinitionRef<'scope, 'query, 'db, DB>> {
        self.ids.iter().map(move |id| ColumnDefinitionRef::new(self.graph, *id))
    }
}

impl<DB: DatabaseLike> Copy for ColumnDefinitionList<'_, '_, '_, DB> {}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for ColumnDefinitionList<'_, '_, '_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> fmt::Debug for ColumnDefinitionList<'_, '_, '_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ColumnDefinitionList").field(&self.ids).finish()
    }
}

/// A borrowed resolver for one definition-local scope.
pub struct ColumnDefinitionScope<'scope, 'query, 'db, DB: DatabaseLike> {
    graph: &'scope DefinitionGraph<'query, 'db, DB>,
    cursor: ScopeCursor,
}

impl<'scope, 'query, 'db, DB: DatabaseLike> ColumnDefinitionScope<'scope, 'query, 'db, DB> {
    pub(crate) fn new(
        graph: &'scope DefinitionGraph<'query, 'db, DB>,
        cursor: ScopeCursor,
    ) -> Self {
        Self { graph, cursor }
    }

    /// Resolves a column through this scope and its enclosing scopes.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT);")?;
    /// let sql = "SELECT d.doubled FROM (SELECT id * 2 AS doubled FROM a) AS d";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let output = Expr::CompoundIdentifier(vec![Ident::new("d"), Ident::new("doubled")]);
    /// let Some(ColumnDefinition::Expression { scope: defining, .. }) =
    ///     scope.resolve_column_definition(&output)?
    /// else {
    ///     unreachable!()
    /// };
    /// let Some(ColumnDefinition::Base { table, column, .. }) =
    ///     defining.resolve_column_definition(&Expr::Identifier(Ident::new("id")))?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!((table.table_name(), column.column_name()), ("a", "id"));
    /// let missing = Expr::Identifier(Ident::new("missing"));
    /// assert!(defining.resolve_column_definition(&missing)?.is_none());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_column_definition(
        &self,
        reference: &Expr,
    ) -> Result<Option<ColumnDefinition<'scope, 'query, 'db, DB>>, LookupError> {
        self.graph.resolve_definition(self.cursor, reference)
    }

    /// Resolves a column's definition and binding through this scope and its
    /// parents.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous
    /// reference and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT);")?;
    /// let sql = "SELECT d.doubled FROM (SELECT id * 2 AS doubled FROM a) AS d";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let output = Expr::CompoundIdentifier(vec![Ident::new("d"), Ident::new("doubled")]);
    /// let Some((ColumnDefinition::Expression { scope: defining, .. }, outer_binding)) =
    ///     scope.resolve_column_binding(&output)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(outer_binding.relation(), Some(("d", false)));
    /// assert_eq!(outer_binding.exposed(), Some(("doubled", false)));
    /// let Some((ColumnDefinition::Base { table, column, .. }, inner_binding)) =
    ///     defining.resolve_column_binding(&Expr::Identifier(Ident::new("id")))?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!((table.table_name(), column.column_name()), ("a", "id"));
    /// assert_eq!(inner_binding.relation(), Some(("a", false)));
    /// assert_eq!(inner_binding.exposed(), Some(("id", false)));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_column_binding(
        &self,
        reference: &Expr,
    ) -> Result<
        Option<(ColumnDefinition<'scope, 'query, 'db, DB>, ColumnBinding<'scope>)>,
        LookupError,
    > {
        self.graph.resolve_binding(self.cursor, reference)
    }

    /// Resolves a whole `GROUP BY` key of this scope's `SELECT` under
    /// PostgreSQL's rules, preferring a `FROM` column over a select-list output
    /// name.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, GroupByExpr, Ident, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT, x INT);")?;
    /// let sql = "SELECT id AS x, id AS y FROM a GROUP BY x, y";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let GroupByExpr::Expressions(keys, _) = &select.group_by else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let select_scope = scope.scope_for_select(select).expect("the root scope is recorded");
    /// for (key, expected) in keys.iter().zip(["x", "id"]) {
    ///     let Some(ColumnDefinition::Base { column, .. }) =
    ///         select_scope.resolve_group_by_definition(key)?
    ///     else {
    ///         unreachable!()
    ///     };
    ///     assert_eq!(column.column_name(), expected);
    /// }
    /// let parameter = Expr::Identifier(Ident::new("p"));
    /// assert!(select_scope.resolve_group_by_definition(&parameter)?.is_none());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_group_by_definition(
        &self,
        key: &Expr,
    ) -> Result<Option<ColumnDefinition<'scope, 'query, 'db, DB>>, LookupError> {
        Ok(self.graph.resolve_input_first(self.cursor, key)?.map(|(definition, _)| definition))
    }

    /// Resolves a whole `GROUP BY` key like
    /// [`Self::resolve_group_by_definition`], with the names it matched.
    ///
    /// A key naming a select-list output reports that output's name as its
    /// exposed name and no relation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{GroupByExpr, SetExpr, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT, x INT);")?;
    /// let sql = "SELECT id AS [VaLuE], id AS [X] FROM docs AS [D] GROUP BY [VALUE], x";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let GroupByExpr::Expressions(keys, _) = &select.group_by else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let select_scope = scope.scope_for_select(select).expect("the root scope is recorded");
    /// let (_, output) = select_scope.resolve_group_by_binding(&keys[0])?.expect("key resolves");
    /// assert_eq!((output.relation(), output.exposed()), (None, Some(("VaLuE", true))));
    /// let (_, input) = select_scope.resolve_group_by_binding(&keys[1])?.expect("key resolves");
    /// assert_eq!((input.relation(), input.exposed()), (Some(("D", true)), Some(("x", false))));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_group_by_binding(
        &self,
        key: &Expr,
    ) -> Result<
        Option<(ColumnDefinition<'scope, 'query, 'db, DB>, ColumnBinding<'scope>)>,
        LookupError,
    > {
        self.graph.resolve_input_first(self.cursor, key)
    }

    /// Resolves a whole `DISTINCT ON` key of this scope's `SELECT` under
    /// PostgreSQL's rules, preferring a select-list output name over an input
    /// column.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Distinct, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT, x INT);")?;
    /// let sql = "SELECT DISTINCT ON (x, x + 1) id AS x FROM a";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Distinct::On(keys)) = &select.distinct else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let select_scope = scope.scope_for_select(select).expect("the root scope is recorded");
    /// let Some(ColumnDefinition::Base { column, .. }) =
    ///     select_scope.resolve_distinct_on_definition(&keys[0])?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(column.column_name(), "id");
    /// assert!(select_scope.resolve_distinct_on_definition(&keys[1])?.is_none());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_distinct_on_definition(
        &self,
        key: &Expr,
    ) -> Result<Option<ColumnDefinition<'scope, 'query, 'db, DB>>, LookupError> {
        Ok(self
            .graph
            .resolve_output_first(self.cursor, key, crate::errors::AmbiguousLookupSite::DistinctOn)?
            .map(|(definition, _)| definition))
    }

    /// Resolves a whole `DISTINCT ON` key like
    /// [`Self::resolve_distinct_on_definition`], with the names it matched.
    ///
    /// A key naming a select-list output reports that output's name as its
    /// exposed name and no relation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Distinct, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE docs(id INT, x INT);")?;
    /// let sql = "SELECT DISTINCT ON (VALUE, docs.x) id AS \"VaLuE\" FROM docs";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Distinct::On(keys)) = &select.distinct else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let select_scope = scope.scope_for_select(select).expect("the root scope is recorded");
    /// let (_, output) = select_scope.resolve_distinct_on_binding(&keys[0])?.expect("key resolves");
    /// assert_eq!((output.relation(), output.exposed()), (None, Some(("VaLuE", true))));
    /// let (_, input) = select_scope.resolve_distinct_on_binding(&keys[1])?.expect("key resolves");
    /// assert_eq!((input.relation(), input.exposed()), (Some(("docs", false)), Some(("x", false))));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_distinct_on_binding(
        &self,
        key: &Expr,
    ) -> Result<
        Option<(ColumnDefinition<'scope, 'query, 'db, DB>, ColumnBinding<'scope>)>,
        LookupError,
    > {
        self.graph.resolve_output_first(
            self.cursor,
            key,
            crate::errors::AmbiguousLookupSite::DistinctOn,
        )
    }

    /// Resolves a relation qualifier with no column, such as a qualified
    /// wildcard's, through this scope and its enclosing scopes.
    ///
    /// Answers `None` when no visible relation matches.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{
    ///         Expr, FunctionArg, FunctionArgExpr, FunctionArguments, SelectItem, SetExpr, Statement,
    ///     },
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let sql = "SELECT (SELECT count([O].*) FROM docs AS i) FROM docs AS [o]";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let SelectItem::UnnamedExpr(Expr::Subquery(nested)) = &select.projection[0] else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(nested) = nested.body.as_ref() else { unreachable!() };
    /// let SelectItem::UnnamedExpr(Expr::Function(count)) = &nested.projection[0] else {
    ///     unreachable!()
    /// };
    /// let FunctionArguments::List(arguments) = &count.args else { unreachable!() };
    /// let FunctionArg::Unnamed(FunctionArgExpr::QualifiedWildcard(qualifier)) = &arguments.args[0]
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let nested_scope = scope.scope_for_select(nested).expect("the subquery scope is recorded");
    /// let binding = nested_scope.resolve_relation_binding(qualifier).expect("relation resolves");
    /// assert_eq!(binding.relation(), Some(("o", true)));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn resolve_relation_binding(
        &self,
        qualifier: &ObjectName,
    ) -> Option<RelationBinding<'scope>> {
        self.graph.resolve_relation(self.cursor, qualifier)
    }

    /// Returns the recorded scope for this exact nested `Select`.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, SetExpr, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT); CREATE TABLE b(id INT);")?;
    /// let sql = "SELECT d.x FROM (SELECT (SELECT id FROM b WHERE b.id = a.id) AS x FROM a) AS d";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let output = Expr::CompoundIdentifier(vec![Ident::new("d"), Ident::new("x")]);
    /// let Some(ColumnDefinition::Expression { expression: Expr::Subquery(nested), scope: defining }) =
    ///     scope.resolve_column_definition(&output)?
    /// else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = nested.body.as_ref() else { unreachable!() };
    /// let nested_scope = defining.scope_for_select(select).expect("the subquery scope is recorded");
    /// for (reference, expected) in [
    ///     (Expr::Identifier(Ident::new("id")), "b"),
    ///     (Expr::CompoundIdentifier(vec![Ident::new("a"), Ident::new("id")]), "a"),
    /// ] {
    ///     let Some(ColumnDefinition::Base { table, .. }) =
    ///         nested_scope.resolve_column_definition(&reference)?
    ///     else {
    ///         unreachable!()
    ///     };
    ///     assert_eq!(table.table_name(), expected);
    /// }
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn scope_for_select(
        &self,
        select: &Select,
    ) -> Option<ColumnDefinitionScope<'scope, 'query, 'db, DB>> {
        self.graph.scope_for_select(Some(self.cursor), select)
    }

    /// The stored query this scope belongs to, `None` for a scope of the
    /// query the resolution was built over.
    pub(crate) fn stored_query(&self) -> Option<&'scope StoredQuery<'db, DB>> {
        self.graph.stored_query(self.cursor)
    }
}

impl<DB: DatabaseLike> Copy for ColumnDefinitionScope<'_, '_, '_, DB> {}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for ColumnDefinitionScope<'_, '_, '_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> fmt::Debug for ColumnDefinitionScope<'_, '_, '_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ColumnDefinitionScope").field(&self.cursor).finish()
    }
}

/// A borrowed view of one query's outputs and of its `ORDER BY` keys under
/// PostgreSQL's rules.
pub struct ColumnQueryScope<'scope, 'query, 'db, DB: DatabaseLike> {
    graph: &'scope DefinitionGraph<'query, 'db, DB>,
    query: QueryId,
}

impl<'scope, 'query, 'db, DB: DatabaseLike> ColumnQueryScope<'scope, 'query, 'db, DB> {
    /// Returns the query's outputs in select-list order, with every enumerable
    /// wildcard expanded in place.
    ///
    /// Each column carries its alias, PostgreSQL's inferred name, or the name a
    /// wildcard reads after the relation's declared column list, and a set
    /// operation keeps its leading operand's names.
    ///
    /// Each entry names the item of the leading `SELECT`'s list that produced
    /// it, and a column a wildcard expanded into carries the binding a
    /// reference reaches it through, so a caller can write each wildcard out
    /// as the columns it reads.
    ///
    /// The iterator's length counts entries, and an
    /// [`QueryOutput::Unexpanded`] entry stands for an unknown number of
    /// columns. The SQL column count, and the ordinal of every entry after an
    /// unexpanded one, are therefore known only when no entry is unexpanded.
    /// A set operation pairs its operands' columns only when both widths are
    /// known, and otherwise answers [`ColumnDefinition::Opaque`] for every
    /// column of its left operand.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Statement, dialect::PostgreSqlDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT, x INT);")?;
    /// let sql = "WITH c AS (SELECT id AS alias, x FROM a) SELECT * FROM c";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let root = scope.scope_for_query(&query).expect("the root query is recorded");
    /// let columns = root
    ///     .outputs()
    ///     .map(|output| {
    ///         let QueryOutput::Column {
    ///             name: Some((name, false)),
    ///             definition: ColumnDefinition::Base { column, .. },
    ///             ..
    ///         } = output
    ///         else {
    ///             unreachable!()
    ///         };
    ///         (name, column.column_name())
    ///     })
    ///     .collect::<Vec<_>>();
    /// assert_eq!(columns, [("alias", "id"), ("x", "x")]);
    ///
    /// let sql = "SELECT a.id, * FROM a, generate_series(1, 2) AS g";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let root = scope.scope_for_query(&query).expect("the root query is recorded");
    /// let mut entries = root.outputs();
    /// assert_eq!(entries.len(), 2);
    /// assert!(matches!(entries.next(), Some(QueryOutput::Column { name: Some(("id", false)), .. })));
    /// assert!(matches!(entries.next(), Some(QueryOutput::Unexpanded { item: Some(1) })));
    ///
    /// let sql = "SELECT a.*, 1 AS k, b.* FROM a JOIN a AS b ON a.id = b.id";
    /// let parsed = Parser::parse_sql(&PostgreSqlDialect {}, sql)?;
    /// let Statement::Query(query) = &parsed[0] else { unreachable!() };
    /// let scope = ColumnScope::from_query(query, &db, IdentifierCase::AsWritten)?;
    /// let root = scope.scope_for_query(query).expect("the root query is recorded");
    /// let written = root
    ///     .outputs()
    ///     .map(|output| {
    ///         let QueryOutput::Column { name, item, wildcard, .. } = output else { unreachable!() };
    ///         let (name, _) = name.expect("every output is named");
    ///         match wildcard.and_then(|binding| binding.relation()) {
    ///             Some((relation, _)) => format!("{item}: {relation}.{name}"),
    ///             None => format!("{item}: {name}"),
    ///         }
    ///     })
    ///     .collect::<Vec<_>>();
    /// assert_eq!(written, ["0: a.id", "0: a.x", "1: k", "2: b.id", "2: b.x"]);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn outputs(
        &self,
    ) -> impl ExactSizeIterator<Item = QueryOutput<'scope, 'query, 'db, DB>> + use<'scope, 'query, 'db, DB>
    {
        self.graph.query_outputs(self.query)
    }

    /// Resolves a whole `ORDER BY` key, preferring a select-list output name
    /// over an input column and seeing only output names after a set operation.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, OrderByKind, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT, row_alias INT);")?;
    /// let sql = "SELECT id AS row_alias FROM a ORDER BY row_alias";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let Some(OrderByKind::Expressions(keys)) = query.order_by.as_ref().map(|order| &order.kind)
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let order = scope.scope_for_query(&query).expect("the root query is recorded");
    /// let Some(ColumnDefinition::Base { column, .. }) =
    ///     order.resolve_order_by_definition(&keys[0].expr)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(column.column_name(), "id");
    /// let parameter = Expr::Identifier(Ident::new("p"));
    /// assert!(order.resolve_order_by_definition(&parameter)?.is_none());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_order_by_definition(
        &self,
        key: &Expr,
    ) -> Result<Option<ColumnDefinition<'scope, 'query, 'db, DB>>, LookupError> {
        Ok(self.graph.resolve_order_by(self.query, key)?.map(|(definition, _)| definition))
    }

    /// Resolves a whole `ORDER BY` key like
    /// [`Self::resolve_order_by_definition`], with the names it matched.
    ///
    /// A key naming a select-list output reports that output's name as its
    /// exposed name and no relation. After a set operation that name is the
    /// leading operand's.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] for an ambiguous reference
    /// or output name and relation-name lookup errors from modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Statement, dialect::SQLiteDialect, parser::Parser};
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let sql = "SELECT id AS [VaLuE] FROM docs ORDER BY [VALUE], docs.[ID]";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let Some(sqlparser::ast::OrderByKind::Expressions(keys)) =
    ///     query.order_by.as_ref().map(|order| &order.kind)
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let order = scope.scope_for_query(&query).expect("the root query is recorded");
    /// let (_, output) = order.resolve_order_by_binding(&keys[0].expr)?.expect("key resolves");
    /// assert_eq!((output.relation(), output.exposed()), (None, Some(("VaLuE", true))));
    /// let (_, input) = order.resolve_order_by_binding(&keys[1].expr)?.expect("key resolves");
    /// assert_eq!((input.relation(), input.exposed()), (Some(("docs", false)), Some(("id", false))));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_order_by_binding(
        &self,
        key: &Expr,
    ) -> Result<
        Option<(ColumnDefinition<'scope, 'query, 'db, DB>, ColumnBinding<'scope>)>,
        LookupError,
    > {
        self.graph.resolve_order_by(self.query, key)
    }
}

impl<DB: DatabaseLike> Copy for ColumnQueryScope<'_, '_, '_, DB> {}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for ColumnQueryScope<'_, '_, '_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> fmt::Debug for ColumnQueryScope<'_, '_, '_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_tuple("ColumnQueryScope").field(&self.query).finish()
    }
}

/// The relations available to one query projection or table definition.
pub struct ColumnScope<'query, 'db, DB: DatabaseLike> {
    graph: DefinitionGraph<'query, 'db, DB>,
    root: ScopeCursor,
}

impl<'query, 'db, DB: DatabaseLike> ColumnScope<'query, 'db, DB> {
    /// Builds query scopes with `case` and reads stored definitions as written.
    ///
    /// # Errors
    ///
    /// Returns relation-name lookup errors and
    /// [`LookupError::AmbiguousTableLookup`] when a modeled relation lookup is
    /// ambiguous.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT);")?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&GenericDialect {}, "SELECT id FROM a")?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let Some(ColumnDefinition::Base { table, column, .. }) =
    ///     scope.resolve_column_definition(&Expr::Identifier(Ident::new("id")))?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!((table.table_name(), column.column_name()), ("a", "id"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn from_query(
        query: &'query Query,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<Self, LookupError> {
        let (graph, root) = build_definition_graph(query, database, case)?;
        Ok(Self { graph, root })
    }

    /// Builds the scopes of `query`, the definition of a view `database`
    /// stores, reading its relation names as bound when the view was created
    /// and comparing names under the catalog's
    /// [`DatabaseLike::identifier_case`].
    ///
    /// # Errors
    ///
    /// Returns relation-name lookup errors and
    /// [`LookupError::AmbiguousTableLookup`] when a modeled relation lookup is
    /// ambiguous.
    pub(crate) fn for_stored_definition(
        query: &'query Query,
        database: &'db DB,
    ) -> Result<Self, LookupError> {
        let (graph, root) = build_stored_definition_graph(query, database)?;
        Ok(Self { graph, root })
    }

    /// Resolves one column to its source table without following definition
    /// parents.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when more than one local
    /// relation exposes the reference.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT); CREATE TABLE b(id INT);")?;
    /// let Statement::Query(query) =
    ///     Parser::parse_sql(&GenericDialect {}, "SELECT a.id FROM a JOIN b ON true")?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let qualified = Expr::CompoundIdentifier(vec![Ident::new("a"), Ident::new("id")]);
    /// assert_eq!(scope.resolve_column(&qualified)?.map(TableLike::table_name), Some("a"));
    /// assert!(scope.resolve_column(&Expr::Identifier(Ident::new("id"))).is_err());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_column(&self, reference: &Expr) -> Result<Option<&'db DB::Table>, LookupError> {
        self.graph.resolve_source(self.root, reference)
    }

    /// Resolves one column to the definition that determines its type.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when more than one
    /// relation exposes the reference and relation-name lookup errors from
    /// modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT);")?;
    /// let sql = "WITH c AS (SELECT id FROM a) SELECT c.id FROM c";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let reference = Expr::CompoundIdentifier(vec![Ident::new("c"), Ident::new("id")]);
    /// let Some(ColumnDefinition::Base { table, column, .. }) =
    ///     scope.resolve_column_definition(&reference)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!((table.table_name(), column.column_name()), ("a", "id"));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_column_definition(
        &self,
        reference: &Expr,
    ) -> Result<Option<ColumnDefinition<'_, 'query, 'db, DB>>, LookupError> {
        self.graph.resolve_definition(self.root, reference)
    }

    /// Resolves a column's definition and matched relation and exposed names.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::AmbiguousTableLookup`] when more than one
    /// relation exposes the reference and relation-name lookup errors from
    /// modeled definitions.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE docs (id INT);")?;
    /// let sql = "SELECT [MIXED].[ID] AS result FROM docs AS [MiXeD]";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let reference = Expr::CompoundIdentifier(vec![
    ///     Ident::with_quote('[', "MIXED"),
    ///     Ident::with_quote('[', "ID"),
    /// ]);
    /// let Some((ColumnDefinition::Base { column, .. }, binding)) =
    ///     scope.resolve_column_binding(&reference)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(column.column_name(), "id");
    /// assert_eq!(binding.relation(), Some(("MiXeD", true)));
    /// assert_eq!(binding.exposed(), Some(("id", false)));
    ///
    /// let cte_sql = "WITH [MiXeD]([VaLuE]) AS (SELECT id FROM docs) \
    ///                SELECT [MIXED].[VALUE] AS result FROM [mixed]";
    /// let Statement::Query(cte_query) = Parser::parse_sql(&SQLiteDialect {}, cte_sql)?.remove(0)
    /// else {
    ///     unreachable!()
    /// };
    /// let cte_scope = ColumnScope::from_query(&cte_query, &db, IdentifierCase::Folded)?;
    /// let cte_reference = Expr::CompoundIdentifier(vec![
    ///     Ident::with_quote('[', "MIXED"),
    ///     Ident::with_quote('[', "VALUE"),
    /// ]);
    /// let Some((ColumnDefinition::Base { column, .. }, cte_binding)) =
    ///     cte_scope.resolve_column_binding(&cte_reference)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(column.column_name(), "id");
    /// assert_eq!(cte_binding.relation(), Some(("MiXeD", true)));
    /// assert_eq!(cte_binding.exposed(), Some(("VaLuE", true)));
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    pub fn resolve_column_binding(
        &self,
        reference: &Expr,
    ) -> Result<Option<(ColumnDefinition<'_, 'query, 'db, DB>, ColumnBinding<'_>)>, LookupError>
    {
        self.graph.resolve_binding(self.root, reference)
    }

    /// The rule resolving each column reference of `query` and the scope of
    /// each whole-row argument's qualifier, `None` where no scope was
    /// derived.
    pub(crate) fn site_rules(&self, query: &Query) -> SiteRules {
        self.graph.site_rules(query)
    }

    /// The outputs of `select`, as [`ColumnQueryScope::outputs`] lists a
    /// query's, `None` for a `SELECT` the scope holds no scope for.
    pub(crate) fn select_outputs(
        &self,
        select: &Select,
    ) -> Option<impl ExactSizeIterator<Item = QueryOutput<'_, 'query, 'db, DB>>> {
        self.graph.select_outputs(select)
    }

    /// The columns of the relation `qualifier` names, read from the scope
    /// `cursor` names outwards, as a qualified `t.*` lists them, `None` when
    /// it names no relation in reach or an opaque one.
    pub(crate) fn whole_row_columns(
        &self,
        cursor: ScopeCursor,
        qualifier: &ObjectName,
    ) -> Option<alloc::vec::Vec<(DefinitionId, ColumnBinding<'_>)>> {
        self.graph.whole_row_columns(cursor, qualifier)
    }

    /// The row type of the stored table or view the relation
    /// `schema`.`relation` names, read from the scope `cursor` names outwards,
    /// `None` when it names no relation in reach, an opaque one or one built
    /// by the query.
    pub(crate) fn whole_row_type(
        &self,
        cursor: ScopeCursor,
        schema: Option<&Ident>,
        relation: &Ident,
    ) -> Option<TargetName<'db>> {
        self.graph.whole_row_type(cursor, schema, relation)
    }

    /// The scope an `ORDER BY` key of the query `query` reads its input
    /// relations in, `None` for a set operation.
    pub(crate) fn order_by_cursor(&self, query: QueryId) -> Option<ScopeCursor> {
        self.graph.order_by_cursor(query)
    }

    /// The definition `id` names.
    pub(crate) fn definition(&self, id: DefinitionId) -> ColumnDefinition<'_, 'query, 'db, DB> {
        self.graph.definition(id)
    }

    /// Whether the scope was built over the data-modifying `statement`.
    pub(crate) fn modifies(&self, statement: &Statement) -> bool {
        self.graph.modifying_scopes(statement).is_some()
    }

    /// The columns of the relation the data-modifying `statement` writes, in
    /// order, each by its stored name, quoting and definition, `None` for a
    /// statement whose target the scope does not know.
    pub(crate) fn written_columns(
        &self,
        statement: &Statement,
    ) -> Option<impl Iterator<Item = (&str, bool, ColumnDefinition<'_, 'query, 'db, DB>)>> {
        let columns = self.graph.written_columns(statement)?;
        Some(
            columns.iter().map(|column| {
                (&*column.name, column.quoted, self.graph.definition(column.definition))
            }),
        )
    }

    /// Whether the set operation `operation` is a recursive union, with the
    /// definitions of the columns of its left and right operands, position
    /// by position, `None` for a node whose operands output no enumerated
    /// columns of one count.
    pub(crate) fn set_operation_columns(
        &self,
        operation: &SetExpr,
    ) -> Option<(bool, impl ExactSizeIterator<Item = SetOperands<'_, 'query, 'db, DB>>)> {
        self.graph.set_operation_columns(operation)
    }

    /// Each column the `USING` or `NATURAL` join `join` merges, its name and
    /// quoting with the definitions of the column of the join's left and
    /// right sides, in the order the join outputs them, `None` for a join of
    /// no join tree the scope holds.
    pub(crate) fn merged_columns(
        &self,
        join: &Join,
    ) -> Option<alloc::vec::Vec<MergedSides<'_, 'query, 'db, DB>>> {
        self.graph.merged_columns(join)
    }

    /// The position among the outputs of `select` of the column its
    /// select-list item `item`, an expression, outputs, `None` when an
    /// unexpanded wildcard comes first.
    pub(crate) fn select_output_position(&self, select: &Select, item: usize) -> Option<usize> {
        self.graph.select_output_position(select, item)
    }

    /// The scopes of `root` under the names `scope` reaches, with the rule
    /// resolving each column reference of `root`, by the address of its
    /// expression.
    ///
    /// # Errors
    ///
    /// Returns the relation-name lookup errors resolving the root runs into.
    pub(crate) fn for_root(
        root: ScopedRoot<'query>,
        scope: &ExpressionScope<'_, 'db, DB>,
        database: &'db DB,
        case: IdentifierCase,
    ) -> Result<(Self, SiteRules), LookupError> {
        let (graph, outer) = scoped_graph(root, scope, database, case)?;
        let sites = graph.root_site_rules(root, outer);
        Ok((Self { graph, root: outer }, sites))
    }

    /// Resolves `reference` as `rule` says its clause resolves it.
    pub(crate) fn resolve_site(
        &self,
        rule: SiteRule,
        reference: &Expr,
    ) -> Result<Option<(ColumnDefinition<'_, 'query, 'db, DB>, ColumnBinding<'_>)>, LookupError>
    {
        self.graph.resolve_site(rule, reference)
    }

    /// What the reference written as `parts`, which `rule` resolves to no
    /// column, stands for, `None` when it reads something else. `catalog` is
    /// the catalog a reference of four parts may lead with, and `applies`
    /// tells whether a name applies a function or cast to a row of the table
    /// it is given.
    pub(crate) fn unheld_name(
        &self,
        rule: SiteRule,
        parts: &[Ident],
        catalog: &str,
        applies: &dyn Fn(Option<&DB::Table>, &Ident) -> bool,
    ) -> Option<UnheldName> {
        self.graph.unheld_name(rule, parts, catalog, applies)
    }

    /// Whether `reference`, sitting where `rule` resolves it and binding a
    /// relation of the scope `bound` names, reads rows the query builds, the
    /// rows of grouping sets or of a `RETURNING` list.
    pub(crate) fn reads_built_rows(
        &self,
        rule: SiteRule,
        bound: Option<usize>,
        reference: &Expr,
    ) -> bool {
        self.graph.reads_built_rows(rule, bound, reference)
    }

    /// Whether the `FROM` item at `factor`, of the scope `bound` names, may
    /// be null-extended where `reference` sits in the `ON` of one of its
    /// joins, `None` when no such `ON` holds the reference.
    pub(crate) fn null_extended_in_join(
        &self,
        bound: usize,
        factor: usize,
        reference: &Expr,
    ) -> Option<bool> {
        self.graph.null_extended_in_join(bound, factor, reference)
    }

    /// The position of the scope holding the names the root reaches among
    /// the scopes of the graph, as a [`RelationSlot`] names it.
    pub(crate) fn root_scope(&self) -> usize {
        self.root.scope_index()
    }

    /// The relation the `FROM` item `factor` adds to the scope holding it,
    /// with the table it reads when it reads a stored table directly.
    pub(crate) fn factor_relation(
        &self,
        factor: &TableFactor,
    ) -> Option<(RelationSlot, Option<&'db DB::Table>)> {
        self.graph.factor_relation(factor)
    }

    /// Whether `reference`, sitting in the scope `cursor` names, binds in the
    /// query `levels_up` query levels out from that scope, `None` when it
    /// binds nothing.
    pub(crate) fn binds_levels_up(
        &self,
        cursor: ScopeCursor,
        reference: &Expr,
        levels_up: usize,
    ) -> Result<Option<bool>, LookupError> {
        self.graph.binds_levels_up(cursor, reference, levels_up)
    }

    /// Resolves a relation qualifier with no column, such as a qualified
    /// wildcard's, against the query's own `FROM` relations.
    ///
    /// Answers `None` when no relation matches.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{SelectItem, SelectItemQualifiedWildcardKind, SetExpr, Statement},
    ///     dialect::SQLiteDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db = ParserDB::parse(&SQLiteDialect {}, "CREATE TABLE docs(id INT);")?;
    /// let sql = "SELECT [MIXED].*, [DOCS].* FROM docs AS [MiXeD], docs";
    /// let Statement::Query(query) = Parser::parse_sql(&SQLiteDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::Folded)?;
    /// let relations =
    ///     select
    ///         .projection
    ///         .iter()
    ///         .map(|item| {
    ///             let SelectItem::QualifiedWildcard(
    ///                 SelectItemQualifiedWildcardKind::ObjectName(name),
    ///                 _,
    ///             ) = item
    ///             else {
    ///                 unreachable!()
    ///             };
    ///             scope.resolve_relation_binding(name).and_then(|binding| binding.relation())
    ///         })
    ///         .collect::<Vec<_>>();
    /// assert_eq!(relations, [Some(("MiXeD", true)), Some(("docs", false))]);
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn resolve_relation_binding(&self, qualifier: &ObjectName) -> Option<RelationBinding<'_>> {
        self.graph.resolve_relation(self.root, qualifier)
    }

    /// Returns the recorded scope for this exact `Select` of the query.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, SetExpr, Statement},
    ///     dialect::GenericDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT); CREATE TABLE b(id INT);")?;
    /// let sql = "SELECT id FROM a UNION ALL SELECT id FROM b";
    /// let Statement::Query(query) = Parser::parse_sql(&GenericDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let SetExpr::SetOperation { left, right, .. } = query.body.as_ref() else { unreachable!() };
    /// for (operand, expected) in [(left, "a"), (right, "b")] {
    ///     let SetExpr::Select(select) = operand.as_ref() else { unreachable!() };
    ///     let operand_scope = scope.scope_for_select(select).expect("the operand scope is recorded");
    ///     let Some(ColumnDefinition::Base { table, .. }) =
    ///         operand_scope.resolve_column_definition(&Expr::Identifier(Ident::new("id")))?
    ///     else {
    ///         unreachable!()
    ///     };
    ///     assert_eq!(table.table_name(), expected);
    ///     let parameter = Expr::Identifier(Ident::new("argument_only"));
    ///     assert!(operand_scope.resolve_column_definition(&parameter)?.is_none());
    /// }
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn scope_for_select(
        &self,
        select: &Select,
    ) -> Option<ColumnDefinitionScope<'_, 'query, 'db, DB>> {
        self.graph.scope_for_select(None, select)
    }

    /// Returns the recorded output scope for this exact query or one nested in
    /// it.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident, SetExpr, Statement},
    ///     dialect::PostgreSqlDialect,
    ///     parser::Parser,
    /// };
    ///
    /// let db =
    ///     ParserDB::parse(&PostgreSqlDialect {}, "CREATE TABLE a(id INT); CREATE TABLE b(id INT);")?;
    /// let sql = "SELECT id FROM a WHERE id = (SELECT id AS x FROM b ORDER BY x LIMIT 1)";
    /// let Statement::Query(query) = Parser::parse_sql(&PostgreSqlDialect {}, sql)?.remove(0) else {
    ///     unreachable!()
    /// };
    /// let scope = ColumnScope::from_query(&query, &db, IdentifierCase::AsWritten)?;
    /// let SetExpr::Select(select) = query.body.as_ref() else { unreachable!() };
    /// let Some(Expr::BinaryOp { right, .. }) = &select.selection else { unreachable!() };
    /// let Expr::Subquery(nested) = right.as_ref() else { unreachable!() };
    /// let order = scope.scope_for_query(nested).expect("the nested query is recorded");
    /// let Some(ColumnDefinition::Base { table, .. }) =
    ///     order.resolve_order_by_definition(&Expr::Identifier(Ident::new("x")))?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(table.table_name(), "b");
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn scope_for_query(&self, query: &Query) -> Option<ColumnQueryScope<'_, 'query, 'db, DB>> {
        self.graph.query_id(query).map(|query| ColumnQueryScope { graph: &self.graph, query })
    }
}

impl<'db, DB: DatabaseLike> ColumnScope<'db, 'db, DB> {
    /// Builds the definition scope for one stored table.
    ///
    /// # Examples
    ///
    /// ```
    /// use sql_traits::prelude::*;
    /// use sqlparser::{
    ///     ast::{Expr, Ident},
    ///     dialect::GenericDialect,
    /// };
    ///
    /// let db = ParserDB::parse(&GenericDialect {}, "CREATE TABLE a(id INT);")?;
    /// let table = db
    ///     .table_by_target(TargetName::new("a", false), IdentifierCase::AsWritten)?
    ///     .expect("table a exists");
    /// let scope = ColumnScope::for_table(table, &db, IdentifierCase::AsWritten);
    /// let Some(ColumnDefinition::Base { column, .. }) =
    ///     scope.resolve_column_definition(&Expr::Identifier(Ident::new("id")))?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(column.column_name(), "id");
    /// assert!(scope.resolve_column_definition(&Expr::Identifier(Ident::new("missing")))?.is_none());
    /// # Ok::<(), sql_traits::errors::Error>(())
    /// ```
    #[must_use]
    pub fn for_table(table: &'db DB::Table, database: &'db DB, case: IdentifierCase) -> Self {
        let (graph, root) = table_graph(table, database, case);
        Self { graph, root }
    }
}
