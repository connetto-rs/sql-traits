//! What a declared `STABLE SECURITY DEFINER` SQL helper returns for one
//! request and one argument list, as
//! [`FunctionLike::helper_set`](crate::traits::FunctionLike::helper_set)
//! answers it.

use alloc::{string::String, sync::Arc, vec::Vec};

use sqlparser::ast::{DataType, Expr, Value};

use crate::{
    errors::{DeploymentError, HelperSetError},
    impls::HelperSetReader,
    structs::{Deployment, RowField, SessionSetting, SetPacking, SettingValue},
    traits::DatabaseLike,
};

/// Answers [`FunctionLike::helper_set`](crate::traits::FunctionLike::helper_set)
/// for one request, keeping every set it answers, the helpers a body calls
/// included, so each helper is answered once for its arguments.
///
/// A `STABLE` helper returns the same rows for the same arguments within one
/// statement, and a consumer translating many calls for one request reads
/// the helpers they share once.
///
/// # Example
///
/// ```rust
/// extern crate alloc;
///
/// use alloc::sync::Arc;
///
/// use sql_traits::{errors::HelperSetError, prelude::*};
/// use sqlparser::{
///     ast::{DataType, Value},
///     dialect::PostgreSqlDialect,
/// };
///
/// # fn main() -> Result<(), HelperSetError> {
/// let db = ParserDB::parse(
///     &PostgreSqlDialect {},
///     "CREATE ROLE authz_owner NOLOGIN BYPASSRLS;
///      CREATE TABLE grants (doc_id TEXT, principal_id TEXT);
///      CREATE FUNCTION granted() RETURNS SETOF TEXT
///      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
///        SELECT doc_id FROM grants WHERE principal_id = current_setting('app.user_id', true)
///      $$;
///      CREATE FUNCTION readable() RETURNS SETOF TEXT
///      LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public AS $$
///        SELECT doc FROM granted() AS doc
///      $$;
///      ALTER FUNCTION granted() OWNER TO authz_owner;
///      ALTER FUNCTION readable() OWNER TO authz_owner;
///      GRANT SELECT ON grants TO authz_owner;",
/// )
/// .expect("the schema parses");
/// let caller = SessionSetting::value("app.user_id", SettingValue::Caller(DataType::Text))
///     .expect("a custom setting name");
/// let deployment = Deployment::new("app", ["app"], [caller]).expect("a valid deployment");
/// let helper = |name| {
///     db.function_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
///         .map(|found| found.expect("the helper exists"))
/// };
///
/// let mut answerer = HelperSetAnswerer::new(&deployment, None, &db, &[])?;
/// let granted = answerer.answer(helper("granted")?, &[])?;
/// let readable = answerer.answer(helper("readable")?, &[])?;
/// let HelperArm::Called(called) = &readable.arms()[0] else { panic!("a called arm") };
/// assert!(Arc::ptr_eq(called.set(), &granted));
/// # Ok(())
/// # }
/// ```
pub struct HelperSetAnswerer<'db, DB: DatabaseLike> {
    reader: HelperSetReader<'db, DB>,
}

impl<'db, DB: DatabaseLike> HelperSetAnswerer<'db, DB> {
    /// An answerer for a request under `deployment` acting as
    /// `acting_role`, reading the conditions `conditions` names, as
    /// [`FunctionLike::helper_set`](crate::traits::FunctionLike::helper_set)
    /// reads its arguments of the same names.
    ///
    /// # Errors
    ///
    /// Returns [`DeploymentError::NotAnActingRole`] where `acting_role` is
    /// not one of the deployment's acting roles.
    pub fn new(
        deployment: &'db Deployment,
        acting_role: Option<&str>,
        database: &'db DB,
        conditions: &[ArmCondition],
    ) -> Result<Self, DeploymentError> {
        let acting_role = acting_role
            .map(|role| {
                deployment
                    .acting_roles()
                    .find(|acting| *acting == role)
                    .ok_or_else(|| DeploymentError::NotAnActingRole { role: role.into() })
            })
            .transpose()?;
        Ok(Self { reader: HelperSetReader::new(deployment, acting_role, database, conditions) })
    }

    /// The set `helper` returns for `arguments`, the one this answerer
    /// answered before where it did.
    ///
    /// # Errors
    ///
    /// Returns the [`HelperSetError`] naming why the helper, or a helper its
    /// body calls, refuses to answer. A refusal is answered anew on every
    /// call.
    pub fn answer(
        &mut self,
        helper: &'db DB::Function,
        arguments: &[Value],
    ) -> Result<Arc<HelperSet<'db, DB>>, HelperSetError> {
        self.reader.shared_answer(helper, arguments)
    }

    /// [`answer`](Self::answer) for the one helper this answerer answers,
    /// owned as no other answer shares it.
    pub(crate) fn answer_once(
        mut self,
        helper: &'db DB::Function,
        arguments: &[Value],
    ) -> Result<HelperSet<'db, DB>, HelperSetError> {
        self.reader.answer(helper, arguments)
    }
}

/// A condition of an arm that
/// [`FunctionLike::helper_set`](crate::traits::FunctionLike::helper_set)
/// reads only where its consumer names it, refusing an arm writing it
/// otherwise, so a consumer never keeps a row such a condition takes away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ArmCondition {
    /// The sets of other helpers a row has to stay outside (see
    /// [`GrantArm::exclusions`]).
    Exclusion,
    /// The settings a request has to leave unset (see
    /// [`GrantArm::unset_settings`]).
    UnsetSetting,
    /// The settings other than a caller a request has to carry (see
    /// [`GrantArm::set_settings`]).
    SetSetting,
    /// What an edge has to hold for a walk to follow it (see
    /// [`WalkArm::restrictions`], [`WalkArm::time_bounds`],
    /// [`WalkArm::exclusions`], [`WalkArm::caps`],
    /// [`WalkArm::request_conditions`] and [`WalkArm::table_tests`]).
    EdgeCondition,
    /// What a row has to hold for a parent arm to return it (see
    /// [`ParentArm::restrictions`], [`ParentArm::time_bounds`],
    /// [`ParentArm::exclusions`], [`ParentArm::caps`],
    /// [`ParentArm::request_conditions`] and [`ParentArm::table_tests`]).
    ParentCondition,
    /// What a row of the set a called arm reads has to hold for the arm to
    /// return it (see [`CalledArm::restrictions`], [`CalledArm::exclusions`],
    /// [`CalledArm::caps`], [`CalledArm::joined_rows`],
    /// [`CalledArm::anti_joins`], [`CalledArm::request_conditions`] and
    /// [`CalledArm::table_tests`]).
    CalledCondition,
    /// The caps an edge has to meet for a walk to follow it, or a row for a
    /// parent or called arm to return it (see [`WalkArm::caps`],
    /// [`ParentArm::caps`] and [`CalledArm::caps`]). A grant arm's caps are
    /// read in every answer.
    Cap,
    /// The conditions on request settings and constants alone a request
    /// has to meet (see [`GrantArm::request_conditions`],
    /// [`WalkArm::request_conditions`], [`ParentArm::request_conditions`]
    /// and [`CalledArm::request_conditions`]).
    RequestCondition,
    /// The tests of whether a table holds a row matching the request that
    /// a request has to pass (see [`GrantArm::table_tests`],
    /// [`WalkArm::table_tests`], [`ParentArm::table_tests`] and
    /// [`CalledArm::table_tests`]).
    TableTest,
    /// The table each key of a walk over keys of several tables is of, the
    /// one whose keys its final query keeps, and the row each of its edges
    /// adds (see [`HelperSet::kept_table`], [`HelperArm::keyed_table`],
    /// [`WalkArm::start`] and [`WalkArm::added_row`]).
    WalkedTable,
}

/// The set a helper returns, the union of its arms kept to the rows its
/// [`selection`](Self::selection) keeps.
///
/// An arm whose condition keeps no row for the arguments is left out, and
/// the walks with it where no other arm remains, so a helper returning
/// nothing for them answers no arm.
#[derive(Debug)]
pub struct HelperSet<'db, DB: DatabaseLike> {
    pub(crate) arms: Vec<HelperArm<'db, DB>>,
    pub(crate) covered_table: Option<&'db DB::Table>,
    pub(crate) kept_table: Option<&'db DB::Table>,
    pub(crate) selection: Option<Vec<GrantArm<'db, DB>>>,
}

impl<'db, DB: DatabaseLike> HelperSet<'db, DB> {
    /// The arms, in the order the body writes them.
    #[must_use]
    pub fn arms(&self) -> &[HelperArm<'db, DB>] {
        &self.arms
    }

    /// The one table whose primary key every arm the body writes returns,
    /// as its own primary key or through a foreign key referencing it, so
    /// that every value of the set is a key of that table. An arm calling a
    /// helper returning one column and returning that column alone returns
    /// keys of the table that helper's set covers.
    ///
    /// A foreign key counts where the column stands at the position of the
    /// table's one-column primary key among the columns it references, and
    /// where it checks every value the column holds, being `MATCH FULL` or
    /// its other columns holding a value on each row the column does, as
    /// `NOT NULL` or the table's validated checks require.
    ///
    /// `None` where two arms return keys of different tables, or an arm
    /// returns a column that is neither or several columns or what the
    /// request carries. Arms left out for the arguments count, so the
    /// answer does not depend on them. A walk over one-column keys of several
    /// tables covers the one its final query [keeps](Self::kept_table).
    #[must_use]
    pub fn covered_table(&self) -> Option<&'db DB::Table> {
        self.covered_table
    }

    /// The table whose keys the final query of a walk over keys of several
    /// tables returns, `None` for every other body, which returns every row
    /// its arms hold.
    ///
    /// The arms and walks then add keys of the tables their
    /// [`keyed_table`](HelperArm::keyed_table) names, and two tables may hold
    /// equal keys, so a consumer keeps each key beside its table. It follows
    /// a [`WalkArm`] only from a key of its [`start`](WalkArm::start) and
    /// leaves out of the result every key of another table than this one,
    /// which the walk only goes through.
    #[must_use]
    pub fn kept_table(&self) -> Option<&'db DB::Table> {
        self.kept_table
    }

    /// The rows of the [covered table](Self::covered_table) the final query
    /// of a walk keeps, which every value of the set is the key of.
    ///
    /// A walk's final query `SELECT <key> FROM <table> WHERE <key> IN (SELECT
    /// <column> FROM <walk>) AND <conditions>` keeps the keys it reached of
    /// the rows its conditions keep. Its conditions are read as those of a
    /// grant arm returning the key, one arm per grantee an `IN` list names,
    /// so a consumer applies them as it applies each [`GrantArm`] and keeps
    /// the values of the arms any of them also returns. A consumer leaving
    /// the selection out returns more than the helper does.
    ///
    /// `None` where the final query keeps every key the walk reached.
    #[must_use]
    pub fn selection(&self) -> Option<&[GrantArm<'db, DB>]> {
        self.selection.as_deref()
    }
}

/// One `SELECT` of a helper's `UNION`, or one grantee of a grant arm whose
/// `IN` list names several.
#[derive(Debug)]
pub enum HelperArm<'db, DB: DatabaseLike> {
    /// The rows of a table its condition keeps, for the grantee it names or
    /// for anyone.
    Grant(GrantArm<'db, DB>),
    /// The rows of a table whose parent another helper or an item of the
    /// body's `WITH` holds.
    Parent(ParentArm<'db, DB>),
    /// The rows another helper or an item of the body's `WITH` holds.
    Called(CalledArm<'db, DB>),
    /// The rows next to the ones the set itself holds, along the edges one
    /// table holds, the set growing along every walk at once.
    Walk(WalkArm<'db, DB>),
    /// Every element of a set, or every row of a set of rows, the request
    /// carries.
    Setting(SettingArm<'db>),
}

impl<'db, DB: DatabaseLike> HelperArm<'db, DB> {
    /// The table whose primary key the arm returns, or the walk adds.
    ///
    /// A [grant arm](GrantArm::keyed_table) returns the key of its table or
    /// of one it references, a parent arm that of its
    /// [child table](ParentArm::child_table), a walk that of its
    /// [tree](WalkArm::tree), and a called arm returning the one column of
    /// its set that of the table the set
    /// [covers](HelperSet::covered_table). `None` for every other arm.
    #[must_use]
    pub fn keyed_table(&self) -> Option<&'db DB::Table> {
        match self {
            Self::Grant(grant) => grant.keyed_table,
            Self::Parent(parent) => Some(parent.child_table),
            Self::Called(called) => {
                match called.returned[..] {
                    [Returned::Read(0)] => called.set.covered_table,
                    _ => None,
                }
            }
            Self::Walk(walk) => Some(walk.tree),
            Self::Setting(_) => None,
        }
    }
}

impl<'db, DB: DatabaseLike> From<GrantArm<'db, DB>> for HelperArm<'db, DB> {
    fn from(arm: GrantArm<'db, DB>) -> Self {
        Self::Grant(arm)
    }
}

/// What an arm returns in one column of the helper's rows.
///
/// A list of labels is `CROSS JOIN unnest(enum_range(NULL::<type>))
/// [<alias>] [(<column>)]`, every label of an enum type in the order the
/// type declares them, `ALTER TYPE ... ADD VALUE` applied, or `CROSS JOIN
/// (VALUES (<label>), ...) <alias> [(<column>)]`, the labels it lists,
/// each once. Every label is of the type the helper declares the column
/// in, written as a literal of it, and the arm returns every row it keeps
/// once per label.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Returned<S> {
    /// The value `S` names, read off each row the arm keeps.
    Read(S),
    /// Each of these labels in turn, beside the values read off the row.
    Labels(Vec<Value>),
}

/// `SELECT <columns> FROM <table> [JOIN <joined table> ON <key>]... [WHERE
/// <conditions>]`, the rows the conditions keep for the grantee they name,
/// the caller gate they write, the settings they require unset or set, the
/// restrictions and bounds the rest of them reduce to, the caps they write,
/// the rows of other tables each row has to name or be named by, the rows of
/// other tables whose existence takes a row away, and the sets of other helpers
/// a row has to stay outside.
#[derive(Debug)]
pub struct GrantArm<'db, DB: DatabaseLike> {
    pub(crate) table: &'db DB::Table,
    pub(crate) returned: Vec<Returned<&'db DB::Column>>,
    pub(crate) keyed_table: Option<&'db DB::Table>,
    pub(crate) granted_to: GrantedTo<'db, DB>,
    pub(crate) gate: Option<CallerGate<'db>>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) unset_settings: Arc<[UnsetSetting<'db>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) set_settings: Arc<[SetSetting<'db>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) request_conditions: Arc<[RequestCondition<'db>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) table_tests: Arc<[TableTest<'db, DB>]>,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
    /// Shared by the arms an `IN` list of request values splits one
    /// condition into.
    pub(crate) caps: Arc<[RowCap<'db, DB, CapOperand<'db, DB>>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) anti_joins: Arc<[AntiJoin<'db, DB, &'db DB::Column>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) exclusions: Arc<[ExcludedSet<'db, DB, &'db DB::Column>]>,
    /// Shared as [`caps`](Self::caps) is.
    pub(crate) joined_rows: Arc<[JoinedRow<'db, DB, &'db DB::Column>]>,
}

impl<'db, DB: DatabaseLike> GrantArm<'db, DB> {
    /// The table the arm reads.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// What the arm returns, in the order the helper returns it, one column
    /// for a helper returning `SETOF` a scalar type and one per column of a
    /// helper returning `TABLE (...)`, each a column of the arm's
    /// [`table`](Self::table) or a list of labels.
    #[must_use]
    pub fn returned(&self) -> &[Returned<&'db DB::Column>] {
        &self.returned
    }

    /// The table whose primary key the [returned](Self::returned) columns
    /// hold, each column of the key once, the arm's own
    /// [`table`](Self::table) where they are its primary key, else the one
    /// table they reference through a foreign key checking every value they
    /// hold, as [`HelperSet::covered_table`] reads it. `None` where they hold
    /// no such key.
    #[must_use]
    pub fn keyed_table(&self) -> Option<&'db DB::Table> {
        self.keyed_table
    }

    /// Whose rows the arm keeps.
    #[must_use]
    pub fn granted_to(&self) -> &GrantedTo<'db, DB> {
        &self.granted_to
    }

    /// The condition on a caller setting itself, or `None` where the arm
    /// keeps its rows whatever the setting reads.
    #[must_use]
    pub fn gate(&self) -> Option<&CallerGate<'db>> {
        self.gate.as_ref()
    }

    /// The settings the request has to leave unset for the arm to keep any
    /// row, every one of them, those the conjuncts write in their order
    /// before the one each disjunction of conditions on the request adds.
    /// Empty in every answer whose reading leaves
    /// [`ArmCondition::UnsetSetting`] unread, which refuses an arm writing
    /// one.
    #[must_use]
    pub fn unset_settings(&self) -> &[UnsetSetting<'db>] {
        &self.unset_settings
    }

    /// The settings other than a caller the request has to carry for the
    /// arm to keep any row, every one of them, ordered as
    /// [`unset_settings`](Self::unset_settings) is. Empty in every answer
    /// whose reading leaves [`ArmCondition::SetSetting`] unread, which
    /// refuses an arm writing one.
    #[must_use]
    pub fn set_settings(&self) -> &[SetSetting<'db>] {
        &self.set_settings
    }

    /// The conditions on request settings and constants alone the request
    /// has to meet for the arm to keep any row, every one of them, in the
    /// order the conjuncts write them. Empty in every answer whose reading
    /// leaves [`ArmCondition::RequestCondition`] unread, which refuses an
    /// arm writing one.
    #[must_use]
    pub fn request_conditions(&self) -> &[RequestCondition<'db>] {
        &self.request_conditions
    }

    /// The tests of whether a table holds a row matching the request that
    /// the request has to pass for the arm to keep any row, every one of
    /// them, in the order the conjuncts write them. Empty in every answer
    /// whose reading leaves [`ArmCondition::TableTest`] unread, which refuses
    /// an arm writing one.
    #[must_use]
    pub fn table_tests(&self) -> &[TableTest<'db, DB>] {
        &self.table_tests
    }

    /// What columns have to hold, one restriction per column, all of them
    /// holding at once, in the order the condition first names the columns.
    /// Empty where the condition is absent or holds for every row.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds a row has to meet against the statement time, every one
    /// of them, in the order the condition writes them.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }

    /// The caps a row has to meet, every one of them, in the order the
    /// condition writes them.
    #[must_use]
    pub fn caps(&self) -> &[RowCap<'db, DB, CapOperand<'db, DB>>] {
        &self.caps
    }

    /// The anti-joins a row has to pass, every one of them, in the order the
    /// condition writes them. An anti-join whose own conditions keep no
    /// blocking row takes no row away and is left out.
    #[must_use]
    pub fn anti_joins(&self) -> &[AntiJoin<'db, DB, &'db DB::Column>] {
        &self.anti_joins
    }

    /// The sets of other helpers a row's columns have to stay outside, every
    /// one of them, in the order the condition writes them. An exclusion of
    /// a set holding no arm takes no row away and is left out. Empty in every
    /// answer whose reading leaves [`ArmCondition::Exclusion`] unread, which
    /// refuses an arm writing one.
    #[must_use]
    pub fn exclusions(&self) -> &[ExcludedSet<'db, DB, &'db DB::Column>] {
        &self.exclusions
    }

    /// The rows the arm joins, in the order the body joins them, each of
    /// which a row of the arm's table has to name, or be named by, for the
    /// arm to keep it.
    #[must_use]
    pub fn joined_rows(&self) -> &[JoinedRow<'db, DB, &'db DB::Column>] {
        &self.joined_rows
    }
}

/// `JOIN <table> ON <joined column> = <arm column> [AND ...]`, a row of
/// another table joined to a grant arm's row on columns the arm equates,
/// either way round and in any order, with the conditions the arm sets on
/// that row. `C` is what names a column of the arm's row, a column of its
/// table for a grant arm and a [`SetColumn`] for a called arm.
///
/// The columns are those of a foreign key of the arm's table, the joined row
/// being the one the arm's row references, those of a foreign key of the
/// joined table, the joined row being one of the rows referencing the arm's
/// row, or columns no foreign key between the two tables covers (see
/// [`JoinKey`]). The arm keeps its row only where some joined row exists and
/// meets every condition the arm sets on it, its
/// [restrictions](Self::restrictions), its [time bounds](Self::time_bounds)
/// and the [caps](GrantArm::caps) taking operands from it, all on that one
/// row. A row holding `NULL` in a joined column joins none.
///
/// `(<arm columns>) IN (SELECT <joined columns> FROM <table> [WHERE
/// <conditions>])` reads as the same join, the conditions set on the joined
/// row, as the arm keeps the same rows either way, and so does `EXISTS
/// (SELECT 1 FROM <table> WHERE <correlations> [AND <conditions>])`, each
/// correlation equating two of the columns. A called arm writes the `EXISTS`
/// (see [`CalledArm::joined_rows`]), which keeps a row of the set where some
/// row of `<table>` matches it, on columns no foreign key covers.
#[derive(Debug)]
pub struct JoinedRow<'db, DB: DatabaseLike, C> {
    pub(crate) table: &'db DB::Table,
    pub(crate) key: JoinKey<'db, DB>,
    pub(crate) columns: Vec<(C, &'db DB::Column)>,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
}

impl<'db, DB: DatabaseLike, C> JoinedRow<'db, DB, C> {
    /// The table joined.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// What the [columns](Self::columns) joining the rows are.
    #[must_use]
    pub fn key(&self) -> &JoinKey<'db, DB> {
        &self.key
    }

    /// Each column of the arm's row the join equates beside the column of
    /// the joined table it pairs with, in the order the foreign key declares
    /// them where [`key`](Self::key) names one, and otherwise in the order
    /// the arm first equates them.
    #[must_use]
    pub fn columns(&self) -> &[(C, &'db DB::Column)] {
        &self.columns
    }

    /// What columns of the joined row have to hold, as
    /// [`GrantArm::restrictions`] sets it on the arm's own row.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds the joined row has to meet against the statement time, as
    /// [`GrantArm::time_bounds`] sets them on the arm's own row.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }
}

/// The [columns](JoinedRow::columns) joining a [`JoinedRow`] to the arm's
/// row.
#[derive(Debug)]
pub enum JoinKey<'db, DB: DatabaseLike> {
    /// The columns of a foreign key of the arm's table referencing the
    /// joined row. A foreign key references a unique key, so a row of the
    /// arm names at most one joined row. The arm's table's key is named
    /// where a foreign key of either table joins the rows.
    Referenced(&'db DB::ForeignKey),
    /// The columns of a foreign key of the joined table referencing the
    /// arm's row, which any number of joined rows may name.
    Referencing(&'db DB::ForeignKey),
    /// Columns no foreign key between the two tables covers, which any
    /// number of joined rows may equal.
    Columns,
}

/// Whose rows a [`GrantArm`] keeps.
#[derive(Debug)]
pub enum GrantedTo<'db, DB: DatabaseLike> {
    /// The rows whose columns hold values the request carries, the caller,
    /// another principal, an element of a declared set, or a scalar value,
    /// one comparison or more, in the order the condition writes them. The
    /// arm keeps a row only where every comparison holds on it, as for
    /// `<namespace column> = <setting> AND <identity column> = <other
    /// setting>` naming one principal by two values.
    Request(Vec<SettingComparison<'db, DB>>),
    /// `<column> IN (SELECT <function>(<arguments>))` or `<column> IN
    /// (SELECT * FROM <item>)`, the rows naming one of the grantees the set
    /// [`GranteeSet::source`] names holds, such as every grantee the caller
    /// is.
    Set(GranteeSet<'db, DB>),
    /// Every row the other conditions keep, whoever the request names, the
    /// conditions naming no grantee.
    Anyone,
}

impl<DB: DatabaseLike> Clone for GrantedTo<'_, DB> {
    fn clone(&self) -> Self {
        match self {
            Self::Request(compared) => Self::Request(compared.clone()),
            Self::Set(set) => Self::Set(set.clone()),
            Self::Anyone => Self::Anyone,
        }
    }
}

/// The column a grant arm compares with the set [`source`](Self::source)
/// names.
#[derive(Debug)]
pub struct GranteeSet<'db, DB: DatabaseLike> {
    pub(crate) column: &'db DB::Column,
    pub(crate) foreign_key: Option<&'db DB::ForeignKey>,
    pub(crate) source: SetSource<'db, DB>,
    pub(crate) set: Arc<HelperSet<'db, DB>>,
}

impl<DB: DatabaseLike> Clone for GranteeSet<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            column: self.column,
            foreign_key: self.foreign_key,
            source: self.source.clone(),
            set: Arc::clone(&self.set),
        }
    }
}

impl<'db, DB: DatabaseLike> GranteeSet<'db, DB> {
    /// The column holding the grantee.
    #[must_use]
    pub fn column(&self) -> &'db DB::Column {
        self.column
    }

    /// The single-column foreign key of [`column`](Self::column), or `None`
    /// where the column has none.
    #[must_use]
    pub fn foreign_key(&self) -> Option<&'db DB::ForeignKey> {
        self.foreign_key
    }

    /// Where the grantees come from.
    #[must_use]
    pub fn source(&self) -> &SetSource<'db, DB> {
        &self.source
    }

    /// What [`source`](Self::source) returns, the one answer every arm a
    /// [`HelperSetAnswerer`] answers reading that source holds.
    #[must_use]
    pub fn set(&self) -> &Arc<HelperSet<'db, DB>> {
        &self.set
    }
}

/// Where a set an arm reads comes from, another helper the arm calls, an
/// item of the `WITH` of a helper's body, which the arm names in the place
/// of a call, as `(SELECT * FROM <item>)` or `FROM <item>`, or a view whose
/// rows a conjunct compares with a row of the arm.
///
/// An item holding one value, or every row of one relation as `SELECT *
/// FROM <relation>`, reads as what it holds wherever it is named, so no set
/// comes from it.
#[derive(Debug)]
pub enum SetSource<'db, DB: DatabaseLike> {
    /// `<function>(<arguments>)`, another helper the arm calls.
    Helper(HelperCall<'db, DB>),
    /// An item of the `WITH` of a helper's body.
    Item(BodyItem<'db, DB>),
    /// The rows of a view, `EXISTS (SELECT 1 FROM <view> WHERE <view
    /// column> = <operand> [AND ...])` comparing each column of the view
    /// once, or `(<operands>) IN (SELECT * FROM <view>)`.
    View(ReadView<'db, DB>),
}

impl<DB: DatabaseLike> Clone for SetSource<'_, DB> {
    fn clone(&self) -> Self {
        match self {
            Self::Helper(call) => Self::Helper(call.clone()),
            Self::Item(item) => Self::Item(item.clone()),
            Self::View(view) => Self::View(view.clone()),
        }
    }
}

/// A helper called with literal arguments.
#[derive(Debug)]
pub struct HelperCall<'db, DB: DatabaseLike> {
    pub(crate) function: &'db DB::Function,
    pub(crate) arguments: Vec<Value>,
}

impl<DB: DatabaseLike> Clone for HelperCall<'_, DB> {
    fn clone(&self) -> Self {
        Self { function: self.function, arguments: self.arguments.clone() }
    }
}

impl<'db, DB: DatabaseLike> HelperCall<'db, DB> {
    /// The helper called.
    #[must_use]
    pub fn function(&self) -> &'db DB::Function {
        self.function
    }

    /// The arguments passed to [`function`](Self::function), the calling
    /// helper's own arguments substituted.
    #[must_use]
    pub fn arguments(&self) -> &[Value] {
        &self.arguments
    }
}

/// An item of the `WITH` of a helper's body, read for the arguments that
/// helper is answered for. The item reads the helper's parameters, runs as
/// the helper's owner on the helper's path, and may name the other items
/// the body declares where PostgreSQL resolves them, so its set may hold
/// arms reading other items.
#[derive(Debug)]
pub struct BodyItem<'db, DB: DatabaseLike> {
    pub(crate) helper: HelperCall<'db, DB>,
    pub(crate) name: String,
    pub(crate) name_is_quoted: bool,
    pub(crate) columns: Vec<String>,
}

impl<DB: DatabaseLike> Clone for BodyItem<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            helper: self.helper.clone(),
            name: self.name.clone(),
            name_is_quoted: self.name_is_quoted,
            columns: self.columns.clone(),
        }
    }
}

impl<'db, DB: DatabaseLike> BodyItem<'db, DB> {
    /// The helper whose body declares the item, with the arguments it is
    /// answered for.
    #[must_use]
    pub fn helper(&self) -> &HelperCall<'db, DB> {
        &self.helper
    }

    /// The item's name as written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether the item's name is written quoted.
    #[must_use]
    pub fn name_is_quoted(&self) -> bool {
        self.name_is_quoted
    }

    /// The names of the item's columns in their order, the ones its column
    /// list declares, else the ones its first `SELECT` returns, or, where
    /// it returns `SELECT * FROM <other item>`, the names the other item's
    /// columns take behind the ones its alias's column list gives.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
}

/// A view whose rows an arm compares with its own, its set holding the arms
/// of the view's query. What reads the set pairs its operands with
/// [`columns`](Self::columns) in order, whatever order the comparisons of an
/// `EXISTS` are written in.
///
/// PostgreSQL reads the view's tables as the view's owner, and checks the
/// role running the arm for `SELECT` on the view and for `EXECUTE` on each
/// function the view's query calls.
#[derive(Debug)]
pub struct ReadView<'db, DB: DatabaseLike> {
    pub(crate) view: &'db DB::View,
    pub(crate) columns: Vec<String>,
}

impl<DB: DatabaseLike> Clone for ReadView<'_, DB> {
    fn clone(&self) -> Self {
        Self { view: self.view, columns: self.columns.clone() }
    }
}

impl<'db, DB: DatabaseLike> ReadView<'db, DB> {
    /// The view.
    #[must_use]
    pub fn view(&self) -> &'db DB::View {
        self.view
    }

    /// The names PostgreSQL stores for the view's columns, in their order.
    #[must_use]
    pub fn columns(&self) -> &[String] {
        &self.columns
    }
}

/// `<column> NOT IN (SELECT <function>(<arguments>))` or `(<columns>) NOT IN
/// (SELECT * FROM <function>(<arguments>))`, a conjunct of a grant arm's
/// condition keeping a row only where its columns hold no row the set
/// [`source`](Self::source) names holds, column by column. An item of the
/// body's `WITH` may stand for the call, as `(SELECT * FROM <item>)`.
/// PostgreSQL evaluates the other spellings alike, `NOT (<columns> IN
/// (<query>))`, `<columns> <> ALL (<query>)` and `NOT (<columns> = ANY
/// (<query>))`. A single column may also compare with `ARRAY(<query>)` in
/// place of `(<query>)`, and with `(SELECT * FROM <function>(<arguments>))`.
///
/// `C` is what names a column of the arm's row, a column of the arm's table
/// for a grant, parent or walk arm and a [`SetColumn`] for a called arm.
/// Each argument is a literal or an argument of the helper, as for a
/// [`GranteeSet`]. The helper's owner executes a function excluded, so the
/// caller needs no `EXECUTE` on it.
///
/// The conjunct is `NULL`, which drops the row, where a column holds `NULL`
/// and the set holds a row matching the others, and where the set holds a
/// row holding `NULL` matching the row's other values but no row holding
/// them all. A row holding `NULL` is kept where the set holds no row. A
/// consumer subtracting the set as a set of keys keeps those rows
/// unless it proves every column `NOT NULL` and every column the set
/// returns `NOT NULL`.
#[derive(Debug)]
pub struct ExcludedSet<'db, DB: DatabaseLike, C> {
    pub(crate) columns: Vec<C>,
    pub(crate) source: SetSource<'db, DB>,
    pub(crate) set: Arc<HelperSet<'db, DB>>,
}

impl<'db, DB: DatabaseLike, C> ExcludedSet<'db, DB, C> {
    /// The columns of the arm's row compared with the set, one per column
    /// [`set`](Self::set) returns, in its order.
    #[must_use]
    pub fn columns(&self) -> &[C] {
        &self.columns
    }

    /// Where the values excluded come from.
    #[must_use]
    pub fn source(&self) -> &SetSource<'db, DB> {
        &self.source
    }

    /// What [`source`](Self::source) returns, shared as [`GranteeSet::set`]
    /// is.
    #[must_use]
    pub fn set(&self) -> &Arc<HelperSet<'db, DB>> {
        &self.set
    }
}

/// `<operands> IN (SELECT * FROM <function>(<arguments>))`, a conjunct of a
/// grant arm's condition, of the conditions a walk sets on an edge (see
/// [`WalkArm::caps`]), of a parent arm's conditions (see
/// [`ParentArm::caps`]) or of a called arm's (see [`CalledArm::caps`]),
/// keeping a row only where some row the set [`source`](Self::source) names
/// holds, column by column, what the operands hold, optionally behind
/// `<setting> IS NULL OR`, which lifts the cap for a request leaving the
/// setting unset. An item of the body's `WITH` may stand for the call, as
/// `(SELECT * FROM <item>)`, and so may a view, also tested by `EXISTS` (see
/// [`SetSource::View`]). `O` is an operand, a [`CapOperand`] on a
/// table's row and a [`SetCapOperand`] on a row of a called arm's set.
///
/// The operands are written as a row, `(<operand>, ...)`, one per column
/// the helper returns. A single operand is a cap behind `IS NULL OR`, and
/// may then compare with `(SELECT <function>(<arguments>))` as well. Without
/// it, a single operand is a cap only in a grant arm, where it is the
/// primary key of the arm's table, which the arm returns and which
/// references no table through a single-column foreign key, or where it is
/// a column of the arm's table in an arm naming its grantee by a value of
/// the request (see [`GrantedTo::Request`]), since otherwise the conjunct
/// names the arm's grantee (see [`GrantedTo::Set`]) or its parent (see
/// [`ParentArm`]). Each operand is a column of the arm's table, the edge
/// table of a walk, or of a row a grant arm joins (see
/// [`GrantArm::joined_rows`]), a column or a label of a called arm's row, or
/// a literal or an argument, plain or cast to the type the helper declares
/// the column it pairs with in. An operand holding `NULL` matches no row, as
/// PostgreSQL's row comparison answers `NULL` for it.
#[derive(Debug)]
pub struct RowCap<'db, DB: DatabaseLike, O> {
    pub(crate) operands: Vec<O>,
    pub(crate) source: SetSource<'db, DB>,
    pub(crate) set: Arc<HelperSet<'db, DB>>,
    pub(crate) lift: Option<UnsetSetting<'db>>,
}

impl<'db, DB: DatabaseLike, O> RowCap<'db, DB, O> {
    /// The operands, one per column [`set`](Self::set) returns, in its
    /// order.
    #[must_use]
    pub fn operands(&self) -> &[O] {
        &self.operands
    }

    /// Where the rows the operands are compared with come from.
    #[must_use]
    pub fn source(&self) -> &SetSource<'db, DB> {
        &self.source
    }

    /// What [`source`](Self::source) returns, shared as [`GranteeSet::set`]
    /// is.
    #[must_use]
    pub fn set(&self) -> &Arc<HelperSet<'db, DB>> {
        &self.set
    }

    /// The `<setting> IS NULL` lifting the cap, or `None` where the cap
    /// holds for every request.
    #[must_use]
    pub fn lift(&self) -> Option<&UnsetSetting<'db>> {
        self.lift.as_ref()
    }
}

/// One operand of a [`RowCap`] on a table's row.
#[derive(Debug)]
pub enum CapOperand<'db, DB: DatabaseLike> {
    /// A column of the arm's table, the edge table of a walk, compared row
    /// by row.
    Column(&'db DB::Column),
    /// A column of the row the arm joins at `row` in
    /// [`GrantArm::joined_rows`], read off the joined row meeting that row's
    /// conditions.
    Joined {
        /// The index of the joined row in [`GrantArm::joined_rows`].
        row: usize,
        /// The column of that row's table.
        column: &'db DB::Column,
    },
    /// A literal or an argument, the same for every row.
    Value(Value),
}

/// A column of the rows a [`CalledArm`] keeps before it returns them, one of
/// the set's or a list of labels the set's rows are crossed with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SetColumn {
    /// The column of the set's rows at this position.
    Set(usize),
    /// The list of labels the arm returns at this position of
    /// [`CalledArm::returned`], each row of the set taken once per label.
    Labels(usize),
}

/// One operand of a [`RowCap`] on a row of a called arm's set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetCapOperand {
    /// A column of the row, or the label it is taken with.
    Column(SetColumn),
    /// A literal or an argument, the same for every row.
    Value(Value),
}

/// `current_setting(<setting>) IS NULL`, holding for a request leaving the
/// setting unset, which lifts a [`RowCap`] or, as a conjunct of its own,
/// keeps a grant arm's rows only for such a request (see
/// [`GrantArm::unset_settings`]). The body may cast the read to the type the
/// deployment declares the setting in, and may read it through
/// `NULLIF(<read>, '')`, which reads `''` as `NULL`.
///
/// A custom setting set for one transaction reads `''` once the
/// transaction ends, so a read without `NULLIF` fails on a pooled
/// connection that once carried the setting (see
/// [`reads_empty_as_unset`](Self::reads_empty_as_unset)).
#[derive(Debug, Clone)]
pub struct UnsetSetting<'db> {
    pub(crate) setting: &'db SessionSetting,
    pub(crate) raises_when_unset: bool,
    pub(crate) reads_empty_as_unset: bool,
}

impl<'db> UnsetSetting<'db> {
    /// The setting read, as the deployment declares it.
    #[must_use]
    pub fn setting(&self) -> &'db SessionSetting {
        self.setting
    }

    /// Whether the body reads the setting with `current_setting(name)`, which
    /// raises `42704` where the setting was never set.
    #[must_use]
    pub fn raises_when_unset(&self) -> bool {
        self.raises_when_unset
    }

    /// Whether the setting reading `''` holds as unset, the body reading it
    /// through `NULLIF(<read>, '')`. A read cast to a type `''` is not a
    /// value of, such as `uuid`, raises `22P02` on `''` otherwise.
    #[must_use]
    pub fn reads_empty_as_unset(&self) -> bool {
        self.reads_empty_as_unset
    }
}

/// `current_setting(<setting>) IS NOT NULL` on a declared setting other than
/// a caller, a conjunct of its own keeping a grant arm's rows only for a
/// request carrying the setting (see [`GrantArm::set_settings`]). The body
/// may cast the read to the type the deployment declares the setting in,
/// and may read it through `NULLIF(<read>, '')`, which reads `''` as `NULL`.
/// The same condition on a caller setting gates the arm as a
/// [`CallerGate`].
///
/// A custom setting set for one transaction reads `''` once the
/// transaction ends, so a read without `NULLIF` holds on a pooled
/// connection that once carried the setting (see
/// [`reads_empty_as_unset`](Self::reads_empty_as_unset)).
#[derive(Debug, Clone)]
pub struct SetSetting<'db> {
    pub(crate) setting: &'db SessionSetting,
    pub(crate) raises_when_unset: bool,
    pub(crate) reads_empty_as_unset: bool,
}

impl<'db> SetSetting<'db> {
    /// The setting read, as the deployment declares it.
    #[must_use]
    pub fn setting(&self) -> &'db SessionSetting {
        self.setting
    }

    /// Whether the body reads the setting with `current_setting(name)`, which
    /// raises `42704` where the setting was never set.
    #[must_use]
    pub fn raises_when_unset(&self) -> bool {
        self.raises_when_unset
    }

    /// Whether the setting reading `''` fails the condition as an unset one
    /// does, the body reading it through `NULLIF(<read>, '')`. A read cast
    /// to a type `''` is not a value of, such as `uuid`, raises `22P02` on
    /// `''` otherwise, and a read cast to no type holds on it.
    #[must_use]
    pub fn reads_empty_as_unset(&self) -> bool {
        self.reads_empty_as_unset
    }
}

/// A condition built from request settings and constants alone, a conjunct
/// of its own keeping a grant arm's rows, a walk's edges or a parent arm's
/// rows only for a request it holds for (see
/// [`GrantArm::request_conditions`]). It holds one value for the whole
/// request, which reads it as written. It is a test of what a setting reads
/// that no [`CallerGate`], [`SetSetting`] or [`UnsetSetting`] is, such as a
/// pattern the setting matches or an element a list it holds names.
#[derive(Debug, Clone)]
pub struct RequestCondition<'db> {
    pub(crate) condition: Expr,
    pub(crate) settings: Vec<&'db SessionSetting>,
}

impl<'db> RequestCondition<'db> {
    /// The condition, which names no column and reads settings only through
    /// `current_setting('<setting>'[, <missing_ok>])`. Each parameter of the
    /// helper writing it is replaced by the literal it is bound to,
    /// `current_setting('role')` by the acting role, and each call of a
    /// `sql` helper returning one value, passed only such values, by the
    /// expression its body selects, rewritten in turn. An `AND` or `OR`
    /// whose left operand holds a constant deciding it is replaced by that
    /// constant where its right operand never raises, and one either of
    /// whose operands holds the constant that leaves the answer to the other
    /// operand by that other operand. A `CASE` loses each branch whose test
    /// holds `FALSE` or `NULL`, and the branch of the first test holding
    /// `TRUE` becomes its `ELSE`, the branches after it lost, as PostgreSQL
    /// evaluates the branch of the first test holding alone. A `CASE` left
    /// with no test is replaced by the branch it picks, or by `NULL`. A
    /// conjunct `[NOT] EXISTS (<query>)` of the arm's condition, written in
    /// it or in such a helper's expression, is read as a [`TableTest`] and
    /// replaced by `TRUE`. Besides `COALESCE`, `NULLIF`, `GREATEST` and
    /// `LEAST` it calls only PostgreSQL's own `IMMUTABLE` functions.
    #[must_use]
    pub fn condition(&self) -> &Expr {
        &self.condition
    }

    /// The settings the condition reads, as the deployment declares them,
    /// each once, in the order it first reads them.
    #[must_use]
    pub fn settings(&self) -> &[&'db SessionSetting] {
        &self.settings
    }
}

/// `current_setting(<caller setting>) <> <value>` for each excluded value,
/// or `current_setting(<caller setting>) IS NOT NULL`, which keep the arm's
/// rows only for a setting reading neither `NULL` nor an excluded value. The
/// body may cast every read of the setting to its declared type, and then
/// each value plain or cast to that type. It may read the setting through
/// `NULLIF(<read>, '')` in every conjunct, which reads `''` as `NULL`.
///
/// A custom setting set for one transaction reads `''` once the transaction
/// ends, so `IS NOT NULL` holds on a pooled connection that once carried a
/// caller. `<> ''` and a read through `NULLIF` hold only where a caller was
/// sent (see [`excludes_unset`](Self::excludes_unset)).
#[derive(Debug, Clone)]
pub struct CallerGate<'db> {
    pub(crate) setting: &'db SessionSetting,
    pub(crate) raises_when_unset: bool,
    pub(crate) in_declared_type: bool,
    pub(crate) excludes_unset: bool,
    pub(crate) excluded: Vec<Value>,
}

impl<'db> CallerGate<'db> {
    /// The caller setting the gate reads, as the deployment declares it.
    #[must_use]
    pub fn setting(&self) -> &'db SessionSetting {
        self.setting
    }

    /// Whether the body reads the setting with `current_setting(name)`, which
    /// raises `42704` where the setting was never set.
    #[must_use]
    pub fn raises_when_unset(&self) -> bool {
        self.raises_when_unset
    }

    /// Whether the body casts the setting to its declared type, so each
    /// excluded value compares with the caller as that type rather than as
    /// text. As a `uuid`, `'A0EEBC99-9C0B-4EF8-BB6D-6BB9BD380A11'` and its
    /// lower-case spelling exclude the same caller.
    #[must_use]
    pub fn compares_in_declared_type(&self) -> bool {
        self.in_declared_type
    }

    /// Whether the gate keeps no row for a request that sent no caller, the
    /// setting reading `''` or `NULL`. The body writes `<> ''` or reads the
    /// setting through `NULLIF(<read>, '')`. A read cast to a type `''` is
    /// not a value of, such as `uuid`, raises `22P02` on `''` unless it goes
    /// through `NULLIF`, so a gate of such reads answers `false`.
    #[must_use]
    pub fn excludes_unset(&self) -> bool {
        self.excludes_unset
    }

    /// The values the setting must differ from, each once, in the order the
    /// body first names them, `''` left to
    /// [`excludes_unset`](Self::excludes_unset). Empty for `IS NOT NULL` or
    /// `<> ''` alone.
    #[must_use]
    pub fn excluded(&self) -> &[Value] {
        &self.excluded
    }
}

/// `<column> = <read>`, `<read>` reading the principal the caller or another
/// the deployment declares, or a scalar value, or `<column>` compared with
/// each element of a declared set, `<column> = ANY (<array>)` or `<column>
/// IN (SELECT <elements>)`, or `(<column>, ...) IN (SELECT <fields> FROM
/// jsonb_to_recordset(...) ...)` comparing a row of columns with each row of
/// a declared set of rows. A grant arm may write several, on the same
/// columns or on different ones, and keeps a row only where all of them
/// hold on it (see [`GrantedTo::Request`]). A conjunct of any other condition
/// on a table's rows, such as a policy's, is read as one by
/// [`TableLike::setting_comparison`](crate::traits::TableLike::setting_comparison).
///
/// `<read>` is `current_setting(<setting>)[::<declared type>]`. A read of a
/// scalar may be normalized by `lower(...)`, once, which a consumer applies
/// to the value it supplies as PostgreSQL does (see
/// [`normalization`](Self::normalization)).
///
/// `<column> IN (<values>)` listing principals or scalars beside literals
/// and parameters is read as one grant arm per read, compared as `=`
/// compares it, and one arm granted to anyone for the literals together, as
/// PostgreSQL reads the list as `<column> = <value>` for each value joined
/// by `OR`. A read holding `NULL` keeps no row through its arm.
///
/// `<array>` is `string_to_array(current_setting(<set>),
/// <delimiter>)[::<element type>[]]`, the set packed as
/// [`SetPacking::Delimited`](crate::structs::SetPacking) by that delimiter,
/// or `ARRAY(SELECT <elements>)`. `<elements>` is
/// `unnest(<array>)[::<element type>]`, or
/// `jsonb_array_elements_text(current_setting(<set>)::jsonb)[::<element
/// type>]`, the set packed as
/// [`SetPacking::JsonArray`](crate::structs::SetPacking). The element type is
/// the one the deployment declares, written at most once in a read.
///
/// A set of rows (see [`SettingValue::RowSet`]) is read by
/// `SELECT <fields> FROM jsonb_to_recordset(current_setting(<set>)::jsonb)
/// [AS] <alias> (<field> <type>, ...)`, the alias listing every declared
/// field once in its declared type, in any order, and `<fields>` returning
/// each of them once, as `*` or by name. A column holding `NULL`, or a row
/// of the set missing the field it is compared with, matches no row, as
/// PostgreSQL's row comparison answers `NULL` for it. Every
/// `current_setting(...)` may be read through `NULLIF(current_setting(...),
/// '')`, which reads `''` as `NULL`.
#[derive(Debug)]
pub struct SettingComparison<'db, DB: DatabaseLike> {
    pub(crate) operands: ComparisonOperands<'db, DB>,
    pub(crate) setting: &'db SessionSetting,
    pub(crate) value: &'db SettingValue,
    pub(crate) raises_when_unset: bool,
    pub(crate) excludes_unset: bool,
    pub(crate) normalization: Option<RequestNormalization>,
}

impl<DB: DatabaseLike> Clone for SettingComparison<'_, DB> {
    fn clone(&self) -> Self {
        Self {
            operands: self.operands.clone(),
            setting: self.setting,
            value: self.value,
            raises_when_unset: self.raises_when_unset,
            excludes_unset: self.excludes_unset,
            normalization: self.normalization,
        }
    }
}

impl<'db, DB: DatabaseLike> SettingComparison<'db, DB> {
    /// The columns compared, each beside the part of the
    /// [`value`](Self::value) it is compared with.
    #[must_use]
    pub fn operands(&self) -> &ComparisonOperands<'db, DB> {
        &self.operands
    }

    /// The setting compared with, as the deployment declares it.
    #[must_use]
    pub fn setting(&self) -> &'db SessionSetting {
        self.setting
    }

    /// What the columns are compared with, the [`SettingValue::Caller`],
    /// [`SettingValue::Principal`], [`SettingValue::Scalar`],
    /// [`SettingValue::Set`] or [`SettingValue::RowSet`] the
    /// [`setting`](Self::setting) holds, as
    /// [`operands`](Self::operands) names it.
    #[must_use]
    pub fn value(&self) -> &'db SettingValue {
        self.value
    }

    /// Whether the body reads the setting with `current_setting(name)`, which
    /// raises `42704` where the setting was never set, rather than with
    /// `current_setting(name, true)`, which reads `NULL` and keeps no row.
    #[must_use]
    pub fn raises_when_unset(&self) -> bool {
        self.raises_when_unset
    }

    /// Whether the comparison keeps no row for a request that left the
    /// setting unset, the setting reading `''` or `NULL`.
    ///
    /// A read through `NULLIF(<read>, '')` reads both as `NULL`, and a
    /// delimited set unpacks `''` to no element. A caller read otherwise
    /// matches a column holding `''`, or raises `22P02` where it is cast to
    /// a type `''` is not a value of, and a JSON set raises `22P02` on `''`.
    #[must_use]
    pub fn excludes_unset(&self) -> bool {
        self.excludes_unset
    }

    /// The normalization the body writes on its read of a scalar, `None`
    /// where the column is compared with the value as the request sends it.
    /// A row is kept where the column holds the normalized value, so a
    /// consumer normalizes the value it supplies before comparing it.
    #[must_use]
    pub fn normalization(&self) -> Option<RequestNormalization> {
        self.normalization
    }
}

/// The columns a [`SettingComparison`] compares, each beside what of the
/// declared [`SettingValue`] it is compared with. One column is compared
/// with every value but a set of rows, whose fields a row of columns is
/// compared with.
#[derive(Debug, Clone)]
pub enum ComparisonOperands<'db, DB: DatabaseLike> {
    /// `<column>` compared with the caller's identity, declared as a
    /// [`SettingValue::Caller`] of type `identity`.
    Caller {
        /// The column compared.
        column: &'db DB::Column,
        /// The type of the caller's identity.
        identity: &'db DataType,
    },
    /// `<column>` compared with the identity of a principal, declared as a
    /// [`SettingValue::Principal`].
    Principal {
        /// The column compared.
        column: &'db DB::Column,
        /// The type of the principal, such as `installation`.
        kind: &'db str,
        /// The type of the principal's identity.
        identity: &'db DataType,
    },
    /// `<column>` compared with one value the request carries, declared as
    /// a [`SettingValue::Scalar`] of type `data_type`.
    Scalar {
        /// The column compared.
        column: &'db DB::Column,
        /// The type of the value.
        data_type: &'db DataType,
    },
    /// `<column>` compared with each element of a set, declared as a
    /// [`SettingValue::Set`].
    Set {
        /// The column compared.
        column: &'db DB::Column,
        /// The type of every element.
        element: &'db DataType,
        /// How the elements are packed into the text.
        packing: &'db SetPacking,
    },
    /// `(<column>, ...)` compared with each row of a set of rows, declared
    /// as a [`SettingValue::RowSet`].
    RowSet {
        /// Each column beside the field it is compared with, in the order
        /// the deployment declares the fields.
        columns: Vec<(&'db DB::Column, &'db RowField)>,
    },
}

/// A function a [`SettingComparison`] applies to its read of a scalar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RequestNormalization {
    /// PostgreSQL's own `lower(text)`, which converts the text to lower case
    /// by the rules of the database's default collation, and keeps `NULL`
    /// and `''` as they are.
    Lower,
}

impl core::fmt::Display for RequestNormalization {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.write_str(match self {
            Self::Lower => "lower",
        })
    }
}

/// `<column> <comparison> <statement time> [OR <column> IS NULL]`, a
/// conjunct of a grant arm's condition comparing a `timestamptz` column of
/// the arm's table, or of a row it joins, with the start of the transaction,
/// which `now()`, `CURRENT_TIMESTAMP` and `transaction_timestamp()` read.
///
/// The rows the arm keeps depend on when the helper runs, so a consumer
/// answers the bound against the time of each check.
#[derive(Debug)]
pub struct TimeBound<'db, DB: DatabaseLike> {
    pub(crate) column: &'db DB::Column,
    pub(crate) comparison: TimeComparison,
    pub(crate) keeps_null: bool,
}

impl<DB: DatabaseLike> Clone for TimeBound<'_, DB> {
    fn clone(&self) -> Self {
        Self { column: self.column, comparison: self.comparison, keeps_null: self.keeps_null }
    }
}

impl<'db, DB: DatabaseLike> TimeBound<'db, DB> {
    /// The column compared to the statement time.
    #[must_use]
    pub fn column(&self) -> &'db DB::Column {
        self.column
    }

    /// How the column compares to the statement time, with the column on
    /// the left whichever side the condition writes it on.
    #[must_use]
    pub fn comparison(&self) -> TimeComparison {
        self.comparison
    }

    /// Whether a row holding `NULL` in the column is kept, which the
    /// condition writes as `OR <column> IS NULL`.
    #[must_use]
    pub fn keeps_null(&self) -> bool {
        self.keeps_null
    }
}

/// How the column of a [`TimeBound`] compares to the statement time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TimeComparison {
    /// `<column> > <statement time>`.
    Later,
    /// `<column> >= <statement time>`.
    LaterOrEqual,
    /// `<column> < <statement time>`.
    Earlier,
    /// `<column> <= <statement time>`.
    EarlierOrEqual,
}

/// What a condition requires of one column of an arm's row. `C` is what
/// names the column, a column of a table or, on a called arm's set, the
/// position of a column of its rows.
///
/// `<column> IS NULL` keeps the rows whose column holds no value, as a
/// revocation stamp left `NULL` keeps a link active. It stays apart from a
/// [`TimeBound`] on the same column, which compares a value with the
/// statement time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restriction<C> {
    /// The column holds one of the set's values.
    In(LiteralSet<C>),
    /// `<column> IS NULL`.
    Null(C),
    /// `<column> IS NOT NULL`.
    NotNull(C),
}

impl<C: Copy> Restriction<C> {
    /// The column restricted.
    #[must_use]
    pub fn column(&self) -> C {
        match self {
            Self::In(set) => set.column,
            Self::Null(column) | Self::NotNull(column) => *column,
        }
    }
}

/// `<column> IN (<values>)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteralSet<C> {
    pub(crate) column: C,
    pub(crate) values: Vec<Value>,
}

impl<C: Copy> LiteralSet<C> {
    /// The column.
    #[must_use]
    pub fn column(&self) -> C {
        self.column
    }

    /// The values, each once, in the order the condition first names them.
    #[must_use]
    pub fn values(&self) -> &[Value] {
        &self.values
    }
}

/// `NOT EXISTS (SELECT 1 FROM <table> WHERE <correlations> [AND
/// <conditions>])`, a conjunct of a grant or called arm's condition keeping
/// a row of the arm only where no row of `<table>` matches it. The subquery
/// may return any literal or `*` in place of `1`, as `EXISTS` reads none of
/// it. `C` is what names a column of the arm's row, a column of its table
/// for a grant arm and a [`SetColumn`] for a called arm.
///
/// Each correlation is `<table>.<column> = <arm column>`, either way round.
/// A row of the arm holding `NULL` in a correlated column matches no
/// blocking row, so it is kept. The other conditions read only the blocking
/// table, the helper's arguments and the statement time, and reduce to
/// [`restrictions`](Self::restrictions) and
/// [`time_bounds`](Self::time_bounds) the way a grant arm's do.
#[derive(Debug)]
pub struct AntiJoin<'db, DB: DatabaseLike, C> {
    pub(crate) table: &'db DB::Table,
    pub(crate) correlations: Vec<Correlation<'db, DB, C>>,
    pub(crate) keyed: bool,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
}

impl<'db, DB: DatabaseLike, C> AntiJoin<'db, DB, C> {
    /// The table whose rows block a row of the arm.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// The equalities a blocking row has to meet with the row of the arm,
    /// all of them, in the order the condition writes them.
    #[must_use]
    pub fn correlations(&self) -> &[Correlation<'db, DB, C>] {
        &self.correlations
    }

    /// Whether the correlated columns of [`table`](Self::table) hold every
    /// column of its primary key or of one of its unique keys over plain
    /// columns with no predicate, so at most one blocking row matches each
    /// row of the arm.
    #[must_use]
    pub fn is_keyed(&self) -> bool {
        self.keyed
    }

    /// What columns of a blocking row have to hold, as
    /// [`GrantArm::restrictions`] reads them. Empty where the conditions
    /// beside the correlations are absent or hold for every row.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds a blocking row has to meet against the statement time,
    /// every one of them, in the order the condition writes them.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }
}

/// `<blocking column> = <arm column>`, one equality of an [`AntiJoin`].
#[derive(Debug)]
pub struct Correlation<'db, DB: DatabaseLike, C> {
    pub(crate) blocking_column: &'db DB::Column,
    pub(crate) arm_column: C,
}

impl<'db, DB: DatabaseLike, C: Copy> Correlation<'db, DB, C> {
    /// The column of the blocking table.
    #[must_use]
    pub fn blocking_column(&self) -> &'db DB::Column {
        self.blocking_column
    }

    /// The column of the arm's row it equals.
    #[must_use]
    pub fn arm_column(&self) -> C {
        self.arm_column
    }
}

/// `EXISTS (SELECT 1 FROM <table> [WHERE <conditions>])`, or `NOT EXISTS`,
/// a condition of an arm or of a walk's edge naming none of the columns of
/// its row, so it keeps every row or edge or none, by whether some row of
/// `<table>` meets the conditions. The subquery may return any literal or
/// `*` in place of `1`.
///
/// The arm writes it as one of its conjuncts, or as a conjunct of the
/// expression a `sql` helper returning one value selects, the arm calling
/// the helper as one of its conjuncts or as a conjunct of such an
/// expression in turn. The role running the body that writes it reads
/// `<table>`, holds `SELECT` on it and is exempt from its row-level
/// security, as the owner of the helper answered is for the arm's table, so
/// every row of `<table>` is tested.
///
/// Each condition compares columns of `<table>` with a value of the request
/// as a grant arm naming its grantee does, a row of `<table>` meeting it as
/// an arm's row does (see [`comparisons`](Self::comparisons)), or reduces to
/// [`restrictions`](Self::restrictions) and
/// [`time_bounds`](Self::time_bounds) the way a grant arm's do.
#[derive(Debug)]
pub struct TableTest<'db, DB: DatabaseLike> {
    pub(crate) table: &'db DB::Table,
    pub(crate) exists: bool,
    pub(crate) comparisons: Vec<SettingComparison<'db, DB>>,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
}

impl<'db, DB: DatabaseLike> TableTest<'db, DB> {
    /// The table whose rows are tested.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// Whether the arm keeps its rows where some row of the
    /// [`table`](Self::table) meets the conditions, as `EXISTS` does,
    /// rather than where none does, as `NOT EXISTS` does.
    #[must_use]
    pub fn exists(&self) -> bool {
        self.exists
    }

    /// The comparisons of columns of the [`table`](Self::table) with values
    /// of the request a matching row has to meet, every one of them, in the
    /// order the conditions write them.
    #[must_use]
    pub fn comparisons(&self) -> &[SettingComparison<'db, DB>] {
        &self.comparisons
    }

    /// What columns of a matching row have to hold, as
    /// [`GrantArm::restrictions`] reads them. Empty where the other
    /// conditions are absent or hold for every row.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds a matching row has to meet against the statement time,
    /// every one of them, in the order the conditions write them.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }
}

/// `SELECT <key> FROM <table> WHERE <column> IN (SELECT
/// <function>(<arguments>)) [AND <conditions>]`, the key naming a row of the
/// child table and the column naming a row of the parent table.
///
/// The key is the table's primary key, the table then being the child table,
/// or a column a unique key covers alone whose one single-column foreign key
/// references another table's primary key, that table then being the child
/// table, as in an edge table holding the parent of each child that has one.
/// The column names the parent
/// through its single-column foreign key, or, where it has none and the key is
/// the table's primary key, through the set it is compared to, which then
/// covers the parent table (see [`HelperSet::covered_table`]). A column whose
/// parent may be one of several tables is read by one arm per table.
#[derive(Debug)]
pub struct ParentArm<'db, DB: DatabaseLike> {
    pub(crate) table: &'db DB::Table,
    pub(crate) key: &'db DB::Column,
    pub(crate) child_table: &'db DB::Table,
    pub(crate) column: &'db DB::Column,
    pub(crate) foreign_key: Option<&'db DB::ForeignKey>,
    pub(crate) parent_table: &'db DB::Table,
    pub(crate) source: SetSource<'db, DB>,
    pub(crate) set: Arc<HelperSet<'db, DB>>,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
    pub(crate) exclusions: Vec<ExcludedSet<'db, DB, &'db DB::Column>>,
    pub(crate) caps: Vec<RowCap<'db, DB, CapOperand<'db, DB>>>,
    pub(crate) request_conditions: Vec<RequestCondition<'db>>,
    pub(crate) table_tests: Vec<TableTest<'db, DB>>,
}

impl<'db, DB: DatabaseLike> ParentArm<'db, DB> {
    /// The table the arm reads.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// The column the arm returns, the table's primary key or a column
    /// naming a row of [`child_table`](Self::child_table).
    #[must_use]
    pub fn key(&self) -> &'db DB::Column {
        self.key
    }

    /// The table whose primary key [`key`](Self::key) holds, the arm's own
    /// [`table`](Self::table) where the key is its primary key, else the table
    /// the key's one single-column foreign key references.
    #[must_use]
    pub fn child_table(&self) -> &'db DB::Table {
        self.child_table
    }

    /// The column naming the parent.
    #[must_use]
    pub fn column(&self) -> &'db DB::Column {
        self.column
    }

    /// The single-column foreign key of [`column`](Self::column), or `None`
    /// where the column has none and [`set`](Self::set) names the parent
    /// table.
    #[must_use]
    pub fn foreign_key(&self) -> Option<&'db DB::ForeignKey> {
        self.foreign_key
    }

    /// The parent table, the one [`foreign_key`](Self::foreign_key)
    /// references or, without one, the one [`set`](Self::set) covers.
    #[must_use]
    pub fn parent_table(&self) -> &'db DB::Table {
        self.parent_table
    }

    /// Where the parents come from.
    #[must_use]
    pub fn source(&self) -> &SetSource<'db, DB> {
        &self.source
    }

    /// What [`source`](Self::source) returns, shared as [`GranteeSet::set`]
    /// is.
    #[must_use]
    pub fn set(&self) -> &Arc<HelperSet<'db, DB>> {
        &self.set
    }

    /// What columns of a row have to hold for the arm to return it, as
    /// [`GrantArm::restrictions`] reads them. Empty where the arm sets no
    /// condition beside its comparison with the set or one holding for every
    /// row, and in every answer whose reading leaves
    /// [`ArmCondition::ParentCondition`] unread, which refuses an arm setting
    /// one.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds a row has to meet against the statement time for the arm
    /// to return it, every one of them, in the order the arm writes them.
    /// Empty in every answer whose reading leaves
    /// [`ArmCondition::ParentCondition`] unread.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }

    /// The sets of other helpers a column or a row of columns has to stay
    /// outside for the arm to return it, as [`GrantArm::exclusions`] reads
    /// them, every one of them in the order the arm writes them. Empty in
    /// every answer whose reading leaves [`ArmCondition::ParentCondition`] or
    /// [`ArmCondition::Exclusion`] unread, which refuses an arm writing one.
    #[must_use]
    pub fn exclusions(&self) -> &[ExcludedSet<'db, DB, &'db DB::Column>] {
        &self.exclusions
    }

    /// The caps a row has to meet for the arm to return it, as
    /// [`GrantArm::caps`] reads them, every one of them in the order the arm
    /// writes them. Empty in every answer whose reading leaves
    /// [`ArmCondition::ParentCondition`] or [`ArmCondition::Cap`] unread,
    /// which refuses an arm writing one.
    #[must_use]
    pub fn caps(&self) -> &[RowCap<'db, DB, CapOperand<'db, DB>>] {
        &self.caps
    }

    /// The conditions on request settings and constants alone the request
    /// has to meet for the arm to return any row, as
    /// [`GrantArm::request_conditions`] reads them, every one of them in the
    /// order the arm writes them. Empty in every answer whose reading leaves
    /// [`ArmCondition::ParentCondition`] or [`ArmCondition::RequestCondition`]
    /// unread, which refuses an arm writing one.
    #[must_use]
    pub fn request_conditions(&self) -> &[RequestCondition<'db>] {
        &self.request_conditions
    }

    /// The tests of whether a table holds a row matching the request that the
    /// request has to pass for the arm to return any row, as
    /// [`GrantArm::table_tests`] reads them, every one of them in the order
    /// the arm writes them. Empty in every answer whose reading leaves
    /// [`ArmCondition::ParentCondition`] or [`ArmCondition::TableTest`]
    /// unread, which refuses an arm writing one.
    #[must_use]
    pub fn table_tests(&self) -> &[TableTest<'db, DB>] {
        &self.table_tests
    }
}

/// `SELECT <returned> FROM <function>(<arguments>) [<alias>] [(<columns>)]
/// [CROSS JOIN <labels>]... [WHERE <conditions>]`, the rows another helper
/// returns, or the same with `FROM <item>`, the rows an item of the body's
/// `WITH` holds, that the conditions keep.
///
/// Each column the arm returns is a column of the set's rows or a list of
/// labels (see [`Returned`]). A column is named by the alias's column list,
/// else by the name the helper declares it under in `TABLE (...)`, else,
/// for a helper returning `SETOF` a scalar type, by the alias or the
/// function's name. A column of an item is named by the alias's column
/// list, else as [`BodyItem::columns`] names it.
///
/// The conditions name the set's columns and the lists' labels where a
/// grant arm's name its table's columns (see [`SetColumn`]), and keep a row
/// of the set, taken with each label, only where every one of them holds.
/// They are read where the reading names [`ArmCondition::CalledCondition`],
/// as [`ParentArm`]'s are.
#[derive(Debug)]
pub struct CalledArm<'db, DB: DatabaseLike> {
    pub(crate) returned: Vec<Returned<usize>>,
    pub(crate) source: SetSource<'db, DB>,
    pub(crate) set: Arc<HelperSet<'db, DB>>,
    pub(crate) restrictions: Vec<Restriction<usize>>,
    pub(crate) exclusions: Vec<ExcludedSet<'db, DB, SetColumn>>,
    pub(crate) caps: Vec<RowCap<'db, DB, SetCapOperand>>,
    pub(crate) joined_rows: Vec<JoinedRow<'db, DB, SetColumn>>,
    pub(crate) anti_joins: Vec<AntiJoin<'db, DB, SetColumn>>,
    pub(crate) request_conditions: Vec<RequestCondition<'db>>,
    pub(crate) table_tests: Vec<TableTest<'db, DB>>,
}

impl<'db, DB: DatabaseLike> CalledArm<'db, DB> {
    /// What the arm returns, in the order the helper returns it, each the
    /// position of a column of the rows [`set`](Self::set) holds or a list
    /// of labels. A list restricted to some of its labels lists those alone.
    #[must_use]
    pub fn returned(&self) -> &[Returned<usize>] {
        &self.returned
    }

    /// Where the rows the arm returns come from.
    #[must_use]
    pub fn source(&self) -> &SetSource<'db, DB> {
        &self.source
    }

    /// What [`source`](Self::source) returns, shared as [`GranteeSet::set`]
    /// is.
    #[must_use]
    pub fn set(&self) -> &Arc<HelperSet<'db, DB>> {
        &self.set
    }

    /// What the set's columns have to hold for the arm to return a row, each
    /// column named by its position in the set's rows, as
    /// [`GrantArm::restrictions`] reads them. Empty where the arm sets no
    /// condition on the set's columns or one holding for every row.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<usize>] {
        &self.restrictions
    }

    /// The sets of other helpers a row of the set's columns and labels has to
    /// stay outside for the arm to return it, as [`GrantArm::exclusions`]
    /// reads them, every one of them in the order the arm writes them. Empty
    /// in every answer whose reading leaves [`ArmCondition::Exclusion`]
    /// unread, which refuses an arm writing one.
    #[must_use]
    pub fn exclusions(&self) -> &[ExcludedSet<'db, DB, SetColumn>] {
        &self.exclusions
    }

    /// The caps a row of the set, taken with each label, has to meet for the
    /// arm to return it, as [`GrantArm::caps`] reads them, every one of them
    /// in the order the arm writes them. Empty in every answer whose reading
    /// leaves [`ArmCondition::Cap`] unread, which refuses an arm writing one.
    #[must_use]
    pub fn caps(&self) -> &[RowCap<'db, DB, SetCapOperand>] {
        &self.caps
    }

    /// `EXISTS (SELECT 1 FROM <table> WHERE <correlations> [AND
    /// <conditions>])`, the rows of other tables a row of the set, taken with
    /// each label, has to match for the arm to return it, every one of them
    /// in the order the arm writes them. Each correlation equates a column of
    /// `<table>` with a column or a label of the arm's row, either way round,
    /// and the conditions read `<table>` alone, as an [`AntiJoin`]'s do. Each
    /// row is joined on [`JoinKey::Columns`].
    #[must_use]
    pub fn joined_rows(&self) -> &[JoinedRow<'db, DB, SetColumn>] {
        &self.joined_rows
    }

    /// The anti-joins a row of the set, taken with each label, has to pass
    /// for the arm to return it, as [`GrantArm::anti_joins`] reads them,
    /// every one of them in the order the arm writes them.
    #[must_use]
    pub fn anti_joins(&self) -> &[AntiJoin<'db, DB, SetColumn>] {
        &self.anti_joins
    }

    /// The conditions on request settings and constants alone the request
    /// has to meet for the arm to return any row, as
    /// [`GrantArm::request_conditions`] reads them, a test of a setting being
    /// set or unset among them, every one of them in the order the arm writes
    /// them. Empty in every answer whose reading leaves
    /// [`ArmCondition::RequestCondition`] unread, which refuses an arm
    /// writing one.
    #[must_use]
    pub fn request_conditions(&self) -> &[RequestCondition<'db>] {
        &self.request_conditions
    }

    /// The tests of whether a table holds a row matching the request that the
    /// request has to pass for the arm to return any row, as
    /// [`GrantArm::table_tests`] reads them, every one of them in the order
    /// the arm writes them. Empty in every answer whose reading leaves
    /// [`ArmCondition::TableTest`] unread, which refuses an arm writing one.
    #[must_use]
    pub fn table_tests(&self) -> &[TableTest<'db, DB>] {
        &self.table_tests
    }
}

/// `SELECT <fields> FROM jsonb_to_recordset(<setting>::jsonb) [AS] <alias>
/// (<field> <type>, ...)`, every row of a set of rows the request carries,
/// or `SELECT <elements>`, every element of a set it carries, read as a
/// [`SettingComparison`] reads them.
///
/// The arm returns every field of a set of rows once, as `*` or by name, in
/// any order. It returns the elements of a set cast to their declared
/// element type, or uncast where that type is `text`. The helper declares
/// each column the arm returns in the type the deployment declares the
/// field or the element in, so PostgreSQL returns each value as the
/// request sends it.
#[derive(Debug)]
pub struct SettingArm<'db> {
    pub(crate) setting: &'db SessionSetting,
    pub(crate) returned: SettingRows<'db>,
    pub(crate) raises_when_unset: bool,
    pub(crate) excludes_unset: bool,
}

impl<'db> SettingArm<'db> {
    /// The setting read, as the deployment declares it.
    #[must_use]
    pub fn setting(&self) -> &'db SessionSetting {
        self.setting
    }

    /// What of the [`setting`](Self::setting) the arm returns.
    #[must_use]
    pub fn returned(&self) -> &SettingRows<'db> {
        &self.returned
    }

    /// Whether the body reads the setting with `current_setting(name)`, which
    /// raises `42704` where the setting was never set, rather than with
    /// `current_setting(name, true)`.
    #[must_use]
    pub fn raises_when_unset(&self) -> bool {
        self.raises_when_unset
    }

    /// Whether the arm returns no row for a request that left the setting
    /// unset, the setting reading `''` or `NULL`, as
    /// [`SettingComparison::excludes_unset`] reads it. Otherwise `''` raises
    /// `22P02` where the body reads it as JSON.
    #[must_use]
    pub fn excludes_unset(&self) -> bool {
        self.excludes_unset
    }
}

/// What a [`SettingArm`] returns of the declared [`SettingValue`] it reads.
#[derive(Debug, Clone)]
pub enum SettingRows<'db> {
    /// Each element of a set, declared as a [`SettingValue::Set`], as the one
    /// column the helper returns.
    Set {
        /// The type of every element.
        element: &'db DataType,
        /// How the elements are packed into the text.
        packing: &'db SetPacking,
    },
    /// Each row of a set of rows, declared as a [`SettingValue::RowSet`].
    RowSet {
        /// The field each column the helper returns holds, in the order the
        /// helper returns them.
        fields: Vec<&'db RowField>,
    },
}

/// One edge the recursive term of `WITH RECURSIVE <walk> (<columns>) AS
/// (<arms> UNION <term>) SELECT <columns> FROM <walk>` follows, walking the
/// rows of the [tree](Self::tree) along the edges the table holds until the
/// set stops growing.
///
/// The walk's columns hold the tree's primary key, one column of the key
/// each, so a tree keyed by several columns is walked by its whole key.
/// Each row of the table meeting the [restrictions](Self::restrictions), the
/// [time bounds](Self::time_bounds), the [exclusions](Self::exclusions) and
/// the [caps](Self::caps), for a request meeting the
/// [request conditions](Self::request_conditions) and passing the
/// [table tests](Self::table_tests), is an edge from the tree's row its
/// [child columns](Self::child) name to the one its [parent
/// columns](Self::parent) name. The table is the tree itself, its child
/// columns the primary key, where each row names its own parent, or an edge
/// table holding any number of edges per child and per parent, so the edges
/// may draw any graph. The child columns of an edge table are the ones of
/// the two lists its primary key is, else the ones a unique key covers
/// alone, and the columns the term adds where its keys tell neither apart,
/// the walk then going [down](WalkDirection::Down). A term reading a
/// `LATERAL` union of edges answers one walk per edge, each adding to the
/// one set every other one reads. The walk ends on edges closing a cycle, as
/// `UNION` keeps no row twice.
///
/// In a walk over keys of several tables (see [`HelperSet::kept_table`]) an
/// edge goes from a row of its [start](Self::start) to one of its tree. The
/// columns it adds, the child columns where it goes
/// [down](WalkDirection::Down) and the parent columns where it goes
/// [up](WalkDirection::Up), name the row of the tree, and the others the row
/// of the start.
#[derive(Debug)]
pub struct WalkArm<'db, DB: DatabaseLike> {
    pub(crate) table: &'db DB::Table,
    pub(crate) tree: &'db DB::Table,
    pub(crate) start: &'db DB::Table,
    pub(crate) added_row: Option<AddedRow<'db, DB>>,
    pub(crate) key: Vec<&'db DB::Column>,
    pub(crate) child: Vec<&'db DB::Column>,
    pub(crate) parent: Vec<&'db DB::Column>,
    pub(crate) foreign_key: &'db DB::ForeignKey,
    pub(crate) direction: WalkDirection,
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
    pub(crate) exclusions: Vec<ExcludedSet<'db, DB, &'db DB::Column>>,
    pub(crate) caps: Vec<RowCap<'db, DB, CapOperand<'db, DB>>>,
    pub(crate) request_conditions: Vec<RequestCondition<'db>>,
    pub(crate) table_tests: Vec<TableTest<'db, DB>>,
}

impl<'db, DB: DatabaseLike> WalkArm<'db, DB> {
    /// The table holding the edges, the one the term reads.
    #[must_use]
    pub fn table(&self) -> &'db DB::Table {
        self.table
    }

    /// The table whose rows the walk adds, [`table`](Self::table) itself
    /// where each row names its own parent.
    #[must_use]
    pub fn tree(&self) -> &'db DB::Table {
        self.tree
    }

    /// The table whose keys the walk starts from, the [tree](Self::tree)
    /// itself but in a walk over keys of several tables, which follows the
    /// edge only from a key of this table.
    #[must_use]
    pub fn start(&self) -> &'db DB::Table {
        self.start
    }

    /// The row of the [tree](Self::tree) each edge adds, where the term joins
    /// it, which an edge has to name for the walk to follow it. `None` where
    /// the term reads the edge alone, and in every answer whose reading
    /// leaves [`ArmCondition::WalkedTable`] unread.
    #[must_use]
    pub fn added_row(&self) -> Option<&AddedRow<'db, DB>> {
        self.added_row.as_ref()
    }

    /// The columns of the tree's primary key, in the order of the walk's
    /// columns.
    #[must_use]
    pub fn key(&self) -> &[&'db DB::Column] {
        &self.key
    }

    /// The columns naming the child of each edge, each holding the column of
    /// [`key`](Self::key) at its position, or of the primary key of the
    /// [start](Self::start) where they name its row, which they are where
    /// that table holds the edges.
    #[must_use]
    pub fn child(&self) -> &[&'db DB::Column] {
        &self.child
    }

    /// The columns naming the parent of each edge, each holding the column
    /// of [`key`](Self::key) at its position, or of the primary key of the
    /// [start](Self::start) where they name its row.
    #[must_use]
    pub fn parent(&self) -> &[&'db DB::Column] {
        &self.parent
    }

    /// The first foreign key the table declares through which the
    /// [parent columns](Self::parent) name a row of the tree, or of the
    /// [start](Self::start) where they name its row, holding each at the
    /// position of its column of that table's primary key, alone or among
    /// other columns.
    #[must_use]
    pub fn foreign_key(&self) -> &'db DB::ForeignKey {
        self.foreign_key
    }

    /// Which way the walk follows the tree.
    #[must_use]
    pub fn direction(&self) -> WalkDirection {
        self.direction
    }

    /// What columns of an edge have to hold for the walk to follow it, as
    /// [`GrantArm::restrictions`] reads them. Empty where the term sets no
    /// condition on the edge or one holding for every row, and in every
    /// answer whose reading leaves [`ArmCondition::EdgeCondition`] unread,
    /// which refuses a term setting one.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds an edge has to meet against the statement time for the
    /// walk to follow it, every one of them, in the order the term writes
    /// them. Empty in every answer whose reading leaves
    /// [`ArmCondition::EdgeCondition`] unread.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }

    /// The sets of other helpers a column or a row of columns of an edge has
    /// to stay outside for the walk to follow it, as [`GrantArm::exclusions`]
    /// reads them, every one of them in the order the term writes them. Empty
    /// in every answer whose reading leaves [`ArmCondition::EdgeCondition`]
    /// or [`ArmCondition::Exclusion`] unread, which refuses a term writing
    /// one.
    #[must_use]
    pub fn exclusions(&self) -> &[ExcludedSet<'db, DB, &'db DB::Column>] {
        &self.exclusions
    }

    /// The caps an edge has to meet for the walk to follow it, as
    /// [`GrantArm::caps`] reads them, every one of them in the order the term
    /// writes them. A walk down the tree holding its own edges thus stops at
    /// a child its caps leave out, never reaching the rows below it. Empty in
    /// every answer whose reading leaves [`ArmCondition::EdgeCondition`] or
    /// [`ArmCondition::Cap`] unread, which refuses a term writing one.
    #[must_use]
    pub fn caps(&self) -> &[RowCap<'db, DB, CapOperand<'db, DB>>] {
        &self.caps
    }

    /// The conditions on request settings and constants alone the request
    /// has to meet for the walk to follow any edge, as
    /// [`GrantArm::request_conditions`] reads them, every one of them in the
    /// order the term writes them. A walk whose request misses one thus adds
    /// no row to its other arms. Empty in every answer whose reading leaves
    /// [`ArmCondition::EdgeCondition`] or [`ArmCondition::RequestCondition`]
    /// unread, which refuses a term writing one.
    #[must_use]
    pub fn request_conditions(&self) -> &[RequestCondition<'db>] {
        &self.request_conditions
    }

    /// The tests of whether a table holds a row matching the request that the
    /// request has to pass for the walk to follow any edge, as
    /// [`GrantArm::table_tests`] reads them, every one of them in the order
    /// the term writes them. Empty in every answer whose reading leaves
    /// [`ArmCondition::EdgeCondition`] or [`ArmCondition::TableTest`] unread,
    /// which refuses a term writing one.
    #[must_use]
    pub fn table_tests(&self) -> &[TableTest<'db, DB>] {
        &self.table_tests
    }
}

/// The row of its [tree](WalkArm::tree) an edge of a walk adds, `JOIN <tree>
/// ON <tree>.<key> = <added columns>` beside the edge, and what it has to
/// hold for the walk to follow the edge.
///
/// An edge holding `NULL` in a column it adds names no row, so the walk does
/// not follow it. A condition on the request alone is the
/// [walk's](WalkArm::request_conditions).
#[derive(Debug)]
pub struct AddedRow<'db, DB: DatabaseLike> {
    pub(crate) restrictions: Vec<Restriction<&'db DB::Column>>,
    pub(crate) time_bounds: Vec<TimeBound<'db, DB>>,
    pub(crate) exclusions: Vec<ExcludedSet<'db, DB, &'db DB::Column>>,
    pub(crate) caps: Vec<RowCap<'db, DB, CapOperand<'db, DB>>>,
}

impl<'db, DB: DatabaseLike> AddedRow<'db, DB> {
    /// What columns of the row have to hold, as [`GrantArm::restrictions`]
    /// reads them.
    #[must_use]
    pub fn restrictions(&self) -> &[Restriction<&'db DB::Column>] {
        &self.restrictions
    }

    /// The bounds the row has to meet against the statement time, as
    /// [`GrantArm::time_bounds`] reads them.
    #[must_use]
    pub fn time_bounds(&self) -> &[TimeBound<'db, DB>] {
        &self.time_bounds
    }

    /// The sets of other helpers the row's columns have to stay outside, as
    /// [`GrantArm::exclusions`] reads them. Empty in every answer whose
    /// reading leaves [`ArmCondition::Exclusion`] unread, which refuses a
    /// term writing one.
    #[must_use]
    pub fn exclusions(&self) -> &[ExcludedSet<'db, DB, &'db DB::Column>] {
        &self.exclusions
    }

    /// The caps the row has to meet, as [`GrantArm::caps`] reads them. Empty
    /// in every answer whose reading leaves [`ArmCondition::Cap`] unread,
    /// which refuses a term writing one.
    #[must_use]
    pub fn caps(&self) -> &[RowCap<'db, DB, CapOperand<'db, DB>>] {
        &self.caps
    }
}

/// Which way a [`WalkArm`] follows its edges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WalkDirection {
    /// `SELECT <children> FROM <table> JOIN <walk> ON <parents> =
    /// <walk>.<columns>`, or a `LATERAL` edge `SELECT <children> FROM <table>
    /// WHERE <parents> = <walk>.<columns>`, which adds the child of every edge
    /// whose parent the set holds, so the set ends holding every row below
    /// its other arms.
    Down,
    /// `SELECT <parents> FROM <table> JOIN <walk> ON <children> =
    /// <walk>.<columns>`, or a `LATERAL` edge `SELECT <parents> FROM <table>
    /// WHERE <children> = <walk>.<columns>`, which adds the parent of every
    /// edge whose child the set holds, so the set ends holding every row
    /// above its other arms. A root of a tree holding its own edges adds its
    /// parent columns' `NULL`, which no `IN` matches, and a root of an edge
    /// table has no edge. A walk reads as one up only where a key of its
    /// table orients its edges (see [`WalkArm`]).
    Up,
}
