//! Submodule providing a trait for describing SQL Policy-like entities.

use alloc::vec::Vec;
use core::{borrow::Borrow, fmt::Debug, hash::Hash};

use sqlparser::ast::{CreatePolicyCommand, CreatePolicyType, Expr, Owner};

use crate::{
    errors::LookupError,
    structs::{PolicyAnalysis, PolicyExpression, TargetName, WrittenCall},
    traits::{DatabaseLike, Metadata, RoleLike, role::privilege_holders},
    utils::identifier_resolution::stored_identifier,
};

/// A trait for types that can be treated as SQL policies.
pub trait PolicyLike:
    Debug
    + Clone
    + Send
    + Sync
    + Hash
    + Ord
    + Eq
    + Metadata
    + Borrow<<<Self as PolicyLike>::DB as DatabaseLike>::Policy>
{
    /// The database type the policy belongs to.
    type DB: DatabaseLike;

    /// Returns the name of the policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY my_policy ON my_table USING (id > 0);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// assert_eq!(policy.name(), "my_policy");
    /// # Ok(())
    /// # }
    /// ```
    fn name(&self) -> &str;

    /// Returns the table the policy is defined on, the one its target reached
    /// when the policy was created.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::TableNotFound`] when no table matches the target,
    /// and [`LookupError::InvalidObjectName`] or
    /// [`LookupError::AmbiguousTableLookup`] when the target name cannot denote
    /// a single table.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE SCHEMA app;
    /// CREATE TABLE app.\"MyTable\" (id INT);
    /// CREATE POLICY my_policy ON app.\"MyTable\" USING (id > 0);
    /// ",
    /// )?;
    /// let table = db
    ///     .table_by_target(
    ///         TargetName::new("MyTable", true).with_schema("app", false),
    ///         IdentifierCase::AsWritten,
    ///     )?
    ///     .unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// assert_eq!(policy.table(&db)?, table);
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// A policy naming a table nothing creates is refused as it is read, so a
    /// recorded policy always has a target. The failure this reports is a
    /// policy queried against a database that does not hold it:
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::{errors::LookupError, prelude::*};
    ///
    /// let owned = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs (id INT); CREATE POLICY p ON docs USING (true);",
    /// )?;
    /// let elsewhere = ParserDB::parse(&GenericDialect {}, "CREATE TABLE other (id INT);")?;
    /// let policy = owned.policies().next().unwrap();
    /// assert_eq!(
    ///     policy.table(&elsewhere),
    ///     Err(LookupError::TableNotFound { object_name: "docs".to_string() })
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<&'db <Self::DB as DatabaseLike>::Table, LookupError>
    where
        Self: 'db;

    /// Returns the table name the policy targets, as ingestion bound it.
    ///
    /// The name carries the qualifier of the table it reached when the policy
    /// was created, or none for a table in the default schema, and keeps the
    /// quoting written on the table name. Unlike [`Self::table`] this applies
    /// no resolution and cannot fail, so a caller with its own resolution
    /// rules can read the target and resolve it itself.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE SCHEMA app;
    /// SET search_path TO app;
    /// CREATE TABLE app.docs (id INT);
    /// CREATE POLICY docs_policy ON docs USING (true);
    /// ",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// // The search path carried the bare name into `app` when the policy was made.
    /// let target = policy.target_table_name();
    /// assert_eq!(target.name(), "docs");
    /// assert_eq!(target.schema(), Some("app"));
    /// assert_eq!(policy.table(&db)?.table_schema(), Some("app"));
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// Quoting is preserved on both parts, so a caller can tell a
    /// case-sensitive target from a folded one:
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE SCHEMA app;
    /// CREATE TABLE app.\"MyTable\" (id INT);
    /// CREATE POLICY my_policy ON app.\"MyTable\" USING (id > 0);
    /// ",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// let target = policy.target_table_name();
    /// assert_eq!(target.schema(), Some("app"));
    /// assert!(!target.schema_is_quoted());
    /// assert_eq!(target.name(), "MyTable");
    /// assert!(target.name_is_quoted());
    /// assert_eq!(target.to_string(), "app.\"MyTable\"");
    /// # Ok(())
    /// # }
    /// ```
    fn target_table_name(&self) -> TargetName<'_>;

    /// Returns the command the policy applies to.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::CreatePolicyCommand;
    ///
    /// let sql = "
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY select_policy ON my_table FOR SELECT USING (true);
    /// CREATE POLICY all_policy ON my_table USING (true);
    /// ";
    /// let db = ParserDB::parse(&GenericDialect {}, sql)?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// let select_policy = table.policies(&db)?.find(|p| p.name() == "select_policy").unwrap();
    /// assert_eq!(select_policy.command(), CreatePolicyCommand::Select);
    ///
    /// let all_policy = table.policies(&db)?.find(|p| p.name() == "all_policy").unwrap();
    /// assert_eq!(all_policy.command(), CreatePolicyCommand::All);
    /// # Ok(())
    /// # }
    /// ```
    fn command(&self) -> CreatePolicyCommand;

    /// Returns whether the policy grants access (permissive) or further
    /// restricts it (restrictive).
    ///
    /// PostgreSQL combines policies as
    /// `(PERMISSIVE_1 OR PERMISSIVE_2 OR ...) AND RESTRICTIVE_1 AND ...`, so
    /// the two kinds are not interchangeable. A table with row-level
    /// security enabled and only restrictive policies denies every row, as
    /// no permissive policy exists to grant access in the first place.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::ast::CreatePolicyType;
    ///
    /// let sql = "
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY restrictive_policy ON my_table AS RESTRICTIVE USING (id > 0);
    /// CREATE POLICY permissive_policy ON my_table AS PERMISSIVE USING (id > 0);
    /// CREATE POLICY implicit_policy ON my_table USING (id > 0);
    /// ";
    /// let db = ParserDB::parse(&GenericDialect {}, sql)?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// let policy = table.policies(&db)?.find(|p| p.name() == "restrictive_policy").unwrap();
    /// assert_eq!(policy.policy_type(), CreatePolicyType::Restrictive);
    ///
    /// let policy = table.policies(&db)?.find(|p| p.name() == "permissive_policy").unwrap();
    /// assert_eq!(policy.policy_type(), CreatePolicyType::Permissive);
    ///
    /// // The modifier is optional, and PostgreSQL defaults to permissive.
    /// let policy = table.policies(&db)?.find(|p| p.name() == "implicit_policy").unwrap();
    /// assert_eq!(policy.policy_type(), CreatePolicyType::Permissive);
    /// # Ok(())
    /// # }
    /// ```
    fn policy_type(&self) -> CreatePolicyType;

    /// Analyzes declared clauses and their legal targets without consulting an
    /// acting role.
    ///
    /// Illegal definitions retain their clauses but supply no effective targets
    /// or missing-clause diagnostics.
    ///
    /// # Errors
    ///
    /// Returns a clause accessor's [`LookupError`] when the database cannot
    /// supply the definition.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "CREATE TABLE docs(id INT);
    ///      CREATE POLICY p ON docs FOR UPDATE USING (id > 0);",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// let analysis = policy.clause_analysis(&db)?;
    /// assert_eq!(PolicyTarget::UpdateCheck.clause(), PolicyClause::WithCheck);
    /// assert_eq!(analysis.source(PolicyTarget::UpdateCheck), Some(PolicyClause::Using));
    /// assert_eq!(
    ///     analysis.targets(PolicyClause::Using).collect::<Vec<_>>(),
    ///     [PolicyTarget::UpdateUsing, PolicyTarget::UpdateCheck],
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn clause_analysis<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<PolicyAnalysis<'db>, LookupError>
    where
        Self: 'db,
    {
        Ok(PolicyAnalysis::new(
            self.command(),
            self.policy_type(),
            self.using_clause(database)?,
            self.check_clause(database)?,
        ))
    }

    /// Returns the roles the policy names.
    ///
    /// A policy that applies to every role names none, as
    /// [`Self::applies_to_public`] reports. PostgreSQL stores only the public
    /// pseudo-role for it, and keeps that alone when the `TO` list also names
    /// other roles. `CURRENT_USER`, `CURRENT_ROLE` and `SESSION_USER` come
    /// back as the role they named when the policy was created or its roles
    /// last altered, and as the keyword while the input leaves that role
    /// unnamed.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let sql = "
    /// CREATE ROLE user1;
    /// CREATE ROLE user2;
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY my_policy ON my_table TO user1, user2 USING (true);
    /// CREATE POLICY public_policy ON my_table TO PUBLIC USING (true);
    /// ";
    /// let db = ParserDB::parse(&GenericDialect {}, sql)?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    ///
    /// let policy = table.policies(&db)?.find(|p| p.name() == "my_policy").unwrap();
    /// // Logic to verify roles (roles() returns iterator)
    /// assert_eq!(policy.roles(&db).count(), 2);
    ///
    /// let public_policy = table.policies(&db)?.find(|p| p.name() == "public_policy").unwrap();
    /// assert_eq!(public_policy.roles(&db).count(), 0);
    /// assert!(public_policy.applies_to_public());
    /// # Ok(())
    /// # }
    /// ```
    fn roles<'db>(&'db self, database: &'db Self::DB) -> impl Iterator<Item = &'db Owner>
    where
        Self: 'db;

    /// Returns whether the policy applies to every role.
    ///
    /// A policy says so by writing `TO PUBLIC`, alone or beside named roles,
    /// or by writing no `TO` clause at all, which PostgreSQL defaults to
    /// `PUBLIC`. [`Self::roles`] names no role for such a policy. A quoted
    /// `"public"` is the pseudo-role too, as PostgreSQL folds the name before
    /// comparing it, while a quoted `"PUBLIC"` is a role of that exact name.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE ROLE \"PUBLIC\";
    /// CREATE ROLE reader;
    /// CREATE TABLE docs (id INT);
    /// CREATE POLICY spelled ON docs TO PUBLIC USING (true);
    /// CREATE POLICY implied ON docs USING (true);
    /// CREATE POLICY named ON docs TO reader USING (true);
    /// CREATE POLICY quoted ON docs TO \"PUBLIC\" USING (true);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("docs", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = |name: &str| table.policies(&db).unwrap().find(|p| p.name() == name).unwrap();
    ///
    /// assert!(policy("spelled").applies_to_public());
    /// assert!(policy("implied").applies_to_public());
    /// assert!(!policy("named").applies_to_public());
    /// // A quoted name is a role of that exact name, not the pseudo-role.
    /// assert!(!policy("quoted").applies_to_public());
    /// # Ok(())
    /// # }
    /// ```
    fn applies_to_public(&self) -> bool;

    /// Returns whether the policy applies to `role`, as PostgreSQL decides
    /// for a session running as `role`.
    ///
    /// A policy applies to every role when [`Self::applies_to_public`] says
    /// so. Otherwise it applies to each role its `TO` clause names, under the
    /// usual identifier rules, and to each role that has one of those among
    /// its [`inherited_roles`](RoleLike::inherited_roles), since PostgreSQL
    /// applies a policy to every role that uses the named role's privileges.
    /// A `TO` entry still spelled `CURRENT_USER`, `CURRENT_ROLE` or
    /// `SESSION_USER` names a role the input never states, so it matches no
    /// role.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE ROLE reader;
    /// CREATE ROLE app_user IN ROLE reader;
    /// CREATE ROLE auditor;
    /// CREATE TABLE docs (id INT);
    /// CREATE POLICY readers_only ON docs TO reader USING (true);
    /// ",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    ///
    /// assert!(policy.applies_to_role(db.role("reader").unwrap(), &db));
    /// assert!(policy.applies_to_role(db.role("app_user").unwrap(), &db));
    /// assert!(!policy.applies_to_role(db.role("auditor").unwrap(), &db));
    /// # Ok(())
    /// # }
    /// ```
    fn applies_to_role(
        &self,
        role: &<Self::DB as DatabaseLike>::Role,
        database: &Self::DB,
    ) -> bool {
        if self.applies_to_public() {
            return true;
        }
        let named: Vec<_> = self
            .roles(database)
            .filter_map(|owner| {
                match owner {
                    Owner::Ident(ident) => {
                        Some(stored_identifier(&ident.value, ident.quote_style.is_some()))
                    }
                    Owner::CurrentRole | Owner::CurrentUser | Owner::SessionUser => None,
                }
            })
            .collect();
        !named.is_empty()
            && privilege_holders(role, database).any(|holder| named.contains(&holder.stored_name()))
    }

    /// Returns the `USING` expression of the policy, if any, each literal
    /// holding the value PostgreSQL stored for it when it created the clause.
    ///
    /// PostgreSQL reads a quoted literal as the type its position demands
    /// while it parses the clause, so a `timestamptz` or `timetz` literal is
    /// the instant of the session's `TimeZone` there, and comes back as that
    /// instant in UTC, cast to its type.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::PolicyLiteralUnreadable`] for a literal whose
    /// value needed session state the input does not settle, such as a
    /// `TimeZone`, a `DateStyle` order or the time of creation, and
    /// [`LookupError::ObjectNotInDatabase`] when `database` does not hold
    /// this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT, expires TIMESTAMPTZ);
    /// SET TIME ZONE 'Asia/Tokyo';
    /// CREATE POLICY my_policy ON my_table USING (expires > '2026-01-01 09:00');
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// assert_eq!(
    ///     policy.using_expression(&db)?.unwrap().to_string(),
    ///     "expires > '2026-01-01 00:00:00+00'::TIMESTAMP WITH TIME ZONE",
    /// );
    /// # Ok(())
    /// # }
    /// ```
    fn using_expression<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        self.using_clause(database)?.map(PolicyExpression::stored).transpose()
    }

    /// Returns the `USING` clause of the policy, if any, stored when every
    /// literal of it could be read and written when one could not.
    ///
    /// A walk of the relations, subqueries and calls the clause holds reads
    /// [`PolicyExpression::expression`], which answers either form. A caller
    /// comparing values reads [`Self::using_expression`].
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::{errors::LookupError, prelude::*};
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE teams (id INT);
    /// CREATE TABLE docs (team INT, expires TIMESTAMPTZ);
    /// CREATE POLICY docs_read ON docs
    ///     USING (expires > '2026-01-01 09:00' AND team IN (SELECT id FROM teams));
    /// ",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// // The script sets no `TimeZone`, so the literal's stored value is unknown.
    /// let Some(PolicyExpression::Written { expression, unreadable }) = policy.using_clause(&db)?
    /// else {
    ///     unreachable!()
    /// };
    /// assert_eq!(
    ///     expression.to_string(),
    ///     "expires > '2026-01-01 09:00' AND team IN (SELECT id FROM teams)",
    /// );
    /// assert!(matches!(unreadable, LookupError::PolicyLiteralUnreadable { .. }));
    /// # Ok(())
    /// # }
    /// ```
    fn using_clause<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db;

    /// Returns the `USING` clause of the policy, if any, as the input spells
    /// it, or `None` when this source holds no such spelling.
    ///
    /// [`Self::using_clause`] answers each literal with the value PostgreSQL
    /// stored for it, cast to the type it was read as. This clause keeps every
    /// literal and cast as written, and follows the same renames of the
    /// columns and functions it names. A catalog stores only the typed
    /// constant, so it never knows whether a cast was written and answers
    /// `None` for a clause that exists.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE events (at TIMESTAMP);
    ///      CREATE POLICY recent ON events USING (at > '2026-01-01 12:00');",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// assert_eq!(
    ///     policy.using_expression(&db)?.unwrap().to_string(),
    ///     "at > '2026-01-01 12:00:00'::TIMESTAMP WITHOUT TIME ZONE",
    /// );
    /// assert_eq!(policy.written_using(&db)?.unwrap().to_string(), "at > '2026-01-01 12:00'");
    /// # Ok(())
    /// # }
    /// ```
    fn written_using<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db;

    /// Returns the functions used in the `USING` expression.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE FUNCTION my_func() RETURNS BOOLEAN AS 'SELECT true';
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY my_policy ON my_table USING (my_func());
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// let functions: Vec<_> = policy.using_functions(&db)?.collect();
    /// assert_eq!(functions.len(), 1);
    /// assert_eq!(functions[0].name(), "my_func");
    /// # Ok(())
    /// # }
    /// ```
    fn using_functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError>;

    /// Returns explicit `WITH CHECK`, or `None` without a `USING` fallback,
    /// each literal holding the value PostgreSQL stored for it, as
    /// [`Self::using_expression`] answers it.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::PolicyLiteralUnreadable`] for a literal whose
    /// value needed session state the input does not settle, and
    /// [`LookupError::ObjectNotInDatabase`] when `database` does not hold
    /// this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY my_policy ON my_table WITH CHECK (id < 10);
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// assert!(policy.check_expression(&db)?.is_some());
    /// # Ok(())
    /// # }
    /// ```
    fn check_expression<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        self.check_clause(database)?.map(PolicyExpression::stored).transpose()
    }

    /// Returns explicit `WITH CHECK`, or `None` without a `USING` fallback,
    /// stored or written as [`Self::using_clause`] answers `USING`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "
    /// CREATE TABLE docs (id INT, expires TIMESTAMPTZ);
    /// SET TIME ZONE 'UTC';
    /// CREATE POLICY docs_write ON docs WITH CHECK (expires > '2026-01-01 09:00');
    /// ",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// let Some(PolicyExpression::Stored(check)) = policy.check_clause(&db)? else { unreachable!() };
    /// assert_eq!(check.to_string(), "expires > '2026-01-01 09:00:00+00'::TIMESTAMP WITH TIME ZONE");
    /// assert_eq!(policy.using_clause(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn check_clause<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db;

    /// Returns explicit `WITH CHECK`, or `None` without a `USING` fallback,
    /// as the input spells it, as [`Self::written_using`] answers `USING`.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), sql_traits::errors::Error> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::dialect::PostgreSqlDialect;
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE events (on_day DATE);
    ///      CREATE POLICY current ON events WITH CHECK (on_day >= '2026-01-01');",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// assert_eq!(policy.check_expression(&db)?.unwrap().to_string(), "on_day >= '2026-01-01'::DATE");
    /// assert_eq!(policy.written_check(&db)?.unwrap().to_string(), "on_day >= '2026-01-01'");
    /// assert_eq!(policy.written_using(&db)?, None);
    /// # Ok(())
    /// # }
    /// ```
    fn written_check<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db;

    /// Returns the functions used in the `WITH CHECK` expression.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    ///
    /// let db = ParserDB::parse(
    ///     &GenericDialect {},
    ///     "
    /// CREATE FUNCTION check_func() RETURNS BOOLEAN AS 'SELECT true';
    /// CREATE TABLE my_table (id INT);
    /// CREATE POLICY my_policy ON my_table WITH CHECK (check_func());
    /// ",
    /// )?;
    /// let table =
    ///     db.table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)?.unwrap();
    /// let policy = table.policies(&db)?.next().unwrap();
    /// let functions: Vec<_> = policy.check_functions(&db)?.collect();
    /// assert_eq!(functions.len(), 1);
    /// assert_eq!(functions[0].name(), "check_func");
    /// # Ok(())
    /// # }
    /// ```
    fn check_functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError>;

    /// Returns the functions one call in the policy's expressions may reach,
    /// resolved under the search path of the statement that wrote the clause.
    ///
    /// `call` is a function expression or a `FROM` item written as a call,
    /// as [`WrittenCall`] takes either, borrowed from
    /// [`Self::using_clause`], [`Self::check_clause`],
    /// [`Self::written_using`] or [`Self::written_check`] at any depth,
    /// subqueries included. An unqualified name reaches `pg_catalog` and every
    /// schema on the path, a qualified one only its own schema, and every
    /// overload accepting the call's argument count counts, since argument
    /// types are not inferred. A caller needing a property of whatever the
    /// call runs asks each reachable function. An expression PostgreSQL's
    /// grammar writes like a call, such as `COALESCE` or `CURRENT_USER`,
    /// reaches no function.
    ///
    /// # Errors
    ///
    /// Returns [`LookupError::ObjectNotInDatabase`] when `database` does not
    /// hold this policy, and [`LookupError::CallNotInExpression`] when `call`
    /// is not a node of the policy's expressions. Nodes are matched by
    /// address, so `call` has to be borrowed from the expressions this policy
    /// returns rather than from a copy.
    ///
    /// # Example
    ///
    /// ```rust
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// use sql_traits::prelude::*;
    /// use sqlparser::{ast::Expr, dialect::PostgreSqlDialect};
    ///
    /// let db = ParserDB::parse(
    ///     &PostgreSqlDialect {},
    ///     "CREATE TABLE items (owner TEXT);
    ///      CREATE POLICY p ON items USING (owner = ANY(string_to_array(owner, ',')));",
    /// )?;
    /// let policy = db.policies().next().unwrap();
    /// let Some(Expr::AnyOp { right, .. }) = policy.using_expression(&db)? else { panic!() };
    /// let Expr::Function(call) = right.as_ref() else { panic!() };
    /// let reached: Vec<_> = policy.functions_reached_by(call, &db)?.collect();
    /// // The built-in overload taking two arguments, found in `pg_catalog`.
    /// assert_eq!(reached.len(), 1);
    /// assert_eq!(reached[0].target_name().to_string(), "pg_catalog.string_to_array");
    /// assert!(reached[0].returns_null_on_null_argument(&db, 0));
    /// # Ok(())
    /// # }
    /// ```
    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError>;
}

impl<T: PolicyLike> PolicyLike for &T
where
    Self: Borrow<<<T as PolicyLike>::DB as DatabaseLike>::Policy>,
{
    type DB = T::DB;

    fn name(&self) -> &str {
        (*self).name()
    }

    fn table<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<&'db <Self::DB as DatabaseLike>::Table, LookupError>
    where
        Self: 'db,
    {
        (*self).table(database)
    }

    fn target_table_name(&self) -> TargetName<'_> {
        (*self).target_table_name()
    }

    fn command(&self) -> CreatePolicyCommand {
        (*self).command()
    }

    fn policy_type(&self) -> CreatePolicyType {
        (*self).policy_type()
    }

    fn clause_analysis<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<PolicyAnalysis<'db>, LookupError>
    where
        Self: 'db,
    {
        (*self).clause_analysis(database)
    }

    fn roles<'db>(&'db self, database: &'db Self::DB) -> impl Iterator<Item = &'db Owner>
    where
        Self: 'db,
    {
        (*self).roles(database)
    }

    fn applies_to_public(&self) -> bool {
        (*self).applies_to_public()
    }

    fn using_clause<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        (*self).using_clause(database)
    }

    fn written_using<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        (*self).written_using(database)
    }

    fn using_functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError> {
        (*self).using_functions(database)
    }

    fn check_clause<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<PolicyExpression<'db>>, LookupError>
    where
        Self: 'db,
    {
        (*self).check_clause(database)
    }

    fn written_check<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<Option<&'db Expr>, LookupError>
    where
        Self: 'db,
    {
        (*self).written_check(database)
    }

    fn check_functions<'db>(
        &'db self,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError> {
        (*self).check_functions(database)
    }

    fn functions_reached_by<'db, 'call>(
        &'db self,
        call: impl Into<WrittenCall<'call>>,
        database: &'db Self::DB,
    ) -> Result<impl Iterator<Item = &'db <Self::DB as DatabaseLike>::Function>, LookupError> {
        (*self).functions_reached_by(call, database)
    }
}

#[cfg(test)]
mod tests {
    use core::{convert::Infallible, ops::ControlFlow};

    use sqlparser::{
        ast::{CreatePolicyCommand, CreatePolicyType},
        dialect::GenericDialect,
    };
    use sqlparser_walk::walk_expressions;

    use super::*;
    use crate::{
        structs::{IdentifierCase, ParserDB, TargetName},
        traits::{DatabaseLike, FunctionLike, TableLike},
    };

    #[test]
    fn test_policy_ref_implementation() {
        let sql = r"
            CREATE ROLE reader;
            CREATE TABLE my_table (id INT);
            CREATE FUNCTION my_func() RETURNS BOOLEAN AS 'SELECT true';
            CREATE FUNCTION check_func() RETURNS BOOLEAN AS 'SELECT true';
            CREATE POLICY my_policy ON my_table
                FOR SELECT
                TO reader
                USING (id > 0 AND my_func())
                WITH CHECK (id < 10 AND check_func());
        ";
        let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table not found");
        let policy = table.policies(&db).expect("policies").next().expect("Policy not found");

        // Use reference to policy
        let policy_ref = &policy;

        assert_eq!(policy_ref.name(), "my_policy");

        let policy_table = policy_ref.table(&db).expect("Table not found");
        assert_eq!(policy_table.table_name(), "my_table");

        assert_eq!(policy_ref.command(), CreatePolicyCommand::Select);
        assert_eq!(policy_ref.policy_type(), CreatePolicyType::Permissive);

        let roles: Vec<_> = policy_ref.roles(&db).map(ToString::to_string).collect();
        assert_eq!(roles, ["reader"]);
        assert!(!policy_ref.applies_to_public());

        let using_expr =
            policy_ref.using_expression(&db).expect("literals read").expect("USING clause");
        let using_str = using_expr.to_string();
        assert!(using_str.contains("id > 0"));
        assert!(using_str.contains("my_func()"));

        let using_funcs: Vec<_> =
            policy_ref.using_functions(&db).expect("using_functions").collect();
        assert_eq!(using_funcs.len(), 1);
        assert_eq!(using_funcs[0].name(), "my_func");

        // Every call of the clause answers through the reference, and the
        // answers together are the clause's functions.
        let mut reached = Vec::new();
        let ControlFlow::<Infallible>::Continue(()) = walk_expressions(using_expr, |expression| {
            if let Expr::Function(call) = expression {
                reached.extend(
                    policy_ref.functions_reached_by(call, &db).expect("call belongs to the policy"),
                );
            }
            ControlFlow::Continue(())
        });
        assert_eq!(reached, using_funcs);

        let check_expr =
            policy_ref.check_expression(&db).expect("literals read").expect("WITH CHECK clause");
        let check_str = check_expr.to_string();
        assert!(check_str.contains("id < 10"));
        assert!(check_str.contains("check_func()"));

        let check_funcs: Vec<_> =
            policy_ref.check_functions(&db).expect("check_functions").collect();
        assert_eq!(check_funcs.len(), 1);
        assert_eq!(check_funcs[0].name(), "check_func");

        // The dialect binds no literal, so each clause reads as written.
        assert_eq!(policy_ref.written_using(&db).expect("policy is held"), Some(using_expr));
        assert_eq!(policy_ref.written_check(&db).expect("policy is held"), Some(check_expr));
    }

    #[test]
    fn test_policy_type_modifier() {
        let sql = r"
            CREATE TABLE my_table (id INT);
            CREATE POLICY restrictive_policy ON my_table AS RESTRICTIVE USING (id > 0);
            CREATE POLICY permissive_policy ON my_table AS PERMISSIVE USING (id > 0);
            CREATE POLICY implicit_policy ON my_table USING (id > 0);
        ";
        let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table not found");

        let policy_type = |name: &str| {
            table
                .policies(&db)
                .expect("policies")
                .find(|policy| policy.name() == name)
                .expect("Policy not found")
                .policy_type()
        };

        assert_eq!(policy_type("restrictive_policy"), CreatePolicyType::Restrictive);
        assert_eq!(policy_type("permissive_policy"), CreatePolicyType::Permissive);
        assert_eq!(policy_type("implicit_policy"), CreatePolicyType::Permissive);
    }

    #[test]
    fn test_alter_policy_rename() {
        let sql = r"
            CREATE TABLE my_table (id INT);
            CREATE POLICY old_policy ON my_table USING (true);
            ALTER POLICY old_policy ON my_table RENAME TO new_policy;
        ";
        let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
        let table = db
            .table_by_target(TargetName::new("my_table", false), IdentifierCase::AsWritten)
            .expect("unambiguous lookup")
            .expect("Table not found");
        let policies: Vec<_> = table.policies(&db).expect("policies").collect();

        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].name(), "new_policy");
    }

    #[test]
    fn test_alter_nonexistent_policy_fails() {
        let sql = r"
            CREATE TABLE my_table (id INT);
            ALTER POLICY nonexistent ON my_table RENAME TO other;
        ";
        let result = ParserDB::parse(&GenericDialect {}, sql);

        assert!(result.is_err());
        let err = result.unwrap_err();
        assert!(
            matches!(err, crate::errors::Error::AlterPolicyNotFound { policy_name, .. } if policy_name == "nonexistent")
        );
    }

    #[test]
    fn test_policy_on_schema_qualified_table_resolves() {
        let sql = r"
            CREATE SCHEMA app;
            CREATE TABLE app.docs (id INT, owner TEXT);
            CREATE POLICY p ON app.docs USING (owner = 'x');
        ";
        let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
        let policy = db.policies().next().expect("Policy not found");
        let table = policy.table(&db).expect("Policy target should resolve");

        assert_eq!(table.table_name(), "docs");
        assert_eq!(table.table_schema(), Some("app"));
        assert_eq!(table.policies(&db).expect("policies").count(), 1);
    }

    #[test]
    fn test_policy_on_quoted_table_resolves() {
        let sql = r#"
            CREATE TABLE "MyTable" (id INT, owner TEXT);
            CREATE POLICY p ON "MyTable" USING (owner = 'x');
        "#;
        let db = ParserDB::parse(&GenericDialect {}, sql).expect("Failed to parse SQL");
        let policy = db.policies().next().expect("Policy not found");
        let table = policy.table(&db).expect("Policy target should resolve");

        assert_eq!(table.table_name(), "MyTable");
        assert_eq!(table.table_schema(), None);
        assert_eq!(table.policies(&db).expect("policies").count(), 1);
    }

    /// A policy exists only on its table, so one naming a table nothing
    /// creates is refused as it is read, which is what the database does.
    #[test]
    fn test_policy_on_an_absent_table_is_refused() {
        let sql = r"CREATE POLICY orphan ON absent_table USING (true);";
        assert!(matches!(
            ParserDB::parse(&GenericDialect {}, sql),
            Err(crate::errors::Error::TableNotFoundForPolicy { ref table_name, ref policy_name })
                if table_name == "absent_table" && policy_name == "orphan"
        ));
    }

    #[test]
    fn test_policy_on_an_unquoted_target_does_not_match_a_quoted_table() {
        // PostgreSQL folds the unquoted target to lowercase, so it must not
        // match a table registered under a quoted mixed-case name, and the
        // policy is then refused for naming a table that does not exist.
        let sql = r#"
            CREATE TABLE "MyTable" (id INT);
            CREATE POLICY p ON MyTable USING (true);
        "#;
        assert!(matches!(
            ParserDB::parse(&GenericDialect {}, sql),
            Err(crate::errors::Error::TableNotFoundForPolicy { ref table_name, .. })
                if table_name == "MyTable"
        ));
    }
}
