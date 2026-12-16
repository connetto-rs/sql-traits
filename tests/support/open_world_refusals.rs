//! Parsing PostgreSQL scripts that may name roles they never create, and the
//! refusal PostgreSQL reports for a script it refuses.
#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "a test helper fails loudly on a broken premise"
)]

use sql_traits::{errors::Error, prelude::*};
use sqlparser::dialect::PostgreSqlDialect;

/// The database `sql` builds, recording as written a grant or policy that
/// names a role `sql` never creates.
pub(crate) fn parse(sql: &str) -> Result<ParserDB<PostgreSqlDialect>, Error> {
    ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<PostgreSqlDialect>(sql)
}

/// The SQLSTATE and message PostgreSQL refuses `sql` with.
#[track_caller]
pub(crate) fn refusal(sql: &str) -> (String, String) {
    let error = parse(sql).expect_err(sql);
    let refused = error.postgres_error().unwrap_or_else(|| panic!("{sql}\nunmapped {error:?}"));
    (refused.sqlstate().to_string(), refused.message().to_string())
}
