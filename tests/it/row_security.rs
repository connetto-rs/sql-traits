//! Which policies gate which row of a statement, for one role, as PostgreSQL
//! applies them.
//!
//! Every expectation was measured on PostgreSQL 18.6 as a role that does not
//! own the table, one policy clause denied at a time.
#![allow(clippy::expect_used)]

use sql_traits::{
    errors::{LookupError, RowSecurityError},
    prelude::*,
};
use sql_values::postgres::{BuiltinType, DateTimeError};
use sqlparser::dialect::PostgreSqlDialect;

fn parse(sql: &str) -> ParserDB<PostgreSqlDialect> {
    ParserDB::<PostgreSqlDialect>::parse(sql).expect("schema builds")
}

fn table<'db>(
    database: &'db ParserDB<PostgreSqlDialect>,
    name: &str,
) -> &'db <ParserDB<PostgreSqlDialect> as DatabaseLike>::Table {
    database
        .table_by_target(TargetName::new(name, false), IdentifierCase::AsWritten)
        .expect("unambiguous lookup")
        .expect("the table exists")
}

fn security<'db>(
    database: &'db ParserDB<PostgreSqlDialect>,
    role: &str,
    statement: RowStatement,
) -> Result<RowSecurity<'db, <ParserDB<PostgreSqlDialect> as DatabaseLike>::Policy>, RowSecurityError>
{
    let role = database.role(role).expect("the role exists");
    table(database, "t").row_security(statement, role, database)
}

fn gates(database: &ParserDB<PostgreSqlDialect>, role: &str, statement: RowStatement) -> Vec<Gate> {
    let security = security(database, role, statement).expect("settled");
    let mut gates: Vec<_> = security
        .gates()
        .expect("the role is not exempt")
        .iter()
        .map(|gate| (gate.command(), gate.row(), gate.failure()))
        .collect();
    gates.sort();
    gates
}

/// The permissive and restrictive terms of the one gate `statement` puts on
/// `row` for `command`, as `policy: expression`.
fn terms(
    database: &ParserDB<PostgreSqlDialect>,
    statement: RowStatement,
    command: GatedCommand,
    row: RowVersion,
) -> (Vec<String>, Vec<String>) {
    let security = security(database, "reader", statement).expect("settled");
    let gate = security
        .gates()
        .expect("the role is not exempt")
        .iter()
        .find(|gate| gate.command() == command && gate.row() == row)
        .expect("the statement has that gate");
    let render =
        |terms: &[GateTerm<'_, <ParserDB<PostgreSqlDialect> as DatabaseLike>::Policy>]| {
            terms
                .iter()
                .map(|term| {
                    format!(
                        "{} {:?}: {}",
                        term.policy().name(),
                        term.clause(),
                        term.expression().expression()
                    )
                })
                .collect()
        };
    (render(gate.permissive()), render(gate.restrictive()))
}

/// A gate as the comparison reads it: whose policies, which row, what failing
/// does.
type Gate = (GatedCommand, RowVersion, GateFailure);

const ONE_POLICY_PER_COMMAND: &str = "
    CREATE ROLE reader NOLOGIN;
    CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
    ALTER TABLE t ENABLE ROW LEVEL SECURITY;
    CREATE POLICY s ON t FOR SELECT USING (v > 0);
    CREATE POLICY i ON t FOR INSERT WITH CHECK (v > 0);
    CREATE POLICY u ON t FOR UPDATE USING (v > 0) WITH CHECK (v > 0);
    CREATE POLICY d ON t FOR DELETE USING (v > 0);";

#[test]
fn every_statement_shape_gates_the_rows_postgresql_gates() {
    use GateFailure::{Filter, Raise};
    use GatedCommand::{Delete, Insert, Select, Update};
    use RowVersion::{Existing, Inserted, Updated};

    let database = parse(ONE_POLICY_PER_COMMAND);
    let cases: [(RowStatement, &[Gate]); 20] = [
        (RowStatement::Select, &[(Select, Existing, Filter)]),
        (RowStatement::SelectLocking, &[(Select, Existing, Filter), (Update, Existing, Filter)]),
        (RowStatement::Insert { returning: false }, &[(Insert, Inserted, Raise)]),
        (
            RowStatement::Insert { returning: true },
            &[(Select, Inserted, Raise), (Insert, Inserted, Raise)],
        ),
        (
            RowStatement::Update { reads: false },
            &[(Update, Existing, Filter), (Update, Updated, Raise)],
        ),
        (
            RowStatement::Update { reads: true },
            &[
                (Select, Existing, Filter),
                (Select, Updated, Raise),
                (Update, Existing, Filter),
                (Update, Updated, Raise),
            ],
        ),
        (RowStatement::Delete { reads: false }, &[(Delete, Existing, Filter)]),
        (
            RowStatement::Delete { reads: true },
            &[(Select, Existing, Filter), (Delete, Existing, Filter)],
        ),
        (RowStatement::InsertOnConflictDoNothing { arbiter: false }, &[(Insert, Inserted, Raise)]),
        (
            RowStatement::InsertOnConflictDoNothing { arbiter: true },
            &[(Select, Inserted, Raise), (Insert, Inserted, Raise)],
        ),
        (
            RowStatement::InsertOnConflictDoUpdate,
            &[
                (Select, Existing, Raise),
                (Select, Inserted, Raise),
                (Select, Updated, Raise),
                (Insert, Inserted, Raise),
                (Update, Existing, Raise),
                (Update, Updated, Raise),
            ],
        ),
        (
            RowStatement::MergeInsert { reads: false, returning: false },
            &[(Insert, Inserted, Raise)],
        ),
        (RowStatement::MergeInsert { reads: false, returning: true }, &[(Insert, Inserted, Raise)]),
        (
            RowStatement::MergeInsert { reads: true, returning: false },
            &[(Select, Existing, Filter), (Insert, Inserted, Raise)],
        ),
        (
            RowStatement::MergeInsert { reads: true, returning: true },
            &[(Select, Existing, Filter), (Select, Inserted, Raise), (Insert, Inserted, Raise)],
        ),
        (
            RowStatement::MergeUpdate { reads: false },
            &[(Update, Existing, Raise), (Update, Updated, Raise)],
        ),
        (
            RowStatement::MergeUpdate { reads: true },
            &[
                (Select, Existing, Filter),
                (Select, Updated, Raise),
                (Update, Existing, Raise),
                (Update, Updated, Raise),
            ],
        ),
        (RowStatement::MergeDelete { reads: false }, &[(Delete, Existing, Raise)]),
        (
            RowStatement::MergeDelete { reads: true },
            &[(Select, Existing, Filter), (Delete, Existing, Raise)],
        ),
        (RowStatement::MergeDoNothing, &[(Select, Existing, Filter)]),
    ];
    for (statement, expected) in cases {
        let mut expected = expected.to_vec();
        expected.sort();
        assert_eq!(gates(&database, "reader", statement), expected, "{statement:?}");
    }
}

#[test]
fn an_all_policy_gates_every_command_and_its_using_stands_in_for_a_missing_check() {
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY a ON t USING (v = 1);",
    );
    let using = (vec!["a Using: v = 1".to_string()], Vec::new());
    for (statement, command, row) in [
        (RowStatement::Select, GatedCommand::Select, RowVersion::Existing),
        (RowStatement::Insert { returning: false }, GatedCommand::Insert, RowVersion::Inserted),
        (RowStatement::Update { reads: false }, GatedCommand::Update, RowVersion::Updated),
        (RowStatement::Delete { reads: false }, GatedCommand::Delete, RowVersion::Existing),
    ] {
        assert_eq!(terms(&database, statement, command, row), using, "{statement:?}");
    }
}

#[test]
fn a_select_gate_on_a_new_row_reads_using_where_the_policy_also_has_a_check() {
    // `INSERT ... RETURNING` of a row with `v = 2` raises on PostgreSQL 18.6.
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY a ON t USING (v = 1) WITH CHECK (true);",
    );
    let returning = RowStatement::Insert { returning: true };
    assert_eq!(
        terms(&database, returning, GatedCommand::Select, RowVersion::Inserted),
        (vec!["a Using: v = 1".to_string()], Vec::new())
    );
    assert_eq!(
        terms(&database, returning, GatedCommand::Insert, RowVersion::Inserted),
        (vec!["a WithCheck: true".to_string()], Vec::new())
    );
}

#[test]
fn a_policy_lacking_the_clause_adds_no_term_whether_permissive_or_restrictive() {
    // `CREATE POLICY s ON t FOR SELECT` hides every row on PostgreSQL 18.6, and
    // a restrictive policy without `USING` hides none.
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY s ON t FOR SELECT;
         CREATE POLICY r ON t AS RESTRICTIVE FOR SELECT;
         CREATE POLICY i ON t FOR INSERT;",
    );
    let none = (Vec::<String>::new(), Vec::<String>::new());
    assert_eq!(
        terms(&database, RowStatement::Select, GatedCommand::Select, RowVersion::Existing),
        none
    );
    assert_eq!(
        terms(
            &database,
            RowStatement::Insert { returning: false },
            GatedCommand::Insert,
            RowVersion::Inserted
        ),
        none
    );
}

#[test]
fn restrictive_terms_stay_apart_from_permissive_ones() {
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY p1 ON t USING (v = 1);
         CREATE POLICY p2 ON t FOR SELECT USING (v = 2);
         CREATE POLICY r ON t AS RESTRICTIVE USING (v <> 2);",
    );
    assert_eq!(
        terms(&database, RowStatement::Select, GatedCommand::Select, RowVersion::Existing),
        (
            vec!["p1 Using: v = 1".to_string(), "p2 Using: v = 2".to_string()],
            vec!["r Using: v <> 2".to_string()]
        )
    );
}

#[test]
fn a_to_clause_applies_through_inheriting_memberships_only() {
    let database = parse(
        "CREATE ROLE staff NOLOGIN;
         CREATE ROLE reader NOLOGIN IN ROLE staff;
         CREATE ROLE auditor NOLOGIN;
         CREATE ROLE outsider NOLOGIN;
         GRANT auditor TO reader WITH INHERIT FALSE;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY own ON t USING (v = 1);
         CREATE POLICY staff_only ON t TO staff USING (v = 2);
         CREATE POLICY audit_only ON t TO auditor USING (v = 3);
         CREATE POLICY outsider_only ON t TO outsider USING (v = 4);",
    );
    assert_eq!(
        terms(&database, RowStatement::Select, GatedCommand::Select, RowVersion::Existing),
        (vec!["own Using: v = 1".to_string(), "staff_only Using: v = 2".to_string()], Vec::new())
    );
}

/// A schema read open-world, as `pg2sqlite` and `rls2fga` read theirs, keeps a
/// policy naming a role it never declares, since roles are cluster objects a
/// dump leaves out.
#[test]
fn a_to_role_the_schema_cannot_settle_refuses_the_answer() {
    for (to, role) in [
        ("ghost", "ghost"),
        ("CURRENT_USER", "CURRENT_USER"),
        ("CURRENT_ROLE", "CURRENT_ROLE"),
        ("SESSION_USER", "SESSION_USER"),
    ] {
        let database = ParseOptions::default()
            .with_access_resolution(AccessResolution::OpenWorld)
            .parse::<PostgreSqlDialect>(&format!(
                "CREATE ROLE reader NOLOGIN;
                 CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
                 ALTER TABLE t ENABLE ROW LEVEL SECURITY;
                 CREATE POLICY p ON t TO {to} USING (true);"
            ))
            .expect("schema builds");
        assert_eq!(
            security(&database, "reader", RowStatement::Select).map(|_| ()),
            Err(RowSecurityError::UnsettledRole { policy: "p".into(), role: role.into() }),
            "TO {to}"
        );
    }
}

#[test]
fn an_unsettled_policy_refuses_only_the_statements_it_gates() {
    let database = ParseOptions::default()
        .with_access_resolution(AccessResolution::OpenWorld)
        .parse::<PostgreSqlDialect>(
            "CREATE ROLE reader NOLOGIN;
             CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
             ALTER TABLE t ENABLE ROW LEVEL SECURITY;
             CREATE POLICY own ON t USING (true);
             CREATE POLICY p ON t FOR DELETE TO CURRENT_USER USING (true);",
        )
        .expect("schema builds");
    assert!(security(&database, "reader", RowStatement::Select).is_ok());
    assert_eq!(
        security(&database, "reader", RowStatement::Delete { reads: false }).map(|_| ()),
        Err(RowSecurityError::UnsettledRole { policy: "p".into(), role: "CURRENT_USER".into() })
    );
}

#[test]
fn owners_superusers_and_bypassers_are_exempt_as_postgresql_exempts_them() {
    let schema = |force: &str| {
        parse(&format!(
            "CREATE ROLE owner_r NOLOGIN;
             CREATE ROLE heir NOLOGIN IN ROLE owner_r;
             CREATE ROLE reader NOLOGIN;
             CREATE ROLE bypasser NOLOGIN BYPASSRLS;
             CREATE ROLE root NOLOGIN SUPERUSER;
             CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
             ALTER TABLE t OWNER TO owner_r;
             ALTER TABLE t ENABLE ROW LEVEL SECURITY;
             {force}"
        ))
    };
    let exemption = |database: &ParserDB<PostgreSqlDialect>, role: &str| {
        let security = security(database, role, RowStatement::Select).expect("settled");
        assert_eq!(
            security.gates().is_none(),
            security.exemption().is_some(),
            "{role}: an exempt role has no gates and a gated one no exemption"
        );
        security.exemption()
    };

    let unforced = schema("");
    assert_eq!(exemption(&unforced, "owner_r"), Some(RowSecurityExemption::Owner));
    assert_eq!(exemption(&unforced, "heir"), Some(RowSecurityExemption::Owner));
    assert_eq!(exemption(&unforced, "reader"), None);
    assert_eq!(exemption(&unforced, "bypasser"), Some(RowSecurityExemption::BypassRls));
    assert_eq!(exemption(&unforced, "root"), Some(RowSecurityExemption::Superuser));

    let forced = schema("ALTER TABLE t FORCE ROW LEVEL SECURITY;");
    assert_eq!(exemption(&forced, "owner_r"), None);
    assert_eq!(exemption(&forced, "heir"), None);
    assert_eq!(exemption(&forced, "bypasser"), Some(RowSecurityExemption::BypassRls));
    assert_eq!(exemption(&forced, "root"), Some(RowSecurityExemption::Superuser));

    let disabled = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);",
    );
    assert_eq!(exemption(&disabled, "reader"), Some(RowSecurityExemption::Disabled));
}

#[test]
fn a_table_whose_owner_is_never_named_binds_every_declared_role() {
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;",
    );
    let security = security(&database, "reader", RowStatement::Select).expect("settled");
    assert_eq!(security.exemption(), None);
}

/// A caller known only as `PUBLIC`, as a translation given no role is, holds
/// no role, owns nothing and bypasses nothing.
#[test]
fn a_caller_holding_no_role_gets_the_public_policies_and_refuses_a_scoped_one() {
    let database = parse(
        "CREATE ROLE owner_r NOLOGIN;
         CREATE ROLE staff NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, v int NOT NULL);
         ALTER TABLE t OWNER TO owner_r;
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY open ON t FOR SELECT USING (v = 1);
         CREATE POLICY staff_writes ON t FOR UPDATE TO staff USING (true);",
    );
    let t = table(&database, "t");
    let security =
        t.row_security(RowStatement::Select, ActingRole::Public, &database).expect("settled");
    let gate = &security.gates().expect("a caller holding no role is not exempt")[0];
    let permissive: Vec<String> =
        gate.permissive().iter().map(|term| term.expression().expression().to_string()).collect();
    assert_eq!(permissive, ["v = 1"]);

    assert_eq!(
        t.row_security(RowStatement::Update { reads: false }, ActingRole::Public, &database)
            .map(|_| ()),
        Err(RowSecurityError::RoleRequired { policy: "staff_writes".into() })
    );

    let disabled = parse("CREATE TABLE t (id int PRIMARY KEY);");
    let security = table(&disabled, "t")
        .row_security(RowStatement::Select, ActingRole::Public, &disabled)
        .expect("settled");
    assert_eq!(security.exemption(), Some(RowSecurityExemption::Disabled));
}

/// PostgreSQL judges every policy on the value its literals stored, so a
/// literal whose value is not known here leaves its own term unread and every
/// other term of the statement as it is.
#[test]
fn a_literal_whose_value_is_unknown_marks_its_own_term_alone() {
    fn read<'a>(
        terms: &'a [GateTerm<'_, <ParserDB<PostgreSqlDialect> as DatabaseLike>::Policy>],
    ) -> Vec<(&'a str, String, Option<&'a LookupError>)> {
        terms
            .iter()
            .map(|term| {
                let unreadable = match term.expression() {
                    PolicyExpression::Stored(_) => None,
                    PolicyExpression::Written { unreadable, .. } => Some(unreadable),
                };
                (term.policy().name(), term.expression().expression().to_string(), unreadable)
            })
            .collect()
    }
    let database = parse(
        "CREATE ROLE reader NOLOGIN;
         CREATE TABLE t (id int PRIMARY KEY, owner text, expires timestamptz);
         ALTER TABLE t ENABLE ROW LEVEL SECURITY;
         CREATE POLICY own ON t FOR SELECT USING (owner = 'alice');
         CREATE POLICY open_until ON t FOR SELECT USING (expires > '2026-01-01 09:00');
         CREATE POLICY live ON t AS RESTRICTIVE FOR SELECT USING (expires > '2026-01-01 08:00');",
    );
    let security = security(&database, "reader", RowStatement::Select).expect("settled");
    let gates = security.gates().expect("the role is not exempt");
    assert_eq!(gates.len(), 1, "a SELECT puts one gate on a row");
    let gate = &gates[0];
    let unknown_zone = |policy: &str, literal: &str| {
        LookupError::PolicyLiteralUnreadable {
            policy: policy.to_owned(),
            literal: literal.to_owned(),
            data_type: BuiltinType::TimestampTz(None),
            reason: DateTimeError::NeedsTimeZone,
        }
    };
    let open_until = unknown_zone("open_until", "2026-01-01 09:00");
    let live = unknown_zone("live", "2026-01-01 08:00");
    assert_eq!(
        read(gate.permissive()),
        [
            ("open_until", "expires > '2026-01-01 09:00'".to_owned(), Some(&open_until)),
            ("own", "owner = 'alice'".to_owned(), None),
        ]
    );
    assert_eq!(
        read(gate.restrictive()),
        [("live", "expires > '2026-01-01 08:00'".to_owned(), Some(&live))]
    );
}
