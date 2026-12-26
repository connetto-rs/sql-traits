//! Reads whose `SELECT` policy tests `key IN (SELECT t.key FROM t)`, joined to
//! a row of `t`.

use sql_traits::prelude::*;

use crate::support::definer_reads::{function_read, schema};

const MEMBER: &str = "rule_id IN (SELECT rule.id FROM public.rules rule)";
const VISIBLE: &str = "rule.team_id = current_setting('app.team_id')::INT";

/// A function returning the ids of the reads `from` yields, whose policy is
/// `policy`, over rules visible to their team. `additions` follow.
fn reads(policy: &str, from: &str, additions: &str) -> ParserDB {
    schema(&format!(
        "CREATE ROLE app;
         CREATE TABLE rules (id INT PRIMARY KEY, team_id INT NOT NULL, label INT NOT NULL,
             parent_id INT, price NUMERIC);
         ALTER TABLE rules ENABLE ROW LEVEL SECURITY;
         CREATE POLICY rules_select ON rules FOR SELECT TO app
             USING (team_id = current_setting('app.team_id')::INT);
         CREATE TABLE archived_rules () INHERITS (rules);
         CREATE VIEW labelled_rules AS SELECT id FROM public.rules WHERE label > 0;
         ALTER VIEW labelled_rules OWNER TO app;
         CREATE TABLE rule_reads (id INT PRIMARY KEY, rule_id INT, rule_team_id INT,
             rule_label INT, price NUMERIC, open BOOLEAN NOT NULL);
         ALTER TABLE rule_reads ENABLE ROW LEVEL SECURITY;
         CREATE POLICY rule_reads_select ON rule_reads FOR SELECT TO app USING ({policy});
         CREATE TABLE notes (id INT PRIMARY KEY, read_id INT NOT NULL);
         ALTER TABLE notes ENABLE ROW LEVEL SECURITY;
         CREATE POLICY notes_select ON notes FOR SELECT TO app
             USING (read_id IN (SELECT reading.id FROM public.rule_reads reading));
         GRANT SELECT ON rules, rule_reads, notes TO app;
         CREATE FUNCTION listed() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$ SELECT reading.id FROM {from} $$;
         {additions}"
    ))
}

fn listed(policy: &str, from: &str, additions: &str) -> Option<(String, String)> {
    function_read(&reads(policy, from, additions), None, "listed")
}

fn joined(condition: &str) -> String {
    format!("public.rule_reads reading JOIN public.rules rule ON {condition} WHERE {VISIBLE}")
}

fn refused() -> (String, String) {
    ("rule_reads".into(), "rule_reads_select".into())
}

/// The subquery finds the visible rule the read is joined to, whatever the
/// join and the spelling of the policy.
#[test]
fn a_read_joined_to_a_visible_row_of_the_subquery_is_confined() {
    let by_id = joined("reading.rule_id = rule.id");
    for from in [
        by_id.clone(),
        format!(
            "public.rules rule LEFT JOIN public.rule_reads reading ON reading.rule_id = rule.id
             WHERE {VISIBLE}"
        ),
        format!(
            "public.rule_reads reading, public.rules rule WHERE reading.rule_id = rule.id
             AND {VISIBLE}"
        ),
    ] {
        assert_eq!(listed(MEMBER, &from, ""), None, "{from}");
    }
    for policy in [
        "rule_id IN (SELECT id FROM rules)",
        "rule_id IN (SELECT DISTINCT rule.id FROM public.rules rule)",
        "open OR (rule_reads.rule_id) IN (SELECT rule.id AS found FROM public.rules AS rule)",
    ] {
        assert_eq!(listed(policy, &by_id, ""), None, "{policy}");
    }
}

/// The joined row is the one the subquery yields, so the columns it projects
/// need be no key, and each must be held equal.
#[test]
fn every_column_tested_is_held_equal_whether_or_not_it_is_a_key() {
    let label = "rule_label IN (SELECT rule.label FROM public.rules rule)";
    assert_eq!(listed(label, &joined("reading.rule_label = rule.label"), ""), None);
    assert_eq!(listed(label, &joined("reading.rule_id = rule.id"), ""), Some(refused()));
    let row = "(rule_id, rule_team_id) IN (SELECT rule.id, rule.team_id FROM public.rules rule)";
    let whole = joined("(reading.rule_id, reading.rule_team_id) = (rule.id, rule.team_id)");
    assert_eq!(listed(row, &whole, ""), None);
    assert_eq!(listed(row, &joined("reading.rule_id = rule.id"), ""), Some(refused()));
    let price = "price IN (SELECT rule.price FROM public.rules rule)";
    assert_eq!(listed(price, &joined("reading.price = rule.price"), ""), Some(refused()));
}

/// A subquery that may leave the joined rule out credits nothing, nor does a
/// negated one.
#[test]
fn a_subquery_leaving_rows_out_credits_nothing() {
    let from = joined("reading.rule_id = rule.id");
    for policy in [
        "rule_id IN (SELECT rule.id FROM public.rules rule WHERE rule.label > 0)",
        "rule_id IN (SELECT rule.id FROM public.rules rule LIMIT 1)",
        "rule_id IN (SELECT rule.id FROM ONLY public.rules rule)",
        "rule_id IN (SELECT rule.id FROM public.rules rule TABLESAMPLE BERNOULLI (50))",
        "rule_id IN (SELECT rule.id FROM public.rules rule FOR UPDATE)",
        "rule_id IN (SELECT rule.id FROM public.rules rule HAVING false)",
        "rule_id IN (SELECT rule.id FROM public.rules rule, public.rules other)",
        "rule_id IN (SELECT rule.id FROM public.rules rule INTERSECT SELECT 1)",
        "rule_id IN (SELECT rule.id FROM public.labelled_rules rule)",
        "rule_id NOT IN (SELECT rule.id FROM public.rules rule)",
        "open AND rule_id IN (SELECT rule.id FROM public.rules rule)",
    ] {
        assert_eq!(listed(policy, &from, ""), Some(refused()), "{policy}");
    }
}

/// The joined row must be there, of the subquery's table and visible to the
/// caller.
#[test]
fn a_read_without_a_visible_row_beside_it_stays_unconfined() {
    for from in [
        "public.rule_reads reading".to_owned(),
        "public.rule_reads reading JOIN public.rules rule ON reading.rule_id = rule.id".to_owned(),
        "public.rule_reads reading LEFT JOIN public.rules rule
             ON reading.rule_id = rule.id AND rule.team_id = current_setting('app.team_id')::INT"
            .to_owned(),
        joined("reading.rule_id = rule.parent_id"),
        joined("reading.rule_id > rule.id"),
    ] {
        assert_eq!(listed(MEMBER, &from, ""), Some(refused()), "{from}");
    }
    let hidden = "REVOKE SELECT ON rules FROM app; GRANT SELECT (id) ON rules TO app;";
    let from = joined("reading.rule_id = rule.id");
    assert_eq!(listed(MEMBER, &from, hidden), Some(refused()));
}

/// Every caller sees each row of a table without row-level security.
#[test]
fn a_row_of_an_unsecured_table_is_visible() {
    let from = "public.rule_reads reading JOIN public.rules rule ON reading.rule_id = rule.id";
    assert_eq!(listed(MEMBER, from, "ALTER TABLE rules DISABLE ROW LEVEL SECURITY;"), None);
}

/// A row confined through one membership confines the next.
#[test]
fn memberships_chain() {
    let chain = |condition: &str| {
        format!(
            "public.notes note JOIN public.rule_reads reading ON note.read_id = reading.id
             JOIN public.rules rule ON reading.rule_id = rule.id WHERE {condition}"
        )
    };
    assert_eq!(listed(MEMBER, &chain(VISIBLE), ""), None);
    assert_eq!(listed(MEMBER, &chain("true"), ""), Some(("notes".into(), "notes_select".into())));
}

/// PostgreSQL refuses to evaluate two policies each testing the other's table,
/// so neither read is confined.
#[test]
fn memberships_testing_each_other_prove_nothing() {
    let policy = "id IN (SELECT note.read_id FROM public.notes note)";
    let from = "public.rule_reads reading JOIN public.notes note ON note.read_id = reading.id";
    assert_eq!(listed(policy, from, ""), Some(("rule_reads".into(), "unfollowed".into())));
}
