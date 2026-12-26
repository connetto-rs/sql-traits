//! Reads a declared implication between two conditions of a row confines.
#![expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]

use sql_traits::prelude::*;

use crate::support::definer_reads::{deployment, described, schema, trigger_read_under};

const KEY: &str =
    "FOREIGN KEY (template_id, organization_id) REFERENCES resources (id, organization_id)";
const WRITER: &str = "id IN (SELECT authz.resources(2))";
const READER: &str =
    "id IN (SELECT authz.resources(1)) OR organization_id IN (SELECT authz.organizations(1))";

/// A guard on `bindings`, whose writer needs role 2, reading the `steps` of
/// the same resource, which role 1 reads. `columns` ends the definition of
/// `steps`.
fn guarded(columns: &str) -> ParserDB {
    schema(&guarded_sql(columns))
}

/// The statements [`guarded`] builds its schema from.
fn guarded_sql(columns: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE ROLE guard_owner;
         CREATE SCHEMA authz;
         CREATE TABLE grants (organization_id INT, resource_id INT, role INT NOT NULL);
         CREATE FUNCTION authz.organizations(min_role INT) RETURNS SETOF INT
             LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT organization_id FROM public.grants WHERE resource_id IS NULL AND role >= min_role $$;
         CREATE TABLE resources (id INT PRIMARY KEY, organization_id INT NOT NULL,
             UNIQUE (id, organization_id));
         CREATE FUNCTION authz.resources(min_role INT) RETURNS SETOF INT
             LANGUAGE sql STABLE STRICT SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
             SELECT resource.id FROM public.resources resource
             JOIN public.grants grant_row ON grant_row.resource_id = resource.id
             WHERE grant_row.role >= min_role
               AND resource.organization_id NOT IN (SELECT authz.organizations(min_role)) $$;
         ALTER FUNCTION authz.organizations(INT) OWNER TO guard_owner;
         ALTER FUNCTION authz.resources(INT) OWNER TO guard_owner;
         CREATE TABLE steps (id INT PRIMARY KEY, template_id INT NOT NULL, {columns});
         ALTER TABLE steps ENABLE ROW LEVEL SECURITY;
         CREATE POLICY steps_select ON steps FOR SELECT TO app
             USING (organization_id IN (SELECT authz.organizations(1))
                 OR template_id IN (SELECT authz.resources(1)));
         GRANT SELECT ON steps TO app;
         CREATE TABLE bindings (id INT PRIMARY KEY, step_id INT NOT NULL, template_id INT NOT NULL,
             organization_id INT NOT NULL);
         ALTER TABLE bindings ENABLE ROW LEVEL SECURITY;
         CREATE POLICY bindings_insert ON bindings FOR INSERT TO app
             WITH CHECK (organization_id IN (SELECT authz.organizations(2))
                 OR template_id IN (SELECT authz.resources(2)));
         GRANT INSERT ON bindings TO app;
         CREATE FUNCTION guard_binding() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
             IF NOT EXISTS (SELECT 1 FROM public.steps step WHERE step.id = NEW.step_id
                 AND step.template_id = NEW.template_id
                 AND step.organization_id = NEW.organization_id) THEN
                 RAISE EXCEPTION 'unknown step';
             END IF;
             RETURN NULL;
         END $$;
         ALTER FUNCTION guard_binding() OWNER TO guard_owner;
         CREATE TRIGGER bindings_guard AFTER INSERT ON bindings
             FOR EACH ROW EXECUTE FUNCTION guard_binding();"
    )
}

/// The deployment where role 2 on an organization holds role 1 there.
fn organizations() -> Deployment {
    deployment()
        .with_set_within("authz.organizations(2)", "authz.organizations(1)")
        .expect("the sets parse")
}

/// [`organizations`] with `condition` implying `implied` on `table`.
fn implying(table: &str, condition: &str, implied: &str) -> Deployment {
    organizations()
        .with_row_implication("public", table, condition, implied)
        .expect("the conditions parse")
}

/// Whether the guard on `bindings` reads only `steps` its writer reads.
fn confined(database: &ParserDB, deployment: &Deployment) -> bool {
    let read = trigger_read_under(database, deployment, "bindings_guard", DefinerReading::Refusal);
    assert!(
        read.as_ref().is_none_or(|read| *read == ("steps".to_owned(), "steps_select".to_owned())),
        "{read:?}"
    );
    read.is_none()
}

/// An implication on the referenced table confines the read of a referencing
/// row, and only when it covers each arm of the write policy.
#[test]
fn an_implication_reaches_the_rows_referencing_its_table() {
    let database = guarded(&format!("organization_id INT NOT NULL, {KEY}"));
    assert!(!confined(&database, &organizations()));
    assert!(confined(&database, &implying("resources", WRITER, READER)));
    assert!(confined(
        &database,
        &implying(
            "resources",
            "resources.id = ANY (ARRAY(SELECT authz.resources(2)))",
            "organization_id IN (SELECT authz.organizations(1))"
        )
    ));
    let alone = deployment()
        .with_row_implication("public", "resources", WRITER, READER)
        .expect("the conditions parse");
    assert!(!confined(&database, &alone));
}

/// An implication confines nothing through a key that may leave a row
/// unchecked or that lacks a column the implication names.
#[test]
fn an_implication_needs_a_key_binding_every_column_it_names() {
    let declared = implying("resources", WRITER, READER);
    for columns in [
        "organization_id INT NOT NULL".to_owned(),
        format!("organization_id INT, {KEY}"),
        format!("organization_id INT NOT NULL, {KEY} DEFERRABLE"),
        format!("organization_id INT NOT NULL, {KEY} NOT ENFORCED"),
        "organization_id INT NOT NULL, FOREIGN KEY (template_id) REFERENCES resources (id)"
            .to_owned(),
    ] {
        assert!(!confined(&guarded(&columns), &declared), "{columns}");
    }
    let full = guarded(&format!("organization_id INT, {KEY} MATCH FULL"));
    assert!(confined(&full, &declared));
    let database = guarded(&format!("organization_id INT NOT NULL, {KEY}"));
    for (table, condition, implied) in [
        ("grants", WRITER, READER),
        ("missing", WRITER, READER),
        ("resources", "id IN (SELECT authz.resources(3))", READER),
        ("resources", WRITER, "id IN (SELECT authz.resources(1)) OR absent = 1"),
        ("resources", READER, WRITER),
    ] {
        assert!(!confined(&database, &implying(table, condition, implied)), "{table} {condition}");
    }
}

/// An implication does not reach a referencing column whose equal values may
/// differ from the ones it names.
#[test]
fn an_implication_needs_key_columns_holding_identical_values() {
    let sql = guarded_sql(&format!("organization_id INT NOT NULL, {KEY}"));
    let numeric = sql.replace(
        "resources (id INT PRIMARY KEY, organization_id INT NOT NULL",
        "resources (id INT PRIMARY KEY, organization_id NUMERIC NOT NULL",
    );
    assert_ne!(sql, numeric);
    let declared = implying("resources", WRITER, READER);
    assert!(confined(&schema(&sql), &declared));
    assert!(!confined(&schema(&numeric), &declared));
}

/// A lookup error met reading one arm of a condition is returned.
#[test]
fn a_lookup_error_in_an_arm_is_returned() {
    let database = guarded(&format!("organization_id INT NOT NULL, {KEY}"));
    let declared = implying("resources", "id IN (SELECT authz.resources(3))", READER)
        .with_set_within("cluster.database.schema.capped()", "authz.resources(1)")
        .expect("the sets parse");
    let app = ActingRole::Declared(database.role("app").expect("the role exists"));
    let trigger = database.triggers().next().expect("the trigger exists");
    assert!(matches!(
        trigger.unconfined_definer_read(&database, &declared, app, DefinerReading::Refusal),
        Err(sql_traits::errors::LookupError::InvalidObjectName { .. })
    ));
}

/// An implication reaches a row joined to one of its table, without a key
/// between the two, when the join holds each column it names and keeps the
/// row of its table.
#[test]
fn an_implication_reaches_the_rows_joined_to_its_table() {
    let plain = guarded_sql("organization_id INT NOT NULL");
    let joined = |from: &str| {
        let sql = plain.replace("public.steps step WHERE", from);
        assert_ne!(plain, sql);
        schema(&sql)
    };
    let declared = implying("resources", WRITER, READER);
    assert!(!confined(&schema(&plain), &declared));
    let whole = "public.steps step JOIN public.resources resource
         ON (resource.id, resource.organization_id) = (step.template_id, step.organization_id)
         WHERE";
    assert!(!confined(&joined(whole), &organizations()));
    assert!(!confined(&joined(whole), &implying("bindings", WRITER, READER)));
    for from in [
        whole,
        "public.steps step, public.resources resource WHERE resource.id = NEW.template_id
         AND resource.organization_id = NEW.organization_id AND",
        "public.resources resource LEFT JOIN public.steps step
         ON (resource.id, resource.organization_id) = (step.template_id, step.organization_id)
         WHERE",
    ] {
        assert!(confined(&joined(from), &declared), "{from}");
    }
    for from in [
        "public.steps step LEFT JOIN public.resources resource
         ON (resource.id, resource.organization_id) = (step.template_id, step.organization_id)
         WHERE",
        "public.steps step JOIN public.resources resource ON resource.id = step.template_id
         WHERE",
        "public.steps step CROSS JOIN public.resources resource WHERE",
        "public.steps step JOIN (SELECT id, organization_id FROM public.resources) resource
         ON (resource.id, resource.organization_id) = (step.template_id, step.organization_id)
         WHERE",
    ] {
        assert!(!confined(&joined(from), &declared), "{from}");
    }
}

/// A condition testing no column against a value leaves a wholly `NULL` key,
/// which references no row, unconfined.
#[test]
fn a_condition_a_null_key_meets_reaches_no_referencing_row() {
    let database = guarded(&format!("organization_id INT, {KEY} MATCH FULL"));
    assert!(!confined(&database, &implying("resources", "TRUE", READER)));
}

/// The row read may belong to the table the implication is declared on.
#[test]
fn an_implication_reaches_the_rows_of_its_own_table() {
    let database = guarded("organization_id INT");
    let declared = implying(
        "steps",
        "template_id IN (SELECT authz.resources(2))",
        "template_id IN (SELECT authz.resources(1))
         OR organization_id IN (SELECT authz.organizations(1))",
    );
    assert!(confined(&database, &declared));
}

/// What one implication implies may meet the condition of another in one of
/// its arms, and a cycle of them ends.
#[test]
fn implications_compose() {
    let database = guarded(&format!("organization_id INT NOT NULL, {KEY}"));
    let first = implying(
        "resources",
        WRITER,
        "id IN (SELECT authz.resources(3)) OR organization_id IN (SELECT authz.organizations(2))",
    );
    assert!(!confined(&database, &first));
    let both = first
        .with_row_implication("public", "resources", "id IN (SELECT authz.resources(3))", READER)
        .expect("the conditions parse");
    assert!(confined(&database, &both));
    let cycle = implying("resources", WRITER, "id IN (SELECT authz.resources(3))")
        .with_row_implication("public", "resources", "id IN (SELECT authz.resources(3))", WRITER)
        .expect("the conditions parse");
    assert!(!confined(&database, &cycle));
}

/// A function a caller executes tests rows against sets of several columns,
/// one of them held by a literal, as PostgreSQL stores a policy.
#[test]
fn an_implication_reads_sets_of_rows_and_literals() {
    let database = schema(
        "CREATE ROLE app;
         CREATE SCHEMA authz;
         CREATE TYPE authz.role AS ENUM ('reader', 'writer');
         CREATE TYPE authz.kind AS ENUM ('folder', 'ownable');
         CREATE TABLE grants (namespace_id INT, id INT, kind authz.kind, role authz.role);
         CREATE FUNCTION authz.kinds(authz.role) RETURNS TABLE (namespace_id INT, id INT, kind authz.kind)
             LANGUAGE sql STABLE SECURITY DEFINER AS $$
             SELECT namespace_id, id, kind FROM public.grants WHERE role = $1 $$;
         CREATE FUNCTION authz.residual(authz.role) RETURNS TABLE (namespace_id INT, id INT)
             LANGUAGE sql STABLE SECURITY DEFINER AS $$
             SELECT namespace_id, id FROM public.grants WHERE role = $1 $$;
         CREATE TABLE templates (namespace_id INT NOT NULL, id INT NOT NULL,
             organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
             PRIMARY KEY (namespace_id, id));
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         CREATE POLICY templates_select ON templates FOR SELECT TO app USING (
             (organization_namespace_id, organization_id, 'ownable'::authz.kind)
                 IN (SELECT * FROM authz.kinds('reader'::authz.role))
             OR (namespace_id, id) IN (SELECT * FROM authz.residual('reader'::authz.role)));
         GRANT SELECT ON templates TO app;
         CREATE FUNCTION writable() RETURNS SETOF INT LANGUAGE sql STABLE SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$
             SELECT template.id FROM public.templates template
             WHERE (template.namespace_id, template.id)
                 IN (SELECT * FROM authz.residual('writer'::authz.role)) $$;",
    );
    let app = ActingRole::Declared(database.role("app").expect("the role exists"));
    let function = database
        .functions()
        .find(|function| function.name() == "writable")
        .expect("the function exists");
    let read = |deployment: &Deployment| {
        function
            .unconfined_definer_read(&database, deployment, &[app])
            .expect("the schema reads")
            .map(|read| described(&read))
    };
    assert_eq!(read(&deployment()), Some(("templates".to_owned(), "templates_select".to_owned())));
    let declared = deployment()
        .with_row_implication(
            "public",
            "templates",
            "(namespace_id, id) IN (SELECT * FROM authz.residual('writer'))",
            "(organization_namespace_id, organization_id, 'ownable'::authz.kind)
                 IN (SELECT * FROM authz.kinds('reader'))
             OR (namespace_id, id) IN (SELECT * FROM authz.residual('reader'))",
        )
        .expect("the conditions parse");
    assert_eq!(read(&declared), None);
}

/// Text after either condition is refused, as it would change what is
/// declared.
#[test]
fn a_condition_followed_by_text_is_refused() {
    for (condition, implied) in [("TRUE FALSE", "TRUE"), ("TRUE", "TRUE FALSE")] {
        let result = deployment().with_row_implication("public", "resources", condition, implied);
        assert!(matches!(
            result,
            Err(sql_traits::errors::DeploymentError::InvalidCondition { condition, .. })
                if condition == "TRUE FALSE"
        ));
    }
}
