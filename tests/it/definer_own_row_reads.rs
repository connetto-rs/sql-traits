//! Reads of the row a trigger fires for, picked out of its own table by a
//! unique key held equal to `NEW`, and row-valued equalities pinning a read.

use sql_traits::prelude::*;
use sqlparser::dialect::PostgreSqlDialect;

use crate::support::definer_reads::{schema, trigger_read};

const PREAMBLE: &str = "CREATE ROLE app;
     CREATE ROLE guard_owner;
     CREATE TABLE team_blocks (team_id INT NOT NULL, user_id INT NOT NULL);
     CREATE FUNCTION blocking_teams() RETURNS SETOF INT
     LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
       SELECT block.team_id FROM public.team_blocks block
       WHERE block.user_id = current_setting('app.user_id')::INT
     $$;
     ALTER FUNCTION blocking_teams() OWNER TO guard_owner;";

const BLOCKED: &str = "ALTER TABLE $table ENABLE ROW LEVEL SECURITY;
     CREATE POLICY $table_select ON $table FOR SELECT TO app USING (true);
     CREATE POLICY $table_insert ON $table FOR INSERT TO app WITH CHECK (true);
     CREATE POLICY $table_blocked ON $table AS RESTRICTIVE FOR ALL TO app
         USING (NOT (team_id = ANY (ARRAY(SELECT blocking_teams()))))
         WITH CHECK (NOT (team_id = ANY (ARRAY(SELECT blocking_teams()))));
     GRANT SELECT, INSERT ON $table TO app;";

/// A schema whose `bindings`, created by `table`, hides and refuses rows of
/// the teams blocking the reader, guarded by `trigger` running a
/// `SECURITY DEFINER` function that raises when `read` finds a row,
/// followed by `additions`.
fn guarded(table: &str, read: &str, trigger: &str, additions: &str) -> ParserDB<PostgreSqlDialect> {
    schema(&format!(
        "{PREAMBLE}
         {table}
         {blocked}
         CREATE FUNCTION guard_binding() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF EXISTS ({read}) THEN
             RAISE EXCEPTION 'negative';
           END IF;
           RETURN NEW;
         END
         $$;
         ALTER FUNCTION guard_binding() OWNER TO guard_owner;
         {trigger} EXECUTE FUNCTION guard_binding();
         {additions}",
        blocked = BLOCKED.replace("$table", "bindings"),
    ))
}

const SINGLE_KEY: &str =
    "CREATE TABLE bindings (id INT PRIMARY KEY, team_id INT NOT NULL, run_id INT NOT NULL);";

const PAIRED_KEY: &str = "CREATE TABLE bindings (namespace_id INT, id INT, team_id INT NOT NULL,
         run_id INT NOT NULL, PRIMARY KEY (namespace_id, id));";

const AFTER_INSERT: &str = "CREATE TRIGGER bindings_guard AFTER INSERT ON bindings FOR EACH ROW";

/// The row picked out of the trigger's table by `NEW`'s key is the one the
/// role inserted, which passed the restrictive policy's `WITH CHECK`.
#[test]
fn own_row_read_by_key_is_confined() {
    let database = guarded(
        SINGLE_KEY,
        "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.id AND binding.run_id < 0",
        AFTER_INSERT,
        "",
    );
    assert_eq!(trigger_read(&database, "bindings_guard", DefinerReading::Outcome), None);
}

/// A row-valued equality pins every column of a composite key.
#[test]
fn own_row_read_by_row_valued_key_is_confined() {
    let database = guarded(
        PAIRED_KEY,
        "SELECT 1 FROM public.bindings binding
         WHERE (binding.namespace_id, binding.id) = (NEW.namespace_id, NEW.id)
           AND binding.run_id < 0",
        AFTER_INSERT,
        "",
    );
    assert_eq!(trigger_read(&database, "bindings_guard", DefinerReading::Outcome), None);
}

/// A `BEFORE` trigger runs before the row is stored, so the key finds
/// another row.
#[test]
fn before_trigger_own_row_read_stays_unconfined() {
    let database = guarded(
        SINGLE_KEY,
        "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.id",
        "CREATE TRIGGER bindings_guard BEFORE INSERT ON bindings FOR EACH ROW",
        "",
    );
    assert_eq!(
        trigger_read(&database, "bindings_guard", DefinerReading::Outcome),
        Some(("bindings".into(), "bindings_blocked".into()))
    );
}

/// Part of a composite key, or a key held equal to another field of `NEW`,
/// can pick out a row other than `NEW`'s.
#[test]
fn own_row_read_off_the_key_stays_unconfined() {
    for (table, read) in [
        (PAIRED_KEY, "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.id"),
        (
            PAIRED_KEY,
            "SELECT 1 FROM public.bindings binding
             WHERE (binding.namespace_id, binding.id) = (NEW.id, NEW.namespace_id)",
        ),
        (SINGLE_KEY, "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.run_id"),
    ] {
        let database = guarded(table, read, AFTER_INSERT, "");
        assert_eq!(
            trigger_read(&database, "bindings_guard", DefinerReading::Outcome),
            Some(("bindings".into(), "bindings_blocked".into())),
            "{read}"
        );
    }
}

/// A role that may update the table can rewrite its inserted row through a
/// volatile function of the inserting statement before the row's trigger
/// fires, and an owner-run writer bypasses the policy altogether.
#[test]
fn rewritable_table_own_row_read_stays_unconfined() {
    for additions in [
        "GRANT UPDATE (team_id) ON bindings TO app;
         CREATE POLICY bindings_update ON bindings FOR UPDATE TO app USING (true);",
        "CREATE FUNCTION move_binding() RETURNS void LANGUAGE sql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$
             UPDATE public.bindings SET team_id = 8
         $$;
         ALTER FUNCTION move_binding() OWNER TO guard_owner;",
    ] {
        let database = guarded(
            SINGLE_KEY,
            "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.id",
            AFTER_INSERT,
            additions,
        );
        assert_eq!(
            trigger_read(&database, "bindings_guard", DefinerReading::Outcome),
            Some(("bindings".into(), "bindings_blocked".into())),
            "{additions}"
        );
    }
}

/// A deferrable constraint trigger may fire after the inputs of the row's
/// policies changed.
#[test]
fn deferrable_trigger_own_row_read_stays_unconfined() {
    let database = guarded(
        SINGLE_KEY,
        "SELECT 1 FROM public.bindings binding WHERE binding.id = NEW.id",
        "CREATE CONSTRAINT TRIGGER bindings_guard AFTER INSERT ON bindings
             DEFERRABLE INITIALLY DEFERRED FOR EACH ROW",
        "",
    );
    assert_eq!(
        trigger_read(&database, "bindings_guard", DefinerReading::Outcome),
        Some(("bindings".into(), "bindings_blocked".into()))
    );
}

/// A row-valued equality pins a referenced row through the foreign key that
/// holds the inserted row's team.
#[test]
fn referenced_row_read_by_row_valued_key_is_confined() {
    let database = schema(&format!(
        "{PREAMBLE}
         CREATE TABLE procedures (namespace_id INT, id INT, team_id INT NOT NULL,
             status INT NOT NULL, PRIMARY KEY (namespace_id, id),
             UNIQUE (namespace_id, id, team_id));
         {procedures}
         CREATE TABLE bindings (namespace_id INT, id INT, team_id INT NOT NULL,
             PRIMARY KEY (namespace_id, id),
             FOREIGN KEY (namespace_id, id, team_id)
                 REFERENCES procedures (namespace_id, id, team_id));
         {bindings}
         CREATE FUNCTION guard_binding() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF EXISTS (SELECT 1 FROM public.procedures procedure
                      WHERE (procedure.namespace_id, procedure.id) = (NEW.namespace_id, NEW.id)
                        AND procedure.status < 0) THEN
             RAISE EXCEPTION 'negative';
           END IF;
           RETURN NULL;
         END
         $$;
         ALTER FUNCTION guard_binding() OWNER TO guard_owner;
         {AFTER_INSERT} EXECUTE FUNCTION guard_binding();",
        procedures = BLOCKED.replace("$table", "procedures"),
        bindings = BLOCKED.replace("$table", "bindings"),
    ));
    assert_eq!(trigger_read(&database, "bindings_guard", DefinerReading::Outcome), None);
}

/// A helper the guard passes `NEW`'s fields pins the row it locks with a
/// row-valued equality on its parameters, and the two-column `NOT IN` the
/// inserted row passed holds of the locked row's organization.
#[test]
fn helper_row_valued_pin_carries_two_column_fact() {
    const BLOCKED_ORGANIZATIONS: &str = "NOT ((organization_namespace_id, organization_id)
         IN (SELECT * FROM authz.blocking_organizations()))";
    let database = schema(&format!(
        "CREATE ROLE app;
         CREATE ROLE guard_owner;
         CREATE SCHEMA authz;
         CREATE TABLE organization_blocks (organization_namespace_id INT NOT NULL,
             organization_id INT NOT NULL, user_id INT NOT NULL);
         CREATE FUNCTION authz.blocking_organizations() RETURNS TABLE (namespace_id INT, id INT)
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
           SELECT block.organization_namespace_id, block.organization_id
           FROM public.organization_blocks block
           WHERE block.user_id = current_setting('app.user_id')::INT
         $$;
         ALTER FUNCTION authz.blocking_organizations() OWNER TO guard_owner;
         CREATE TABLE procedures (namespace_id INT, id INT, organization_namespace_id INT NOT NULL,
             organization_id INT NOT NULL, PRIMARY KEY (namespace_id, id));
         ALTER TABLE procedures ENABLE ROW LEVEL SECURITY;
         CREATE POLICY procedures_select ON procedures FOR SELECT TO app USING (true);
         CREATE POLICY procedures_blocked_select ON procedures AS RESTRICTIVE FOR SELECT TO app
             USING ({BLOCKED_ORGANIZATIONS});
         GRANT SELECT ON procedures TO app;
         CREATE TABLE procedure_assets (namespace_id INT, id INT,
             procedure_namespace_id INT NOT NULL, procedure_id INT NOT NULL,
             organization_namespace_id INT NOT NULL, organization_id INT NOT NULL,
             PRIMARY KEY (namespace_id, id));
         ALTER TABLE procedure_assets ENABLE ROW LEVEL SECURITY;
         CREATE POLICY procedure_assets_insert ON procedure_assets FOR INSERT TO app
             WITH CHECK (true);
         CREATE POLICY procedure_assets_blocked ON procedure_assets AS RESTRICTIVE FOR ALL TO app
             USING ({BLOCKED_ORGANIZATIONS}) WITH CHECK ({BLOCKED_ORGANIZATIONS});
         GRANT INSERT ON procedure_assets TO app;
         CREATE FUNCTION lock_procedure(locked_organization_namespace_id INT,
             locked_organization_id INT, locked_procedure_namespace_id INT,
             locked_procedure_id INT) RETURNS VOID
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           PERFORM procedure.id FROM public.procedures procedure
           WHERE (procedure.namespace_id, procedure.id,
                  procedure.organization_namespace_id, procedure.organization_id)
               = (locked_procedure_namespace_id, locked_procedure_id,
                  locked_organization_namespace_id, locked_organization_id)
           FOR NO KEY UPDATE;
         END
         $$;
         ALTER FUNCTION lock_procedure(INT, INT, INT, INT) OWNER TO guard_owner;
         CREATE FUNCTION guard_procedure_asset() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           PERFORM public.lock_procedure(NEW.organization_namespace_id, NEW.organization_id,
               NEW.procedure_namespace_id, NEW.procedure_id);
           RETURN NULL;
         END
         $$;
         ALTER FUNCTION guard_procedure_asset() OWNER TO guard_owner;
         CREATE TRIGGER procedure_assets_guard AFTER INSERT ON procedure_assets
             FOR EACH ROW EXECUTE FUNCTION guard_procedure_asset();"
    ));
    assert_eq!(trigger_read(&database, "procedure_assets_guard", DefinerReading::Outcome), None);
}
