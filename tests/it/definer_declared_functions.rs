//! Functions whose body cannot be read, which a deployment declares to touch
//! no table.

use sql_traits::prelude::*;

use crate::support::definer_reads::{deployment, schema, trigger_read, trigger_read_under};

const SAME_UNIT: &str = "CREATE FUNCTION same_unit(left_unit TEXT, right_unit TEXT)
     RETURNS BOOLEAN LANGUAGE c STRICT AS '$libdir/units', 'same_unit';";

const OPEN_RUN: &str = "EXISTS (SELECT 1 FROM public.runs run
     WHERE run.id = NEW.run_id AND run.status = 'open')";

/// A schema whose `bindings_guard` raises when `condition` holds, `security`
/// being the security clause of its function and `helpers` created first.
fn guarded(helpers: &str, security: &str, condition: &str) -> ParserDB {
    schema(&format!(
        "CREATE ROLE app;
         CREATE ROLE guard_owner BYPASSRLS;
         CREATE TABLE runs (id INT PRIMARY KEY, team_id INT NOT NULL, status TEXT NOT NULL,
             unit TEXT NOT NULL, UNIQUE (id, team_id));
         ALTER TABLE runs ENABLE ROW LEVEL SECURITY;
         CREATE POLICY runs_select ON runs FOR SELECT TO app
             USING (team_id = current_setting('app.team_id')::INT);
         CREATE TABLE bindings (id INT PRIMARY KEY, team_id INT NOT NULL, unit TEXT NOT NULL,
             run_id INT NOT NULL, FOREIGN KEY (run_id, team_id) REFERENCES runs (id, team_id));
         ALTER TABLE bindings ENABLE ROW LEVEL SECURITY;
         CREATE POLICY bindings_insert ON bindings FOR INSERT TO app
             WITH CHECK (team_id = current_setting('app.team_id')::INT);
         GRANT SELECT ON runs TO app, guard_owner;
         GRANT INSERT ON bindings TO app;
         {helpers}
         CREATE FUNCTION guard_binding() RETURNS trigger
         LANGUAGE plpgsql {security} SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF {condition} THEN
             RAISE EXCEPTION 'refused' USING ERRCODE = 'check_violation';
           END IF;
           RETURN NEW;
         END
         $$;
         ALTER FUNCTION guard_binding() OWNER TO guard_owner;
         CREATE TRIGGER bindings_guard AFTER INSERT ON bindings
             FOR EACH ROW EXECUTE FUNCTION guard_binding();"
    ))
}

/// Asserts `trigger` leaves `undeclared` unconfined, and `declared` once the
/// deployment declares `names` to touch no table.
fn assert_reads(
    db: &ParserDB,
    trigger: &str,
    names: &[&str],
    undeclared: Option<(&str, &str)>,
    declared: Option<(&str, &str)>,
) {
    let owned = |read: Option<(&str, &str)>| {
        read.map(|(table, reason)| (table.to_owned(), reason.to_owned()))
    };
    let declaring = deployment().with_functions_touching_no_table(names.iter().copied());
    for reading in [DefinerReading::Outcome, DefinerReading::Refusal] {
        assert_eq!(trigger_read(db, trigger, reading), owned(undeclared), "{reading:?}");
        assert_eq!(
            trigger_read_under(db, &declaring, trigger, reading),
            owned(declared),
            "{reading:?} declaring {names:?}"
        );
    }
}

#[test]
fn a_guard_calling_a_declared_function_is_confined() {
    for condition in [
        format!("NOT public.same_unit(NEW.unit, 'mg') OR NOT {OPEN_RUN}"),
        "EXISTS (SELECT 1 FROM public.runs run WHERE run.id = NEW.run_id
             AND public.same_unit(run.unit, NEW.unit) IS NOT TRUE)"
            .to_owned(),
    ] {
        let db = guarded(SAME_UNIT, "SECURITY DEFINER", &condition);
        let unfollowed = Some(("", "unfollowed"));
        assert_reads(&db, "bindings_guard", &["same_unit"], unfollowed, None);
        assert_reads(&db, "bindings_guard", &["other", "SAME_UNIT"], unfollowed, unfollowed);
    }
}

/// A declared function leaves the path of its caller alone, so the names the
/// guard writes after the call still resolve.
#[test]
fn a_guard_naming_a_function_after_a_declared_call_is_confined() {
    let condition = format!(
        "NOT public.same_unit(NEW.unit, 'mg') THEN
             RAISE EXCEPTION 'unit';
         ELSIF length(NEW.unit) > 9 OR NOT {OPEN_RUN}"
    );
    let db = guarded(SAME_UNIT, "SECURITY DEFINER", &condition);
    assert_reads(&db, "bindings_guard", &["same_unit"], Some(("", "unfollowed")), None);
}

/// A SQL body after a declared call is read as a PL/pgSQL one is.
#[test]
fn an_sql_helper_naming_a_table_after_a_declared_call_is_read() {
    for (table, declared) in [("units", None), ("runs", Some(("runs", "runs_select")))] {
        let helper = format!(
            "{SAME_UNIT}
             CREATE TABLE units (unit TEXT NOT NULL);
             CREATE FUNCTION known(unit TEXT) RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER
                 SET search_path = public, pg_temp AS $$
               SELECT public.same_unit(unit, 'mg');
               SELECT EXISTS (SELECT 1 FROM {table} held WHERE held.unit = $1);
             $$;"
        );
        let db = guarded(&helper, "SECURITY DEFINER", "NOT public.known(NEW.unit)");
        assert_reads(&db, "bindings_guard", &["same_unit"], Some(("", "unfollowed")), declared);
    }
}

/// An unreadable overload in a schema off the path may still answer the call
/// of another definer, so the path is kept only once it is declared.
#[test]
fn an_unreadable_overload_off_the_path_is_declared_too() {
    let helper = "CREATE SCHEMA other;
         CREATE FUNCTION other.is_unit(unit TEXT) RETURNS BOOLEAN LANGUAGE c
             AS '$libdir/units', 'is_unit';
         CREATE FUNCTION is_unit(unit TEXT) RETURNS BOOLEAN LANGUAGE sql AS $$ SELECT true $$;
         CREATE FUNCTION known(unit TEXT) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER
             SET search_path = public, pg_temp AS $$
         BEGIN
           PERFORM is_unit(unit);
           RETURN length(unit) > 0;
         END $$;";
    let db = guarded(helper, "SECURITY DEFINER", &format!("NOT {OPEN_RUN}"));
    let hidden = Some(("runs", "runs_select"));
    assert_reads(&db, "bindings_guard", &["same_unit"], hidden, hidden);
    assert_reads(&db, "bindings_guard", &["is_unit"], hidden, None);
}

/// A function running as the acting role reaches no definer read through a
/// declared function.
#[test]
fn an_invoker_guard_calling_a_declared_function_is_confined() {
    let db = guarded(SAME_UNIT, "SECURITY INVOKER", "NOT public.same_unit(NEW.unit, 'mg')");
    assert_reads(&db, "bindings_guard", &["same_unit"], Some(("", "unfollowed")), None);
}

/// The declaration covers a trigger's own function.
#[test]
fn a_declared_trigger_function_is_confined() {
    let db = guarded(
        "CREATE FUNCTION stamp() RETURNS trigger LANGUAGE c SECURITY DEFINER
             AS '$libdir/units', 'stamp';
         CREATE TRIGGER stamped BEFORE INSERT ON bindings
             FOR EACH ROW EXECUTE FUNCTION stamp();",
        "SECURITY DEFINER",
        "false",
    );
    assert_reads(&db, "stamped", &["stamp"], Some(("", "unfollowed")), None);
}

/// A body in SQL or PL/pgSQL is read whatever is declared of its function.
#[test]
fn a_declared_function_with_a_readable_body_is_still_read() {
    for language in [
        "sql AS $$ SELECT EXISTS (SELECT 1 FROM public.runs WHERE unit = left_unit) $$",
        "plpgsql AS $$ BEGIN
             RETURN EXISTS (SELECT 1 FROM public.runs WHERE unit = left_unit); END $$",
    ] {
        let helper = format!(
            "CREATE FUNCTION same_unit(left_unit TEXT, right_unit TEXT) RETURNS BOOLEAN
             SET search_path = pg_catalog, pg_temp LANGUAGE {language};"
        );
        let db = guarded(&helper, "SECURITY DEFINER", "NOT public.same_unit(NEW.unit, 'mg')");
        let hidden = Some(("runs", "runs_select"));
        assert_reads(&db, "bindings_guard", &["same_unit"], hidden, hidden);
    }
}

/// Another definer function writes nothing through a declared function, so
/// the guard keeps what it knows of `NEW`.
#[test]
fn an_unrelated_definer_calling_a_declared_function_writes_nothing() {
    for definer in [
        "CREATE FUNCTION is_mass(unit TEXT) RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$ SELECT public.same_unit(unit, 'mg') $$;",
        "ALTER FUNCTION same_unit(TEXT, TEXT) SECURITY DEFINER;",
        "CREATE FUNCTION is_mass(unit TEXT) RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$
         DECLARE same BOOLEAN;
         BEGIN
           same := public.same_unit(unit, 'mg');
           RETURN same AND length(unit) > 0;
         END $$;",
    ] {
        let helpers = format!("{SAME_UNIT} {definer}");
        let db = guarded(&helpers, "SECURITY DEFINER", &format!("NOT {OPEN_RUN}"));
        let hidden = Some(("runs", "runs_select"));
        assert_reads(&db, "bindings_guard", &["same_unit"], hidden, None);
    }
}

/// An owner-run function calling a declared one moves no row a write policy
/// found, so the guard keeps the policies that showed it.
#[test]
fn a_credited_row_survives_a_definer_calling_a_declared_function() {
    let db = schema(&format!(
        "CREATE ROLE app;
         CREATE ROLE guard_owner BYPASSRLS;
         CREATE TABLE kits (id INT PRIMARY KEY, team_id INT NOT NULL, capacity INT NOT NULL);
         ALTER TABLE kits ENABLE ROW LEVEL SECURITY;
         CREATE POLICY kits_select ON kits FOR SELECT TO app
             USING (team_id = current_setting('app.team_id')::INT);
         CREATE TABLE orders (id INT PRIMARY KEY, kit_id INT NOT NULL REFERENCES kits (id));
         ALTER TABLE orders ENABLE ROW LEVEL SECURITY;
         CREATE POLICY orders_insert ON orders FOR INSERT TO app
             WITH CHECK (kit_id IN (SELECT kit.id FROM public.kits kit));
         GRANT SELECT ON kits TO app, guard_owner;
         GRANT INSERT ON orders TO app;
         CREATE FUNCTION guard_order() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF EXISTS (SELECT 1 FROM public.kits kit
                      WHERE kit.id = NEW.kit_id AND kit.capacity < 1) THEN
             RAISE EXCEPTION 'full';
           END IF;
           RETURN NULL;
         END
         $$;
         ALTER FUNCTION guard_order() OWNER TO guard_owner;
         CREATE TRIGGER orders_guard AFTER INSERT ON orders
             FOR EACH ROW EXECUTE FUNCTION guard_order();
         {SAME_UNIT}
         CREATE FUNCTION is_mass(unit TEXT) RETURNS BOOLEAN LANGUAGE sql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$ SELECT public.same_unit(unit, 'mg') $$;"
    ));
    let declaring = deployment().with_functions_touching_no_table(["same_unit"]);
    let (trigger, reading) = ("orders_guard", DefinerReading::Outcome);
    assert_eq!(trigger_read(&db, trigger, reading), Some(("kits".into(), "kits_select".into())));
    assert_eq!(trigger_read_under(&db, &declaring, trigger, reading), None);
}

/// A read that only adds refusals is forgiven beside a declared function
/// unless the function is `VOLATILE`, as a `pg_catalog` one is.
#[test]
fn a_forgiven_read_may_call_a_declared_function_that_is_not_volatile() {
    let hidden = || ("runs".to_owned(), "runs_select".to_owned());
    for (volatility, forgiven) in [("IMMUTABLE", true), ("STABLE", true), ("VOLATILE", false)] {
        let helper = format!("{SAME_UNIT} ALTER FUNCTION same_unit(TEXT, TEXT) {volatility};");
        let db = guarded(
            &helper,
            "SECURITY DEFINER",
            "EXISTS (SELECT 1 FROM public.runs run WHERE public.same_unit(run.unit, NEW.unit))",
        );
        let declaring = deployment().with_functions_touching_no_table(["same_unit"]);
        let read = |reading| trigger_read_under(&db, &declaring, "bindings_guard", reading);
        assert_eq!(read(DefinerReading::Outcome), Some(hidden()), "{volatility}");
        assert_eq!(read(DefinerReading::Refusal), (!forgiven).then(hidden), "{volatility}");
    }
}
