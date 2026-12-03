//! Which reads of a trigger's function chain run on the event it is judged
//! for, `TG_OP` holding that event's name.

use sql_traits::prelude::*;

use crate::support::definer_reads::{detached_trigger_read, schema, trigger_read};

/// `secrets` shows `app` tenant 7 alone, and `incoming` takes and deletes
/// rows of tenant 7 alone, guarded by `guard` running `body`.
fn tenant_guard(body: &str, trigger: &str, additions: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE TABLE secrets (tenant INT NOT NULL);
         ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
         CREATE POLICY visible ON secrets FOR SELECT TO app USING (tenant = 7);
         GRANT SELECT ON secrets TO app;
         CREATE TABLE incoming (tenant INT NOT NULL);
         ALTER TABLE incoming ENABLE ROW LEVEL SECURITY;
         CREATE POLICY accepted ON incoming FOR INSERT TO app WITH CHECK (tenant = 7);
         GRANT INSERT, DELETE ON incoming TO app;
         {additions}
         CREATE FUNCTION guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
             SET search_path = public, pg_temp AS $$
         BEGIN
             {body}
         END $$;
         CREATE TRIGGER guard {trigger} EXECUTE FUNCTION guard();"
    )
}

/// What `guard` running `body` leaves unconfined under
/// [`DefinerReading::Outcome`], judged both in the schema and detached from
/// it, where no trigger the schema holds executes the function.
fn guard_read(body: &str, trigger: &str, additions: &str) -> Option<(String, String)> {
    let sql = tenant_guard(body, trigger, additions);
    let read = trigger_read(&schema(&sql), "guard", DefinerReading::Outcome);
    assert_eq!(detached_trigger_read(&sql, DefinerReading::Outcome), read, "{body}");
    read
}

/// A check of the tenant of `OLD` and a return, under `condition`.
fn old_branch(condition: &str) -> String {
    format!(
        "IF {condition} THEN
             IF EXISTS (SELECT 1 FROM public.secrets WHERE tenant = OLD.tenant) THEN
                 RAISE EXCEPTION 'present';
             END IF;
             RETURN OLD;
         END IF;"
    )
}

const NEW_CHECK: &str = "IF EXISTS (SELECT 1 FROM public.secrets WHERE tenant = NEW.tenant) THEN
         RAISE EXCEPTION 'present';
     END IF;
     RETURN NEW;";

/// A branch only `DELETE` takes contributes no read to an `INSERT` trigger,
/// whichever way the condition over `TG_OP` alone is written.
#[test]
fn branch_the_event_cannot_take_reads_nothing() {
    for condition in [
        "TG_OP = 'DELETE'",
        "'DELETE' = TG_OP",
        "TG_OP <> 'INSERT'",
        "NOT (TG_OP = 'INSERT')",
        "TG_OP IN ('UPDATE', 'DELETE')",
        "TG_OP NOT IN ('INSERT', 'TRUNCATE')",
        "TG_OP = 'DELETE' OR TG_OP = 'UPDATE'",
        "TG_OP = 'DELETE' AND OLD.tenant IS NOT NULL",
    ] {
        let body = format!("{}{NEW_CHECK}", old_branch(condition));
        assert_eq!(
            guard_read(&body, "AFTER INSERT ON incoming FOR EACH ROW", ""),
            None,
            "{condition}"
        );
    }
}

/// The `ELSIF` and `CASE` arms the event cannot take read nothing, and the
/// arm it takes is still judged.
#[test]
fn arms_the_event_cannot_take_read_nothing() {
    let old = "PERFORM 1 FROM public.secrets WHERE tenant = OLD.tenant;";
    let new = "PERFORM 1 FROM public.secrets WHERE tenant = NEW.tenant;";
    let hidden = "PERFORM 1 FROM public.secrets;";
    let trigger = "AFTER INSERT ON incoming FOR EACH ROW";
    for (body, read) in [
        (
            format!(
                "IF TG_OP = 'UPDATE' THEN {old} ELSIF TG_OP = 'DELETE' THEN {old} ELSE {new} END IF;"
            ),
            false,
        ),
        (
            format!("IF TG_OP = 'DELETE' THEN {old} ELSIF TG_OP = 'INSERT' THEN {hidden} END IF;"),
            true,
        ),
        (format!("CASE TG_OP WHEN 'DELETE' THEN {old} WHEN 'INSERT' THEN {new} END CASE;"), false),
        (format!("CASE WHEN TG_OP = 'DELETE' THEN {old} ELSE {hidden} END CASE;"), true),
        (format!("IF TG_OP = 'INSERT' THEN {hidden} END IF;"), true),
    ] {
        let body = format!("{body} RETURN NULL;");
        assert_eq!(
            guard_read(&body, trigger, ""),
            read.then(|| ("secrets".into(), "visible".into())),
            "{body}"
        );
    }
}

/// A trigger firing on several events judges each with its own `TG_OP` and
/// its own row: the `DELETE` arm on `OLD` as the deletion policy holds it,
/// and the code past the arm's `RETURN` on `INSERT` alone, where `NEW` holds
/// a row the insertion policy admits.
#[test]
fn each_event_is_judged_with_its_own_operation() {
    let body = format!("{}{NEW_CHECK}", old_branch("TG_OP = 'DELETE'"));
    let trigger = "AFTER INSERT OR DELETE ON incoming FOR EACH ROW";
    let removed = "CREATE POLICY removed ON incoming FOR DELETE TO app USING (tenant = 7);";
    assert_eq!(guard_read(&body, trigger, removed), None);
    let unpinned = "CREATE POLICY removed ON incoming FOR DELETE TO app USING (tenant > 0);";
    assert_eq!(guard_read(&body, trigger, unpinned), Some(("secrets".into(), "visible".into())));
}

/// Each event holds `NEW` to the write policy of its own statement, so
/// policies of `INSERT` and `UPDATE` that each pin the tenant, written
/// apart, both confine the read.
#[test]
fn each_event_holds_its_own_write_policy() {
    let changed = "GRANT UPDATE ON incoming TO app;
         CREATE POLICY changed ON incoming FOR UPDATE TO app
             USING (7 = tenant) WITH CHECK (7 = tenant);";
    let body = format!("{}{NEW_CHECK}", old_branch("TG_OP = 'DELETE'"));
    assert_eq!(guard_read(&body, "AFTER INSERT OR UPDATE ON incoming FOR EACH ROW", changed), None);
}

/// A function two triggers execute, one on `INSERT` and one on `DELETE`, is
/// judged for each trigger on its own event, with the row that event holds.
#[test]
fn function_shared_by_triggers_on_other_events_is_judged_per_trigger() {
    let body = format!("{}{NEW_CHECK}", old_branch("TG_OP = 'DELETE'"));
    let unpinned = "CREATE POLICY removed ON incoming FOR DELETE TO app USING (tenant > 0);";
    let sql = tenant_guard(&body, "AFTER INSERT ON incoming FOR EACH ROW", unpinned).replace(
        "CREATE TRIGGER guard ",
        "CREATE TRIGGER guard_gone AFTER DELETE ON incoming FOR EACH ROW
             EXECUTE FUNCTION guard();
         CREATE TRIGGER guard ",
    );
    let db = schema(&sql);
    assert_eq!(trigger_read(&db, "guard", DefinerReading::Outcome), None);
    assert_eq!(
        trigger_read(&db, "guard_gone", DefinerReading::Outcome),
        Some(("secrets".into(), "visible".into()))
    );
}

/// The reads of a `SECURITY DEFINER` function the trigger's function calls
/// only in a branch the event cannot take count for nothing, and those it
/// calls in the branch the event takes count with what the call passes.
#[test]
fn callee_called_in_a_branch_the_event_cannot_take_reads_nothing() {
    let callee = "CREATE FUNCTION check_tenant(wanted INT) RETURNS VOID LANGUAGE plpgsql
             SECURITY DEFINER SET search_path = public, pg_temp AS $$
         BEGIN
             PERFORM 1 FROM public.secrets WHERE tenant = wanted FOR NO KEY UPDATE;
         END $$;";
    let trigger = "AFTER INSERT ON incoming FOR EACH ROW";
    let body = "IF TG_OP = 'DELETE' THEN
             PERFORM public.check_tenant(OLD.tenant);
             RETURN NULL;
         END IF;
         PERFORM public.check_tenant(NEW.tenant);
         RETURN NULL;";
    assert_eq!(guard_read(body, trigger, callee), None);
    let body = "IF TG_OP = 'DELETE' THEN
             PERFORM public.check_tenant(OLD.tenant);
         END IF;
         RETURN NULL;";
    assert_eq!(guard_read(body, trigger, callee), None);
}

/// A trigger a write of the chain fires runs with `TG_OP` naming the write's
/// event, so its branches for other events read nothing.
#[test]
fn trigger_a_write_fires_reads_on_its_own_event() {
    let fired = |condition: &str| {
        format!(
            "CREATE TABLE logged (tenant INT NOT NULL);
             CREATE FUNCTION log_guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
                 SET search_path = public, pg_temp AS $$
             BEGIN
                 IF {condition} THEN
                     PERFORM 1 FROM public.secrets;
                 END IF;
                 RETURN NULL;
             END $$;
             CREATE TRIGGER logged_guard AFTER INSERT ON logged
                 FOR EACH ROW EXECUTE FUNCTION log_guard();"
        )
    };
    let body = "INSERT INTO public.logged VALUES (NEW.tenant); RETURN NULL;";
    let trigger = "AFTER INSERT ON incoming FOR EACH ROW";
    assert_eq!(guard_read(body, trigger, &fired("TG_OP = 'DELETE'")), None);
    assert_eq!(
        guard_read(body, trigger, &fired("TG_OP = 'INSERT'")),
        Some(("secrets".into(), "visible".into()))
    );
}
