//! Rows a write policy's `key IN (SELECT t.key FROM t)` finds among those the
//! writer's own `SELECT` policies of `t` show, and the rows keyed to them.

use sql_traits::prelude::*;

use crate::support::definer_reads::{schema, trigger_read};

const BLOCKED: &str = "NOT (team_id = ANY (ARRAY(SELECT public.blocking_teams())))";

const TEAM_KEY: &str =
    "team_id INT NOT NULL, FOREIGN KEY (template_id, team_id) REFERENCES templates (id, team_id)";

const CREDITED: &str = "template_id IN (SELECT template.id FROM public.templates template)";

const STEP_CHECK: &str = "template_id IN (SELECT template.id FROM public.templates template)
     AND template_id = ANY (ARRAY(SELECT public.readable()))";

const STEP_READ: &str = "SELECT 1 FROM public.steps step
     WHERE step.template_id = NEW.template_id AND step.capacity < 1";

const TEMPLATE_READ: &str = "SELECT 1 FROM public.templates template
     WHERE template.id = NEW.template_id AND template.capacity < 1";

const AFTER_INSERT: &str = "CREATE TRIGGER bindings_guard AFTER INSERT ON bindings";

/// A schema whose `bindings` insert policy checks `binding_check`, guarded
/// by the row trigger `trigger` creates, whose `SECURITY DEFINER` function
/// raises when `guard_read` finds a row. The steps hold `step_team`, and
/// `additions` follow.
fn guarded(
    binding_check: &str,
    guard_read: &str,
    step_team: &str,
    trigger: &str,
    additions: &str,
) -> ParserDB {
    schema(&format!(
        "CREATE ROLE app;
         CREATE ROLE guard_owner;
         CREATE TABLE team_blocks (team_id INT NOT NULL, user_id INT NOT NULL);
         CREATE FUNCTION blocking_teams() RETURNS SETOF INT
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
           SELECT block.team_id FROM public.team_blocks block
           WHERE block.user_id = current_setting('app.user_id')::INT
         $$;
         ALTER FUNCTION blocking_teams() OWNER TO guard_owner;
         CREATE TABLE grants (template_id INT NOT NULL, user_id INT NOT NULL);
         CREATE FUNCTION readable() RETURNS SETOF INT
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
           SELECT grant_row.template_id FROM public.grants grant_row
           WHERE grant_row.user_id = current_setting('app.user_id')::INT
         $$;
         ALTER FUNCTION readable() OWNER TO guard_owner;
         CREATE TABLE teams (id INT PRIMARY KEY);
         CREATE TABLE templates (id INT PRIMARY KEY,
             team_id INT NOT NULL REFERENCES teams (id) ON UPDATE CASCADE,
             capacity INT NOT NULL, UNIQUE (id, team_id));
         ALTER TABLE templates ENABLE ROW LEVEL SECURITY;
         CREATE POLICY templates_select ON templates FOR SELECT TO app
             USING (id = ANY (ARRAY(SELECT public.readable())));
         CREATE POLICY templates_blocked ON templates AS RESTRICTIVE FOR SELECT TO app
             USING ({BLOCKED});
         CREATE FUNCTION visible_templates() RETURNS SETOF INT
         LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
           SELECT template.id FROM public.templates template
         $$;
         ALTER FUNCTION visible_templates() OWNER TO guard_owner;
         CREATE TABLE steps (id INT PRIMARY KEY, template_id INT NOT NULL,
             capacity INT NOT NULL, {step_team});
         ALTER TABLE steps ENABLE ROW LEVEL SECURITY;
         CREATE POLICY steps_select ON steps FOR SELECT TO app
             USING (template_id = ANY (ARRAY(SELECT public.readable())));
         CREATE POLICY steps_blocked ON steps AS RESTRICTIVE FOR SELECT TO app USING ({BLOCKED});
         CREATE TABLE bindings (id INT PRIMARY KEY, template_id INT NOT NULL,
             team_id INT NOT NULL,
             FOREIGN KEY (template_id, team_id) REFERENCES templates (id, team_id));
         ALTER TABLE bindings ENABLE ROW LEVEL SECURITY;
         CREATE POLICY bindings_select ON bindings FOR SELECT TO app USING (true);
         CREATE POLICY bindings_insert ON bindings FOR INSERT TO app WITH CHECK ({binding_check});
         GRANT SELECT ON templates, steps TO app;
         GRANT SELECT, INSERT ON bindings TO app;
         CREATE FUNCTION guard_binding() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
         BEGIN
           IF EXISTS ({guard_read}) THEN
             RAISE EXCEPTION 'full';
           END IF;
           RETURN NULL;
         END
         $$;
         ALTER FUNCTION guard_binding() OWNER TO guard_owner;
         {trigger} FOR EACH ROW EXECUTE FUNCTION guard_binding();
         {additions}"
    ))
}

/// The unconfined read of [`guarded`] under the plain `AFTER INSERT`
/// trigger, under [`DefinerReading::Outcome`].
fn read(
    binding_check: &str,
    guard_read: &str,
    step_team: &str,
    additions: &str,
) -> Option<(String, String)> {
    trigger_read(
        &guarded(binding_check, guard_read, step_team, AFTER_INSERT, additions),
        "bindings_guard",
        DefinerReading::Outcome,
    )
}

fn templates_blocked() -> (String, String) {
    ("templates".into(), "templates_blocked".into())
}

fn steps_blocked() -> (String, String) {
    ("steps".into(), "steps_blocked".into())
}

/// The template the policy's subquery found is one the writer's
/// `SELECT` policies of `templates` show, whatever else the subquery
/// filters on.
#[test]
fn credited_row_read_by_its_key_is_confined() {
    for check in [
        CREDITED,
        "template_id IN (SELECT template.id FROM public.templates template
             WHERE template.capacity > 0)",
        "template_id IN (SELECT id FROM templates)",
    ] {
        assert_eq!(read(check, TEMPLATE_READ, TEAM_KEY, ""), None, "{check}");
    }
}

/// A row-valued membership credits the row its composite key names.
#[test]
fn row_valued_membership_credits_the_row() {
    let check = "(template_id, team_id) IN (SELECT template.id, template.team_id
         FROM public.templates template)";
    let guard = "SELECT 1 FROM public.templates template
         WHERE (template.id, template.team_id) = (NEW.template_id, NEW.team_id)
           AND template.capacity < 1";
    assert_eq!(read(check, guard, TEAM_KEY, ""), None);
}

/// A step whose key names the credited template holds its team, which the
/// template's restrictive policy proves unblocked.
#[test]
fn row_keyed_to_the_credited_row_carries_its_team() {
    assert_eq!(read(STEP_CHECK, STEP_READ, TEAM_KEY, ""), None);
}

/// A step keyed to the template by its id alone may hold another team, a
/// step with no team escapes its `MATCH SIMPLE` key, and a deferrable key
/// may hold a stale team until the transaction commits.
#[test]
fn keyed_row_off_the_key_columns_stays_unconfined() {
    for step_team in [
        "team_id INT NOT NULL, FOREIGN KEY (template_id) REFERENCES templates (id)",
        "team_id INT, FOREIGN KEY (template_id, team_id) REFERENCES templates (id, team_id)",
        "team_id INT NOT NULL, FOREIGN KEY (template_id, team_id)
             REFERENCES templates (id, team_id) DEFERRABLE",
    ] {
        assert_eq!(
            read(STEP_CHECK, STEP_READ, step_team, ""),
            Some(steps_blocked()),
            "{step_team}"
        );
    }
}

/// A subquery over a table whose policies the writer skips, or whose
/// policies are off, finds any row.
#[test]
fn unsecured_subquery_table_credits_nothing() {
    for additions in
        ["ALTER TABLE templates DISABLE ROW LEVEL SECURITY;", "ALTER TABLE templates OWNER TO app;"]
    {
        assert_eq!(
            read(STEP_CHECK, STEP_READ, TEAM_KEY, additions),
            Some(steps_blocked()),
            "{additions}"
        );
    }
}

/// A set an owner-run function draws, a column that is no key, a read the
/// key does not pin and a membership one alternative of the policy holds
/// each leave another row in reach.
#[test]
fn membership_off_a_key_stays_unconfined() {
    for (check, guard) in [
        ("template_id IN (SELECT public.visible_templates())", TEMPLATE_READ),
        (
            "team_id IN (SELECT template.team_id FROM public.templates template)",
            "SELECT 1 FROM public.templates template
             WHERE template.team_id = NEW.team_id AND template.capacity < 1",
        ),
        (
            CREDITED,
            "SELECT 1 FROM public.templates template
             WHERE template.id = NEW.team_id AND template.capacity < 1",
        ),
        (
            "template_id IN (SELECT template.id FROM public.templates template)
                 OR template_id = 0",
            TEMPLATE_READ,
        ),
        (
            "template_id IN (SELECT template.id FROM public.templates template
                 JOIN public.teams team ON team.id = template.team_id)",
            TEMPLATE_READ,
        ),
    ] {
        assert_eq!(read(check, guard, TEAM_KEY, ""), Some(templates_blocked()), "{check}");
    }
}

/// An owner-run writer inserts bindings past the policy altogether.
#[test]
fn bypassed_write_policy_credits_nothing() {
    assert_eq!(
        read(
            CREDITED,
            TEMPLATE_READ,
            TEAM_KEY,
            "CREATE FUNCTION bind() RETURNS void LANGUAGE sql SECURITY DEFINER
                 SET search_path = pg_catalog, pg_temp AS $$
                 INSERT INTO public.bindings (id, template_id, team_id) VALUES (1, 1, 1)
             $$;
             ALTER FUNCTION bind() OWNER TO guard_owner;"
        ),
        Some(templates_blocked())
    );
}

/// The statement inserting the binding can move the credited template to
/// another team before the trigger reads it, through the role's own update,
/// the update of the team it cascades from, or an owner-run writer.
#[test]
fn movable_credited_row_stays_unconfined() {
    for additions in [
        "GRANT UPDATE (team_id) ON templates TO app;",
        "GRANT UPDATE (id) ON teams TO app;",
        "CREATE FUNCTION move_template() RETURNS void LANGUAGE sql SECURITY DEFINER
             SET search_path = pg_catalog, pg_temp AS $$
             UPDATE public.templates SET team_id = 0
         $$;
         ALTER FUNCTION move_template() OWNER TO guard_owner;",
    ] {
        assert_eq!(
            read(CREDITED, TEMPLATE_READ, TEAM_KEY, additions),
            Some(templates_blocked()),
            "{additions}"
        );
        assert_eq!(
            read(STEP_CHECK, STEP_READ, TEAM_KEY, additions),
            Some(steps_blocked()),
            "{additions}"
        );
    }
}

/// Updates of columns the policies do not read, a deletion with no
/// insertion and an insertion its policies keep within the `SELECT`
/// policies leave the credited row as the policies saw it.
#[test]
fn settled_credited_row_is_confined() {
    for additions in [
        "GRANT UPDATE (capacity) ON templates TO app;",
        "GRANT DELETE ON templates TO app;",
        "GRANT DELETE, INSERT ON templates TO app;
         CREATE POLICY templates_insert ON templates FOR INSERT TO app
             WITH CHECK (id = ANY (ARRAY(SELECT public.readable())) AND {BLOCKED});",
    ] {
        let additions = additions.replace("{BLOCKED}", BLOCKED);
        assert_eq!(read(CREDITED, TEMPLATE_READ, TEAM_KEY, &additions), None, "{additions}");
    }
}

/// A role that deletes the credited template can insert another holding its
/// key that its `SELECT` policies hide.
#[test]
fn reinsertable_credited_row_stays_unconfined() {
    assert_eq!(
        read(
            CREDITED,
            TEMPLATE_READ,
            TEAM_KEY,
            "GRANT DELETE, INSERT ON templates TO app;
             CREATE POLICY templates_insert ON templates FOR INSERT TO app WITH CHECK (true);"
        ),
        Some(templates_blocked())
    );
}

/// A deferred trigger reads the credited row after later statements of the
/// transaction.
#[test]
fn deferrable_trigger_credits_nothing() {
    let database = guarded(
        CREDITED,
        TEMPLATE_READ,
        TEAM_KEY,
        "CREATE CONSTRAINT TRIGGER bindings_guard AFTER INSERT ON bindings
             DEFERRABLE INITIALLY DEFERRED",
        "",
    );
    assert_eq!(
        trigger_read(&database, "bindings_guard", DefinerReading::Outcome),
        Some(templates_blocked())
    );
}
