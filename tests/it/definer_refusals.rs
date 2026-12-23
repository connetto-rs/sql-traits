//! Reads of a trigger's definer chain that, on only the rows the acting role
//! reads, can do no more than miss a refusal, as `DefinerReading::Refusal`
//! forgives them.

use sql_traits::prelude::*;

use crate::support::definer_reads::{detached_trigger_read, schema, trigger_read};

/// A tree of nodes `app` reads only the own of, whose `BEFORE UPDATE` trigger
/// runs `body` as `checker`, which reads every node, after `declarations`,
/// with `helpers` declaring further objects first.
fn tree(helpers: &str, declarations: &str, body: &str) -> ParserDB {
    schema(&tree_sql(helpers, declarations, body))
}

/// The SQL [`tree`] parses.
fn tree_sql(helpers: &str, declarations: &str, body: &str) -> String {
    format!(
        "CREATE ROLE app;
         CREATE ROLE checker BYPASSRLS;
         CREATE TABLE nodes (id INT PRIMARY KEY, parent INT, owner INT NOT NULL);
         ALTER TABLE nodes ENABLE ROW LEVEL SECURITY;
         CREATE POLICY nodes_own ON nodes TO app USING (owner = 1);
         GRANT SELECT, UPDATE (parent) ON nodes TO app;
         GRANT SELECT ON nodes TO checker;
         CREATE FUNCTION max_depth() RETURNS INT LANGUAGE sql IMMUTABLE AS $$ SELECT 20 $$;
         {helpers}
         CREATE FUNCTION refuse_shape() RETURNS trigger
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
         {declarations}
         BEGIN
           {body}
           RETURN NEW;
         END
         $$;
         ALTER FUNCTION refuse_shape() OWNER TO checker;
         CREATE TRIGGER nodes_shape BEFORE UPDATE OF parent ON nodes
             FOR EACH ROW EXECUTE FUNCTION refuse_shape();"
    )
}

const ANCESTORS: &str = "WITH RECURSIVE ancestors (id) AS (
       SELECT NEW.parent
       UNION
       SELECT node.parent FROM public.nodes node JOIN ancestors ON node.id = ancestors.id
       WHERE node.parent IS NOT NULL
     )
     SELECT 1 FROM ancestors WHERE ancestors.id = NEW.id";

const DEPTHS: &str = "DECLARE ancestor_depth INT; descendant_depth INT; contains_cycle BOOLEAN;";

/// The body checking the tree's shape through `SELECT ... INTO`, with
/// `test` the condition refusing too deep a tree.
fn shape(test: &str) -> String {
    format!(
        "WITH RECURSIVE ancestors (id, depth) AS (
           SELECT NEW.parent, 1
           UNION
           SELECT node.parent, ancestors.depth + 1 FROM public.nodes node
           JOIN ancestors ON node.id = ancestors.id
           WHERE ancestors.depth <= public.max_depth() AND ancestors.id <> NEW.id
         )
         SELECT max(ancestors.depth) FILTER (WHERE ancestors.id <> NEW.owner),
                bool_or(ancestors.id = NEW.id)
           INTO ancestor_depth, contains_cycle FROM ancestors;
         IF contains_cycle THEN
           RAISE EXCEPTION 'node % would become its own ancestor', NEW.id
             USING ERRCODE = 'check_violation';
         END IF;
         WITH RECURSIVE descendants (id, depth) AS (
           SELECT NEW.id, 1
           UNION
           SELECT node.id, descendants.depth + 1 FROM public.nodes node
           JOIN descendants ON node.parent = descendants.id
           WHERE descendants.depth <= public.max_depth()
         )
         SELECT max(descendants.depth) INTO descendant_depth FROM descendants;
         IF {test} THEN
           RAISE EXCEPTION 'node % would exceed depth %', NEW.id, public.max_depth()
             USING ERRCODE = 'check_violation';
         END IF;"
    )
}

/// The read of `nodes` that `nodes_own` may not admit.
fn hidden_node() -> (String, String) {
    ("nodes".to_owned(), "nodes_own".to_owned())
}

/// What `nodes_shape` leaves unconfined under `DefinerReading::Refusal`.
fn refusal_read(database: &ParserDB) -> Option<(String, String)> {
    trigger_read(database, "nodes_shape", DefinerReading::Refusal)
}

#[test]
fn a_walk_raising_only_on_cycles_it_finds_misses_only_refusals() {
    let body = format!(
        "IF EXISTS ({ANCESTORS}) THEN
           RAISE EXCEPTION 'node % would become its own ancestor', NEW.id
             USING ERRCODE = 'check_violation';
         END IF;"
    );
    let database = tree("", "", &body);
    assert_eq!(refusal_read(&database), None);
    assert_eq!(
        trigger_read(&database, "nodes_shape", DefinerReading::Outcome),
        Some(hidden_node())
    );
}

#[test]
fn walks_assigned_to_variables_that_only_raise_miss_only_refusals() {
    for test in [
        "coalesce(ancestor_depth, 0) + descendant_depth > public.max_depth()",
        "coalesce(ancestor_depth, 1) + descendant_depth >= public.max_depth() + 1",
        "ancestor_depth + descendant_depth > public.max_depth()",
        "public.max_depth() < descendant_depth OR contains_cycle",
    ] {
        let database = tree("", DEPTHS, &shape(test));
        assert_eq!(refusal_read(&database), None, "{test}");
        assert_eq!(
            trigger_read(&database, "nodes_shape", DefinerReading::Outcome),
            Some(hidden_node()),
            "{test}"
        );
    }
}

#[test]
fn cycles_found_through_compound_conditions_miss_only_refusals() {
    let test = "coalesce(ancestor_depth, 0) + descendant_depth > public.max_depth()";
    for cycle in [
        "bool_or(ancestors.id = NEW.id AND ancestors.depth > 0)",
        "bool_or(ancestors.id = NEW.id OR ancestors.id = NEW.owner)",
        "bool_or((ancestors.id, ancestors.depth) = (NEW.id, 1))",
        "bool_or(NOT ancestors.id <> NEW.id)",
    ] {
        let body = shape(test).replace("bool_or(ancestors.id = NEW.id)", cycle);
        let database = tree("", DEPTHS, &body);
        assert_eq!(refusal_read(&database), None, "{cycle}");
        assert_eq!(
            trigger_read(&database, "nodes_shape", DefinerReading::Outcome),
            Some(hidden_node()),
            "{cycle}"
        );
    }
}

#[test]
fn conditions_that_more_rows_can_turn_false_decide() {
    for test in [
        "coalesce(ancestor_depth, 2) + descendant_depth > public.max_depth()",
        "descendant_depth < public.max_depth()",
        "descendant_depth <= public.max_depth()",
        "NOT contains_cycle",
        "descendant_depth > public.max_depth() AND NOT contains_cycle",
        "descendant_depth - ancestor_depth > public.max_depth()",
    ] {
        let database = tree("", DEPTHS, &shape(test));
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{test}");
    }
}

#[test]
fn walks_that_more_rows_can_shrink_decide() {
    for condition in [
        format!("NOT EXISTS ({ANCESTORS})"),
        "EXISTS (SELECT 1 FROM public.nodes child LEFT JOIN public.nodes grandchild
           ON grandchild.parent = child.id WHERE child.parent = NEW.id AND grandchild.id IS NULL)"
            .to_owned(),
        "EXISTS (SELECT node.id FROM public.nodes node WHERE node.parent = NEW.id EXCEPT SELECT 1)"
            .to_owned(),
        format!("EXISTS ({ANCESTORS} OFFSET 1)"),
        format!(
            "EXISTS ({})",
            ANCESTORS.replace(
                "WHERE node.parent IS NOT NULL",
                "WHERE NOT EXISTS (SELECT 1 FROM public.nodes other WHERE other.id = node.parent)"
            )
        ),
        "(SELECT count(*) FROM public.nodes node WHERE node.parent = NEW.id) = 0".to_owned(),
        "(SELECT min(node.id) FROM public.nodes node WHERE node.parent = NEW.id) > 3".to_owned(),
        "(SELECT max(node.id) FROM public.nodes node WHERE node.parent = NEW.id) < 3".to_owned(),
    ] {
        let body = format!("IF {condition} THEN RAISE EXCEPTION 'refused'; END IF;");
        let database = tree("", "", &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{condition}");
    }
}

#[test]
fn upward_aggregates_compared_inline_miss_only_refusals() {
    for condition in [
        "(SELECT count(*) FROM public.nodes node WHERE node.parent = NEW.id) > 3",
        "(SELECT max(node.id) FROM public.nodes node WHERE node.parent = NEW.id) >= 3",
        "(SELECT bool_or(node.owner = NEW.owner) FROM public.nodes node)",
        "(SELECT bool_or(node.owner = NEW.owner AND node.id <> NEW.id) FROM public.nodes node)",
        "(SELECT bool_or((node.owner, node.id) = (NEW.owner, NEW.id)) FROM public.nodes node)",
        "(SELECT count(*) FILTER (WHERE node.owner = 2) FROM public.nodes node) + 1 > 3",
    ] {
        let body = format!("IF {condition} THEN RAISE EXCEPTION 'refused'; END IF;");
        let database = tree("", "", &body);
        assert_eq!(refusal_read(&database), None, "{condition}");
    }
}

#[test]
fn a_read_whose_rows_reach_more_than_a_raise_decides() {
    let raise = "RAISE EXCEPTION 'refused';";
    for (declarations, body) in [
        ("", format!("IF EXISTS ({ANCESTORS}) THEN NEW.parent := NULL; END IF;")),
        ("", format!("IF EXISTS ({ANCESTORS}) THEN RAISE NOTICE 'cycle'; END IF;")),
        ("", format!("IF EXISTS ({ANCESTORS}) THEN RETURN NULL; END IF;")),
        ("", format!("IF EXISTS ({ANCESTORS}) THEN RAISE NOTICE 'cycle'; {raise} END IF;")),
        ("", format!("WHILE EXISTS ({ANCESTORS}) LOOP {raise} END LOOP;")),
        (DEPTHS, format!("{} NEW.parent := descendant_depth;", shape("contains_cycle"))),
        (
            DEPTHS,
            format!(
                "{} IF descendant_depth > 3 THEN RETURN NULL; END IF;",
                shape("contains_cycle")
            ),
        ),
        (
            DEPTHS,
            shape("descendant_depth > public.max_depth()")
                .replace("SELECT max(descendants.depth)", "SELECT min(descendants.depth)"),
        ),
        (
            DEPTHS,
            shape("descendant_depth > public.max_depth()")
                .replace(
                    "WITH RECURSIVE descendants",
                    "IF NEW.owner = 1 THEN WITH RECURSIVE descendants",
                )
                .replace(
                    "INTO descendant_depth FROM descendants;",
                    "INTO descendant_depth FROM descendants;
                     ELSE
                       descendant_depth := 30;
                     END IF;",
                ),
        ),
    ] {
        let database = tree("", declarations, &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{body}");
    }
}

#[test]
fn a_raise_a_handler_may_catch_decides() {
    let body = format!(
        "BEGIN
           IF EXISTS ({ANCESTORS}) THEN RAISE EXCEPTION 'cycle'; END IF;
         EXCEPTION WHEN raise_exception THEN
           NEW.parent := NULL;
         END;"
    );
    let database = tree("", "", &body);
    assert_eq!(refusal_read(&database), Some(hidden_node()));
}

#[test]
fn a_raise_in_a_helper_a_caller_handler_may_catch_decides() {
    let helper = format!(
        "CREATE FUNCTION refuse_cycle(child_id INT, parent_id INT) RETURNS VOID
         LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
         BEGIN
           IF EXISTS ({}) THEN RAISE EXCEPTION 'cycle'; END IF;
         END
         $$;
         ALTER FUNCTION refuse_cycle(INT, INT) OWNER TO checker;",
        ANCESTORS.replace("NEW.parent", "parent_id").replace("NEW.id", "child_id")
    );
    let uncaught = tree(&helper, "", "PERFORM public.refuse_cycle(NEW.id, NEW.parent);");
    assert_eq!(refusal_read(&uncaught), None);
    let caught = tree(
        &helper,
        "",
        "BEGIN
           PERFORM public.refuse_cycle(NEW.id, NEW.parent);
         EXCEPTION WHEN raise_exception THEN
           NEW.parent := NULL;
         END;",
    );
    assert_eq!(refusal_read(&caught), Some(hidden_node()));
}

#[test]
fn forgiven_rows_still_need_every_column_selectable() {
    let body = format!("IF EXISTS ({ANCESTORS}) THEN RAISE EXCEPTION 'cycle'; END IF;");
    let hidden = schema(
        &tree_sql("", "", &body)
            .replace("owner INT NOT NULL);", "owner INT NOT NULL, note TEXT);")
            .replace(
                "GRANT SELECT, UPDATE (parent)",
                "GRANT SELECT (id, parent, owner), UPDATE (parent)",
            ),
    );
    assert_eq!(refusal_read(&hidden), Some(("nodes".to_owned(), "note".to_owned())));
}

#[test]
fn a_walk_calling_a_volatile_function_per_row_decides() {
    let body = format!(
        "IF EXISTS ({}) THEN RAISE EXCEPTION 'cycle'; END IF;",
        ANCESTORS.replace("WHERE node.parent IS NOT NULL", "WHERE public.note_seen(node.id)")
    );
    let database = tree(SEEN, "", &body);
    assert_eq!(refusal_read(&database), Some(hidden_node()));
}

const SEEN: &str = "CREATE TABLE seen (id INT);
     CREATE FUNCTION note_seen(id INT) RETURNS BOOLEAN LANGUAGE sql VOLATILE AS $$
       INSERT INTO public.seen VALUES (id) RETURNING true
     $$;";

#[test]
fn a_walk_applying_a_writing_operator_or_domain_decides() {
    let operator = format!(
        "{SEEN}
         CREATE FUNCTION note_eq(a INT, b INT) RETURNS BOOLEAN LANGUAGE sql VOLATILE AS $$
           SELECT public.note_seen(a) AND a = b
         $$;
         CREATE OPERATOR public.## (LEFTARG = INT, RIGHTARG = INT, FUNCTION = public.note_eq);"
    );
    let domain = format!("{SEEN} CREATE DOMAIN logged AS INT CHECK (public.note_seen(VALUE));");
    for (helpers, test) in [
        (operator, "node.parent OPERATOR(public.##) NEW.id"),
        (domain, "node.parent::public.logged = NEW.id"),
    ] {
        let body = format!(
            "IF EXISTS (SELECT 1 FROM public.nodes node WHERE {test}) THEN
               RAISE EXCEPTION 'refused';
             END IF;"
        );
        let database = tree(&helpers, "", &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{test}");
    }
}

#[test]
fn a_walk_beside_operators_it_does_not_reach_misses_only_refusals() {
    let shapes = format!(
        "{SEEN}
         CREATE TYPE shape AS (size INT);
         CREATE FUNCTION shape_eq(a shape, b shape) RETURNS BOOLEAN LANGUAGE sql VOLATILE AS $$
           SELECT public.note_seen(1)
         $$;
         CREATE OPERATOR public.= (LEFTARG = shape, RIGHTARG = shape, FUNCTION = public.shape_eq);"
    );
    let raise = |test: &str| format!("IF {test} THEN RAISE EXCEPTION 'refused'; END IF;");
    let walk = raise(&format!("EXISTS ({ANCESTORS})"));
    assert_eq!(refusal_read(&tree(&shapes, "", &walk)), None);
    let compared = raise(
        "EXISTS (SELECT 1 FROM public.nodes node WHERE node.parent = NEW.id
           AND ROW(1)::public.shape OPERATOR(public.=) ROW(node.id)::public.shape)",
    );
    assert_eq!(refusal_read(&tree(&shapes, "", &compared)), Some(hidden_node()));
}

#[test]
fn a_perform_whose_rows_only_lock_misses_only_refusals() {
    let body = "PERFORM node.id FROM public.nodes node WHERE node.parent = NEW.id FOR UPDATE;";
    assert_eq!(refusal_read(&tree("", "", body)), None);
}

#[test]
fn a_perform_that_fewer_rows_can_refuse_or_a_handler_catches_decides() {
    let helper = "CREATE FUNCTION require(ok BOOLEAN) RETURNS VOID
         LANGUAGE plpgsql STABLE SET search_path = '' AS $$
         BEGIN IF NOT ok THEN RAISE EXCEPTION 'refused'; END IF; END
         $$;";
    for body in [
        "BEGIN
           PERFORM 1 / (node.owner - 2) FROM public.nodes node WHERE node.parent = NEW.id;
         EXCEPTION WHEN division_by_zero THEN
           NEW.parent := NULL;
         END;",
        "PERFORM 1 / (SELECT count(*) FROM public.nodes node WHERE node.parent = NEW.id);",
        "PERFORM public.require(EXISTS (SELECT 1 FROM public.nodes node WHERE node.parent = NEW.id));",
        "PERFORM node.id FROM public.nodes node WHERE node.parent = NEW.id;
         IF NOT FOUND THEN RETURN NULL; END IF;",
    ] {
        let database = tree(helper, "", body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{body}");
    }
}

#[test]
fn a_select_into_whose_row_count_matters_decides() {
    let declarations = "DECLARE child INT; children BIGINT;";
    let select = "SELECT node.id INTO child FROM public.nodes node WHERE node.parent = NEW.id;";
    for body in [
        select.replace("INTO child", "INTO STRICT child"),
        format!("{select} IF NOT FOUND THEN RETURN NULL; END IF;"),
        format!(
            "{select} GET DIAGNOSTICS children = ROW_COUNT;
             IF children = 0 THEN RETURN NULL; END IF;"
        ),
    ] {
        let database = tree("", declarations, &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{body}");
    }
}

#[test]
fn an_aggregate_a_helper_returns_through_an_out_parameter_decides() {
    let helper = "CREATE FUNCTION depth(target INT, OUT d BIGINT)
         LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = '' AS $$
         BEGIN
           SELECT count(*) INTO d FROM public.nodes node WHERE node.parent = target;
         END
         $$;
         ALTER FUNCTION depth(INT) OWNER TO checker;";
    let body = "IF public.depth(NEW.id) < 3 THEN NEW.parent := NULL; END IF;";
    assert_eq!(refusal_read(&tree(helper, "", body)), Some(hidden_node()));
}

#[test]
fn an_unresolvable_caller_body_answers_as_under_outcome() {
    let helper = "CREATE FUNCTION helper() RETURNS INT LANGUAGE sql SECURITY DEFINER
         SET search_path = '' AS $$ SELECT 1 $$;";
    let database = schema(
        &tree_sql(helper, "", "PERFORM public.helper(); undeclared := 1;")
            .replace("LANGUAGE plpgsql SECURITY DEFINER", "LANGUAGE plpgsql SECURITY INVOKER"),
    );
    assert_eq!(refusal_read(&database), None);
}

const LOCK_ORG: &str = "CREATE TABLE orgs (id INT PRIMARY KEY, blocked BOOLEAN NOT NULL);
     ALTER TABLE orgs ENABLE ROW LEVEL SECURITY;
     CREATE POLICY orgs_open ON orgs TO app USING (NOT blocked);
     GRANT SELECT ON orgs TO app;
     GRANT SELECT, UPDATE ON orgs TO checker;
     CREATE FUNCTION lock_org(target INT) RETURNS BOOLEAN
     LANGUAGE plpgsql SECURITY DEFINER SET search_path = '' AS $$
     BEGIN
       PERFORM org.id FROM public.orgs org WHERE org.id = target FOR NO KEY UPDATE;
       RETURN FOUND;
     END
     $$;
     ALTER FUNCTION lock_org(INT) OWNER TO checker;
     REVOKE EXECUTE ON FUNCTION lock_org(INT) FROM PUBLIC;
     GRANT EXECUTE ON FUNCTION lock_org(INT) TO checker;";

/// The read of `orgs` that `orgs_open` may not admit.
fn hidden_org() -> (String, String) {
    ("orgs".to_owned(), "orgs_open".to_owned())
}

#[test]
fn a_helper_whose_value_the_caller_discards_decides_nothing_through_it() {
    let database = tree(LOCK_ORG, "", "PERFORM public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&database), None);
    assert_eq!(trigger_read(&database, "nodes_shape", DefinerReading::Outcome), Some(hidden_org()));
    let aggregated = LOCK_ORG.replace(
        "RETURN FOUND;",
        "RETURN (SELECT bool_or(org.blocked) FROM public.orgs org WHERE org.id = target);",
    );
    assert_eq!(refusal_read(&tree(&aggregated, "", "PERFORM public.lock_org(NEW.owner);")), None);
}

#[test]
fn a_discarded_value_whose_evaluation_may_stop_early_decides() {
    let exists = LOCK_ORG.replace(
        "RETURN FOUND;",
        "RETURN EXISTS (SELECT 1 FROM public.orgs org WHERE org.id = target);",
    );
    let database = tree(&exists, "", "PERFORM public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&database), Some(hidden_org()));
}

#[test]
fn a_domain_checking_what_a_forgiven_read_assigns_or_returns_decides() {
    let domain = "CREATE DOMAIN at_least_five AS BIGINT CHECK (VALUE >= 5);";
    let raise = "SELECT count(*) INTO children FROM public.nodes node WHERE node.parent = NEW.id;
         IF children > 100 THEN RAISE EXCEPTION 'refused'; END IF;";
    let plain = tree(domain, "DECLARE children BIGINT;", raise);
    assert_eq!(refusal_read(&plain), None);
    for (declarations, body) in [
        ("DECLARE children public.at_least_five;", raise.to_owned()),
        ("", format!("DECLARE children public.at_least_five; BEGIN {raise} END;")),
    ] {
        let database = tree(domain, declarations, &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{declarations} {body}");
    }
    let returned = LOCK_ORG
        .replace(
            "CREATE FUNCTION lock_org",
            "CREATE DOMAIN yes AS BOOLEAN CHECK (VALUE); CREATE FUNCTION lock_org",
        )
        .replace("RETURNS BOOLEAN", "RETURNS public.yes")
        .replace(
            "RETURN FOUND;",
            "RETURN (SELECT bool_or(NOT org.blocked) FROM public.orgs org WHERE org.id = target);",
        );
    let database = tree(&returned, "", "PERFORM public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&database), Some(hidden_org()));
}

#[test]
fn a_maximum_cast_to_a_narrower_type_decides() {
    let raise =
        "SELECT max(node.owner) INTO highest FROM public.nodes node WHERE node.parent = NEW.id;
         IF highest > 3 THEN RAISE EXCEPTION 'refused'; END IF;";
    assert_eq!(refusal_read(&tree("", "DECLARE highest INT;", raise)), None);
    let narrower = tree("", "DECLARE highest SMALLINT;", raise);
    assert_eq!(refusal_read(&narrower), Some(hidden_node()));
    let select =
        "SELECT max(node.owner) INTO highest FROM public.nodes node WHERE node.parent = NEW.id;";
    for body in [
        select.to_owned(),
        format!("{select} RAISE EXCEPTION 'highest %', highest;"),
        select.replace(
            "max(node.owner) INTO highest",
            "max(node.owner), count(*) INTO highest, children",
        ) + " IF children > 3 THEN RAISE EXCEPTION 'refused'; END IF;",
    ] {
        let database = tree("", "DECLARE highest SMALLINT; children BIGINT;", &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{body}");
    }
    let returned = LOCK_ORG.replace("RETURNS BOOLEAN", "RETURNS SMALLINT").replace(
        "RETURN FOUND;",
        "RETURN (SELECT max(org.id) FROM public.orgs org WHERE org.id = target);",
    );
    let database = tree(&returned, "", "PERFORM public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&database), Some(hidden_org()));
}

#[test]
fn a_helper_value_or_found_the_caller_reads_decides() {
    for body in [
        "IF NOT public.lock_org(NEW.owner) THEN RAISE EXCEPTION 'blocked'; END IF;",
        "PERFORM public.lock_org(NEW.owner); IF NOT FOUND THEN RETURN NULL; END IF;",
        "PERFORM 1 FROM public.lock_org(NEW.owner) locked WHERE locked;",
    ] {
        let database = tree(LOCK_ORG, "", body);
        assert_eq!(refusal_read(&database), Some(hidden_org()), "{body}");
    }
    let assigned =
        tree(LOCK_ORG, "DECLARE locked BOOLEAN;", "locked := public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&assigned), Some(hidden_org()));
}

#[test]
fn a_discarded_helper_still_counts_what_its_reads_feed_besides_its_value() {
    for statements in [
        "IF NOT FOUND THEN RAISE NOTICE 'missing'; END IF;",
        "IF FOUND THEN UPDATE public.orgs SET blocked = true WHERE id = target; END IF;",
    ] {
        let helper = LOCK_ORG.replace("RETURN FOUND;", &format!("{statements} RETURN FOUND;"));
        let database = tree(&helper, "", "PERFORM public.lock_org(NEW.owner);");
        assert_eq!(refusal_read(&database), Some(hidden_org()), "{statements}");
    }
    let volatile = LOCK_ORG
        .replace("CREATE FUNCTION lock_org", &format!("{SEEN} CREATE FUNCTION lock_org"))
        .replace("PERFORM org.id FROM", "PERFORM public.note_seen(org.id) FROM");
    let database = tree(&volatile, "", "PERFORM public.lock_org(NEW.owner);");
    assert_eq!(refusal_read(&database), Some(hidden_org()));
    for value in [
        "public.note_seen((SELECT count(*)::INT FROM public.orgs org WHERE org.id = target))",
        "1 / (SELECT count(*) FROM public.orgs org WHERE org.id = target) > 0",
    ] {
        let returned = LOCK_ORG
            .replace("CREATE FUNCTION lock_org", &format!("{SEEN} CREATE FUNCTION lock_org"))
            .replace("RETURN FOUND;", &format!("RETURN {value};"));
        let database = tree(&returned, "", "PERFORM public.lock_org(NEW.owner);");
        assert_eq!(refusal_read(&database), Some(hidden_org()), "{value}");
    }
}

#[test]
fn a_trigger_outside_the_database_answers_as_one_inside() {
    let sql = tree_sql("", DEPTHS, &shape("coalesce(ancestor_depth, 0) + 1 > 3 OR contains_cycle"));
    assert_eq!(detached_trigger_read(&sql, DefinerReading::Refusal), None);
    assert_eq!(refusal_read(&schema(&sql)), None);
}

#[test]
fn walks_of_every_monotone_shape_miss_only_refusals() {
    for condition in [
        "EXISTS (SELECT DISTINCT node.id FROM public.nodes node WHERE node.parent = NEW.id)",
        "EXISTS (SELECT * FROM public.nodes node WHERE node.parent = NEW.id)",
        "EXISTS ((SELECT node.id FROM public.nodes node WHERE node.parent = NEW.id)
           UNION (SELECT node.id FROM public.nodes node WHERE node.owner = NEW.owner))",
        "EXISTS (SELECT 1 FROM public.nodes child JOIN public.nodes parent USING (owner)
           WHERE child.id = NEW.parent)",
        "EXISTS (SELECT 1 FROM (SELECT node.id FROM public.nodes node) child
           WHERE child.id = NEW.parent)",
        "EXISTS (WITH RECURSIVE ancestors (id) AS (
           VALUES (NEW.parent)
           UNION
           SELECT node.parent FROM public.nodes node JOIN ancestors ON node.id = ancestors.id
         ) SELECT 1 FROM ancestors WHERE ancestors.id = NEW.id)",
    ] {
        let body = format!("IF {condition} THEN RAISE EXCEPTION 'refused'; END IF;");
        assert_eq!(refusal_read(&tree("", "", &body)), None, "{condition}");
    }
}

#[test]
fn reads_of_shapes_not_known_to_rise_decide() {
    for condition in [
        "EXISTS (SELECT DISTINCT ON (node.owner) node.id FROM public.nodes node)",
        "NEW.id > (SELECT count(*) FROM public.nodes node WHERE node.parent = NEW.id)",
        "(SELECT count(*) FROM public.nodes node GROUP BY node.owner) > 3",
        "(SELECT count(*) OVER () FROM public.nodes node) > 3",
        "(SELECT * FROM (SELECT node.id FROM public.nodes node) child) > 3",
        "(SELECT bool_or(EXISTS (SELECT 1 FROM public.nodes other WHERE other.parent = node.id))
           FROM public.nodes node)",
        "(SELECT max(node.id ORDER BY node.id) FROM public.nodes node) > 3",
        "(SELECT abs(node.id) FROM public.nodes node WHERE node.id = NEW.parent) > 3",
        "coalesce((SELECT max(node.id) FROM public.nodes node), 0, 1) > 3",
        "(SELECT count(*) FROM public.nodes node) > settings.cap",
    ] {
        let body = format!("IF {condition} THEN RAISE EXCEPTION 'refused'; END IF;");
        let database = tree("", "DECLARE settings RECORD;", &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{condition}");
    }
}

#[test]
fn a_sum_through_an_operator_outside_the_catalog_decides() {
    let operator = "CREATE FUNCTION plus(total BIGINT, step INT) RETURNS BIGINT
         LANGUAGE sql IMMUTABLE AS $$ SELECT total - step $$;
         CREATE OPERATOR public.+ (LEFTARG = BIGINT, RIGHTARG = INT, FUNCTION = public.plus);";
    let body = "IF (SELECT count(*) FROM public.nodes node WHERE node.parent = NEW.id) + 1 > 3 THEN
           RAISE EXCEPTION 'refused';
         END IF;";
    let database = schema(
        &tree_sql(operator, "", body)
            .replace("SET search_path = ''", "SET search_path = public, pg_catalog"),
    );
    assert_eq!(refusal_read(&database), Some(hidden_node()));
}

/// A body refusing a chain of ancestors deeper than three, which `max`
/// reads from the depths a walk counts up from one.
const CHAIN: &str = "WITH RECURSIVE chain (id, depth) AS (
       SELECT NEW.parent, 1
       UNION
       SELECT node.parent, chain.depth + 1 FROM public.nodes node JOIN chain ON node.id = chain.id
     )
     SELECT max(chain.depth) INTO deepest FROM chain;
     IF coalesce(deepest, 0) + 1 > 3 THEN RAISE EXCEPTION 'too deep'; END IF;";

#[test]
fn a_maximum_a_walk_counts_up_from_a_literal_misses_only_refusals() {
    for (from, to) in [
        ("", ""),
        ("chain.depth + 1", "1 + chain.depth"),
        (
            "max(chain.depth) INTO deepest FROM chain;",
            "max(walked.depth) INTO deepest FROM chain walked;",
        ),
        ("INTO deepest FROM chain;", "INTO deepest FROM (SELECT 1) one CROSS JOIN chain;"),
    ] {
        let database = tree("", "DECLARE deepest INT;", &CHAIN.replace(from, to));
        assert_eq!(refusal_read(&database), None, "{to}");
    }
}

#[test]
fn a_maximum_whose_start_or_step_is_not_read_decides() {
    for (from, to) in [
        ("chain.depth + 1", "chain.depth - 1"),
        ("chain.depth + 1", "chain.depth + chain.depth"),
        ("SELECT NEW.parent, 1", "SELECT NEW.parent, -1"),
        ("SELECT NEW.parent, 1", "VALUES (NEW.parent, 1)"),
        ("SELECT NEW.parent, 1", "SELECT * FROM (VALUES (NEW.parent, 1)) start (id, depth)"),
        (
            "SELECT NEW.parent, 1",
            "WITH seed (id) AS (SELECT NEW.parent) SELECT seed.id, 1 FROM seed",
        ),
        (
            "max(chain.depth) INTO deepest FROM chain;",
            "max(walked.depth) INTO deepest FROM chain walked (id, depth);",
        ),
        (
            "SELECT NEW.parent, 1
       UNION
       SELECT node.parent, chain.depth + 1 FROM public.nodes node JOIN chain ON node.id = chain.id",
            "SELECT node.id, 1 FROM public.nodes node WHERE node.parent = NEW.id",
        ),
    ] {
        let database = tree("", "DECLARE deepest INT;", &CHAIN.replace(from, to));
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{to}");
    }
}

#[test]
fn variables_several_rising_reads_assign_miss_only_refusals() {
    let declarations = "DECLARE tally INT; flagged BOOLEAN; latest public.nodes;";
    let children = "SELECT count(*) INTO tally FROM public.nodes node WHERE node.parent = NEW.id;";
    let raise = "IF tally > 3 THEN RAISE EXCEPTION 'refused'; END IF;";
    let cycle = "SELECT bool_or(node.id = NEW.parent) INTO flagged FROM public.nodes node
         WHERE node.parent = NEW.id;";
    let flagged = "IF flagged THEN RAISE EXCEPTION 'refused'; END IF;";
    for body in [
        format!("IF NEW.owner = 1 THEN {children} END IF; {raise}"),
        format!(
            "{children} IF NEW.owner = 1 THEN {} END IF; {raise}",
            children.replace("node.parent = NEW.id", "node.owner = NEW.owner")
        ),
        format!(
            "{children} IF NEW.owner = 1 THEN {} END IF; {raise}",
            children.replace("count(*)", "max(node.id)")
        ),
        format!(
            "{cycle} IF NEW.owner = 1 THEN {} END IF; {flagged}",
            cycle.replace("node.parent = NEW.id;", "node.owner = NEW.owner;")
        ),
    ] {
        assert_eq!(refusal_read(&tree("", declarations, &body)), None, "{body}");
    }
    for body in [
        format!(
            "{cycle} IF NEW.owner = 1 THEN {} END IF; {flagged}",
            children.replace("INTO tally", "INTO flagged")
        ),
        format!(
            "{} {raise}",
            children.replace("count(*) INTO tally", "count(*), NULL INTO tally, flagged")
        ),
        format!(
            "{} IF latest.parent > 3 THEN RAISE EXCEPTION 'refused'; END IF;",
            children.replace("INTO tally", "INTO latest.parent")
        ),
    ] {
        let database = tree("", declarations, &body);
        assert_eq!(refusal_read(&database), Some(hidden_node()), "{body}");
    }
}

#[test]
fn a_helper_value_performed_beside_other_outputs_decides_nothing() {
    let database = tree(LOCK_ORG, "", "PERFORM public.lock_org(NEW.owner), 1;");
    assert_eq!(refusal_read(&database), None);
    let diagnosed = tree(
        LOCK_ORG,
        "DECLARE locked BIGINT;",
        "PERFORM public.lock_org(NEW.owner); GET DIAGNOSTICS locked = ROW_COUNT;",
    );
    assert_eq!(refusal_read(&diagnosed), Some(hidden_org()));
}
