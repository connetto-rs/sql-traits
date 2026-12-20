//! A written trigger's facts, resolved by the caller, answer as the trigger's
//! `TriggerLike` methods do.
#![expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]

use sql_traits::{errors::LookupError, prelude::*};
use sqlparser::{
    ast::{CreateTrigger, Statement},
    dialect::PostgreSqlDialect,
    parser::Parser,
};

use crate::support::definer_reads::{deployment, described, schema};

/// The `CREATE TRIGGER` statement `sql`, parsed on its own.
fn written(sql: &str) -> CreateTrigger {
    Parser::parse_sql(&PostgreSqlDialect {}, sql)
        .expect("the trigger parses")
        .pop()
        .and_then(|statement| {
            match statement {
                Statement::CreateTrigger(trigger) => Some(trigger),
                _ => None,
            }
        })
        .expect("a CREATE TRIGGER")
}

/// Each assigned column's name with the expression it holds, in order.
fn pairs<'a>(
    assignments: Result<
        impl Iterator<Item = (&'a <ParserDB as DatabaseLike>::Column, sqlparser::ast::Expr)>,
        LookupError,
    >,
) -> Vec<(String, String)> {
    assignments
        .expect("t is in the database")
        .map(|(column, expression)| (column.column_name().to_owned(), expression.to_string()))
        .collect()
}

/// Each undeclared field as PostgreSQL's error names it, in order.
fn fields(fields: Result<impl Iterator<Item = UndeclaredRowField>, LookupError>) -> Vec<String> {
    fields.expect("t is in the database").map(|field| field.to_string()).collect()
}

/// The facts of `trigger`, its table and function resolved by name in `db`.
fn facts<'a>(db: &'a ParserDB, trigger: &'a CreateTrigger) -> TriggerFacts<'a, ParserDB> {
    let case = IdentifierCase::Folded;
    let relation = match db.table_by_target(trigger.target_relation_name(), case) {
        Ok(Some(table)) => Ok(Relation::Table(table)),
        Ok(None) => {
            Err(LookupError::RelationNotFound {
                object_name: trigger.target_relation_name().name().to_owned(),
            })
        }
        Err(error) => Err(error),
    };
    let (name, quoted) = trigger.function_name_ident().expect("the trigger runs a function");
    let function =
        db.function_by_target(TargetName::new(name, quoted), case).expect("the name resolves");
    TriggerFacts::new(
        trigger.stored_name(),
        relation,
        function,
        trigger.events(),
        trigger.timing(),
        trigger.orientation(),
        trigger.condition(),
        trigger.deferral(),
    )
}

/// A table `t` and a function `maintain` running `body`, which no trigger runs.
fn maintained(body: &str) -> ParserDB {
    schema(&format!(
        "CREATE TABLE t (id INT, w INT);
         CREATE FUNCTION maintain() RETURNS TRIGGER LANGUAGE plpgsql AS $$ {body} $$;"
    ))
}

const MAINTAIN: &str =
    "CREATE TRIGGER tg BEFORE INSERT OR UPDATE ON t FOR EACH ROW EXECUTE FUNCTION maintain()";

/// Each answer of [`TriggerFacts::is_maintenance_trigger`] is the method's.
#[test]
fn is_maintenance_trigger_answers_as_the_method() {
    let trigger = written(MAINTAIN);
    for body in
        ["BEGIN NEW.w := NEW.id; RETURN NEW; END", "BEGIN RAISE NOTICE 'x'; RETURN NEW; END"]
    {
        let db = maintained(body);
        assert_eq!(
            facts(&db, &trigger).is_maintenance_trigger(&db),
            trigger.is_maintenance_trigger(&db)
        );
    }
}

/// [`TriggerFacts::maintenance_refusal`] names the statement the method names.
#[test]
fn maintenance_refusal_answers_as_the_method() {
    let trigger = written(MAINTAIN);
    let db = maintained("BEGIN NEW.w := 1; RAISE NOTICE 'set'; RETURN NEW; END");
    let refusal = facts(&db, &trigger).maintenance_refusal(&db).expect("t is in the database");
    assert!(refusal.is_some());
    assert_eq!(Ok(refusal), trigger.maintenance_refusal(&db));
}

/// [`TriggerFacts::maintenance_assignments`] yields the method's columns and
/// expressions in order.
#[test]
fn maintenance_assignments_answer_as_the_method() {
    let trigger = written(MAINTAIN);
    let db = maintained(
        "BEGIN NEW.w := NEW.id; IF NEW.id > 5 THEN NEW.id := 5; END IF; RETURN NEW; END",
    );
    let through_facts = pairs(facts(&db, &trigger).maintenance_assignments(&db));
    assert_eq!(through_facts.len(), 2);
    assert_eq!(through_facts, pairs(trigger.maintenance_assignments(&db)));
}

/// [`TriggerFacts::maintenance_undeclared_fields`] lists the method's fields.
#[test]
fn maintenance_undeclared_fields_answer_as_the_method() {
    let trigger = written(MAINTAIN);
    let db = maintained("BEGIN NEW.w := NEW.id; NEW.v := OLD.u; RETURN NEW; END");
    let through_facts = fields(facts(&db, &trigger).maintenance_undeclared_fields(&db));
    assert_eq!(through_facts.len(), 2);
    assert_eq!(through_facts, fields(trigger.maintenance_undeclared_fields(&db)));
}

/// [`TriggerFacts::unconfined_definer_read`] finds the method's read for a
/// statement trigger, a row trigger whose `WHEN` confines it and a deferrable
/// constraint trigger.
#[test]
fn unconfined_definer_read_answers_as_the_method() {
    let db = schema(
        "CREATE ROLE app;
         CREATE ROLE owner;
         CREATE TABLE secrets (tenant INT NOT NULL);
         ALTER TABLE secrets ENABLE ROW LEVEL SECURITY;
         CREATE POLICY visible ON secrets FOR SELECT TO app USING (tenant = 7);
         GRANT SELECT ON secrets TO app;
         CREATE TABLE incoming (tenant INT NOT NULL);
         ALTER TABLE incoming ENABLE ROW LEVEL SECURITY;
         CREATE POLICY accepted ON incoming FOR INSERT TO app WITH CHECK (tenant = 7);
         GRANT INSERT ON incoming TO app;
         CREATE FUNCTION guard() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
             SET search_path = public, pg_temp AS $$
         BEGIN
             IF EXISTS (SELECT 1 FROM public.secrets WHERE tenant = NEW.tenant) THEN
                 RAISE EXCEPTION 'present';
             END IF;
             RETURN NEW;
         END $$;
         ALTER FUNCTION guard() OWNER TO owner;",
    );
    let deployment = deployment();
    let app = ActingRole::Declared(db.role("app").expect("the role exists"));
    let mut answers = Vec::new();
    for sql in [
        "CREATE TRIGGER guard AFTER INSERT ON incoming FOR EACH STATEMENT EXECUTE FUNCTION guard()",
        "CREATE TRIGGER guard BEFORE INSERT ON incoming FOR EACH ROW WHEN (NEW.tenant = 7)
             EXECUTE FUNCTION guard()",
        "CREATE CONSTRAINT TRIGGER guard AFTER INSERT ON incoming DEFERRABLE INITIALLY DEFERRED
             FOR EACH ROW EXECUTE FUNCTION guard()",
    ] {
        let trigger = written(sql);
        for reading in [DefinerReading::Outcome, DefinerReading::Disclosure] {
            let through_facts = facts(&db, &trigger)
                .unconfined_definer_read(&db, &deployment, app, reading)
                .expect("the schema reads")
                .map(|read| described(&read));
            let through_method = trigger
                .unconfined_definer_read(&db, &deployment, app, reading)
                .expect("the schema reads")
                .map(|read| described(&read));
            assert_eq!(through_facts, through_method, "{sql} under {reading:?}");
            answers.push(through_facts);
        }
    }
    assert!(answers.iter().any(Option::is_some));
    assert!(answers.iter().any(Option::is_none));
}

/// Facts whose function the catalog holds raise the relation's error, as the
/// method does.
#[test]
fn missing_relation_errors_once_the_function_is_found() {
    let db = schema(
        "CREATE FUNCTION maintain() RETURNS TRIGGER LANGUAGE plpgsql AS $$
         BEGIN NEW.w := 1; RETURN NEW; END $$;",
    );
    let trigger = written(MAINTAIN);
    let answer = facts(&db, &trigger).is_maintenance_trigger(&db);
    assert!(matches!(answer, Err(LookupError::RelationNotFound { .. })));
    assert_eq!(answer, trigger.is_maintenance_trigger(&db));
}

/// Facts whose table and function the catalog lacks answer without the
/// relation's error, as the methods do.
#[test]
fn missing_function_answers_before_the_relation() {
    let db = schema("CREATE ROLE app;");
    let trigger = written(MAINTAIN);
    let facts = facts(&db, &trigger);
    assert_eq!(facts.is_maintenance_trigger(&db), Ok(false));
    assert_eq!(trigger.is_maintenance_trigger(&db), Ok(false));
    let deployment = deployment();
    let app = ActingRole::Declared(db.role("app").expect("the role exists"));
    let reading = DefinerReading::Outcome;
    assert!(matches!(facts.unconfined_definer_read(&db, &deployment, app, reading), Ok(None)));
    assert!(matches!(trigger.unconfined_definer_read(&db, &deployment, app, reading), Ok(None)));
}
