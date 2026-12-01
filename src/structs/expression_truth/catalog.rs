//! Catalog identities and implementation metadata.

use alloc::{collections::BTreeMap, vec::Vec};
use core::convert::Infallible;

use sqlparser::ast::{ArgMode, BinaryOperator, UnaryOperator};
use sqlparser_expr_eval::{Callee, CastDescription, CastFunctionArity, OperatorDescription};

use super::{
    CastHandle, CatalogType, FunctionHandle, LookupError, OperatorHandle, PgType, TruthContext,
};
use crate::traits::{
    CastLike, CastMethod, CatalogOrigin, DatabaseLike, FunctionLike, OperatorKind, OperatorLike,
};

pub(super) type OperatorMetadata<'a, DB> =
    OperatorDescription<OperatorHandle<'a, DB>, FunctionHandle<'a, DB>, Infallible, CatalogType>;

/// What each cast is to the evaluator, under each type modifier.
pub(super) type CastDescriptions<'a, DB> =
    BTreeMap<(CastHandle<'a, DB>, Option<i32>), Option<CastDescription<FunctionHandle<'a, DB>>>>;

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    pub(super) fn catalog_operator(
        &mut self,
        handle: OperatorHandle<'a, DB>,
    ) -> Option<OperatorMetadata<'a, DB>> {
        if let Some(description) = self.operator_descriptions.get(&handle) {
            return description.clone();
        }
        let description = self.describe_operator(handle);
        self.operator_descriptions.insert(handle, description.clone());
        description
    }

    fn describe_operator(
        &self,
        handle: OperatorHandle<'a, DB>,
    ) -> Option<OperatorMetadata<'a, DB>> {
        let operator = handle.get();
        let result = operator.result_type(self.database)?;
        let returns = super::resolved_type(self.database, &PgType::from_target(&result));
        let implementation = operator.implementation(self.database);
        let known_signature = operator.right_type(self.database).is_some()
            && (operator.kind() == OperatorKind::Prefix
                || operator.left_type(self.database).is_some());
        let builtin_name = (operator.origin(self.database) == CatalogOrigin::Builtin
            && known_signature
            && implementation
                .is_some_and(|function| function.origin(self.database) == CatalogOrigin::Builtin))
        .then(|| operator.builtin_name())
        .flatten();
        let (builtin, unary) = match operator.kind() {
            OperatorKind::Binary => (builtin_name.and_then(binary_operator), None),
            OperatorKind::Prefix => (None, builtin_name.and_then(unary_operator)),
        };
        Some(OperatorDescription {
            builtin,
            unary,
            function: implementation.map(FunctionHandle::new),
            returns,
            negator: operator.negator(self.database).map(OperatorHandle::new),
            families: Vec::new(),
        })
    }

    pub(super) fn catalog_function(
        &mut self,
        handle: FunctionHandle<'a, DB>,
    ) -> Result<Option<Callee<CatalogType>>, LookupError> {
        let function = handle.get();
        self.nested.know(&[function]);
        let address = core::ptr::from_ref(function).addr();
        if let Some(callee) = self.callees.get(&address) {
            return Ok(Some(callee.clone()));
        }
        let callee = self.engine.callee(function, self.database)?;
        self.callees.insert(address, callee.clone());
        Ok(Some(callee))
    }

    pub(super) fn catalog_cast(
        &mut self,
        handle: &CastHandle<'a, DB>,
        typmod: Option<i32>,
    ) -> Result<Option<CastDescription<FunctionHandle<'a, DB>>>, LookupError> {
        let key = (handle.clone(), typmod);
        if let Some(description) = self.cast_descriptions.get(&key) {
            return Ok(description.clone());
        }
        let description = self.describe_cast(handle, typmod)?;
        self.cast_descriptions.insert(key, description.clone());
        Ok(description)
    }

    fn describe_cast(
        &self,
        handle: &CastHandle<'a, DB>,
        typmod: Option<i32>,
    ) -> Result<Option<CastDescription<FunctionHandle<'a, DB>>>, LookupError> {
        if let Some((function, arity, source, target)) = handle.function_conversion() {
            if function.get().origin(self.database) == CatalogOrigin::Builtin
                && let (Some(source), Some(target)) = (source.builtin(), target.builtin())
            {
                return Self::builtin_cast(source, target, typmod).map(Some);
            }
            return Ok(Some(CastDescription::Function { function, arity }));
        }
        let Some(cast) = handle.get() else { return Ok(None) };
        let function = cast.function(self.database);
        let builtin = cast.origin(self.database) == CatalogOrigin::Builtin
            && (cast.method() != CastMethod::Function
                || function.is_some_and(|function| {
                    function.origin(self.database) == CatalogOrigin::Builtin
                }));
        if builtin {
            let source =
                CatalogType::from_pg_type(PgType::from_target(&cast.source_type(self.database)));
            let target =
                CatalogType::from_pg_type(PgType::from_target(&cast.target_type(self.database)));
            if let (Some(source), Some(target)) = (source.builtin(), target.builtin()) {
                return Self::builtin_cast(source, target, typmod).map(Some);
            }
        }
        let Some(function) = function else {
            return Ok(None);
        };
        let arity =
            match function.argument_modes().filter(|mode| !matches!(mode, ArgMode::Out)).count() {
                1 => CastFunctionArity::Value,
                2 => CastFunctionArity::ValueAndTypeModifier,
                3 => CastFunctionArity::ValueTypeModifierAndExplicitFlag,
                _ => return Ok(None),
            };
        Ok(Some(CastDescription::Function { function: FunctionHandle::new(function), arity }))
    }

    fn builtin_cast(
        source: sql_values::postgres::BuiltinType,
        mut target: sql_values::postgres::BuiltinType,
        typmod: Option<i32>,
    ) -> Result<CastDescription<FunctionHandle<'a, DB>>, LookupError> {
        if let Some(modifier) = typmod {
            target = target.with_typmod(modifier).ok_or_else(|| {
                LookupError::InvalidTypeModifier {
                    type_name: target.catalog_name().into(),
                    modifier,
                }
            })?;
        }
        Ok(CastDescription::Builtin { source, target })
    }
}

pub(crate) fn binary_operator(name: &str) -> Option<BinaryOperator> {
    Some(match name {
        "+" => BinaryOperator::Plus,
        "-" => BinaryOperator::Minus,
        "*" => BinaryOperator::Multiply,
        "/" => BinaryOperator::Divide,
        "%" => BinaryOperator::Modulo,
        "||" => BinaryOperator::StringConcat,
        ">" => BinaryOperator::Gt,
        "<" => BinaryOperator::Lt,
        ">=" => BinaryOperator::GtEq,
        "<=" => BinaryOperator::LtEq,
        "=" => BinaryOperator::Eq,
        "<>" => BinaryOperator::NotEq,
        "|" => BinaryOperator::BitwiseOr,
        "&" => BinaryOperator::BitwiseAnd,
        "^" => BinaryOperator::PGExp,
        "#" => BinaryOperator::PGBitwiseXor,
        "<<" => BinaryOperator::PGBitwiseShiftLeft,
        ">>" => BinaryOperator::PGBitwiseShiftRight,
        "&&" => BinaryOperator::PGOverlap,
        "~" => BinaryOperator::PGRegexMatch,
        "~*" => BinaryOperator::PGRegexIMatch,
        "!~" => BinaryOperator::PGRegexNotMatch,
        "!~*" => BinaryOperator::PGRegexNotIMatch,
        "~~" => BinaryOperator::PGLikeMatch,
        "~~*" => BinaryOperator::PGILikeMatch,
        "!~~" => BinaryOperator::PGNotLikeMatch,
        "!~~*" => BinaryOperator::PGNotILikeMatch,
        "^@" => BinaryOperator::PGStartsWith,
        "->" => BinaryOperator::Arrow,
        "->>" => BinaryOperator::LongArrow,
        "#>" => BinaryOperator::HashArrow,
        "#>>" => BinaryOperator::HashLongArrow,
        "@@" => BinaryOperator::AtAt,
        "@>" => BinaryOperator::AtArrow,
        "<@" => BinaryOperator::ArrowAt,
        "#-" => BinaryOperator::HashMinus,
        "@?" => BinaryOperator::AtQuestion,
        "?" => BinaryOperator::Question,
        "?&" => BinaryOperator::QuestionAnd,
        "?|" => BinaryOperator::QuestionPipe,
        "##" => BinaryOperator::DoubleHash,
        "<->" => BinaryOperator::LtDashGt,
        "&<" => BinaryOperator::AndLt,
        "&>" => BinaryOperator::AndGt,
        "<<|" => BinaryOperator::LtLtPipe,
        "|>>" => BinaryOperator::PipeGtGt,
        "&<|" => BinaryOperator::AndLtPipe,
        "|&>" => BinaryOperator::PipeAndGt,
        "<^" => BinaryOperator::LtCaret,
        ">^" => BinaryOperator::GtCaret,
        "?#" => BinaryOperator::QuestionHash,
        "?-" => BinaryOperator::QuestionDash,
        "?-|" => BinaryOperator::QuestionDashPipe,
        "?||" => BinaryOperator::QuestionDoublePipe,
        "@" => BinaryOperator::At,
        "~=" => BinaryOperator::TildeEq,
        _ => return None,
    })
}

fn unary_operator(name: &str) -> Option<UnaryOperator> {
    Some(match name {
        "-" => UnaryOperator::Minus,
        "+" => UnaryOperator::Plus,
        "~" => UnaryOperator::BitwiseNot,
        "@" => UnaryOperator::PGAbs,
        "|/" => UnaryOperator::PGSquareRoot,
        "||/" => UnaryOperator::PGCubeRoot,
        "!!" => UnaryOperator::PGPrefixFactorial,
        "@-@" => UnaryOperator::AtDashAt,
        "@@" => UnaryOperator::DoubleAt,
        "#" => UnaryOperator::Hash,
        "?-" => UnaryOperator::QuestionDash,
        "?|" => UnaryOperator::QuestionPipe,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;
    use crate::{
        structs::{ParseOptions, ParserDB, PostgresCatalog, PostgresCatalogCast, TargetName},
        traits::CastContext,
    };

    #[test]
    fn declared_operator_keeps_function_identity() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE FUNCTION public.same(boolean, boolean) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT false';
             CREATE OPERATOR public.= (FUNCTION = public.same, LEFTARG = boolean, RIGHTARG = boolean);",
        ).expect("catalog parses");
        let operator = database
            .operators()
            .expect("operators")
            .find(|operator| operator.target_name().schema() == Some("public"))
            .expect("declared operator");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let description =
            context.catalog_operator(OperatorHandle::new(operator)).expect("operator description");
        assert!(description.builtin.is_none());
        assert!(description.function.is_some());
        assert_eq!(operator.origin(&database), CatalogOrigin::Declared);
    }

    #[test]
    fn declared_cast_between_builtins_keeps_function_identity() {
        let source = TargetName::new("int4", false).with_schema("pg_catalog", false);
        let cast = PostgresCatalogCast::through_function(
            source.clone(),
            TargetName::new("uuid", false).with_schema("pg_catalog", false),
            CastContext::Explicit,
            TargetName::new("convert", false).with_schema("public", false),
            [source],
        );
        let database = ParseOptions::default()
            .with_postgres_catalog(PostgresCatalog::default().with_cast(cast))
            .parse::<PostgreSqlDialect>(
                "CREATE FUNCTION public.convert(integer) RETURNS uuid LANGUAGE sql IMMUTABLE AS 'SELECT ''00000000-0000-0000-0000-000000000000''::uuid';",
            ).expect("catalog parses");
        let cast = database
            .casts()
            .expect("casts")
            .find(|cast| cast.origin(&database) == CatalogOrigin::Declared)
            .expect("declared cast");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let description = context
            .catalog_cast(&CastHandle::new(cast, &database), None)
            .expect("cast metadata")
            .expect("cast description");
        assert!(matches!(description, CastDescription::Function { function, .. }
            if function.get().target_name().schema() == Some("public")));
    }

    #[test]
    fn function_only_cast_matches_live_row() {
        let source = TargetName::new("int4", false).with_schema("pg_catalog", false);
        let cast = PostgresCatalogCast::through_function(
            source.clone(),
            TargetName::new("text", false).with_schema("pg_catalog", false),
            CastContext::Assignment,
            TargetName::new("altered", false).with_schema("public", false),
            [source],
        );
        let database = ParseOptions::default()
            .with_postgres_catalog(PostgresCatalog::default().with_cast(cast))
            .parse::<PostgreSqlDialect>(
                "CREATE FUNCTION public.altered(integer) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT 'changed'::text $$;",
            ).expect("catalog parses");
        let cast = database
            .casts()
            .expect("casts")
            .find(|cast| cast.origin(&database) == CatalogOrigin::Declared)
            .expect("cast");
        let function = cast.function(&database).expect("function");
        let stored = CastHandle::from_function(
            FunctionHandle::new(function),
            CastFunctionArity::Value,
            sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Integer),
            sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Text),
        );
        assert_eq!(stored, CastHandle::new(cast, &database));
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        assert!(matches!(
            context.catalog_cast(&stored, None).expect("description"),
            Some(CastDescription::Function { .. })
        ));
    }

    #[test]
    fn function_conversion_without_cast_row() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE FUNCTION public.altered(integer) RETURNS text LANGUAGE sql IMMUTABLE AS $$ SELECT 'changed'::text $$;",
        ).expect("catalog parses");
        let function =
            database.functions().find(|function| function.name() == "altered").expect("function");
        assert!(!database.casts().expect("casts").any(|cast| {
            cast.function(&database).is_some_and(|candidate| core::ptr::eq(candidate, function))
        }));
        let target = sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Text);
        let conversion = sqlparser_expr_eval::Coercion {
            target: target.clone(),
            steps: alloc::vec![sqlparser_expr_eval::CoercionStep::Function(
                CastHandle::from_function(
                    FunctionHandle::new(function),
                    CastFunctionArity::Value,
                    sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Integer),
                    target,
                )
            )],
        };
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let expression = sqlparser::parser::Parser::new(&PostgreSqlDialect {})
            .try_with_sql("7")
            .expect("sql")
            .parse_expr()
            .expect("expression");
        let value = sqlparser_expr_eval::evaluate(
            &expression,
            &PostgreSqlDialect {},
            &sqlparser_expr_eval::PostgreSqlOptions::default(),
            &mut context,
            &sqlparser_expr_eval::Guarantees::new(),
        )
        .expect("value");
        let converted =
            sqlparser_expr_eval::coerce(&mut context, value, &conversion).expect("conversion");
        assert_eq!(
            converted.constant_value(),
            Some(&sql_values::postgres::PgValue::Text("changed".into()))
        );
    }

    #[test]
    fn catalog_function_registers_its_body() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE FUNCTION public.answer() RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true';",
        )
        .expect("catalog parses");
        let function =
            database.functions().find(|function| function.name() == "answer").expect("function");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let callee = context
            .catalog_function(FunctionHandle::new(function))
            .expect("function metadata")
            .expect("callee");
        let value = context.body_value(&callee, &[]).expect("body evaluates").expect("body value");
        assert_eq!(value.outcomes(), sqlparser_expr_eval::Outcomes::TRUE);
        assert!(!value.may_raise());
    }

    #[test]
    fn declared_pg_catalog_function_is_not_builtin() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE OR REPLACE FUNCTION pg_catalog.lower(text) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT $1';",
        ).expect("catalog parses");
        let function = database
            .functions()
            .find(|function| {
                function.name() == "lower" && function.origin(&database) == CatalogOrigin::Declared
            })
            .expect("declared function");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let description = context
            .catalog_function(FunctionHandle::new(function))
            .expect("function metadata")
            .expect("function description");
        assert!(description.builtin.is_none());
    }

    #[test]
    fn builtin_boolean_operator_retains_catalog_relationships() {
        let database = ParserDB::parse::<PostgreSqlDialect>("").expect("catalog parses");
        let operator = database
            .operators()
            .expect("operators")
            .find(|operator| {
                operator.builtin_name() == Some("=")
                    && operator.left_type(&database).is_some_and(|target| target.name() == "bool")
                    && operator.right_type(&database).is_some_and(|target| target.name() == "bool")
            })
            .expect("boolean equality");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let description =
            context.catalog_operator(OperatorHandle::new(operator)).expect("operator description");
        assert_eq!(description.builtin, Some(BinaryOperator::Eq));
        assert!(description.function.is_some());
        assert!(description.negator.is_some());
        assert_eq!(description.families, []);
    }

    #[test]
    fn builtin_overload_keeps_provenance_when_another_overload_is_declared() {
        let database = ParserDB::parse::<PostgreSqlDialect>(
            "CREATE FUNCTION pg_catalog.lower(integer) RETURNS integer LANGUAGE sql IMMUTABLE AS 'SELECT $1';",
        ).expect("catalog parses");
        let functions: Vec<_> =
            database.functions().filter(|function| function.name() == "lower").collect();
        assert!(
            functions.iter().any(|function| function.origin(&database) == CatalogOrigin::Builtin)
        );
        assert!(
            functions.iter().any(|function| function.origin(&database) == CatalogOrigin::Declared)
        );
    }

    #[test]
    fn builtin_length_cast_decodes_modifier() {
        let database = ParserDB::parse::<PostgreSqlDialect>("").expect("catalog parses");
        let cast = database
            .casts()
            .expect("casts")
            .find(|cast| {
                cast.source_type(&database).name() == "varchar"
                    && cast.target_type(&database).name() == "varchar"
            })
            .expect("varchar length cast");
        let stored = CastHandle::from_function(
            FunctionHandle::new(cast.function(&database).expect("cast function")),
            CastFunctionArity::ValueTypeModifierAndExplicitFlag,
            sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Varchar(None)),
            sqlparser_expr_eval::Type::Builtin(sql_values::postgres::BuiltinType::Varchar(None)),
        );
        assert_eq!(stored, CastHandle::new(cast, &database));
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let description = context
            .catalog_cast(&CastHandle::new(cast, &database), Some(7))
            .expect("cast metadata")
            .expect("cast description");
        assert!(matches!(description, CastDescription::Builtin { target, .. }
            if target.typmod() == 7));
        let stored_description =
            context.catalog_cast(&stored, Some(7)).expect("metadata").expect("description");
        assert!(
            matches!(stored_description, CastDescription::Builtin { target, .. } if target.typmod() == 7)
        );
        for modifier in [9, 7, 9] {
            let description = context
                .catalog_cast(&stored, Some(modifier))
                .expect("metadata")
                .expect("description");
            assert!(matches!(description, CastDescription::Builtin { target, .. }
                if target.typmod() == modifier));
        }
    }

    #[test]
    fn cast_rows_preserve_function_arity() {
        use sqlparser_expr_eval::Context;
        for (arguments, expected) in [
            ("integer", Some(CastFunctionArity::Value)),
            ("integer, integer", Some(CastFunctionArity::ValueAndTypeModifier)),
            (
                "integer, integer, boolean",
                Some(CastFunctionArity::ValueTypeModifierAndExplicitFlag),
            ),
            ("integer, integer, boolean, boolean", None),
        ] {
            let cast = PostgresCatalogCast::through_function(
                TargetName::new("int4", false),
                TargetName::new("text", false),
                CastContext::Explicit,
                TargetName::new("convert", false).with_schema("public", false),
                arguments.split(", ").map(|argument| {
                    TargetName::new(if argument == "integer" { "int4" } else { "bool" }, false)
                }),
            );
            let database = ParseOptions::default()
                .with_postgres_catalog(PostgresCatalog::default().with_cast(cast))
                .parse::<PostgreSqlDialect>(&alloc::format!(
                    "CREATE FUNCTION public.convert({arguments}) RETURNS text LANGUAGE sql IMMUTABLE AS 'SELECT ''converted''';"
                )).expect("catalog");
            let cast = database
                .casts()
                .expect("casts")
                .find(|cast| cast.origin(&database) == CatalogOrigin::Declared)
                .expect("cast");
            let mut context =
                TruthContext::new(&database, database.identifier_case(), None).expect("context");
            let description =
                Context::cast(&mut context, &CastHandle::catalog(cast), None).expect("metadata");
            if let Some(expected) = expected {
                assert!(matches!(
                    description,
                    Some(CastDescription::Function { function, arity })
                        if arity == expected && function.get().name() == "convert"
                ));
            } else {
                assert!(description.is_none());
                assert!(CastHandle::new(cast, &database).get().is_some());
            }
        }
    }

    #[test]
    fn cast_without_implementation_has_no_description() {
        use sqlparser_expr_eval::Context;
        let cast = PostgresCatalogCast::binary_coercible(
            TargetName::new("mood", false).with_schema("public", false),
            TargetName::new("text", false),
            CastContext::Explicit,
        );
        let database = ParseOptions::default()
            .with_postgres_catalog(PostgresCatalog::default().with_cast(cast))
            .parse::<PostgreSqlDialect>("CREATE TYPE public.mood AS ENUM ('happy');")
            .expect("catalog");
        let cast = database
            .casts()
            .expect("casts")
            .find(|cast| cast.origin(&database) == CatalogOrigin::Declared)
            .expect("cast");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        assert!(
            Context::cast(&mut context, &CastHandle::new(cast, &database), None)
                .expect("metadata")
                .is_none()
        );
    }

    #[test]
    fn builtin_row_checks_implementation_and_modifier() {
        use sqlparser_expr_eval::Context;
        let database = ParserDB::parse::<PostgreSqlDialect>("").expect("catalog");
        let cast = database
            .casts()
            .expect("casts")
            .find(|cast| {
                cast.source_type(&database).name() == "varchar"
                    && cast.target_type(&database).name() == "varchar"
            })
            .expect("cast");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        let handle = CastHandle::catalog(cast);
        assert!(matches!(Context::cast(&mut context, &handle, Some(7)).expect("metadata"),
            Some(CastDescription::Builtin { target, .. }) if target.typmod() == 7));
        assert!(matches!(
            Context::cast(&mut context, &handle, Some(0)),
            Err(LookupError::InvalidTypeModifier { modifier: 0, .. })
        ));
    }

    #[test]
    fn operator_spellings_retain_semantics() {
        use sqlparser_expr_eval::Context;
        let database = ParserDB::parse::<PostgreSqlDialect>("").expect("catalog");
        let mut context =
            TruthContext::new(&database, database.identifier_case(), None).expect("context");
        for (name, expected) in [
            ("|", BinaryOperator::BitwiseOr),
            ("&", BinaryOperator::BitwiseAnd),
            ("#", BinaryOperator::PGBitwiseXor),
            ("<<", BinaryOperator::PGBitwiseShiftLeft),
            (">>", BinaryOperator::PGBitwiseShiftRight),
            ("~*", BinaryOperator::PGRegexIMatch),
            ("^@", BinaryOperator::PGStartsWith),
            ("->", BinaryOperator::Arrow),
            ("->>", BinaryOperator::LongArrow),
            ("#>", BinaryOperator::HashArrow),
            ("#>>", BinaryOperator::HashLongArrow),
            ("@@", BinaryOperator::AtAt),
            ("#-", BinaryOperator::HashMinus),
            ("@?", BinaryOperator::AtQuestion),
            ("?", BinaryOperator::Question),
            ("?&", BinaryOperator::QuestionAnd),
            ("?|", BinaryOperator::QuestionPipe),
            ("##", BinaryOperator::DoubleHash),
            ("<->", BinaryOperator::LtDashGt),
            ("&<", BinaryOperator::AndLt),
            ("&>", BinaryOperator::AndGt),
            ("<<|", BinaryOperator::LtLtPipe),
            ("|>>", BinaryOperator::PipeGtGt),
            ("&<|", BinaryOperator::AndLtPipe),
            ("|&>", BinaryOperator::PipeAndGt),
            ("<^", BinaryOperator::LtCaret),
            (">^", BinaryOperator::GtCaret),
            ("?#", BinaryOperator::QuestionHash),
            ("?-", BinaryOperator::QuestionDash),
            ("?-|", BinaryOperator::QuestionDashPipe),
            ("?||", BinaryOperator::QuestionDoublePipe),
            ("~=", BinaryOperator::TildeEq),
        ] {
            let operator = database
                .operators()
                .expect("operators")
                .find(|operator| {
                    operator.builtin_name() == Some(name) && operator.kind() == OperatorKind::Binary
                })
                .expect("builtin binary operator");
            let description = Context::operator(&mut context, &OperatorHandle::new(operator))
                .expect("metadata")
                .expect("operator");
            assert_eq!(description.builtin, Some(expected), "{name}");
        }
        assert_eq!(binary_operator("custom"), None);
        assert_eq!(binary_operator("@"), Some(BinaryOperator::At));
        for (name, expected) in [
            ("+", UnaryOperator::Plus),
            ("~", UnaryOperator::BitwiseNot),
            ("@", UnaryOperator::PGAbs),
            ("|/", UnaryOperator::PGSquareRoot),
            ("||/", UnaryOperator::PGCubeRoot),
            ("!!", UnaryOperator::PGPrefixFactorial),
            ("@-@", UnaryOperator::AtDashAt),
            ("@@", UnaryOperator::DoubleAt),
            ("#", UnaryOperator::Hash),
            ("?-", UnaryOperator::QuestionDash),
            ("?|", UnaryOperator::QuestionPipe),
        ] {
            let operator = database
                .operators()
                .expect("operators")
                .find(|operator| {
                    operator.builtin_name() == Some(name) && operator.kind() == OperatorKind::Prefix
                })
                .expect("builtin prefix operator");
            let description = Context::operator(&mut context, &OperatorHandle::new(operator))
                .expect("metadata")
                .expect("operator");
            assert_eq!(description.unary, Some(expected), "{name}");
        }
        assert_eq!(unary_operator("custom"), None);
    }
}
