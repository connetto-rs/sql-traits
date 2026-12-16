//! Catalog identities carried by expression evaluation.

use alloc::borrow::Cow;
use core::{cmp::Ordering, fmt};

use sql_values::postgres::BuiltinType;
use sqlparser_expr_eval::{CastFunctionArity, Type};

use crate::{
    structs::TargetName,
    traits::{CastLike, CastMethod, DatabaseLike, FunctionLike},
    utils::{identifier_resolution::stored_identifier, postgres_types::PgType},
};

/// An owned catalog type identity.
#[derive(Clone, Debug, Eq)]
pub struct CatalogType(PgType);

impl CatalogType {
    /// Identifies a non-built-in catalog type by its qualified name.
    ///
    /// Unquoted identifiers are folded as in PostgreSQL declarations.
    /// Built-in types use `Type::Builtin` with a `BuiltinType` instead.
    ///
    /// ```
    /// use sql_traits::structs::{CatalogType, TargetName};
    ///
    /// let folded = CatalogType::new(&TargetName::new("MOOD", false).with_schema("PUBLIC", false));
    /// let stored = CatalogType::new(&TargetName::new("mood", true).with_schema("public", true));
    /// assert_eq!(folded, stored);
    /// ```
    #[must_use]
    pub fn new(name: &TargetName<'_>) -> Self {
        let stored_name = stored_identifier(name.name(), name.name_is_quoted());
        let stored_schema =
            name.schema().map(|schema| stored_identifier(schema, name.schema_is_quoted()));
        let normalized = TargetName::new(&stored_name, true);
        let normalized = match stored_schema.as_deref() {
            Some(schema) => normalized.with_schema(schema, true),
            None => normalized,
        };
        Self(PgType::Named(normalized.into_owned()))
    }

    /// Returns the array identity over this catalog type.
    ///
    /// PostgreSQL array dimensions do not create distinct types.
    ///
    /// ```
    /// use sql_traits::structs::{CatalogType, TargetName};
    ///
    /// let element = CatalogType::new(&TargetName::new("mood", true).with_schema("public", true));
    /// let array = element.clone().array();
    /// assert_ne!(element, array);
    /// assert_eq!(array.clone().array(), array);
    /// ```
    #[must_use]
    pub fn array(self) -> Self {
        Self(self.0.array())
    }

    /// Returns the type's catalog spelling in `database`.
    #[must_use]
    pub fn type_name<'db, DB: DatabaseLike>(
        &self,
        database: &'db DB,
    ) -> Option<crate::structs::TargetName<'db>> {
        crate::utils::coercion::type_name(database, &self.0)
    }

    pub(crate) const fn pg_type(&self) -> &PgType {
        &self.0
    }

    pub(crate) fn from_pg_type(pg_type: PgType) -> Type<Self> {
        match builtin(&pg_type) {
            Some(builtin) => Type::Builtin(builtin),
            None => Type::Catalog(Self(pg_type)),
        }
    }

    pub(crate) fn to_pg_type(identity: &Type<Self>) -> PgType {
        match identity {
            Type::Builtin(builtin) => {
                if let Some(element) = builtin
                    .catalog_name()
                    .strip_prefix('_')
                    .and_then(BuiltinType::from_catalog_name)
                    && *builtin != BuiltinType::RecordArray
                {
                    PgType::Catalog(array_modifier(*builtin, element)).array()
                } else {
                    PgType::Catalog(*builtin)
                }
            }
            Type::Catalog(handle) => handle.0.clone(),
        }
    }
}

impl From<PgType> for CatalogType {
    fn from(pg_type: PgType) -> Self {
        Self(pg_type)
    }
}

impl From<CatalogType> for PgType {
    fn from(handle: CatalogType) -> Self {
        handle.0
    }
}

impl PartialEq for CatalogType {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl PartialOrd for CatalogType {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for CatalogType {
    fn cmp(&self, other: &Self) -> Ordering {
        compare(&self.0, &other.0)
    }
}

fn builtin(pg_type: &PgType) -> Option<BuiltinType> {
    match pg_type {
        PgType::Catalog(builtin) => Some(*builtin),
        PgType::Array(element) => {
            let PgType::Catalog(element) = &**element else { return None };
            BuiltinType::ALL
                .iter()
                .copied()
                .find(|builtin| {
                    builtin.catalog_name().strip_prefix('_') == Some(element.catalog_name())
                })
                .map(|array| array_modifier(*element, array))
        }
        PgType::Named(_) | PgType::Other(_) => None,
    }
}

fn array_modifier(source: BuiltinType, target: BuiltinType) -> BuiltinType {
    use BuiltinType::{
        Bit, BitArray, Bpchar, BpcharArray, Interval, IntervalArray, Numeric, NumericArray, Time,
        TimeArray, TimeTz, TimeTzArray, Timestamp, TimestampArray, TimestampTz, TimestampTzArray,
        Varbit, VarbitArray, Varchar, VarcharArray,
    };
    match (source, target) {
        (Bit(modifier), BitArray(_)) => BitArray(modifier),
        (BitArray(modifier), Bit(_)) => Bit(modifier),
        (Bpchar(modifier), BpcharArray(_)) => BpcharArray(modifier),
        (BpcharArray(modifier), Bpchar(_)) => Bpchar(modifier),
        (Interval(modifier), IntervalArray(_)) => IntervalArray(modifier),
        (IntervalArray(modifier), Interval(_)) => Interval(modifier),
        (Numeric(modifier), NumericArray(_)) => NumericArray(modifier),
        (NumericArray(modifier), Numeric(_)) => Numeric(modifier),
        (Time(modifier), TimeArray(_)) => TimeArray(modifier),
        (TimeArray(modifier), Time(_)) => Time(modifier),
        (TimeTz(modifier), TimeTzArray(_)) => TimeTzArray(modifier),
        (TimeTzArray(modifier), TimeTz(_)) => TimeTz(modifier),
        (Timestamp(modifier), TimestampArray(_)) => TimestampArray(modifier),
        (TimestampArray(modifier), Timestamp(_)) => Timestamp(modifier),
        (TimestampTz(modifier), TimestampTzArray(_)) => TimestampTzArray(modifier),
        (TimestampTzArray(modifier), TimestampTz(_)) => TimestampTz(modifier),
        (Varbit(modifier), VarbitArray(_)) => VarbitArray(modifier),
        (VarbitArray(modifier), Varbit(_)) => Varbit(modifier),
        (Varchar(modifier), VarcharArray(_)) => VarcharArray(modifier),
        (VarcharArray(modifier), Varchar(_)) => Varchar(modifier),
        _ => target,
    }
}

fn compare(left: &PgType, right: &PgType) -> Ordering {
    let rank = |identity: &PgType| {
        match identity {
            PgType::Catalog(_) => 0,
            PgType::Array(_) => 1,
            PgType::Named(_) => 2,
            PgType::Other(_) => 3,
        }
    };
    match (left, right) {
        (PgType::Catalog(left), PgType::Catalog(right)) => {
            (left.oid(), left.typmod()).cmp(&(right.oid(), right.typmod()))
        }
        (PgType::Array(left), PgType::Array(right)) => compare(left, right),
        (PgType::Named(left), PgType::Named(right)) => left.cmp(right),
        (PgType::Other(left), PgType::Other(right)) => left.cmp(right),
        _ => rank(left).cmp(&rank(right)),
    }
}

macro_rules! catalog_handle {
    ($name:ident, $object:ident, $description:literal) => {
        #[doc = $description]
        pub struct $name<'db, DB: DatabaseLike>(&'db DB::$object);

        impl<'db, DB: DatabaseLike> $name<'db, DB> {
            /// Borrows a catalog object.
            #[must_use]
            pub const fn new(object: &'db DB::$object) -> Self {
                Self(object)
            }

            /// Returns the borrowed catalog object.
            #[must_use]
            pub const fn get(&self) -> &'db DB::$object {
                self.0
            }
        }

        #[expect(
            clippy::expl_impl_clone_on_copy,
            reason = "Deriving `Clone` would require the database to implement `Clone`."
        )]
        impl<DB: DatabaseLike> Clone for $name<'_, DB> {
            fn clone(&self) -> Self {
                *self
            }
        }

        impl<DB: DatabaseLike> Copy for $name<'_, DB> {}

        impl<DB: DatabaseLike> fmt::Debug for $name<'_, DB> {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter
                    .debug_tuple(stringify!($name))
                    .field(&core::ptr::from_ref(self.0))
                    .finish()
            }
        }

        impl<DB: DatabaseLike> PartialEq for $name<'_, DB> {
            fn eq(&self, other: &Self) -> bool {
                core::ptr::eq(self.0, other.0)
            }
        }

        impl<DB: DatabaseLike> Eq for $name<'_, DB> {}

        impl<DB: DatabaseLike> PartialOrd for $name<'_, DB> {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl<DB: DatabaseLike> Ord for $name<'_, DB> {
            fn cmp(&self, other: &Self) -> Ordering {
                core::ptr::from_ref(self.0).cmp(&core::ptr::from_ref(other.0))
            }
        }
    };
}

/// A catalog conversion identified by its implementation and endpoint types.
pub struct CastHandle<'db, DB: DatabaseLike>(CastIdentity<'db, DB>);

enum CastIdentity<'db, DB: DatabaseLike> {
    Catalog(&'db DB::Cast),
    Function {
        function: FunctionHandle<'db, DB>,
        arity: CastFunctionArity,
        source: Type<CatalogType>,
        target: Type<CatalogType>,
    },
}

impl<'db, DB: DatabaseLike> CastHandle<'db, DB> {
    /// Identifies a catalog cast by its selected implementation.
    #[must_use]
    pub fn new(cast: &'db DB::Cast, database: &'db DB) -> Self {
        if cast.method() == CastMethod::Function
            && let Some(function) = cast.function(database)
        {
            let arity = match function
                .argument_modes()
                .filter(|mode| !matches!(mode, sqlparser::ast::ArgMode::Out))
                .count()
            {
                1 => Some(CastFunctionArity::Value),
                2 => Some(CastFunctionArity::ValueAndTypeModifier),
                3 => Some(CastFunctionArity::ValueTypeModifierAndExplicitFlag),
                _ => None,
            };
            if let Some(arity) = arity {
                return Self::from_function(
                    FunctionHandle::new(function),
                    arity,
                    CatalogType::from_pg_type(PgType::from_target(&cast.source_type(database))),
                    CatalogType::from_pg_type(PgType::from_target(&cast.target_type(database))),
                );
            }
        }
        Self(CastIdentity::Catalog(cast))
    }

    /// Identifies a stored function conversion independently of a cast row.
    #[must_use]
    pub const fn from_function(
        function: FunctionHandle<'db, DB>,
        arity: CastFunctionArity,
        source: Type<CatalogType>,
        target: Type<CatalogType>,
    ) -> Self {
        Self(CastIdentity::Function { function, arity, source, target })
    }

    /// Identifies a catalog cast by its row, as [`Self::new`] does a cast it
    /// gives no function identity.
    pub(crate) const fn catalog(cast: &'db DB::Cast) -> Self {
        Self(CastIdentity::Catalog(cast))
    }

    /// Returns the catalog row for a conversion without a function identity.
    #[must_use]
    pub const fn get(&self) -> Option<&'db DB::Cast> {
        match self.0 {
            CastIdentity::Catalog(cast) => Some(cast),
            CastIdentity::Function { .. } => None,
        }
    }

    /// Returns the conversion's input type.
    #[must_use]
    pub fn source_type(&self, database: &DB) -> Cow<'_, Type<CatalogType>> {
        match &self.0 {
            CastIdentity::Catalog(cast) => {
                Cow::Owned(CatalogType::from_pg_type(PgType::from_target(
                    &cast.source_type(database),
                )))
            }
            CastIdentity::Function { source, .. } => Cow::Borrowed(source),
        }
    }

    /// Returns the conversion's output type.
    #[must_use]
    pub fn target_type(&self, database: &DB) -> Cow<'_, Type<CatalogType>> {
        match &self.0 {
            CastIdentity::Catalog(cast) => {
                Cow::Owned(CatalogType::from_pg_type(PgType::from_target(
                    &cast.target_type(database),
                )))
            }
            CastIdentity::Function { target, .. } => Cow::Borrowed(target),
        }
    }

    pub(crate) fn function_conversion(&self) -> Option<FunctionConversion<'_, 'db, DB>> {
        match &self.0 {
            CastIdentity::Function { function, arity, source, target } => {
                Some((*function, *arity, source, target))
            }
            CastIdentity::Catalog(_) => None,
        }
    }
}

type FunctionConversion<'handle, 'db, DB> = (
    FunctionHandle<'db, DB>,
    CastFunctionArity,
    &'handle Type<CatalogType>,
    &'handle Type<CatalogType>,
);

impl<DB: DatabaseLike> Clone for CastHandle<'_, DB> {
    fn clone(&self) -> Self {
        match &self.0 {
            CastIdentity::Catalog(cast) => Self(CastIdentity::Catalog(*cast)),
            CastIdentity::Function { function, arity, source, target } => {
                Self::from_function(*function, *arity, source.clone(), target.clone())
            }
        }
    }
}

impl<DB: DatabaseLike> fmt::Debug for CastHandle<'_, DB> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            CastIdentity::Catalog(cast) => {
                formatter.debug_tuple("CastHandle").field(&core::ptr::from_ref(*cast)).finish()
            }
            CastIdentity::Function { function, arity, source, target } => {
                formatter
                    .debug_struct("CastHandle")
                    .field("function", function)
                    .field("arity", arity)
                    .field("source", source)
                    .field("target", target)
                    .finish()
            }
        }
    }
}

impl<DB: DatabaseLike> PartialEq for CastHandle<'_, DB> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl<DB: DatabaseLike> Eq for CastHandle<'_, DB> {}

impl<DB: DatabaseLike> PartialOrd for CastHandle<'_, DB> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl<DB: DatabaseLike> Ord for CastHandle<'_, DB> {
    fn cmp(&self, other: &Self) -> Ordering {
        match (&self.0, &other.0) {
            (CastIdentity::Catalog(left), CastIdentity::Catalog(right)) => {
                core::ptr::from_ref(*left).cmp(&core::ptr::from_ref(*right))
            }
            (CastIdentity::Catalog(_), CastIdentity::Function { .. }) => Ordering::Less,
            (CastIdentity::Function { .. }, CastIdentity::Catalog(_)) => Ordering::Greater,
            (
                CastIdentity::Function {
                    function: left,
                    arity: left_arity,
                    source: left_source,
                    target: left_target,
                },
                CastIdentity::Function {
                    function: right,
                    arity: right_arity,
                    source: right_source,
                    target: right_target,
                },
            ) => {
                (left, *left_arity as u8)
                    .cmp(&(right, *right_arity as u8))
                    .then_with(|| compare_types(left_source, right_source))
                    .then_with(|| compare_types(left_target, right_target))
            }
        }
    }
}

fn compare_types(left: &Type<CatalogType>, right: &Type<CatalogType>) -> Ordering {
    match (left, right) {
        (Type::Builtin(left), Type::Builtin(right)) => {
            (left.oid(), left.typmod()).cmp(&(right.oid(), right.typmod()))
        }
        (Type::Catalog(left), Type::Catalog(right)) => left.cmp(right),
        (Type::Builtin(_), Type::Catalog(_)) => Ordering::Less,
        (Type::Catalog(_), Type::Builtin(_)) => Ordering::Greater,
    }
}

catalog_handle!(
    OperatorHandle,
    Operator,
    "An operator identified by its catalog object's address."
);
catalog_handle!(FunctionHandle, Function, "A function identified by its catalog object's address.");

#[cfg(test)]
mod tests {
    use sqlparser::dialect::PostgreSqlDialect;

    use super::*;
    use crate::structs::ParserDB;

    #[test]
    fn cast_handles_expose_catalog_and_function_types() {
        let database = ParserDB::<PostgreSqlDialect>::parse("").unwrap();
        let casts = database.casts().unwrap();
        let mut catalog = false;
        let mut function = false;
        for cast in casts {
            let handle = CastHandle::new(cast, &database);
            assert_eq!(
                handle.source_type(&database).as_ref(),
                &CatalogType::from_pg_type(PgType::from_target(&cast.source_type(&database)))
            );
            assert_eq!(
                handle.target_type(&database).as_ref(),
                &CatalogType::from_pg_type(PgType::from_target(&cast.target_type(&database)))
            );
            catalog |= handle.get().is_some();
            function |= handle.get().is_none();
        }
        assert!(catalog && function);
    }

    #[test]
    fn array_modifiers_survive_both_conversions() {
        for (element, array, modifier) in [
            (BuiltinType::Bit(None), BuiltinType::BitArray(None), 7),
            (BuiltinType::Bpchar(None), BuiltinType::BpcharArray(None), 11),
            (
                BuiltinType::from_catalog_name("interval").expect("interval"),
                BuiltinType::from_catalog_name("_interval").expect("interval array"),
                0x7fff_0003,
            ),
            (BuiltinType::Numeric(None), BuiltinType::NumericArray(None), (8 << 16) + 6),
            (BuiltinType::Time(None), BuiltinType::TimeArray(None), 3),
            (BuiltinType::TimeTz(None), BuiltinType::TimeTzArray(None), 3),
            (BuiltinType::Timestamp(None), BuiltinType::TimestampArray(None), 3),
            (BuiltinType::TimestampTz(None), BuiltinType::TimestampTzArray(None), 3),
            (BuiltinType::Varbit(None), BuiltinType::VarbitArray(None), 7),
            (BuiltinType::Varchar(None), BuiltinType::VarcharArray(None), 11),
        ] {
            let element = element.with_typmod(modifier).expect("element modifier");
            let array = array.with_typmod(modifier).expect("array modifier");
            let identity = CatalogType::from_pg_type(PgType::Catalog(element).array());
            assert_eq!(identity, Type::Builtin(array));
            assert_eq!(CatalogType::to_pg_type(&identity), PgType::Catalog(element).array());
        }
    }

    #[test]
    fn type_order_distinguishes_names_and_opaque_types() {
        let earlier = CatalogType::new(&TargetName::new("alpha", false));
        let later = CatalogType::new(&TargetName::new("beta", false));
        assert!(earlier < later);
        assert_eq!(PgType::from(earlier.clone()), earlier.pg_type().clone());
        let first = CatalogType::from(PgType::Other("alpha".into()));
        let second = CatalogType::from(PgType::Other("beta".into()));
        assert!(earlier < first);
        assert!(first < second);
        assert!(second > later);
    }

    #[test]
    fn conversion_order_distinguishes_endpoint_types() {
        let database = ParserDB::<PostgreSqlDialect>::parse("").expect("catalog");
        let function = FunctionHandle::<ParserDB<PostgreSqlDialect>>::new(
            database.functions().next().expect("function"),
        );
        let identities = [
            Type::Builtin(BuiltinType::Integer),
            Type::Catalog(CatalogType::new(&TargetName::new("alpha", false))),
            Type::Catalog(CatalogType::new(&TargetName::new("beta", false))),
        ];
        for pair in identities.windows(2) {
            for source_changes in [false, true] {
                let conversion = |identity: &Type<CatalogType>| {
                    CastHandle::from_function(
                        function,
                        CastFunctionArity::Value,
                        if source_changes { identity.clone() } else { identities[0].clone() },
                        if source_changes { identities[0].clone() } else { identity.clone() },
                    )
                };
                let earlier = conversion(&pair[0]);
                let later = conversion(&pair[1]);
                assert!(earlier < later);
                assert!(later > earlier);
                assert_ne!(earlier, later);
            }
        }
        let other_function = FunctionHandle::<ParserDB<PostgreSqlDialect>>::new(
            database.functions().nth(1).expect("second function"),
        );
        assert_ne!(function, other_function);
        assert_eq!(
            function.partial_cmp(&other_function),
            Some(
                core::ptr::from_ref(function.get()).cmp(&core::ptr::from_ref(other_function.get()))
            )
        );
        assert!(alloc::format!("{function:?}").contains(&alloc::format!("{:p}", function.get())));
        let mut operators = database.operators().expect("operators");
        let first =
            OperatorHandle::<ParserDB<PostgreSqlDialect>>::new(operators.next().expect("operator"));
        let second = OperatorHandle::<ParserDB<PostgreSqlDialect>>::new(
            operators.next().expect("second operator"),
        );
        assert_eq!(
            first.partial_cmp(&second),
            Some(core::ptr::from_ref(first.get()).cmp(&core::ptr::from_ref(second.get())))
        );
        assert!(alloc::format!("{first:?}").contains(&alloc::format!("{:p}", first.get())));
        for cast in database.casts().expect("casts") {
            let handle = CastHandle::new(cast, &database);
            let description = alloc::format!("{handle:?}");
            if let Some(row) = handle.get() {
                assert!(description.contains(&alloc::format!("{row:p}")));
            } else {
                assert!(description.contains("source"));
                assert!(description.contains("target"));
                assert!(description.contains("function"));
            }
        }
    }
}
