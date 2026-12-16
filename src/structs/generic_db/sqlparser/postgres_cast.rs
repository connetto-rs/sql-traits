//! PostgreSQL casts and exact implementation links.

use alloc::{borrow::Cow, format, string::String};

use sqlparser::ast::{CreateFunction, ObjectName, OperateFunctionArg};

use super::{
    postgres_catalog::CatalogName,
    postgres_operator::{
        function_name_matches, functions_stored_as, identity_repeats, operand_type, takes_exactly,
    },
    type_arrays::TypeArrays,
};
use crate::{
    impls::ParserDialect,
    structs::{IdentifierCase, Node, TargetName, generic_db::sqlparser::ParserDB},
    traits::{CastContext, CastLike, CastMethod, Metadata},
};

mod postgres_18_casts;
pub(super) use postgres_18_casts::POSTGRES_18_CASTS;

/// A PostgreSQL cast between two types.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PostgresCatalogCast {
    /// The type the cast converts from.
    source: CatalogName,
    /// The type the cast converts to.
    target: CatalogName,
    /// The contexts that apply the cast without being asked.
    context: CastContext,
    /// How the cast converts a value.
    implementation: CastImplementation,
    origin: crate::traits::CatalogOrigin,
}

/// How a cast converts a value, with the function a function cast runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum CastImplementation {
    /// The function converts the value.
    Function(CastFunction),
    /// The types' output and input functions convert the value.
    InOut,
    /// The value is relabelled.
    Binary,
}

/// The exact `pg_proc` signature a function cast runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct CastFunction {
    /// The function's schema-qualified name.
    name: CatalogName,
    /// The function's input types, in order.
    arguments: Cow<'static, [CatalogName]>,
}

impl<D: ParserDialect> Metadata for Node<PostgresCatalogCast, D> {
    type Meta = ();
}

impl PostgresCatalogCast {
    /// Creates a cast running `function` over `arguments`, an identity without
    /// a schema reading as `pg_catalog`.
    #[must_use]
    pub fn through_function<'a>(
        source: TargetName<'_>,
        target: TargetName<'_>,
        context: CastContext,
        function: TargetName<'_>,
        arguments: impl IntoIterator<Item = TargetName<'a>>,
    ) -> Self {
        let function = CastFunction {
            name: operand_type(function),
            arguments: Cow::Owned(arguments.into_iter().map(operand_type).collect()),
        };
        Self::new(source, target, context, CastImplementation::Function(function))
    }

    /// Creates a cast relabelling values of binary-coercible types.
    #[must_use]
    pub fn binary_coercible(
        source: TargetName<'_>,
        target: TargetName<'_>,
        context: CastContext,
    ) -> Self {
        Self::new(source, target, context, CastImplementation::Binary)
    }

    /// Creates a cast through the types' output and input functions.
    #[must_use]
    pub fn through_io(
        source: TargetName<'_>,
        target: TargetName<'_>,
        context: CastContext,
    ) -> Self {
        Self::new(source, target, context, CastImplementation::InOut)
    }

    fn new(
        source: TargetName<'_>,
        target: TargetName<'_>,
        context: CastContext,
        implementation: CastImplementation,
    ) -> Self {
        Self {
            source: operand_type(source),
            target: operand_type(target),
            context,
            implementation,
            origin: crate::traits::CatalogOrigin::Declared,
        }
    }

    /// Whether both casts convert between the same types, which `pg_cast`
    /// holds one row for.
    pub(super) fn repeats(&self, other: &Self) -> bool {
        identity_repeats(&self.source, &other.source)
            && identity_repeats(&self.target, &other.target)
    }

    /// The `(source AS target)` spelling naming the cast.
    pub(super) fn described(&self) -> String {
        format!("({} AS {})", self.source.target_name(), self.target.target_name())
    }

    /// Whether the source or the target is the type `name` writes.
    pub(super) fn uses_type(&self, name: &ObjectName) -> bool {
        self.source.names_type(name) || self.target.names_type(name)
    }

    /// Whether any type identity the cast holds, its function's inputs
    /// included, is the type `name` writes.
    pub(super) fn holds_type(&self, name: &ObjectName) -> bool {
        self.type_identities().any(|identity| identity.names_type(name))
    }

    /// Repoints every type identity naming `from`, the function's inputs
    /// included, at `to`.
    pub(super) fn rename_type_use(&mut self, from: &ObjectName, to: &ObjectName) {
        for type_ in
            [&mut self.source, &mut self.target].into_iter().filter(|type_| type_.names_type(from))
        {
            type_.set_object_name(to);
        }
        if let CastImplementation::Function(function) = &mut self.implementation
            && function.arguments.iter().any(|argument| argument.names_type(from))
        {
            for argument in
                function.arguments.to_mut().iter_mut().filter(|argument| argument.names_type(from))
            {
                argument.set_object_name(to);
            }
        }
    }

    /// Whether any identity the cast holds lives in `schema`.
    pub(super) fn touches_schema(&self, schema: &str, quoted: bool) -> bool {
        self.identities().any(|identity| identity.schema_matches(schema, quoted))
    }

    /// Moves every identity the cast holds in `from` to `to`.
    pub(super) fn follow_schema_rename(
        &mut self,
        from: &str,
        from_quoted: bool,
        to: &str,
        to_quoted: bool,
    ) {
        self.source.rename_schema(from, from_quoted, to, to_quoted);
        self.target.rename_schema(from, from_quoted, to, to_quoted);
        if let CastImplementation::Function(function) = &mut self.implementation {
            function.name.rename_schema(from, from_quoted, to, to_quoted);
            for argument in function.arguments.to_mut() {
                argument.rename_schema(from, from_quoted, to, to_quoted);
            }
        }
    }

    /// Whether the cast runs the function `name` declares with `args`.
    pub(super) fn declares_function(
        &self,
        type_arrays: &TypeArrays,
        name: &ObjectName,
        args: Option<&[OperateFunctionArg]>,
        case: IdentifierCase,
    ) -> bool {
        let CastImplementation::Function(function) = &self.implementation else {
            return false;
        };
        function_name_matches(&function.name, name, case)
            && takes_exactly(function.arguments.iter(), type_arrays, args)
    }

    /// Repoints the function `from` declares with `from_args` at `to` when
    /// the cast runs it.
    pub(super) fn follow_function_rename(
        &mut self,
        type_arrays: &TypeArrays,
        from: &ObjectName,
        from_args: Option<&[OperateFunctionArg]>,
        to: &ObjectName,
        case: IdentifierCase,
    ) {
        if let CastImplementation::Function(function) = &mut self.implementation
            && function_name_matches(&function.name, from, case)
            && takes_exactly(function.arguments.iter(), type_arrays, from_args)
        {
            function.name.set_object_name(to);
        }
    }

    /// Every identity the cast holds.
    fn identities(&self) -> impl Iterator<Item = &CatalogName> {
        let function = match &self.implementation {
            CastImplementation::Function(function) => Some(&function.name),
            CastImplementation::InOut | CastImplementation::Binary => None,
        };
        self.type_identities().chain(function)
    }

    /// Every type identity the cast holds, its function's inputs included.
    fn type_identities(&self) -> impl Iterator<Item = &CatalogName> {
        let arguments = match &self.implementation {
            CastImplementation::Function(function) => Some(function.arguments.iter()),
            CastImplementation::InOut | CastImplementation::Binary => None,
        };
        [&self.source, &self.target].into_iter().chain(arguments.into_iter().flatten())
    }
}

impl<D: ParserDialect> CastLike for Node<PostgresCatalogCast, D> {
    type DB = ParserDB<D>;

    fn origin(&self, _database: &ParserDB<D>) -> crate::traits::CatalogOrigin {
        self.origin
    }

    fn source_type<'db>(&'db self, _database: &'db ParserDB<D>) -> TargetName<'db> {
        self.source.target_name()
    }

    fn target_type<'db>(&'db self, _database: &'db ParserDB<D>) -> TargetName<'db> {
        self.target.target_name()
    }

    fn context(&self) -> CastContext {
        self.context
    }

    fn method(&self) -> CastMethod {
        match self.implementation {
            CastImplementation::Function(_) => CastMethod::Function,
            CastImplementation::InOut => CastMethod::InOut,
            CastImplementation::Binary => CastMethod::Binary,
        }
    }

    /// Finds the declared function without coercion or overload selection.
    fn function<'db>(
        &'db self,
        database: &'db ParserDB<D>,
    ) -> Option<&'db Node<CreateFunction, D>> {
        let CastImplementation::Function(function) = &self.implementation else {
            return None;
        };
        let type_arrays = &database.ingestion.type_arrays;
        functions_stored_as(database, &function.name).find(|candidate| {
            takes_exactly(function.arguments.iter(), type_arrays, candidate.args.as_deref())
        })
    }
}
