//! Submodule providing the canonical node of a `PostgreSQL` data type.

use alloc::{borrow::Cow, boxed::Box};

use sqlparser::ast::{ArrayElemTypeDef, DataType};
use sqlparser_expr_eval::builtin_data_type;

use super::normalize_postgres_type::declared_builtin;

/// Returns the node of the spelling `PostgreSQL`'s `format_type` prints for
/// the builtin type `data_type` declares, so every spelling of one builtin
/// answers one node with the same modifiers.
///
/// - A `serial` spelling answers the integer type it declares.
/// - An array answers one `[]` around its canonical element, whatever
///   dimensions or size it declares, since `PostgreSQL` enforces neither.
/// - Any other type answers as written, so a custom type keeps its name and
///   modifiers, and the `interval minute(3)` that `format_type` prints for the
///   modifier list `interval(2048, 3)` stays as it is.
///
/// A node already canonical is borrowed.
///
/// # Examples
///
/// ```rust
/// use sql_traits::utils::canonical_data_type;
/// use sqlparser::{ast::DataType, dialect::PostgreSqlDialect, parser::Parser};
///
/// let canonical = |sql: &str| {
///     let declared = Parser::new(&PostgreSqlDialect {})
///         .try_with_sql(sql)
///         .and_then(|mut parser| parser.parse_data_type())
///         .unwrap();
///     canonical_data_type(&declared).to_string()
/// };
///
/// assert_eq!(canonical("INT"), "INTEGER");
/// assert_eq!(canonical("int4"), "INTEGER");
/// assert_eq!(canonical("VARCHAR(3)"), "CHARACTER VARYING(3)");
/// assert_eq!(canonical("DECIMAL(10,2)"), "NUMERIC(10,2)");
/// assert_eq!(canonical("FLOAT8"), "DOUBLE PRECISION");
/// assert_eq!(canonical("BOOL"), "BOOLEAN");
/// assert_eq!(canonical("TIMESTAMPTZ(3)"), "TIMESTAMP(3) WITH TIME ZONE");
/// assert_eq!(canonical("BIGSERIAL"), "BIGINT");
/// assert_eq!(canonical("INT[3][]"), "INTEGER[]");
/// assert_eq!(canonical("app.mood[][]"), "app.mood[]");
/// assert_eq!(canonical("geography(Point, 4326)"), "geography(Point, 4326)");
///
/// assert!(matches!(canonical_data_type(&DataType::Integer(None)), std::borrow::Cow::Borrowed(_)));
/// ```
#[must_use]
pub fn canonical_data_type(data_type: &DataType) -> Cow<'_, DataType> {
    let canonical = if let Some(builtin) = declared_builtin(data_type) {
        builtin_data_type(builtin)
    } else if let Some(element) = innermost_element(data_type) {
        DataType::Array(ArrayElemTypeDef::SquareBracket(
            Box::new(canonical_data_type(element).into_owned()),
            None,
        ))
    } else {
        return Cow::Borrowed(data_type);
    };
    if canonical == *data_type { Cow::Borrowed(data_type) } else { Cow::Owned(canonical) }
}

/// Returns the element type beneath every array dimension of `data_type`, or
/// `None` for a type that is no array or an array declaring no element.
fn innermost_element(data_type: &DataType) -> Option<&DataType> {
    let mut element = None;
    let mut current = data_type;
    while let DataType::Array(definition) = current {
        current = match definition {
            ArrayElemTypeDef::AngleBracket(inner)
            | ArrayElemTypeDef::SquareBracket(inner, _)
            | ArrayElemTypeDef::Parenthesis(inner)
            | ArrayElemTypeDef::ParenthesisNotNull(inner)
            | ArrayElemTypeDef::Qualified(inner, _) => inner,
            ArrayElemTypeDef::None => return None,
        };
        element = Some(current);
    }
    element
}

#[cfg(test)]
mod tests {
    use alloc::borrow::Cow;

    use sqlparser::ast::{ArrayElemTypeDef, DataType};

    use super::canonical_data_type;

    #[test]
    fn an_array_declaring_no_element_answers_as_written() {
        let bare = DataType::Array(ArrayElemTypeDef::None);
        assert!(matches!(canonical_data_type(&bare), Cow::Borrowed(node) if *node == bare));
    }
}
