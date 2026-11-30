//! Documentation a column definition or a `CREATE TABLE` statement writes
//! inline with `COMMENT`, the text MySQL, Hive, Snowflake and Databricks store
//! as the comment of the column or the table. An empty text counts as none,
//! as a database holding it answers the same as one holding none.

use alloc::string::String;

use sqlparser::ast::{ColumnOption, CommentDef, CreateTable, CreateTableOptions, SqlOption};

/// The text the last `COMMENT` among the options of a column definition
/// writes, unless empty.
pub(super) fn column_comment<'option>(
    options: impl DoubleEndedIterator<Item = &'option ColumnOption>,
) -> Option<String> {
    options
        .rev()
        .find_map(|option| {
            match option {
                ColumnOption::Comment(text) => Some(text),
                _ => None,
            }
        })
        .filter(|text| !text.is_empty())
        .cloned()
}

/// The text the last `COMMENT` table option of `create_table` writes, or the
/// `COMMENT` Hive writes after the column list, unless empty.
pub(super) fn table_comment(create_table: &CreateTable) -> Option<String> {
    let options: &[SqlOption] = match &create_table.table_options {
        CreateTableOptions::None => &[],
        CreateTableOptions::With(options)
        | CreateTableOptions::Options(options)
        | CreateTableOptions::Plain(options)
        | CreateTableOptions::TableProperties(options) => options,
    };
    options
        .iter()
        .rev()
        .find_map(|option| {
            match option {
                SqlOption::Comment(comment) => Some(comment),
                _ => None,
            }
        })
        .or(create_table.comment.as_ref())
        .map(|(CommentDef::WithEq(text) | CommentDef::WithoutEq(text))| text)
        .filter(|text| !text.is_empty())
        .cloned()
}
