//! Text lengths read for the rows written from now on, which every enforced
//! check checks, and for every stored row, which only a validated check has
//! checked.

use sql_traits::{errors::Error, structs::CheckedRows};

use crate::support::column_text_lengths::assert_row_lengths;

const CHECKED_LATER: &str = "CREATE TABLE notes (
        title TEXT,
        body TEXT CHECK (length(body) <= 4000),
        draft TEXT CHECK (length(draft) BETWEEN 1 AND 20) NOT ENFORCED
    );
    ALTER TABLE notes ADD CONSTRAINT title_length CHECK (length(title) BETWEEN 1 AND 80) NOT VALID;";

#[test]
fn a_not_valid_check_bounds_only_the_rows_written_after_it() -> Result<(), Error> {
    assert_row_lengths(
        CHECKED_LATER,
        CheckedRows::Written,
        &[("title", 1, Some(80)), ("body", 0, Some(4000)), ("draft", 0, None)],
    )?;
    assert_row_lengths(
        CHECKED_LATER,
        CheckedRows::Stored,
        &[("title", 0, None), ("body", 0, Some(4000)), ("draft", 0, None)],
    )
}

#[test]
fn a_validated_check_bounds_the_stored_rows() -> Result<(), Error> {
    let validated = format!("{CHECKED_LATER} ALTER TABLE notes VALIDATE CONSTRAINT title_length;");
    for rows in [CheckedRows::Written, CheckedRows::Stored] {
        assert_row_lengths(
            &validated,
            rows,
            &[("title", 1, Some(80)), ("body", 0, Some(4000)), ("draft", 0, None)],
        )?;
    }
    Ok(())
}
