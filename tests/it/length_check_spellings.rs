//! Text length bounds and empty-string rejections read from `BETWEEN` length
//! ranges and from lower length bounds.

use sql_traits::errors::Error;
use sqlparser::dialect::SQLiteDialect;

use crate::support::column_text_lengths::{assert_lengths, assert_lengths_in};

#[test]
fn a_length_range_bounds_the_length_from_both_sides() -> Result<(), Error> {
    assert_lengths(
        "CREATE TABLE notes (
            a TEXT CHECK (length(a) BETWEEN 1 AND 200),
            b TEXT CHECK (char_length(b) BETWEEN 0 AND 10),
            c TEXT CHECK (octet_length(c) BETWEEN 3 AND 3),
            d TEXT CHECK ((character_length(d) BETWEEN 2 AND 8)),
            e TEXT CHECK (length(e) BETWEEN 1 AND 200 AND length(e) <= 50)
        );",
        &[
            ("a", 1, Some(200)),
            ("b", 0, Some(10)),
            ("c", 1, Some(3)),
            ("d", 2, Some(8)),
            ("e", 1, Some(50)),
        ],
    )
}

#[test]
fn a_length_range_outside_the_read_forms_keeps_no_bound() -> Result<(), Error> {
    assert_lengths(
        "CREATE TABLE notes (
            a TEXT CHECK (length(a) NOT BETWEEN 1 AND 200),
            b INT CHECK (b BETWEEN 1 AND 200),
            c TEXT CHECK (length(c) BETWEEN 1 AND b),
            d TEXT CHECK (length(d) BETWEEN b AND 9),
            e TEXT CHECK (length(e || 'x') BETWEEN 1 AND 9)
        );",
        &[("a", 0, None), ("c", 1, None), ("d", 0, Some(9)), ("e", 0, None)],
    )
}

#[test]
fn a_lower_length_bound_of_at_least_one_rejects_the_empty_string() -> Result<(), Error> {
    assert_lengths(
        "CREATE TABLE notes (
            a TEXT CHECK (length(a) >= 1),
            b TEXT CHECK (length(b) > 0),
            c TEXT CHECK (1 <= char_length(c)),
            d TEXT CHECK (0 < octet_length(d)),
            e TEXT CHECK (length(e) >= 1 AND length(e) <= 200),
            f TEXT CHECK (length(f) >= 0),
            h TEXT CHECK (length(h) < 1),
            i TEXT CHECK (length(i) > length(a)),
            j INT CHECK (j > 0)
        );",
        &[
            ("a", 1, None),
            ("b", 1, None),
            ("c", 1, None),
            ("d", 1, None),
            ("e", 1, Some(200)),
            ("f", 0, None),
            ("h", 0, Some(0)),
            ("i", 0, None),
        ],
    )
}

#[test]
fn a_length_compared_with_a_nullable_column_takes_no_bound_from_it() -> Result<(), Error> {
    assert_lengths(
        "CREATE TABLE notes (
            s TEXT CHECK (length(s) < length(r)),
            u TEXT CHECK (length(u) > length(r)),
            r TEXT,
            CHECK (length(r) <= 9 AND length(r) >= 2),
            CHECK (length(r) < 5 AND length(r) > 3)
        );",
        &[("s", 0, None), ("u", 0, None), ("r", 4, Some(4))],
    )
}

/// PostgreSQL 18 (UTF8) stores `'😀😀😀'`, three characters and twelve
/// bytes, under `octet_length(b) = 12`, and stores `'😀😀😀😀'` beside a
/// fifteen-character `s` under the checks on `r` and `s`.
#[test]
fn a_byte_count_bounds_the_characters_from_below_at_a_quarter() -> Result<(), Error> {
    assert_lengths(
        "CREATE TABLE notes (
            a TEXT CHECK (octet_length(a) > 10),
            b TEXT CHECK (octet_length(b) = 12),
            r TEXT NOT NULL CHECK (length(r) < 5),
            s TEXT CHECK (length(s) < octet_length(r)),
            q TEXT NOT NULL CHECK (length(q) >= 3),
            u TEXT CHECK (length(u) > octet_length(q))
        );",
        &[
            ("a", 3, None),
            ("b", 3, Some(12)),
            ("r", 0, Some(4)),
            ("s", 0, Some(15)),
            ("q", 3, None),
            ("u", 4, None),
        ],
    )
}

#[test]
fn not_null_keeps_the_bounds_a_conjunction_reads_under_sqlite() -> Result<(), Error> {
    assert_lengths_in(
        &SQLiteDialect {},
        "CREATE TABLE notes (
            a TEXT NOT NULL CHECK (a <> '' AND length(a) <= 63),
            b TEXT CHECK (b <> '' AND length(b) <= 63),
            c TEXT NOT NULL CHECK (length(c) <= 63),
            d TEXT NOT NULL CHECK (d <> '')
        );",
        &[("a", 1, Some(63)), ("b", 1, Some(63)), ("c", 0, Some(63)), ("d", 1, None)],
    )
}
