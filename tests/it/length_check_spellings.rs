//! Text length bounds and empty-string rejections read from `BETWEEN` length
//! ranges and from lower length bounds.

use sql_traits::errors::Error;

use crate::support::text_check_facts::assert_facts;

#[test]
fn a_length_range_bounds_the_length_from_both_sides() -> Result<(), Error> {
    assert_facts(
        "CREATE TABLE notes (
            a TEXT CHECK (length(a) BETWEEN 1 AND 200),
            b TEXT CHECK (char_length(b) BETWEEN 0 AND 10),
            c TEXT CHECK (octet_length(c) BETWEEN 3 AND 3),
            d TEXT CHECK ((character_length(d) BETWEEN 2 AND 8)),
            e TEXT CHECK (length(e) BETWEEN 1 AND 200 AND length(e) <= 50)
        );",
        &[
            (Some(201), Some(1), true),
            (Some(11), Some(0), false),
            (Some(4), Some(1), true),
            (Some(9), Some(2), true),
            (Some(51), Some(1), true),
        ],
    )
}

#[test]
fn a_length_range_outside_the_read_forms_keeps_no_bound() -> Result<(), Error> {
    assert_facts(
        "CREATE TABLE notes (
            a TEXT CHECK (length(a) NOT BETWEEN 1 AND 200),
            b INT CHECK (b BETWEEN 1 AND 200),
            c TEXT CHECK (length(c) BETWEEN 1 AND b),
            d TEXT CHECK (length(d) BETWEEN b AND 9),
            e TEXT CHECK (length(e || 'x') BETWEEN 1 AND 9)
        );",
        &[
            (None, None, false),
            (None, None, false),
            (None, Some(1), true),
            (Some(10), None, false),
            (None, None, false),
        ],
    )
}

#[test]
fn a_lower_length_bound_of_at_least_one_rejects_the_empty_string() -> Result<(), Error> {
    assert_facts(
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
            (None, Some(1), true),
            (None, Some(1), true),
            (None, Some(1), true),
            (None, Some(1), true),
            (Some(201), Some(1), true),
            (None, Some(0), false),
            (Some(1), None, false),
            (None, Some(2), false),
            (None, None, false),
        ],
    )
}

#[test]
fn a_bound_read_through_another_column_takes_its_tightest_check() -> Result<(), Error> {
    assert_facts(
        "CREATE TABLE notes (
            s TEXT CHECK (length(s) < length(r)),
            u TEXT CHECK (length(u) > length(r)),
            r TEXT,
            CHECK (length(r) <= 9 AND length(r) >= 2),
            CHECK (length(r) < 5 AND length(r) > 3)
        );",
        &[
            (Some(5), None, false),
            (None, Some(5), false),
            (Some(10), Some(2), true),
            (Some(5), Some(4), true),
        ],
    )
}

/// PostgreSQL 18 (UTF8) stores `'😀😀😀'`, three characters and twelve
/// bytes, under `octet_length(b) = 12`, and stores `'😀😀😀😀'` beside a
/// fifteen-character `s` under the checks on `r` and `s`.
#[test]
fn a_byte_count_bounds_the_characters_from_below_at_a_quarter() -> Result<(), Error> {
    assert_facts(
        "CREATE TABLE notes (
            a TEXT CHECK (octet_length(a) > 10),
            b TEXT CHECK (octet_length(b) = 12),
            r TEXT CHECK (length(r) < 5),
            s TEXT CHECK (length(s) < octet_length(r)),
            q TEXT CHECK (length(q) >= 3),
            u TEXT CHECK (length(u) > octet_length(q))
        );",
        &[
            (None, Some(3), true),
            (Some(13), Some(3), true),
            (Some(5), None, false),
            (Some(17), None, false),
            (None, Some(3), true),
            (None, Some(4), false),
        ],
    )
}
