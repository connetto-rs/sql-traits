//! What storing a chain of views costs in its length, when each view reads
//! the one below more than once.
//!
//! Deriving a view again for each place that reads it doubles the work per
//! level, and every derivation allocates, so these tests count allocations.
#![cfg(not(coverage))]
#![expect(clippy::expect_used, reason = "a test fails loudly on a broken premise")]

use std::fmt::Write;

use sql_traits::prelude::*;
use sqlparser::dialect::{PostgreSqlDialect, SQLiteDialect};

use crate::support::counting_allocator::allocations_of;

/// A chain of `levels` views over a table, each defined by `body` over the
/// name of the relation below it.
fn chain(levels: usize, body: impl Fn(&str) -> String) -> String {
    let mut schema = "CREATE TABLE w0 (id INT PRIMARY KEY, n INT, m INT);".to_owned();
    for level in 1..=levels {
        let below = body(&format!("w{}", level - 1));
        write!(schema, "CREATE VIEW w{level} AS {below};").expect("a string takes every write");
    }
    schema
}

/// Asserts that a chain twice as long takes a polynomial number of times the
/// allocations, where doubling per level takes 256 times as many.
fn assert_polynomial(dialect: &'static dyn ParserDialect<ParserDB>, body: impl Fn(&str) -> String) {
    let allocations = |levels| {
        let schema = chain(levels, &body);
        allocations_of(|| ParserDB::parse(dialect, &schema).expect("schema parses"))
    };
    let (short, long) = (allocations(8), allocations(16));
    assert!(long < short * 10, "8 levels took {short} allocations and 16 took {long}");
}

fn self_join(below: &str) -> String {
    format!("SELECT a.id, a.n, b.m FROM {below} AS a JOIN {below} AS b ON a.id = b.id")
}

fn computed(below: &str) -> String {
    format!("SELECT id, n + m AS n, n - m AS m FROM {below}")
}

fn union(below: &str) -> String {
    format!("SELECT id, n, m FROM {below} UNION ALL SELECT id, m, n FROM {below}")
}

#[test]
fn views_joining_the_view_below_to_itself_cost_no_doubling() {
    assert_polynomial(&PostgreSqlDialect {}, self_join);
    assert_polynomial(&SQLiteDialect {}, self_join);
}

#[test]
fn views_computing_over_two_columns_below_cost_no_doubling() {
    assert_polynomial(&PostgreSqlDialect {}, computed);
    assert_polynomial(&SQLiteDialect {}, computed);
}

#[test]
fn views_uniting_the_view_below_with_itself_cost_no_doubling() {
    assert_polynomial(&PostgreSqlDialect {}, union);
    assert_polynomial(&SQLiteDialect {}, union);
}
