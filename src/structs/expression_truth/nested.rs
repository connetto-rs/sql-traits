//! What the queries an expression nests return and what the `LANGUAGE sql`
//! functions it calls answer, read over the values their names bind.

use alloc::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
    vec,
    vec::Vec,
};
use core::{
    mem,
    ops::{Bound, ControlFlow},
    ptr,
};

use sql_values::postgres::{BuiltinType, PgNumeric, PgValue};
use sqlparser::ast::{
    Distinct, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments, FunctionSecurity,
    GroupByExpr, InTarget, JoinConstraint, JoinOperator, LimitClause, ObjectName, ObjectNamePart,
    OrderBy, OrderByExpr, OrderByKind, Query, Select, SelectFlavor, SelectItem, SetExpr,
    TableFactor, Values as ValueRows, Visitor, WildcardAdditionalOptions,
};
use sqlparser_expr_eval::{
    CalleeKind, Context, Evaluation, Guarantees, Interval, NullInput, Outcomes, Parsing,
    QueryEvaluation, Raises, Rows, Subject, Type, Unlisted, Values, evaluate, implied,
    sqlstate::pg,
};

use self::parse_order::{Parsed, item_expression, merging_constraints, repeats_name};
use super::{
    BoundRoot, Engine, Key, NamedValue, Pin, Relation, Site, SiteGroupKey, Source, TruthContext,
};
use crate::{
    errors::LookupError,
    impls::{
        body_expression,
        dql::scoped_roots::{ScopedRoot, is_input},
        sql_query_body,
    },
    structs::{
        ActingRole, CallResolution, CatalogType, ExpressionContext, ExpressionScope,
        IdentifierCase, PolicyClause, PolicyTarget, RowSecurity, RowStatement,
        expression_context::declared_type_named,
    },
    traits::{DatabaseLike, FunctionLike, PolicyLike, TableLike},
    utils::{
        call_sites::expression_form,
        walk::{Walk, walk, walk_expressions},
    },
};

mod parse_order;

/// How many bodies and policies a read follows inside one another.
const BODY_DEPTH: usize = 8;

/// The queries a read may meet, the bodies it read, and what each answered.
#[expect(
    clippy::type_complexity,
    reason = "Cache keys retain scope, role, guarantees and query results."
)]
pub(super) struct Nested<'a, DB: DatabaseLike> {
    /// The queries planned, each by its address.
    queries: Vec<QueryPlan<'a, DB>>,
    /// The bodies planned, each by its function's address.
    bodies: Vec<BodyPlan<'a, DB>>,
    /// The policy clauses planned, each by its expression's address.
    policies: Vec<PolicyPlan<'a, DB>>,
    /// What each query answered, by its address.
    answers: BTreeMap<usize, Vec<StoredAnswer>>,
    /// What the generated columns and checks of the tables a query or a
    /// policy reads guarantee on their own, under the role, the held table
    /// reads and the pins they were read under.
    bases: BTreeMap<SiteGroupKey, Vec<StoredBase>>,
    /// What a body answered for the arguments, the role and the pins it was
    /// read with, `None` for a body the read does not follow.
    results: Vec<(
        usize,
        usize,
        Vec<Pin>,
        Vec<Evaluation<CatalogType>>,
        Option<QueryEvaluation<CatalogType>>,
    )>,
    /// Whether a policy clause may raise under a role and pins, by the
    /// clause's address.
    raising: Vec<(usize, usize, Vec<Pin>, bool)>,
    /// The addresses of the functions and policy clauses being read.
    running: Vec<usize>,
    /// The functions a call reached, whose addresses their callees carry.
    functions: Vec<&'a DB::Function>,
    /// The role the expression being read runs as.
    reader: Reader<'a, DB::Role>,
}

impl<DB: DatabaseLike> Default for Nested<'_, DB> {
    fn default() -> Self {
        Self {
            queries: Vec::new(),
            bodies: Vec::new(),
            policies: Vec::new(),
            answers: BTreeMap::new(),
            bases: BTreeMap::new(),
            results: Vec::new(),
            raising: Vec::new(),
            running: Vec::new(),
            functions: Vec::new(),
            reader: Reader::Caller,
        }
    }
}

impl<'a, DB: DatabaseLike> Nested<'a, DB> {
    /// Records `functions` as reached, so that a body read finds each by the
    /// token its callee carries.
    pub(super) fn know(&mut self, functions: &[&'a DB::Function]) {
        for function in functions {
            if !self.functions.iter().any(|known| ptr::eq(*known, *function)) {
                self.functions.push(function);
            }
        }
    }

    /// Drops what the queries, bodies and policy clauses answered, keeping
    /// how they are bound.
    pub(super) fn forget_answers(&mut self) {
        self.answers.clear();
        self.bases.clear();
        self.results.clear();
        self.raising.clear();
    }

    /// What the narrowings of `key` guarantee on their own under the current
    /// role, the `held` table reads and the `pins`, if it was kept.
    pub(super) fn kept_base(
        &self,
        key: &SiteGroupKey,
        held: &[usize],
        pins: &[Pin],
    ) -> Option<&Guarantees<usize, CatalogType>> {
        let role = self.role_key();
        self.bases
            .get(key)?
            .iter()
            .find(|base| base.role == role && *base.held == *held && base.pins == pins)
            .map(|base| &base.guarantees)
    }

    /// Keeps `guarantees` for [`Self::kept_base`].
    pub(super) fn keep_base(
        &mut self,
        key: SiteGroupKey,
        held: Rc<[usize]>,
        pins: Vec<Pin>,
        guarantees: Guarantees<usize, CatalogType>,
    ) {
        let role = self.role_key();
        self.bases.entry(key).or_default().push(StoredBase { role, held, pins, guarantees });
    }

    /// How many bases are kept.
    #[cfg(test)]
    pub(super) fn bases_kept(&self) -> usize {
        self.bases.values().map(Vec::len).sum()
    }

    /// How many answers of queries are kept.
    #[cfg(test)]
    pub(super) fn answers_kept(&self) -> usize {
        self.answers.values().map(Vec::len).sum()
    }

    /// The role the read runs as, as the caches key it.
    fn role_key(&self) -> usize {
        match self.reader {
            Reader::Caller => 0,
            Reader::Unknown => 1,
            Reader::Role(role) => ptr::from_ref(role).addr(),
        }
    }
}

/// The role a read runs as.
enum Reader<'a, R> {
    /// The role running the expression the read starts from, each acting
    /// role of the assumed deployment, or one the read does not know where
    /// none is assumed.
    Caller,
    /// A role the database declares.
    Role(&'a R),
    /// A role the read does not know.
    Unknown,
}

impl<R> Clone for Reader<'_, R> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<R> Copy for Reader<'_, R> {}

/// A query the read may meet, its names bound before the read.
struct QueryPlan<'a, DB: DatabaseLike> {
    address: usize,
    /// The references and calls the query writes outside the queries it
    /// nests.
    site: Rc<Site<'a, DB>>,
    /// The table reads the query's `FROM` items and names reach, whose checks
    /// hold on the rows it reads.
    reads: Vec<usize>,
    /// What each `FROM` item of the query reads, by the item's address.
    factors: Vec<(usize, Factor<'a, DB>)>,
    /// The context and scope the query's `FROM` items bind their columns
    /// in, `None` for a query reading none.
    scope: Option<(usize, usize)>,
    /// The addresses of the `USING` and `NATURAL` constraints PostgreSQL is
    /// known to accept.
    merging: Vec<usize>,
    /// Whether two `FROM` items of the query may take one name.
    repeated: bool,
    /// Whether PostgreSQL may refuse a name the query writes, because two
    /// `FROM` items may hold its column or nothing in reach binds it.
    unsettled: bool,
    /// Whether the query is being read.
    active: bool,
    /// The values reading the query may tell apart.
    values: Vec<ValuesRead>,
}

/// The values reading a query may tell apart under the table reads `held`.
struct ValuesRead {
    held: Rc<[usize]>,
    values: Rc<BTreeSet<usize>>,
}

/// What a `FROM` item reads.
enum Factor<'a, DB: DatabaseLike> {
    /// The stored rows of `table`.
    Table {
        /// The table read.
        table: &'a DB::Table,
        /// The read naming its columns, when the item yields only rows the
        /// table's constraints hold on.
        read: Option<usize>,
    },
    /// The rows of a table another catalog holds.
    Unheld,
    /// The rows a call of `function` returns, whose columns `relation`
    /// names.
    Call {
        /// The function called.
        function: &'a DB::Function,
        /// The relation the item is.
        relation: Relation,
    },
}

#[expect(clippy::expl_impl_clone_on_copy, reason = "derive would require DB: Clone")]
impl<DB: DatabaseLike> Clone for Factor<'_, DB> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<DB: DatabaseLike> Copy for Factor<'_, DB> {}

/// The body of a function, bound before it is read.
struct BodyPlan<'a, DB: DatabaseLike> {
    /// The address of the function.
    function: usize,
    /// The body, `None` for one the read does not follow.
    body: Option<Rc<Body<'a>>>,
    /// The references and calls a `RETURN` expression writes outside the
    /// queries it nests.
    site: Rc<Site<'a, DB>>,
    /// What the domain checks guarantee of the values the body names.
    base: Guarantees<usize, CatalogType>,
}

/// A policy clause, bound before it is read over the rows of its table.
struct PolicyPlan<'a, DB: DatabaseLike> {
    /// The address of the clause.
    address: usize,
    /// The references and calls the clause writes outside the queries it
    /// nests, `None` for a clause whose names fail to bind.
    site: Option<Rc<Site<'a, DB>>>,
    /// The table reads those references name.
    reads: Rc<[usize]>,
    /// What the domain checks and the table's checks guarantee of the values
    /// the clause names.
    base: Guarantees<usize, CatalogType>,
}

/// A body the read follows.
#[expect(
    clippy::large_enum_variant,
    reason = "A body lives behind an `Rc`, which holds either variant once."
)]
enum Body<'a> {
    /// One query.
    Query(Cow<'a, Query>),
    /// The expression of `RETURN <expression>`.
    Return(Cow<'a, Expr>),
}

/// What generated columns and checks guarantee on their own, with what they
/// were read under.
struct StoredBase {
    role: usize,
    held: Rc<[usize]>,
    pins: Vec<Pin>,
    guarantees: Guarantees<usize, CatalogType>,
}

/// What a query answered, with what it was read under.
struct StoredAnswer {
    role: usize,
    held: Rc<[usize]>,
    pins: Vec<Pin>,
    /// What held of the values the query reads.
    guarantees: Guarantees<usize, CatalogType>,
    answer: QueryEvaluation<CatalogType>,
    /// What PostgreSQL may raise while it parses the query.
    parsing: Parsing,
}

/// Where the expression being read was written, kept while another is read.
pub(super) struct Frame<'a, DB: DatabaseLike> {
    site: Option<Rc<Site<'a, DB>>>,
    active: Vec<Rc<BoundRoot<'a, DB>>>,
    held: Rc<[usize]>,
    reading: Option<usize>,
    source: Source<'a, DB>,
    value: Option<usize>,
    current: Option<Guarantees<usize, CatalogType>>,
}

/// What a query returns, while it is read.
struct Read {
    rows: Rows,
    columns: Option<Vec<Evaluation<CatalogType>>>,
    error: bool,
    /// What PostgreSQL may raise while it parses the query.
    parsed: Parsed,
    /// What holds of the named values on the rows the query returns.
    guarantees: Guarantees<usize, CatalogType>,
}

impl Read {
    /// The read of a query it follows no further than what `parsed` holds,
    /// over `FROM` items guaranteeing `guarantees`.
    fn unfollowed(mut parsed: Parsed, guarantees: Guarantees<usize, CatalogType>) -> Self {
        parsed.unmodelled();
        Self { rows: Rows::ANY, columns: None, error: true, parsed, guarantees }
    }

    /// The query's answer, with what PostgreSQL may raise while it parses the
    /// query. A query returning no row holds no value in any column, each
    /// still read as `NULL` so that PostgreSQL's refusal of its type is
    /// worded.
    fn finish(self) -> (QueryEvaluation<CatalogType>, Parsing) {
        let Self { rows, columns, error, parsed, .. } = self;
        let columns = if rows.one || rows.many {
            columns
        } else {
            columns.map(|columns| {
                columns.iter().map(|column| Evaluation::null(column.ty().cloned())).collect()
            })
        };
        (QueryEvaluation::new(rows, columns, error), parsed.finish())
    }

    /// Records that running the query runs an expression that read as
    /// `evaluation`.
    fn runs(&mut self, evaluation: &Evaluation<CatalogType>) {
        self.error |= evaluation.may_raise();
    }
}

/// Hands every query a node nests to its context's planner.
struct Planner<'p, 'q, 'a, DB: DatabaseLike> {
    truth: &'p mut TruthContext<'a, DB>,
    context: &'p ExpressionContext<'q, 'a, DB>,
}

impl<DB: DatabaseLike> Visitor for Planner<'_, '_, '_, DB> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        self.truth.plan_query(self.context, query);
        ControlFlow::Continue(())
    }
}

/// Collects into `values` what the planned queries a node nests name, with
/// every column of the tables they read.
struct PlannedValues<'p, 'a, DB: DatabaseLike> {
    truth: &'p TruthContext<'a, DB>,
    /// The table reads whose columns only count where a query names them.
    held: &'p [usize],
    values: &'p mut BTreeSet<usize>,
}

impl<DB: DatabaseLike> Visitor for PlannedValues<'_, '_, DB> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<()> {
        self.values.extend(self.truth.query_values(query));
        let address = ptr::from_ref(query).addr();
        let plans = self.truth.nested.queries.iter().filter(|plan| plan.address == address);
        for &read in plans.flat_map(|plan| &plan.reads).filter(|read| !self.held.contains(read)) {
            self.values.extend(&self.truth.tables[read].values);
        }
        ControlFlow::Continue(())
    }
}

/// Stops at the first query a node nests.
pub(super) struct NestsQuery;

impl Visitor for NestsQuery {
    type Break = ();

    fn pre_visit_query(&mut self, _query: &Query) -> ControlFlow<()> {
        ControlFlow::Break(())
    }
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// Plans every query `root`, a node of `context`'s root, nests. A query
    /// whose names fail to bind stays unplanned, and reads as unknown.
    pub(super) fn plan<N: Walk + ?Sized>(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        root: &N,
    ) {
        let _ = walk(root, &mut Planner { truth: self, context });
    }

    /// Adds to `values` what the queries `root` nests name, with every column
    /// of the tables they read.
    pub(super) fn planned_values(&self, root: &Expr, values: &mut BTreeSet<usize>) {
        let _ = walk(root, &mut PlannedValues { truth: self, held: &[], values });
    }

    /// Plans the queries the `expressions`, written over the rows of
    /// `table`, nest, each in a context of its own reaching the caller's row.
    pub(super) fn plan_table<'e>(
        &mut self,
        table: &'a DB::Table,
        expressions: impl Iterator<Item = &'e Expr>,
    ) {
        let scope = ExpressionScope::Table(table);
        for expression in expressions {
            if walk(expression, &mut NestsQuery).is_continue() {
                continue;
            }
            let Ok(context) =
                ExpressionContext::for_expression(expression, &scope, self.database, self.case)
            else {
                continue;
            };
            self.roots += 1;
            let root = mem::replace(&mut self.root, self.roots);
            self.caller_scope = Some((self.roots, context.root_scope()));
            self.plan(&context, expression);
            self.root = root;
        }
    }

    /// The values the planned `query` names outside the queries it nests,
    /// none for one the read did not plan.
    pub(super) fn query_values(&self, query: &Query) -> impl Iterator<Item = usize> {
        let address = ptr::from_ref(query).addr();
        self.nested
            .queries
            .iter()
            .filter(move |plan| plan.address == address)
            .flat_map(|plan| plan.site.values())
    }

    /// Binds the names `query`, a node of `context`'s root, writes outside
    /// the queries it nests, and what each of its `FROM` items reads.
    fn plan_query(&mut self, context: &ExpressionContext<'_, 'a, DB>, query: &Query) {
        let address = ptr::from_ref(query).addr();
        if self.nested.queries.iter().any(|plan| plan.address == address) {
            return;
        }
        let mut factors = Vec::new();
        let mut scope = None;
        let (mut merging, mut repeated) = (Vec::new(), false);
        if let SetExpr::Select(select) = query.body.as_ref() {
            let items = select.from.iter().flat_map(|tree| {
                core::iter::once(&tree.relation).chain(tree.joins.iter().map(|join| &join.relation))
            });
            for factor in items {
                if scope.is_none() {
                    scope =
                        context.factor_relation(factor).map(|(slot, _)| (self.root, slot.scope));
                }
                match self.plan_factor(context, factor) {
                    Ok(Some(planned)) => factors.push((ptr::from_ref(factor).addr(), planned)),
                    Ok(None) => {}
                    Err(_) => return,
                }
            }
            merging = merging_constraints(context, select);
            repeated = repeats_name(select, self.case);
        }
        let mut site = Site::empty();
        if self.bind_nodes(context, query, 1, &mut site).is_err() {
            return;
        }
        let unsettled = site.references.iter().any(|(_, reference, named)| {
            let Some(named) = *named else {
                // A missing column is refused where its clause is read.
                return site
                    .operations
                    .get(reference)
                    .is_none_or(|operations| operations.missing_column.is_none());
            };
            // An output column a sort key names is a `Name` too, with a type.
            let NamedValue { key, evaluation, .. } = &self.named[named];
            matches!(key, Key::Name { .. }) && evaluation.ty().is_none()
        });
        let mut reads = self.reads_named(&site);
        for (_, factor) in &factors {
            if let Factor::Table { read: Some(read), .. } = *factor
                && !reads.contains(&read)
            {
                reads.push(read);
            }
        }
        self.nested.queries.push(QueryPlan {
            address,
            site: Rc::new(site),
            reads,
            factors,
            scope,
            merging,
            repeated,
            unsettled,
            active: false,
            values: Vec::new(),
        });
    }

    /// What the `FROM` item `factor` reads, `None` for an item the read does
    /// not follow, among them a sampled table, whose sampling arguments may
    /// raise.
    fn plan_factor(
        &mut self,
        context: &ExpressionContext<'_, 'a, DB>,
        factor: &TableFactor,
    ) -> Result<Option<Factor<'a, DB>>, LookupError> {
        if matches!(factor, TableFactor::Table { sample: Some(_), .. }) {
            return Ok(None);
        }
        let Some((slot, table)) = context.factor_relation(factor) else { return Ok(None) };
        let relation = Relation { root: self.root, slot };
        if let Some(table) = table {
            // A table of another catalog has privileges and policies the
            // read does not hold.
            let Some(table) = self.database.tables().find(|held| ptr::eq(*held, table)) else {
                return Ok(Some(Factor::Unheld));
            };
            let read = if slot.relation.constrained && !slot.relation.null_extended {
                Some(self.read_table(Some(relation), table, true)?)
            } else {
                None
            };
            return Ok(Some(Factor::Table { table, read }));
        }
        let Some(call) = context.relation_call(factor)? else { return Ok(None) };
        Ok(match call.resolution() {
            CallResolution::Selected(selected) => {
                Some(Factor::Call { function: selected.function(), relation })
            }
            _ => None,
        })
    }

    /// The fields that tell where the expression being read was written,
    /// taken out of the context.
    fn save(&mut self) -> Frame<'a, DB> {
        Frame {
            site: self.site.take(),
            active: mem::take(&mut self.active),
            held: mem::take(&mut self.held),
            reading: self.reading.take(),
            source: mem::replace(&mut self.source, Source::Site),
            value: self.value.take(),
            current: self.current.take(),
        }
    }

    /// Puts back the fields [`Self::save`] took.
    fn restore(&mut self, frame: Frame<'a, DB>) {
        self.site = frame.site;
        self.active = frame.active;
        self.held = frame.held;
        self.reading = frame.reading;
        self.source = frame.source;
        self.value = frame.value;
        self.current = frame.current;
    }

    /// Reads the names and calls `site` binds, under `current`, which the
    /// checks of the table reads `held` seeded, until [`Self::restore`] puts
    /// back the returned frame.
    fn enter(
        &mut self,
        site: Rc<Site<'a, DB>>,
        held: Rc<[usize]>,
        current: Option<Guarantees<usize, CatalogType>>,
    ) -> Frame<'a, DB> {
        let frame = self.save();
        self.site = Some(site);
        self.held = held;
        self.current = current;
        frame
    }

    /// What `query`, nested in the expression being read, returns where the
    /// named values satisfy `outer`, unknown for a query the read did not
    /// plan or is reading.
    pub(super) fn answer(
        &mut self,
        query: &Query,
        outer: &Guarantees<usize, CatalogType>,
    ) -> Result<QueryEvaluation<CatalogType>, LookupError> {
        let (answered, parsing) = self.parsed_answer(query, outer)?;
        Ok(answered.with_parsing(parsing))
    }

    /// [`Self::answer`] with what PostgreSQL may raise while it parses `query`
    /// beside it.
    fn parsed_answer(
        &mut self,
        query: &Query,
        outer: &Guarantees<usize, CatalogType>,
    ) -> Result<(QueryEvaluation<CatalogType>, Parsing), LookupError> {
        let address = ptr::from_ref(query).addr();
        let Some(index) = self.nested.queries.iter().position(|plan| plan.address == address)
        else {
            return Ok((QueryEvaluation::unknown(), Parsing::unmodelled()));
        };
        let role = self.nested.role_key();
        let values = self.values_read(index, query);
        // Read under what holds of its own values alone, the query answers
        // the same whatever else the rows satisfy.
        let mut outer = outer.clone();
        outer.retain(|subject| {
            match subject {
                Subject::Reference(named) => values.contains(named),
                Subject::Expression { references, .. } => {
                    references.iter().all(|named| values.contains(named))
                }
            }
        });
        if let Some(stored) = self.nested.answers.get(&address).and_then(|stored| {
            stored.iter().find(|stored| {
                stored.role == role
                    && stored.held == self.held
                    && stored.pins == self.pins
                    && stored.guarantees == outer
            })
        }) {
            return Ok((stored.answer.clone(), stored.parsing.clone()));
        }
        if self.nested.queries[index].active {
            return Ok((QueryEvaluation::unknown(), Parsing::unmodelled()));
        }
        let plan = &mut self.nested.queries[index];
        plan.active = true;
        let site = Rc::clone(&plan.site);
        let seeded: Vec<usize> =
            plan.reads.iter().copied().filter(|read| !self.held.contains(read)).collect();
        let held = self.held.iter().chain(&seeded).copied().collect();
        let frame = self.enter(site, held, None);
        let read = self.read_query(index, query, &outer, &seeded);
        self.restore(frame);
        self.nested.queries[index].active = false;
        let (answer, parsing) =
            read?.map_or_else(|| (QueryEvaluation::unknown(), Parsing::unmodelled()), Read::finish);
        self.nested.answers.entry(address).or_default().push(StoredAnswer {
            role,
            held: Rc::clone(&self.held),
            pins: self.pins.clone(),
            guarantees: outer,
            answer: answer.clone(),
            parsing: parsing.clone(),
        });
        Ok((answer, parsing))
    }

    /// The values reading the planned query at `index`, `query`, may tell
    /// apart: those it and the queries it nests name, with every column of
    /// the tables they read that the caller does not hold.
    fn values_read(&mut self, index: usize, query: &Query) -> Rc<BTreeSet<usize>> {
        let known = &self.nested.queries[index].values;
        if let Some(known) = known.iter().find(|known| known.held == self.held) {
            return Rc::clone(&known.values);
        }
        let mut values = BTreeSet::new();
        let _ =
            walk(query, &mut PlannedValues { truth: self, held: &self.held, values: &mut values });
        let values = Rc::new(values);
        let held = Rc::clone(&self.held);
        self.nested.queries[index].values.push(ValuesRead { held, values: Rc::clone(&values) });
        values
    }

    /// What the planned query at `index`, `query`, returns under `outer` and
    /// the checks of the table reads `seeded`, `None` for a query written with
    /// a clause the read does not follow.
    fn read_query(
        &mut self,
        index: usize,
        query: &Query,
        outer: &Guarantees<usize, CatalogType>,
        seeded: &[usize],
    ) -> Result<Option<Read>, LookupError> {
        if query.with.is_some()
            || query.fetch.is_some()
            || !query.locks.is_empty()
            || query.for_clause.is_some()
            || query.settings.is_some()
            || query.format_clause.is_some()
            || !query.pipe_operators.is_empty()
        {
            return Ok(None);
        }
        let guarantees = self.seeded_here(outer, seeded)?;
        self.reading = None;
        self.source = Source::Site;
        self.value = None;
        self.current = Some(guarantees.clone());
        let mut counts = [None, None];
        if let Some(clause) = &query.limit_clause {
            let LimitClause::LimitOffset { limit, offset, limit_by } = clause else {
                return Ok(None);
            };
            if !limit_by.is_empty() {
                return Ok(None);
            }
            for (count, expression) in
                counts.iter_mut().zip([offset.as_ref().map(|offset| &offset.value), limit.as_ref()])
            {
                let Some(expression) = expression else { continue };
                let written = self.evaluated(expression, &guarantees)?;
                let value =
                    self.assigned(written.clone(), Some(Type::Builtin(BuiltinType::Bigint)))?;
                let mut parsed = Parsed::default();
                let accepted = self.follow_count(
                    index,
                    &query.body,
                    expression,
                    &written,
                    &value,
                    &mut parsed,
                )?;
                let value = if accepted { value } else { Evaluation::unknown(value.ty().cloned()) };
                *count = Some((value, parsed));
            }
        }
        let read = match query.body.as_ref() {
            SetExpr::Select(select) => {
                self.read_select(index, select, query.order_by.as_ref(), guarantees)?
            }
            SetExpr::Values(values) => {
                let mut read = self.read_values(index, values, guarantees)?;
                if let Some(held) = &mut read
                    && let Some(order_by) = &query.order_by
                    && !self.read_order_by(order_by, &[], held)?
                {
                    read = None;
                }
                read
            }
            _ => None,
        };
        let Some(mut read) = read else { return Ok(None) };
        for (count, offset) in counts.into_iter().zip([true, false]) {
            if let Some((count, parsed)) = count {
                apply_count(&count, offset, &mut read);
                read.parsed.then(parsed);
            }
        }
        Ok(Some(read))
    }

    /// What `select`, the body of the planned query at `index` sorted by
    /// `order_by`, returns where the named values satisfy `scan`.
    ///
    /// PostgreSQL may test a condition on a row before the conditions of
    /// other joins drop it, so whether one raises is read under `scan`, which
    /// holds what the `FROM` items alone guarantee. Which rows remain and
    /// what they hold are read under what the conditions narrow.
    fn read_select(
        &mut self,
        index: usize,
        select: &Select,
        order_by: Option<&OrderBy>,
        mut scan: Guarantees<usize, CatalogType>,
    ) -> Result<Option<Read>, LookupError> {
        if !plain_select(select) {
            return Ok(None);
        }
        let mut error = false;
        // The named values `*` expands to, `None` once an item expands to
        // columns the read does not name.
        let mut outputs = Some(Vec::new());
        let mut items = Parsed::default();
        let mut reading = Reading {
            guarantees: &mut scan,
            error: &mut error,
            parsed: &mut items,
            outputs: &mut outputs,
        };
        let (joined, constraints) = self.joined_rows(index, select, &mut reading)?;
        let followed = joined.is_some();
        let mut rows = joined.unwrap_or(Rows::ANY);
        let mut parsed = self.repeated_parse(index);
        let mut guarantees = scan.clone();
        for JoinedConstraint { constraint, kept, before } in constraints {
            parsed.then(before);
            match constraint {
                JoinConstraint::On(condition) => {
                    let evaluation = self.evaluated(condition, &scan)?;
                    error |= evaluation.may_raise();
                    self.follow_condition(index, condition, &evaluation, &mut parsed)?;
                    if kept {
                        rows = filtered(rows, &self.evaluated(condition, &guarantees)?);
                        guarantees = self.narrowed(condition, &guarantees)?;
                    }
                }
                JoinConstraint::Using(..)
                | JoinConstraint::UsingAlias(..)
                | JoinConstraint::Natural => {
                    let address = ptr::from_ref(constraint).addr();
                    if !self.nested.queries[index].merging.contains(&address) {
                        parsed.unmodelled();
                    }
                    outputs = None;
                    if kept {
                        rows = Rows::new(true, rows.one || rows.many, rows.many);
                    }
                }
                JoinConstraint::None => {}
            }
        }
        parsed.then(items);
        // The reading of an expression in `FROM` tells what it names.
        parsed.then(self.named_parse(index));
        if !followed {
            return Ok(Some(Read::unfollowed(parsed, scan)));
        }
        // PostgreSQL parses the select list before the `WHERE` clause.
        let mut filter = Parsed::default();
        if let Some(condition) = &select.selection {
            let evaluation = self.evaluated(condition, &scan)?;
            error |= evaluation.may_raise();
            self.follow_condition(index, condition, &evaluation, &mut filter)?;
            rows = filtered(rows, &self.evaluated(condition, &guarantees)?);
            guarantees = self.narrowed(condition, &guarantees)?;
        }
        if guarantees.is_impossible() {
            rows = Rows::NONE;
        }
        let order = order_by.map_or(&[][..], sort_keys);
        let distinct = match &select.distinct {
            Some(Distinct::On(keys)) => keys.as_slice(),
            _ => &[],
        };
        let written = select
            .projection
            .iter()
            .filter_map(item_expression)
            .chain(distinct)
            .chain(order.iter().map(|key| &key.expr));
        let Some(called) = self.query_calls(index, written.clone())? else {
            return Ok(None);
        };
        let wildcard = called.aggregate
            && select.projection.iter().any(|item| item_expression(item).is_none());
        if wildcard || !self.accepts_calls(index, called, written)? {
            parsed.unmodelled();
        }
        // Aggregating with no `GROUP BY` returns one row, rows or none, so
        // the conditions that filter the rows narrow nothing the row holds.
        if called.aggregate {
            rows = Rows::ONE;
            guarantees = scan;
        }
        self.current = Some(guarantees.clone());
        let mut read = Read { rows, columns: None, error, parsed, guarantees };
        self.read_projection(&select.projection, outputs.as_deref(), &mut read)?;
        read.parsed.then(filter);
        if called.sets && (read.rows.one || read.rows.many) {
            read.rows = Rows::ANY;
        }
        if let Some(order_by) = order_by
            && !self.read_order_by(order_by, &select.projection, &mut read)?
        {
            return Ok(None);
        }
        if let Some(distinct) = &select.distinct {
            self.read_distinct(distinct, &select.projection, order, &mut read)?;
        }
        Ok(Some(read))
    }

    /// Reads the `DISTINCT` of a query with the select list `items`, sorted
    /// by `order`, into `read`.
    fn read_distinct(
        &mut self,
        distinct: &Distinct,
        items: &[SelectItem],
        order: &[OrderByExpr],
        read: &mut Read,
    ) -> Result<(), LookupError> {
        if let Distinct::On(keys) = distinct {
            for key in keys {
                let evaluation = self.evaluated(key, &read.guarantees)?;
                read.runs(&evaluation);
                let columns = read.columns.as_deref();
                self.follow_key(key, &evaluation, items, columns, &mut read.parsed);
            }
        }
        self.follow_distinct(distinct, items, order, read.columns.as_deref(), &mut read.parsed);
        if !matches!(distinct, Distinct::All) {
            read.rows = merged(read.rows);
        }
        Ok(())
    }

    /// The rows the `FROM` list of `select`, the planned query at `index`,
    /// joins before its join constraints filter them, `None` where the read
    /// does not follow an item or a join, with the constraint of each join
    /// before it and whether its rows stay joined to the end, which a later
    /// right or full join undoes by null-extending them.
    fn joined_rows<'s>(
        &mut self,
        index: usize,
        select: &'s Select,
        reading: &mut Reading<'_>,
    ) -> Result<Joined<'s>, LookupError> {
        let mut rows = Rows::ONE;
        let mut constraints = Vec::new();
        for tree in &select.from {
            let Some(mut tree_rows) = self.factor_rows(index, &tree.relation, reading)? else {
                return Ok((None, constraints));
            };
            let extended = tree.joins.iter().rposition(|join| {
                matches!(
                    join.join_operator,
                    JoinOperator::Right(_)
                        | JoinOperator::RightOuter(_)
                        | JoinOperator::FullOuter(_)
                )
            });
            for (position, join) in tree.joins.iter().enumerate() {
                let (constraint, outer) = match &join.join_operator {
                    JoinOperator::Join(constraint)
                    | JoinOperator::Inner(constraint)
                    | JoinOperator::CrossJoin(constraint) => (constraint, false),
                    JoinOperator::Left(constraint)
                    | JoinOperator::LeftOuter(constraint)
                    | JoinOperator::Right(constraint)
                    | JoinOperator::RightOuter(constraint)
                    | JoinOperator::FullOuter(constraint) => (constraint, true),
                    _ => return Ok((None, constraints)),
                };
                let extends = matches!(
                    join.join_operator,
                    JoinOperator::Right(_)
                        | JoinOperator::RightOuter(_)
                        | JoinOperator::FullOuter(_)
                );
                if extends && self.reads_joined(index, &join.relation)? {
                    *reading.error = true;
                    reading.parsed.unmodelled();
                }
                let Some(joined) = self.factor_rows(index, &join.relation, reading)? else {
                    return Ok((None, constraints));
                };
                if outer {
                    tree_rows = Rows::ANY;
                    *reading.outputs = None;
                } else {
                    tree_rows = product(tree_rows, joined);
                }
                let kept = !outer && extended.is_none_or(|last| position > last);
                let before = mem::take(reading.parsed);
                constraints.push(JoinedConstraint { constraint, kept, before });
            }
            rows = product(rows, tree_rows);
        }
        Ok((Some(rows), constraints))
    }

    /// Whether `expressions`, the select list, `DISTINCT ON` keys and sort
    /// keys of the planned query at `index`, call an aggregate outside a
    /// window, a function returning a set and a window function, outside the
    /// queries they nest.
    /// `None` where a call runs no function the read knows, which may be an
    /// aggregate, or where an aggregate may belong to another query than
    /// the one it is written in, which PostgreSQL decides by the level of
    /// the columns it reads.
    fn query_calls<'e>(
        &mut self,
        index: usize,
        expressions: impl Iterator<Item = &'e Expr>,
    ) -> Result<Option<Called>, LookupError> {
        let scope = self.nested.queries[index].scope;
        let (mut called, mut known) = (Called::default(), true);
        for expression in expressions {
            let mut visitor = Calls {
                queries: Vec::new(),
                each: |nested: Option<usize>, call: &Function| -> Result<(), LookupError> {
                    if !known {
                        return Ok(());
                    }
                    // An expression written as a call, such as `NULLIF`, runs
                    // no function and is neither an aggregate nor a set.
                    if expression_form(&call.name).is_some() {
                        return Ok(());
                    }
                    if let Some(address) = nested {
                        known = self.stays_nested(address, call)?;
                        return Ok(());
                    }
                    let callees = self.callees(call)?;
                    known = !callees.is_empty();
                    called.windows |= call.over.is_some();
                    for callee in callees {
                        let aggregates =
                            call.over.is_none() && callee.kind == CalleeKind::Aggregate;
                        if aggregates && known {
                            known = self.reads_locally(call, scope)?;
                        }
                        called.aggregate |= aggregates;
                        called.sets |= callee.returns_set;
                        called.windows |= callee.kind == CalleeKind::Window;
                    }
                    Ok(())
                },
            };
            if let ControlFlow::Break(error) = walk(expression, &mut visitor) {
                return Err(error);
            }
        }
        Ok(known.then_some(called))
    }

    /// Whether `call`, written in the planned query at `address` nested in
    /// the query being read, runs no aggregate of an enclosing query.
    /// PostgreSQL makes an aggregate reading only columns of enclosing
    /// queries an aggregate of the nearest of them.
    fn stays_nested(&mut self, address: usize, call: &Function) -> Result<bool, LookupError> {
        if call.over.is_some() {
            return Ok(true);
        }
        let Some(index) =
            self.nested.queries.iter().position(|plan| plan.address == address && !plan.active)
        else {
            return Ok(false);
        };
        let scope = self.nested.queries[index].scope;
        let site = Rc::clone(&self.nested.queries[index].site);
        let frame = self.enter(site, Rc::default(), None);
        let stays = self.callees(call).and_then(|callees| {
            let plain = !callees.is_empty()
                && callees.iter().all(|callee| callee.kind != CalleeKind::Aggregate);
            if plain { Ok(true) } else { self.reads_locally(call, scope) }
        });
        self.restore(frame);
        stays
    }

    /// Whether every column the arguments, sort keys and filter of `call`
    /// read is one of the `FROM` items binding in `scope`, a context and a
    /// scope in it, so that the aggregate `call` belongs to the query of
    /// those items.
    fn reads_locally(
        &mut self,
        call: &Function,
        scope: Option<(usize, usize)>,
    ) -> Result<bool, LookupError> {
        let walked = walk_expressions(call, |node| {
            let local = match node {
                Expr::Subquery(_)
                | Expr::Exists { .. }
                | Expr::In { target: InTarget::Subquery(_), .. } => false,
                Expr::Identifier(_) | Expr::CompoundIdentifier(_) => {
                    match self.named_by(node) {
                        Ok(named) => {
                            named.is_some_and(|named| local_key(&self.named[named].key, scope))
                        }
                        Err(error) => return ControlFlow::Break(Err(error)),
                    }
                }
                _ => true,
            };
            if local { ControlFlow::Continue(()) } else { ControlFlow::Break(Ok(())) }
        });
        match walked {
            ControlFlow::Continue(()) => Ok(true),
            ControlFlow::Break(Ok(())) => Ok(false),
            ControlFlow::Break(Err(error)) => Err(error),
        }
    }

    /// Reads the select list `items` into `read`, a `*` expanding to the
    /// named values `outputs`.
    fn read_projection(
        &mut self,
        items: &[SelectItem],
        outputs: Option<&[usize]>,
        read: &mut Read,
    ) -> Result<(), LookupError> {
        let mut columns = Some(Vec::with_capacity(items.len()));
        for item in items {
            match item {
                SelectItem::UnnamedExpr(expression)
                | SelectItem::ExprWithAlias { expr: expression, .. } => {
                    let evaluation = self.evaluated(expression, &read.guarantees)?;
                    read.runs(&evaluation);
                    read.parsed.follow(&evaluation);
                    if let Some(columns) = &mut columns {
                        columns.push(self.output_column(evaluation.with_raises(Raises::Never)));
                    }
                }
                SelectItem::Wildcard(options) if plain_wildcard(options) => {
                    match (outputs, &mut columns) {
                        (Some(outputs), Some(columns)) => {
                            columns.extend(
                                outputs
                                    .iter()
                                    .map(|&named| self.held_value(named, &read.guarantees)),
                            );
                        }
                        _ => columns = None,
                    }
                }
                _ => {
                    read.parsed.unmodelled();
                    columns = None;
                }
            }
        }
        read.columns = columns;
        Ok(())
    }

    /// What the named value `named` holds under `guarantees`.
    fn held_value(
        &self,
        named: usize,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Evaluation<CatalogType> {
        let held = &self.named[named].evaluation;
        guarantees
            .reference(&named)
            .map_or_else(|| held.clone(), |guarantee| held.meet(guarantee))
            .with_raises(Raises::Never)
    }

    /// The rows the `FROM` item `factor` of the planned query at `index`
    /// returns, narrowing what `reading` holds of the names its columns
    /// bind, `None` for an item the read does not follow, of which it follows
    /// the arguments of a call.
    fn factor_rows(
        &mut self,
        index: usize,
        factor: &TableFactor,
        reading: &mut Reading<'_>,
    ) -> Result<Option<Rows>, LookupError> {
        let address = ptr::from_ref(factor).addr();
        let Some(planned) = self.nested.queries[index]
            .factors
            .iter()
            .find(|(held, _)| *held == address)
            .map(|(_, planned)| *planned)
        else {
            self.follow_written_arguments(index, factor, reading)?;
            return Ok(None);
        };
        match planned {
            Factor::Table { table, read } => {
                *reading.error |= self.table_read_raises(table)?;
                match (read, reading.outputs.as_mut()) {
                    (Some(read), Some(outputs)) => {
                        for column in table.columns(self.database)? {
                            outputs.extend(self.column_named(read, column));
                        }
                    }
                    _ => *reading.outputs = None,
                }
                Ok(Some(Rows::ANY))
            }
            Factor::Unheld => {
                *reading.error = true;
                *reading.outputs = None;
                Ok(Some(Rows::ANY))
            }
            Factor::Call { function, relation } => {
                self.call_rows(index, factor, function, relation, reading)
            }
        }
    }

    /// Whether an argument the `FROM` item `factor` of the planned query at
    /// `index` writes may name another item of the query, which PostgreSQL
    /// refuses of the items a right or full join extends, whether or not they
    /// hold the column.
    fn reads_joined(&mut self, index: usize, factor: &TableFactor) -> Result<bool, LookupError> {
        for argument in written_arguments(factor) {
            let (own, nests) = self.reads_own(index, argument)?;
            let site = self.site.as_ref();
            let lacks = walk_expressions(argument, |node| {
                let missing = matches!(node, Expr::CompoundIdentifier(_))
                    && site
                        .and_then(|site| site.operations.get(node)?.missing_column.as_ref())
                        .is_some_and(|error| error.sqlstate() == pg::UNDEFINED_COLUMN);
                if missing { ControlFlow::Break(()) } else { ControlFlow::Continue(()) }
            });
            if own || nests || lacks.is_break() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Follows the arguments the `FROM` item `factor` of the planned query at
    /// `index` writes, which PostgreSQL parses before it looks the function
    /// up.
    fn follow_written_arguments(
        &mut self,
        index: usize,
        factor: &TableFactor,
        reading: &mut Reading<'_>,
    ) -> Result<(), LookupError> {
        for argument in written_arguments(factor) {
            let evaluation = self.evaluated(argument, reading.guarantees)?;
            self.follow_scalar(index, argument, &evaluation, reading.parsed)?;
        }
        Ok(())
    }

    /// Whether scanning `table` may raise for the role the read runs as,
    /// through a missing `SELECT` privilege or a policy clause that may
    /// raise on a row it tests. The caller's read may raise where the read
    /// of any acting role of the assumed deployment may. SQLite checks no
    /// privilege and no policy.
    fn table_read_raises(&mut self, table: &'a DB::Table) -> Result<bool, LookupError> {
        if self.engine == Engine::Sqlite {
            return Ok(false);
        }
        let Reader::Caller = self.nested.reader else {
            return self.read_raises_as(table, self.nested.reader);
        };
        let Some(deployment) = self.deployment else {
            return self.read_raises_as(table, Reader::Unknown);
        };
        let database = self.database;
        for name in deployment.acting_roles() {
            let reader = database.role(name).map_or(Reader::Unknown, Reader::Role);
            if self.read_raises_as(table, reader)? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// [`Self::table_read_raises`] for the read running as `reader`, a
    /// known role or an unknown one, which needs `PUBLIC` to hold `SELECT`
    /// and every policy clause a `SELECT` may test to be safe.
    fn read_raises_as(
        &mut self,
        table: &'a DB::Table,
        reader: Reader<'a, DB::Role>,
    ) -> Result<bool, LookupError> {
        let database = self.database;
        let privileges = match reader {
            Reader::Role(role) => table.privileges(role, database)?,
            Reader::Caller | Reader::Unknown => table.privileges(ActingRole::Public, database)?,
        };
        if !privileges.select.on_table() {
            return Ok(true);
        }
        let Some(clauses) = self.select_clauses(table, reader) else { return Ok(true) };
        let caller = mem::replace(&mut self.nested.reader, reader);
        let mut raises = Ok(false);
        for clause in clauses {
            raises = self.policy_raises(table, clause);
            if !matches!(raises, Ok(false)) {
                break;
            }
        }
        self.nested.reader = caller;
        raises
    }

    /// The policy clauses a `SELECT` running as `reader` tests on the rows
    /// of `table` it scans, those of every role for a role the read does not
    /// know. `None` where PostgreSQL refuses the read or the policies do not
    /// settle.
    fn select_clauses(
        &self,
        table: &'a DB::Table,
        reader: Reader<'a, DB::Role>,
    ) -> Option<Vec<&'a Expr>> {
        let database = self.database;
        if let Reader::Role(role) = reader {
            return match table.row_security(RowStatement::Select, role, database).ok()? {
                RowSecurity::Exempt(_) => Some(Vec::new()),
                RowSecurity::Gated(gates) => {
                    Some(
                        gates
                            .iter()
                            .flat_map(|gate| gate.permissive().iter().chain(gate.restrictive()))
                            .map(|term| term.expression().expression())
                            .collect(),
                    )
                }
                RowSecurity::InfiniteRecursion { .. } => None,
            };
        }
        if !table.has_row_level_security(database).ok()? {
            return Some(Vec::new());
        }
        let mut clauses = Vec::new();
        for policy in table.policies(database).ok()? {
            let analysis = policy.clause_analysis(database).ok()?;
            let tests =
                |clause| analysis.targets(clause).any(|target| target == PolicyTarget::Select);
            let (using, check) = (tests(PolicyClause::Using), tests(PolicyClause::WithCheck));
            let (using_clause, check_clause) = analysis.into_clauses();
            for (tested, clause) in [(using, using_clause), (check, check_clause)] {
                if tested && let Some(clause) = clause {
                    clauses.push(clause.expression());
                }
            }
        }
        Some(clauses)
    }

    /// Whether the policy clause `clause` of `table` may raise on a row it
    /// tests, for the role the read runs as. A clause read up the stack, or
    /// past the depth bodies and clauses are followed to, may.
    fn policy_raises(
        &mut self,
        table: &'a DB::Table,
        clause: &'a Expr,
    ) -> Result<bool, LookupError> {
        let address = ptr::from_ref(clause).addr();
        let role = self.nested.role_key();
        let pins = self.carried_pins(&[])?;
        if let Some(&(.., raises)) = self
            .nested
            .raising
            .iter()
            .find(|(held, by, given, _)| *held == address && *by == role && *given == pins)
        {
            return Ok(raises);
        }
        if self.nested.running.contains(&address) || self.nested.running.len() >= BODY_DEPTH {
            return Ok(true);
        }
        let frame = self.save();
        let index = self.policy_plan(table, clause);
        self.restore(frame);
        let index = index?;
        let plan = &self.nested.policies[index];
        let Some(site) = plan.site.as_ref().map(Rc::clone) else { return Ok(true) };
        let (guarantees, held) = (plan.base.clone(), Rc::clone(&plan.reads));
        self.nested.running.push(address);
        let caller = mem::replace(&mut self.pins, pins);
        let frame = self.enter(site, held, Some(guarantees.clone()));
        let evaluation = self.evaluated(clause, &guarantees);
        self.restore(frame);
        let pins = mem::replace(&mut self.pins, caller);
        self.nested.running.pop();
        let raises = evaluation?.may_raise();
        self.nested.raising.push((address, role, pins, raises));
        Ok(raises)
    }

    /// The plan of the policy clause `clause` over the rows of `table`,
    /// binding its names on the first read.
    fn policy_plan(
        &mut self,
        table: &'a DB::Table,
        clause: &'a Expr,
    ) -> Result<usize, LookupError> {
        let address = ptr::from_ref(clause).addr();
        if let Some(index) = self.nested.policies.iter().position(|plan| plan.address == address) {
            return Ok(index);
        }
        let database = self.database;
        let scope = ExpressionScope::Table(table);
        self.roots += 1;
        let root = mem::replace(&mut self.root, self.roots);
        let named = self.named.len();
        let mut site = Site::empty();
        let bound =
            ExpressionContext::for_expression(clause, &scope, database, IdentifierCase::AsWritten)
                .and_then(|context| {
                    self.bind_nodes(&context, clause, 0, &mut site)?;
                    self.plan(&context, clause);
                    Ok(())
                })
                .is_ok();
        self.root = root;
        let reads: Rc<[usize]> = self.reads_named(&site).into();
        let base = if bound {
            let base = self.domain_here(named..self.named.len())?;
            self.seeded_here(&base, &reads)?
        } else {
            Guarantees::new()
        };
        let site = bound.then(|| Rc::new(site));
        self.nested.policies.push(PolicyPlan { address, site, reads, base });
        Ok(self.nested.policies.len() - 1)
    }

    /// The rows the call of `function` the `FROM` item `factor` of the
    /// planned query at `index` writes returns, as [`Self::factor_rows`] reads
    /// them.
    fn call_rows(
        &mut self,
        index: usize,
        factor: &TableFactor,
        function: &'a DB::Function,
        relation: Relation,
        reading: &mut Reading<'_>,
    ) -> Result<Option<Rows>, LookupError> {
        let Some(arguments) = factor_arguments(factor) else {
            self.follow_written_arguments(index, factor, reading)?;
            return Ok(None);
        };
        let mut evaluations = Vec::with_capacity(arguments.len());
        for argument in arguments {
            let evaluation = self.evaluated(argument, reading.guarantees)?;
            *reading.error |= evaluation.may_raise();
            self.follow_scalar(index, argument, &evaluation, reading.parsed)?;
            evaluations.push(evaluation);
        }
        self.follow_arguments(function, &evaluations, reading.parsed)?;
        let Some(answered) = self.body_answer(function, &evaluations)? else { return Ok(None) };
        *reading.error |= answered.error;
        let null_input = self.engine.callee(function, self.database)?.null_input;
        let skipped = |test: fn(&Evaluation<CatalogType>) -> bool| {
            evaluations
                .iter()
                .enumerate()
                .any(|(position, argument)| strict_at(&null_input, position) && test(argument))
        };
        let (always, maybe) =
            (skipped(Evaluation::is_always_null), skipped(Evaluation::may_be_null));
        // A function returning one value returns one row, `NULL` where the
        // body returns none.
        let set = function.returns_set();
        let rows = match (set, always, maybe) {
            (false, ..) => Rows::ONE,
            (true, true, _) => Rows::NONE,
            (true, false, true) => Rows::new(true, answered.rows.one, answered.rows.many),
            (true, false, false) => answered.rows,
        };
        let Some(columns) = answered.columns else {
            *reading.outputs = None;
            return Ok(Some(rows));
        };
        // PostgreSQL converts each column the body returns to the type the
        // function declares, which may raise.
        let declared = self.declared_outputs(function)?;
        if declared.len() != columns.len() {
            *reading.error = true;
        }
        let nulled =
            relation.slot.relation.null_extended || (!set && (maybe || answered.rows.none));
        for (ordinal, column) in columns.iter().enumerate() {
            let ty = declared.get(ordinal).cloned().unwrap_or_else(|| column.ty().cloned());
            let value = self.assigned(column.clone(), ty.clone())?;
            *reading.error |= value.may_raise();
            let unbound =
                Evaluation::new(ty, true, Raises::Never, Values::Unlisted(Unlisted::any()));
            let named = self.named(Key::Output { relation, ordinal }, unbound, None, None);
            let value = if nulled { value.with_null(true) } else { value };
            reading.guarantees.restrict(Subject::Reference(named), value);
            if let Some(outputs) = reading.outputs.as_mut() {
                outputs.push(named);
            }
        }
        Ok(Some(rows))
    }

    /// The types `function` declares the columns of its result of, one for a
    /// function returning a value or a set of values.
    fn declared_outputs(
        &self,
        function: &'a DB::Function,
    ) -> Result<Vec<Option<Type<CatalogType>>>, LookupError> {
        let database = self.database;
        let columns = function
            .returned_columns(database)
            .map(|(_, data_type)| self.engine.scalar_type(data_type, database))
            .collect::<Result<Vec<_>, _>>()?;
        if !columns.is_empty() {
            return Ok(columns);
        }
        let Some(name) = function.return_type_name(database) else { return Ok(Vec::new()) };
        let declared = self.declared_operand(name.strip_prefix("SETOF ").unwrap_or(&name))?;
        Ok(vec![declared.ty().cloned()])
    }

    /// A value of the type the catalog names `name`.
    fn declared_operand(&self, name: &str) -> Result<Evaluation<CatalogType>, LookupError> {
        let database = self.database;
        self.engine.operand(&declared_type_named(database, name), database)
    }

    /// What `values`, the body of the planned query at `index`, returns, its
    /// expressions read under `guarantees`.
    fn read_values(
        &mut self,
        index: usize,
        values: &ValueRows,
        guarantees: Guarantees<usize, CatalogType>,
    ) -> Result<Option<Read>, LookupError> {
        // A `VALUES` list writes at least one row.
        let many = values.rows.len() > 1;
        let rows = Rows::new(false, !many, many);
        let parsed = self.named_parse(index);
        let mut read = Read { rows, columns: None, error: false, parsed, guarantees };
        let mut held = Vec::with_capacity(values.rows.len());
        for row in &values.rows {
            let mut evaluated = Vec::with_capacity(row.content.len());
            for expression in &row.content {
                let evaluation = self.evaluated(expression, &read.guarantees)?;
                read.runs(&evaluation);
                self.follow_scalar(index, expression, &evaluation, &mut read.parsed)?;
                evaluated.push(evaluation.with_raises(Raises::Never));
            }
            held.push(evaluated);
        }
        let width = held.first().map_or(0, Vec::len);
        if held.iter().any(|row| row.len() != width) {
            return Ok(None);
        }
        // PostgreSQL parses every row before it finds the type of a column.
        for position in 0..width {
            self.follow_values_column(held.iter().map(|row| &row[position]), &mut read.parsed)?;
        }
        read.columns = held
            .into_iter()
            .reduce(|held, row| held.iter().zip(&row).map(|(held, row)| held.join(row)).collect())
            .map(|columns| columns.into_iter().map(|column| self.output_column(column)).collect());
        Ok(Some(read))
    }

    /// Reads the keys of `order_by`, sorting a query with the select list
    /// `items`, into `read`, answering whether the read follows the clause.
    fn read_order_by(
        &mut self,
        order_by: &OrderBy,
        items: &[SelectItem],
        read: &mut Read,
    ) -> Result<bool, LookupError> {
        if order_by.interpolate.is_some() {
            return Ok(false);
        }
        for key in sort_keys(order_by) {
            if key.with_fill.is_some() {
                return Ok(false);
            }
            let evaluation = self.evaluated(&key.expr, &read.guarantees)?;
            read.runs(&evaluation);
            let columns = read.columns.as_deref();
            self.follow_sort_key(key, &evaluation, items, columns, &mut read.parsed);
        }
        Ok(true)
    }

    /// What the body of `function` returns with its parameters bound to
    /// `arguments`. `None` for a body the read does not follow, one not
    /// written in SQL, one whose function is being read up the stack, or one
    /// past the depth bodies are followed to.
    fn body_answer(
        &mut self,
        function: &'a DB::Function,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<QueryEvaluation<CatalogType>>, LookupError> {
        let address = ptr::from_ref(function).addr();
        if self.engine != Engine::PostgreSql
            || function.stored_language().as_deref() != Some("sql")
            || self.nested.running.contains(&address)
            || self.nested.running.len() >= BODY_DEPTH
        {
            return Ok(None);
        }
        let role = self.nested.role_key();
        // A setting keeps one value through the statement, outside the
        // bodies of the functions that set it.
        let pins = self.carried_pins(function.configuration_parameters())?;
        if let Some((.., answered)) =
            self.nested.results.iter().find(|(held, by, given_pins, given, _)| {
                *held == address
                    && *by == role
                    && *given_pins == pins
                    && given.as_slice() == arguments
            })
        {
            return Ok(answered.clone());
        }
        self.nested.running.push(address);
        let frame = self.save();
        let caller = self.nested.reader;
        let caller_pins = mem::replace(&mut self.pins, pins);
        // A `SECURITY DEFINER` body runs as the function's owner.
        if function.security_mode() == FunctionSecurity::Definer {
            let database = self.database;
            self.nested.reader = function
                .owner(database)
                .ok()
                .flatten()
                .and_then(|owner| database.role(owner))
                .map_or(Reader::Unknown, Reader::Role);
        }
        let answered = self.read_body(function, arguments);
        self.nested.reader = caller;
        let pins = mem::replace(&mut self.pins, caller_pins);
        self.restore(frame);
        self.nested.running.pop();
        let answered = answered?;
        self.nested.results.push((address, role, pins, arguments.to_vec(), answered.clone()));
        Ok(answered)
    }

    /// [`Self::body_answer`] once the body is known to be followed.
    fn read_body(
        &mut self,
        function: &'a DB::Function,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<QueryEvaluation<CatalogType>>, LookupError> {
        let index = self.body_plan(function)?;
        let Some(body) = self.nested.bodies[index].body.as_ref().map(Rc::clone) else {
            return Ok(None);
        };
        let mut guarantees = self.nested.bodies[index].base.clone();
        let raises = self.bind_parameters(function, arguments, &mut guarantees)?;
        let mut answered = match body.as_ref() {
            Body::Query(query) => self.answer(query, &guarantees)?,
            Body::Return(expression) => {
                let site = Rc::clone(&self.nested.bodies[index].site);
                let frame = self.enter(site, Rc::default(), Some(guarantees.clone()));
                let evaluation = self.evaluated(expression, &guarantees);
                self.restore(frame);
                let evaluation = evaluation?;
                let error = evaluation.may_raise();
                let column = evaluation.with_raises(Raises::Never);
                QueryEvaluation::new(Rows::ONE, Some(vec![column]), error)
            }
        };
        answered.error |= raises;
        // PostgreSQL parses the body apart from the statement calling it.
        Ok(Some(answered.with_parsing(Parsing::default())))
    }

    /// Restricts in `guarantees` each input parameter of `function` to the
    /// argument at its position, answering whether passing them may raise,
    /// through the checks of a domain, the input function reading an untyped
    /// literal, or the default of a parameter the call leaves out.
    pub(super) fn bind_parameters(
        &mut self,
        function: &'a DB::Function,
        arguments: &[Evaluation<CatalogType>],
        guarantees: &mut Guarantees<usize, CatalogType>,
    ) -> Result<bool, LookupError> {
        let database = self.database;
        let address = ptr::from_ref(function).addr();
        let inputs = input_type_names(function, database);
        let mut raises = false;
        let mut bound = 0;
        for (ordinal, (argument, type_name)) in arguments.iter().zip(inputs).enumerate() {
            let declared = self.declared_operand(&type_name)?;
            let key = Key::Parameter { function: address, ordinal };
            let named = self.named(key, declared, Some(type_name.into_owned()), None);
            let ty = self.named[named].evaluation.ty().cloned();
            let value = self.assigned(argument.clone(), ty)?;
            raises |= value.may_raise();
            guarantees.restrict(Subject::Reference(named), value);
            bound += 1;
        }
        Ok(raises || bound < function.argument_modes().filter(is_input).count())
    }

    /// The plan of the body of `function`, binding its names on the first
    /// read.
    fn body_plan(&mut self, function: &'a DB::Function) -> Result<usize, LookupError> {
        let address = ptr::from_ref(function).addr();
        if let Some(index) = self.nested.bodies.iter().position(|plan| plan.function == address) {
            return Ok(index);
        }
        let database = self.database;
        let body = match sql_query_body(database, function) {
            Ok(Some(query)) => Some(Body::Query(query)),
            Ok(None) => body_expression(function, database).ok().flatten().map(Body::Return),
            Err(_) => None,
        }
        .map(Rc::new);
        self.roots += 1;
        let root = mem::replace(&mut self.root, self.roots);
        let start = self.named.len();
        let mut site = Site::empty();
        let scope = ExpressionScope::FunctionBody(function);
        let case = IdentifierCase::AsWritten;
        let planned = match body.as_deref() {
            Some(Body::Query(query)) => {
                ExpressionContext::for_root(ScopedRoot::Query(query), &scope, database, case)
                    .map(|context| self.plan(&context, query.as_ref()))
                    .is_ok()
            }
            Some(Body::Return(expression)) => {
                let expression: &Expr = expression;
                ExpressionContext::for_expression(expression, &scope, database, case)
                    .and_then(|context| {
                        self.bind_nodes(&context, expression, 0, &mut site)?;
                        self.plan(&context, expression);
                        Ok(())
                    })
                    .is_ok()
            }
            None => false,
        };
        self.root = root;
        let base =
            if planned { self.domain_here(start..self.named.len())? } else { Guarantees::new() };
        let body = body.filter(|_| planned);
        let site = Rc::new(site);
        self.nested.bodies.push(BodyPlan { function: address, body, site, base });
        Ok(self.nested.bodies.len() - 1)
    }

    /// What the body of the function `callee` stands for returns as the
    /// value of a call passing `arguments`, `None` for a body the read does
    /// not follow.
    pub(super) fn body_value(
        &mut self,
        callee: &sqlparser_expr_eval::Callee<CatalogType>,
        arguments: &[Evaluation<CatalogType>],
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let Some(function) = self
            .nested
            .functions
            .iter()
            .copied()
            .find(|function| ptr::from_ref(*function).addr() == callee.token)
        else {
            return Ok(None);
        };
        let Some(answered) = self.body_answer(function, arguments)? else { return Ok(None) };
        let returns = &callee.returns;
        let declared = self.declared_outputs(function)?;
        let set = function.returns_set();
        let mut error = answered.error;
        let value = match (answered.columns.as_deref(), declared.as_slice()) {
            // A function returning a set returns none of its values, and
            // one returning a value returns `NULL`.
            _ if !(answered.rows.one || answered.rows.many) => {
                if set {
                    Evaluation::impossible(returns.clone())
                } else {
                    Evaluation::null(returns.clone())
                }
            }
            (Some([column]), [_]) => {
                let value = self.assigned(column.clone(), returns.clone())?;
                let null = value.may_be_null() || (!set && answered.rows.none);
                value.with_null(null)
            }
            (columns, _) => {
                // Columns the read cannot line up with the declared result
                // convert in ways it does not know.
                error |= columns.is_none_or(|columns| columns.len() != declared.len());
                Evaluation::new(
                    returns.clone(),
                    true,
                    Raises::Never,
                    Values::Unlisted(Unlisted::any()),
                )
            }
        };
        let raises = value.raises() | Raises::Any.when(error);
        Ok(Some(value.with_raises(raises)))
    }

    /// What `ARRAY(query)` evaluates to, `None` for another expression.
    pub(super) fn array_of_query(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let Expr::Function(Function {
            name,
            args: FunctionArguments::Subquery(query),
            over: None,
            filter: None,
            within_group,
            keep: None,
            ..
        }) = expression
        else {
            return Ok(None);
        };
        if !within_group.is_empty() || !is_array_name(name) {
            return Ok(None);
        }
        let current = self.current.take().unwrap_or_default();
        let answered = self.parsed_answer(query, &current);
        self.current = Some(current);
        let (answered, parsing) = answered?;
        let any = Values::Unlisted(Unlisted::any());
        let Some([column]) = answered.columns.as_deref() else {
            // Once it parsed the query, PostgreSQL refuses one returning
            // several columns.
            let array = Evaluation::new(None, false, Raises::Any, any);
            return Ok(Some(array.with_parsing(parsing.then(Parsing::unmodelled()))));
        };
        // Rows holding arrays build a multidimensional array, which
        // PostgreSQL refuses when their dimensions differ.
        let raises = Raises::Any.when(answered.error || column.scalar(self).is_array());
        let ty = column.ty().and_then(|element| self.array_type(element));
        Ok(Some(Evaluation::new(ty, false, raises, any).with_parsing(parsing)))
    }

    /// [`Self::seeded`] under the database's dialect.
    fn seeded_here(
        &mut self,
        guarantees: &Guarantees<usize, CatalogType>,
        reads: &[usize],
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        if reads.is_empty() {
            return Ok(guarantees.clone());
        }
        self.seeded(self.dialect, guarantees, reads)
    }

    /// [`Self::domain_guarantees_over`] under the database's dialect.
    fn domain_here(
        &mut self,
        named: core::ops::Range<usize>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        self.domain_guarantees_over(self.dialect, named)
    }

    /// What `expression` evaluates to under `guarantees` and the database's
    /// dialect.
    fn evaluated(
        &mut self,
        expression: &Expr,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        evaluate(expression, self.dialect, self, guarantees)
    }

    /// `guarantees` narrowed to the rows `condition` is true on, under the
    /// database's dialect.
    fn narrowed(
        &mut self,
        condition: &Expr,
        guarantees: &Guarantees<usize, CatalogType>,
    ) -> Result<Guarantees<usize, CatalogType>, LookupError> {
        implied(condition, Outcomes::TRUE, self.dialect, self, guarantees)
    }
}

/// The rows a `FROM` list joins, with each join's constraint.
type Joined<'s> = (Option<Rows>, Vec<JoinedConstraint<'s>>);

/// The constraint of a join.
struct JoinedConstraint<'s> {
    constraint: &'s JoinConstraint,
    /// Whether the rows it keeps stay joined to the end.
    kept: bool,
    /// What PostgreSQL may raise while it parses the `FROM` items between
    /// the constraint before this one and this one.
    before: Parsed,
}

/// What the select list and keys of a query call.
#[derive(Clone, Copy, Default)]
struct Called {
    /// An aggregate outside a window.
    aggregate: bool,
    /// A function returning a set.
    sets: bool,
    /// A window function.
    windows: bool,
}

impl Called {
    /// Whether they call any of these.
    const fn any(self) -> bool {
        self.aggregate || self.sets || self.windows
    }
}

/// The type names of the input parameters of `function`.
fn input_type_names<'a, DB: DatabaseLike>(
    function: &'a DB::Function,
    database: &'a DB,
) -> impl Iterator<Item = Cow<'a, str>> {
    function
        .argument_modes()
        .zip(function.argument_type_names(database))
        .filter(|(mode, _)| is_input(mode))
        .map(|(_, type_name)| type_name)
}

/// The sort keys `order_by` lists.
fn sort_keys(order_by: &OrderBy) -> &[OrderByExpr] {
    match &order_by.kind {
        OrderByKind::Expressions(keys) => keys,
        OrderByKind::All(_) => &[],
    }
}

/// What a `FROM` item narrows while it is read, the guarantees, whether
/// reading it may raise, what PostgreSQL may raise while it parses it, and
/// the named values `*` expands to.
struct Reading<'r> {
    guarantees: &'r mut Guarantees<usize, CatalogType>,
    error: &'r mut bool,
    parsed: &'r mut Parsed,
    outputs: &'r mut Option<Vec<usize>>,
}

/// Whether `select` is written with no clause beside its select list,
/// `FROM`, `WHERE` and `DISTINCT` the read follows.
fn plain_select(select: &Select) -> bool {
    select.optimizer_hints.is_empty()
        && select.select_modifiers.is_none()
        && select.top.is_none()
        && select.exclude.is_none()
        && select.into.is_none()
        && select.lateral_views.is_empty()
        && select.prewhere.is_none()
        && select.connect_by.is_empty()
        && matches!(&select.group_by, GroupByExpr::Expressions(keys, modifiers)
            if keys.is_empty() && modifiers.is_empty())
        && select.cluster_by.is_empty()
        && select.distribute_by.is_empty()
        && select.sort_by.is_empty()
        && select.having.is_none()
        && select.named_window.is_empty()
        && select.qualify.is_none()
        && select.value_table_mode.is_none()
        && matches!(select.flavor, SelectFlavor::Standard)
}

/// Whether `options` leave a `*` expanding to every column.
fn plain_wildcard(options: &WildcardAdditionalOptions) -> bool {
    options.opt_ilike.is_none()
        && options.opt_exclude.is_none()
        && options.opt_except.is_none()
        && options.opt_replace.is_none()
        && options.opt_rename.is_none()
        && options.opt_alias.is_none()
}

/// The arguments the call `factor` writes, each passed by position, `None`
/// for an item that is no such call or that adds an ordinality column.
fn factor_arguments(factor: &TableFactor) -> Option<Vec<&Expr>> {
    let listed = match factor {
        TableFactor::Table { args: Some(args), with_ordinality: false, .. }
            if args.settings.is_none() =>
        {
            &args.args
        }
        TableFactor::Function { args, .. } => args,
        _ => return None,
    };
    listed
        .iter()
        .map(|argument| {
            match argument {
                FunctionArg::Unnamed(FunctionArgExpr::Expr(expression)) => Some(expression),
                _ => None,
            }
        })
        .collect()
}

/// The expressions the call `factor` passes, by position or by name, up to
/// the first argument that is none.
fn written_arguments(factor: &TableFactor) -> Vec<&Expr> {
    let listed = match factor {
        TableFactor::Table { args: Some(args), .. } => &args.args,
        TableFactor::Function { args, .. } => args,
        TableFactor::UNNEST { array_exprs, .. } => return array_exprs.iter().collect(),
        _ => return Vec::new(),
    };
    listed
        .iter()
        .map_while(|argument| {
            let (FunctionArg::Unnamed(value)
            | FunctionArg::Named { arg: value, .. }
            | FunctionArg::ExprNamed { arg: value, .. }) = argument;
            match value {
                FunctionArgExpr::Expr(expression) => Some(expression),
                _ => None,
            }
        })
        .collect()
}

/// Whether `call` passes an argument by name.
pub(super) fn writes_named_argument(call: &Function) -> bool {
    let FunctionArguments::List(list) = &call.args else { return false };
    list.args.iter().any(|argument| !matches!(argument, FunctionArg::Unnamed(_)))
}

/// Whether `name` is the unquoted `ARRAY`.
fn is_array_name(name: &ObjectName) -> bool {
    matches!(name.0.as_slice(), [ObjectNamePart::Identifier(ident)]
        if ident.quote_style.is_none() && ident.value.eq_ignore_ascii_case("array"))
}

/// Whether a `NULL` argument at `position` skips a call of a function
/// reading arguments as `null_input` says.
fn strict_at(null_input: &NullInput, position: usize) -> bool {
    match null_input {
        NullInput::Strict => true,
        NullInput::CalledOnNull(positions) => positions.contains(&position),
    }
}

/// Hands `each` every call a node makes, with the address of the innermost
/// query nested in the node that holds the call, `None` for a call outside
/// them, until `each` fails.
struct Calls<F> {
    queries: Vec<usize>,
    each: F,
}

impl<F: FnMut(Option<usize>, &Function) -> Result<(), LookupError>> Visitor for Calls<F> {
    type Break = LookupError;

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.queries.push(ptr::from_ref(query).addr());
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.queries.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expression: &Expr) -> ControlFlow<Self::Break> {
        let Expr::Function(call) = expression else { return ControlFlow::Continue(()) };
        match (self.each)(self.queries.last().copied(), call) {
            Ok(()) => ControlFlow::Continue(()),
            Err(error) => ControlFlow::Break(error),
        }
    }
}

/// Whether the key `key` names a value the query whose `FROM` items bind
/// in `scope` reads as its own, a column of one of those items or a value
/// the body around it binds.
fn local_key(key: &Key, scope: Option<(usize, usize)>) -> bool {
    match key {
        Key::Column { relation: Some(relation), .. } | Key::Output { relation, .. } => {
            scope == Some((relation.root, relation.slot.scope))
        }
        Key::Parameter { .. } | Key::Placeholder(_) | Key::Variable { .. } => true,
        Key::Built(inner) => local_key(inner, scope),
        _ => false,
    }
}

/// The rows of every pair of a row of `left` and one of `right`.
fn product(left: Rows, right: Rows) -> Rows {
    let (left_some, right_some) = (left.one || left.many, right.one || right.many);
    Rows::new(
        left.none || right.none,
        left.one && right.one,
        (left.many && right_some) || (right.many && left_some),
    )
}

/// `rows` kept where `condition` is true.
fn filtered(rows: Rows, condition: &Evaluation<CatalogType>) -> Rows {
    if !condition.may_be_true() {
        Rows::NONE
    } else if condition.may_be_false() || condition.may_be_null() || condition.may_raise() {
        Rows::new(true, rows.one || rows.many, rows.many)
    } else {
        rows
    }
}

/// `rows` with duplicates removed, which may leave one of many.
fn merged(rows: Rows) -> Rows {
    Rows::new(rows.none, rows.one || rows.many, rows.many)
}

/// Applies the successful count values and records possible count errors.
fn apply_count(value: &Evaluation<CatalogType>, offset: bool, read: &mut Read) {
    let range = value.number_range();
    let negative = Interval { low: Bound::Unbounded, high: Bound::Included(PgNumeric::from(-1)) };
    let multiple = Interval { low: Bound::Included(PgNumeric::from(2)), high: Bound::Unbounded };
    let zero = value.may_be(&PgValue::Integer(0));
    let one = value.may_be(&PgValue::Integer(1));
    let multiple = !value.values().is_empty() && !range.meet(&multiple).is_empty();
    read.error |=
        value.may_raise() || (!value.values().is_empty() && !range.meet(&negative).is_empty());
    let rows = read.rows;
    let unchanged = value.may_be_null() || if offset { zero } else { multiple };
    read.rows = if offset {
        Rows::new(
            (unchanged && rows.none)
                || ((one || multiple) && (rows.none || rows.one))
                || (multiple && rows.many),
            (unchanged && rows.one) || ((one || multiple) && rows.many),
            (unchanged || one || multiple) && rows.many,
        )
    } else {
        Rows::new(
            (zero && (rows.none || rows.one || rows.many)) || ((unchanged || one) && rows.none),
            (unchanged && rows.one) || (one && (rows.one || rows.many)),
            unchanged && rows.many,
        )
    };
}
