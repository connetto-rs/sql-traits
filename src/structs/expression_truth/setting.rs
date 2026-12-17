//! What a read of a request setting through `current_setting` evaluates to,
//! under what a deployment declares the setting holds.

use alloc::{
    borrow::ToOwned,
    collections::BTreeSet,
    string::{String, ToString},
    vec::Vec,
};

use sqlparser::ast::{
    CastKind, DataType, Expr, Function, FunctionArg, FunctionArgExpr, FunctionArguments,
    FunctionDefinitionSetParam, ObjectName, Value,
};
use sqlparser_expr_eval::{
    Context, Evaluation, Guarantees, Raises, Type, Unlisted, Values,
    sql_values::postgres::{BuiltinType, PgValue, cast_text},
    syntax::unnest,
};
use sqlstate::pg;

use super::{TruthContext, any, domain_verdict};
use crate::{
    errors::{LookupError, SqlState},
    structs::{CatalogType, Deployment, Held, IdentifierCase, SessionSetting, SettingContent},
    traits::{DatabaseLike, FunctionLike},
    utils::{
        call_sites::{ExpressionForm, expression_form},
        postgres_types::PgType,
        text_literal::text_literal,
        type_modifier,
    },
};

/// What a node reading a request setting evaluates to, before a cast meets
/// the checks of the domain it names.
pub(super) enum SettingExpression<'e> {
    /// A read of a setting, `NULLIF` of it and `''`, or a read of a
    /// customized option.
    Text(Evaluation<CatalogType>),
    /// A cast of a read of a declared setting to its declared type,
    /// `data_type`, giving `typed`.
    Cast {
        /// The type the node casts to.
        data_type: &'e DataType,
        /// What the cast gives before a domain checks it.
        typed: Evaluation<CatalogType>,
    },
}

/// What the statement holds of a read of a customized option, which keeps
/// one value through the bodies and policy clauses the statement runs. A
/// read held to a value or `NULL` does not raise.
#[derive(Clone, PartialEq)]
pub(super) struct Pin {
    /// The option's name, lowercased.
    name: String,
    /// Whether the read passes `missing_ok` as true.
    missing_ok: bool,
    /// What the read evaluates to.
    value: Evaluation<CatalogType>,
}

/// How a node meets a read of a customized option the statement pins.
pub(super) enum PinnedRead {
    /// The node is the read the pin at this position of the pins holds of.
    Read(usize),
    /// The node is `NULLIF` of the read and `''` or a cast of either, the
    /// read pinned to values it lists.
    Listed,
}

impl SettingExpression<'_> {
    /// What the node evaluates to as `context` reads its casts. The read
    /// stands for the whole cast, so it meets the checks of the type it
    /// casts to here.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors `context` raises checking the cast.
    pub(super) fn checked<C: Context<Type = CatalogType, Error = LookupError>>(
        self,
        context: &mut C,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let (data_type, typed) = match self {
            Self::Text(evaluation) => return Ok(evaluation),
            Self::Cast { data_type, typed } => (data_type, typed),
        };
        let Some(Type::Catalog(handle)) = context.data_type(data_type) else {
            return Ok(typed);
        };
        if !context.cast_checks(&handle)? {
            return Ok(typed);
        }
        let raises = typed.raises();
        let checked = context.checked_cast(&handle, typed)?;
        let raises = checked.raises() | raises;
        Ok(checked.with_raises(raises))
    }
}

impl<'a, DB: DatabaseLike> TruthContext<'a, DB> {
    /// What `expression` evaluates to when it reads a request setting:
    /// `current_setting(...)` of a setting `declared` answers for, `NULLIF`
    /// of it and `''`, either cast to the setting's declared type, and a read
    /// of another customized option with `missing_ok`. `None` for any other
    /// node.
    ///
    /// `declared` gives the setting named by its argument, compared without
    /// case, with whether the request read sets it.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a call `expression` writes.
    pub(super) fn setting_expression<'d, 'e>(
        &mut self,
        declared: impl Fn(&str) -> Option<(&'d SessionSetting, Held)>,
        expression: &'e Expr,
    ) -> Result<Option<SettingExpression<'e>>, LookupError> {
        let Some(Recognised { read, nullified, cast }) =
            self.declared_read(&declared, expression)?
        else {
            return Ok(self.custom_read(expression)?.map(SettingExpression::Text));
        };
        let Some(data_type) = cast else {
            return Ok(Some(SettingExpression::Text(read.text(nullified))));
        };
        let ty = self.data_type(data_type);
        let absent =
            |text: &str, target: &Type<CatalogType>| self.absent_cast(text, nullified, target);
        let typed = read.typed(ty, nullified, absent)?;
        Ok(Some(SettingExpression::Cast { data_type, typed }))
    }

    /// The declared setting `expression` reads, `current_setting(...)` or
    /// `NULLIF` of it and `''`, either cast to the setting's declared type.
    fn declared_read<'d, 'e>(
        &mut self,
        declared: &impl Fn(&str) -> Option<(&'d SessionSetting, Held)>,
        expression: &'e Expr,
    ) -> Result<Option<Recognised<'d, 'e>>, LookupError> {
        let Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon,
            expr,
            data_type,
            format: None,
            ..
        } = expression
        else {
            let read = self.setting_operand(declared, expression)?;
            return Ok(read.map(|(read, nullified)| Recognised { read, nullified, cast: None }));
        };
        Ok(self
            .setting_operand(declared, expr)?
            .filter(|(read, _)| read.casts_to_declared(data_type))
            .map(|(read, nullified)| Recognised { read, nullified, cast: Some(data_type) }))
    }

    /// How a cast to `data_type` reads one request's text, as the type
    /// sql-values casts it to or the enum whose labels it reads, with the
    /// domain whose checks then meet it. `None` for a cast to any other type,
    /// or to an array of a domain.
    fn read_cast(&mut self, data_type: &'a DataType) -> Option<ReadCast<'a, DB>> {
        let mut identity = self.data_type(data_type)?;
        let mut domain = None;
        loop {
            let handle = match &identity {
                Type::Builtin(builtin) => {
                    let builtin = *builtin;
                    return builtin.supports_cast().then_some(ReadCast {
                        data_type,
                        input: CastInput::Builtin(builtin),
                        base: identity,
                        domain,
                    });
                }
                Type::Catalog(handle) => handle,
            };
            if let Some(labels) = self.enum_labels(handle) {
                let input = CastInput::Enum(labels.to_vec());
                return Some(ReadCast { data_type, input, base: identity, domain });
            }
            let (found, false) = self.type_domain(handle)? else { return None };
            domain.get_or_insert(found);
            identity = self.domain_base(handle)?;
        }
    }

    /// The declared setting `call` reads, when it is `current_setting(name[,
    /// missing_ok])` with literal arguments reaching PostgreSQL's own function
    /// alone, with what `declared` tells of it.
    fn setting_read<'d>(
        &mut self,
        declared: &impl Fn(&str) -> Option<(&'d SessionSetting, Held)>,
        call: &Function,
    ) -> Result<Option<DeclaredRead<'d>>, LookupError> {
        let Some((name, missing_ok)) = self.literal_arguments(call) else { return Ok(None) };
        let Some((setting, held)) = declared(name) else { return Ok(None) };
        if !self.reaches_current_setting(call)? {
            return Ok(None);
        }
        let text = self.data_type(&DataType::Text);
        Ok(Some(DeclaredRead { setting, held, missing_ok, text }))
    }

    /// The name and `missing_ok` `call` passes as literals, as
    /// `current_setting(name[, missing_ok])` takes them.
    pub(super) fn literal_arguments<'c>(&self, call: &'c Function) -> Option<(&'c str, bool)> {
        let FunctionArguments::List(list) = &call.args else { return None };
        let (name, missing_ok) = match list.args.as_slice() {
            [name] => (name, Some(&Value::Boolean(false))),
            [name, missing_ok] => (name, literal(missing_ok)),
            _ => return None,
        };
        match (self.literal_text(name), missing_ok) {
            (Some(name), Some(&Value::Boolean(missing_ok))) => Some((name, missing_ok)),
            _ => None,
        }
    }

    /// Whether `call` runs PostgreSQL's own `current_setting` alone.
    fn reaches_current_setting(&mut self, call: &Function) -> Result<bool, LookupError> {
        Ok(current_setting_alone(&self.runnable(call)?))
    }

    /// What `current_setting(name, true)` reads where `name` is a literal
    /// customized option, one with a `.`, that no request sets as declared,
    /// which is any text or `NULL` read without raising. That holds unless
    /// a loaded extension defines the option as readable by superusers
    /// alone, which the schema does not tell.
    fn custom_read(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<Evaluation<CatalogType>>, LookupError> {
        let Expr::Function(call) = unnest(expression) else { return Ok(None) };
        let FunctionArguments::List(list) = &call.args else { return Ok(None) };
        let [name, missing_ok] = list.args.as_slice() else { return Ok(None) };
        let (Some(name), Some(Value::Boolean(true))) =
            (self.literal_text(name), literal(missing_ok))
        else {
            return Ok(None);
        };
        if !name.contains('.') || !self.reaches_current_setting(call)? {
            return Ok(None);
        }
        Ok(Some(any(self.data_type(&DataType::Text))))
    }

    /// What casting `text`, the text a request holding no value sets a
    /// setting to, to `target` gives, or `NULL` where `nullified` reads `''`
    /// through `NULLIF`.
    fn absent_cast(
        &mut self,
        text: &str,
        nullified: bool,
        target: &Type<CatalogType>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        if nullified && text.is_empty() {
            return Ok(Evaluation::null(target.clone()));
        }
        let source = Type::Builtin(BuiltinType::Text);
        let sqlparser_expr_eval::CastResolution::Coercion(coercion) =
            self.explicit_coercion(&source, target)?
        else {
            return Ok(Evaluation::unknown(target.clone()));
        };
        let value = Evaluation::known(PgValue::Text(text.into()), source);
        sqlparser_expr_eval::coerce(self, value, &coercion)
    }

    /// The declared setting `expression` reads, `current_setting(...)` or
    /// `NULLIF(current_setting(...), '')`, with whether `NULLIF` turns `''`
    /// into `NULL`.
    fn setting_operand<'d>(
        &mut self,
        declared: &impl Fn(&str) -> Option<(&'d SessionSetting, Held)>,
        expression: &Expr,
    ) -> Result<Option<(DeclaredRead<'d>, bool)>, LookupError> {
        let Expr::Function(call) = unnest(expression) else { return Ok(None) };
        if let Some(read) = self.setting_read(declared, call)? {
            return Ok(Some((read, false)));
        }
        let (Some(ExpressionForm::NullIf), FunctionArguments::List(list)) =
            (expression_form(&call.name), &call.args)
        else {
            return Ok(None);
        };
        let [FunctionArg::Unnamed(FunctionArgExpr::Expr(read)), empty] = list.args.as_slice()
        else {
            return Ok(None);
        };
        let (Some(""), Expr::Function(read)) = (self.literal_text(empty), unnest(read)) else {
            return Ok(None);
        };
        Ok(self.setting_read(declared, read)?.map(|read| (read, true)))
    }

    /// The string literal `argument` passes where PostgreSQL reads `text`,
    /// as [`text_literal`] reads it along the database's search path.
    fn literal_text<'e>(&self, argument: &'e FunctionArg) -> Option<&'e str> {
        let FunctionArg::Unnamed(FunctionArgExpr::Expr(argument)) = argument else { return None };
        let database = self.database;
        text_literal(database, || database.search_path(), argument)
    }

    /// The pins of the scope being read joined by what `self.current`
    /// holds of the customized options it reads, for a scope that sets the
    /// options `set` itself.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a held read raises.
    pub(super) fn carried_pins(
        &mut self,
        set: &[FunctionDefinitionSetParam],
    ) -> Result<Vec<Pin>, LookupError> {
        let mut pins = self.pins.clone();
        let current = self.current.take();
        let joined = self.join_held(&mut pins, current.as_ref());
        self.current = current;
        joined?;
        pins.retain(|pin| !set.iter().any(|parameter| option_name(&parameter.name) == pin.name));
        Ok(pins)
    }

    /// Joins to the sorted `pins` what `held` holds of the customized
    /// options the scope being read reads. A guarantee leaves out whether
    /// its subject raises, while a read it holds evaluated without raising.
    fn join_held(
        &mut self,
        pins: &mut Vec<Pin>,
        held: Option<&Guarantees<usize, CatalogType>>,
    ) -> Result<(), LookupError> {
        for (expression, references, value) in held.into_iter().flat_map(Guarantees::expressions) {
            let Expr::Function(call) = expression else { continue };
            if !references.is_empty() {
                continue;
            }
            let Some((name, missing_ok)) = self.option_read(call)? else { continue };
            match pins.binary_search_by(|pin| {
                (pin.name.as_str(), pin.missing_ok).cmp(&(name.as_str(), missing_ok))
            }) {
                Ok(index) => pins[index].value = pins[index].value.meet(value),
                Err(index) => {
                    let value = value.clone().with_raises(Raises::Never);
                    pins.insert(index, Pin { name, missing_ok, value });
                }
            }
        }
        Ok(())
    }

    /// How `expression` meets a read of a customized option the statement
    /// pins, `None` where it reads none.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving the read raises.
    pub(super) fn pinned_read(
        &mut self,
        expression: &Expr,
    ) -> Result<Option<PinnedRead>, LookupError> {
        if self.pins.is_empty() {
            return Ok(None);
        }
        let mut node = unnest(expression);
        let mut wrapped = false;
        if let Expr::Cast {
            kind: CastKind::Cast | CastKind::DoubleColon, expr, format: None, ..
        } = node
        {
            node = unnest(expr);
            wrapped = true;
        }
        let Expr::Function(outer) = node else { return Ok(None) };
        let mut call = outer;
        if let (Some(ExpressionForm::NullIf), FunctionArguments::List(list)) =
            (expression_form(&outer.name), &outer.args)
            && let [FunctionArg::Unnamed(FunctionArgExpr::Expr(read)), empty] = list.args.as_slice()
            && self.literal_text(empty) == Some("")
            && let Expr::Function(read) = unnest(read)
        {
            call = read;
            wrapped = true;
        }
        let Some((name, missing_ok)) = self.option_read(call)? else { return Ok(None) };
        let Some(index) =
            self.pins.iter().position(|pin| pin.name == name && pin.missing_ok == missing_ok)
        else {
            return Ok(None);
        };
        Ok(if !wrapped {
            Some(PinnedRead::Read(index))
        } else if let Values::Listed(_) = self.pins[index].value.values() {
            Some(PinnedRead::Listed)
        } else {
            None
        })
    }

    /// What the read the pin at `index` holds of evaluates to, `read` where
    /// the deployment or the option's name tells what it reads, narrowed to
    /// what the pin holds.
    pub(super) fn pinned_value(
        &self,
        index: usize,
        read: Option<Evaluation<CatalogType>>,
    ) -> Evaluation<CatalogType> {
        let pin = &self.pins[index];
        let unset = Raises::Only(pg::UNDEFINED_OBJECT).when(!pin.missing_ok);
        read.unwrap_or_else(|| any(self.data_type(&DataType::Text)).with_raises(unset))
            .meet(&pin.value)
    }

    /// The customized option `call` reads, lowercased, with whether it
    /// passes `missing_ok` as true, when it is `current_setting(name[,
    /// missing_ok])` with literal arguments reaching PostgreSQL's own
    /// function alone.
    fn option_read(&mut self, call: &Function) -> Result<Option<(String, bool)>, LookupError> {
        let Some((name, missing_ok)) =
            self.literal_arguments(call).filter(|(name, _)| name.contains('.'))
        else {
            return Ok(None);
        };
        let name = name.to_ascii_lowercase();
        Ok(self.reaches_current_setting(call)?.then_some((name, missing_ok)))
    }
}

/// The value `argument` passes when it is a literal written in place.
fn literal(argument: &FunctionArg) -> Option<&Value> {
    match argument {
        FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(value))) => Some(&value.value),
        _ => None,
    }
}

/// Whether `functions` are PostgreSQL's own `current_setting` alone.
pub(super) fn current_setting_alone<F: FunctionLike>(functions: &[&F]) -> bool {
    !functions.is_empty()
        && functions.iter().all(|function| {
            function.name() == "current_setting"
                && function.target_name().schema() == Some("pg_catalog")
        })
}

/// The option `name` names in a function's `SET` clause, lowercased.
pub(super) fn option_name(name: &ObjectName) -> String {
    let parts: Vec<String> = name
        .0
        .iter()
        .map(|part| {
            part.as_ident()
                .map_or_else(|| part.to_string(), |ident| ident.value.to_ascii_lowercase())
        })
        .collect();
    parts.join(".")
}

static TEXT: DataType = DataType::Text;

impl Deployment {
    /// The read of a setting the deployment declares that `expression`
    /// writes, as [`Assumption::Deployment`] reads it. That is
    /// `current_setting(name[, missing_ok])` with literal arguments reaching
    /// PostgreSQL's own function, `NULLIF` of it and `''`, and either cast to
    /// the setting's declared type where that type is a built-in type
    /// sql-values casts text to, an enum, or a domain over either. Calls and
    /// types resolve along `database`'s search path, names compared under
    /// `case`. `None` for any other expression, a read of a JSON setting's
    /// field among them.
    ///
    /// [`Assumption::Deployment`]: crate::structs::Assumption::Deployment
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a call `expression` writes.
    pub fn setting_read<'a, DB: DatabaseLike>(
        &'a self,
        database: &'a DB,
        expression: &'a Expr,
        case: IdentifierCase,
    ) -> Result<Option<SettingRead<'a, DB>>, LookupError> {
        let mut context = TruthContext::new(database, case, None)?;
        let declared = |name: &str| self.setting(name).map(|setting| (setting, setting.held()));
        let Some(Recognised { read, nullified, cast: written }) =
            context.declared_read(&declared, expression)?
        else {
            return Ok(None);
        };
        let typed = match written {
            Some(data_type) => {
                let Some(typed) = context.read_cast(data_type) else { return Ok(None) };
                Some(typed)
            }
            None => None,
        };
        Ok(Some(SettingRead {
            database,
            case,
            setting: read.setting,
            missing_ok: read.missing_ok,
            nullified,
            cast: typed,
        }))
    }
}

/// A read of a setting a [`Deployment`] declares, recognised by
/// [`Deployment::setting_read`], which answers what PostgreSQL gives for it
/// under one request.
pub struct SettingRead<'a, DB: DatabaseLike> {
    database: &'a DB,
    case: IdentifierCase,
    setting: &'a SessionSetting,
    missing_ok: bool,
    nullified: bool,
    cast: Option<ReadCast<'a, DB>>,
}

/// The cast a [`SettingRead`] writes to the setting's declared type.
struct ReadCast<'a, DB: DatabaseLike> {
    data_type: &'a DataType,
    input: CastInput,
    /// The type `input` gives, the base type of `domain`.
    base: Type<CatalogType>,
    domain: Option<&'a DB::Domain>,
}

/// How a cast reads text into its base type.
enum CastInput {
    Builtin(BuiltinType),
    /// An enum's labels.
    Enum(Vec<String>),
}

/// What a [`SettingRead`] gives under one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestValue {
    /// A value of the read's type.
    Value(PgValue),
    /// `NULL`.
    Null,
    /// An error PostgreSQL raises with this SQLSTATE.
    Raises(SqlState),
    /// A value, `NULL` or an error the evaluation cannot tell apart, where a
    /// domain's check does not fold on the value or sql-values does not
    /// model the cast of the text.
    Undecided,
}

impl<'a, DB: DatabaseLike> SettingRead<'a, DB> {
    /// The setting the read reads.
    #[must_use]
    pub fn setting(&self) -> &'a SessionSetting {
        self.setting
    }

    /// The type of what the read gives, the type it casts to as written, or
    /// `text`.
    #[must_use]
    pub fn data_type(&self) -> &'a DataType {
        self.cast.as_ref().map_or(&TEXT, |cast| cast.data_type)
    }

    /// What the read gives under a request where the setting holds `held`,
    /// the text `current_setting` reads, or `None` on a connection that never
    /// set it. Reading it without `missing_ok` then raises `42704`.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors resolving a call a domain's check makes.
    pub fn read(&self, held: Option<&str>) -> Result<RequestValue, LookupError> {
        let text = match held {
            Some(text) => Some(text).filter(|text| !(self.nullified && text.is_empty())),
            None if self.missing_ok => None,
            None => return Ok(RequestValue::Raises(pg::UNDEFINED_OBJECT)),
        };
        let Some(cast) = &self.cast else {
            let value = |text: &str| RequestValue::Value(PgValue::Text(text.to_owned()));
            return Ok(text.map_or(RequestValue::Null, value));
        };
        let value = match text.map(|text| cast.value_of(text)).transpose() {
            Ok(value) => value,
            Err(refused) => return Ok(refused),
        };
        if let Some(domain) = cast.domain {
            let checked = match &value {
                Some(value) => Evaluation::known(value.clone(), cast.base.clone()),
                None => Evaluation::null(cast.base.clone()),
            };
            match domain_verdict(self.database, self.case, domain, checked)? {
                Some(true) => {}
                Some(false) => return Ok(RequestValue::Raises(pg::CHECK_VIOLATION)),
                None => return Ok(RequestValue::Undecided),
            }
        }
        Ok(value.map_or(RequestValue::Null, RequestValue::Value))
    }
}

impl<DB: DatabaseLike> ReadCast<'_, DB> {
    /// The value of the cast's base type `text` reads as, or what the read
    /// gives where the input refuses it.
    fn value_of(&self, text: &str) -> Result<PgValue, RequestValue> {
        match &self.input {
            CastInput::Builtin(target) => {
                cast_text(text, *target).map(PgValue::from).map_err(|refused| {
                    refused.sqlstate().map_or(RequestValue::Undecided, RequestValue::Raises)
                })
            }
            CastInput::Enum(labels) if labels.iter().any(|label| label == text) => {
                Ok(PgValue::Text(text.to_owned()))
            }
            CastInput::Enum(_) => Err(RequestValue::Raises(pg::INVALID_TEXT_REPRESENTATION)),
        }
    }
}

/// A read of a declared setting an expression writes.
struct Recognised<'d, 'e> {
    read: DeclaredRead<'d>,
    /// Whether `NULLIF` turns `''` into `NULL`.
    nullified: bool,
    /// The setting's declared type the read is cast to.
    cast: Option<&'e DataType>,
}

/// A read of a declared setting, under one request's presence.
struct DeclaredRead<'d> {
    setting: &'d SessionSetting,
    held: Held,
    /// Whether the read passes `missing_ok` as true, reading `NULL` rather
    /// than raising on a connection that never set the setting.
    missing_ok: bool,
    /// The type `current_setting` returns.
    text: Option<Type<CatalogType>>,
}

impl<'d> DeclaredRead<'d> {
    /// What `current_setting(...)` reads, or `NULLIF` of it and `''` when
    /// `nullified`. A request leaving the setting unset reads `NULL` on a
    /// connection that never set it, or raises without `missing_ok`, and `''`
    /// once a transaction that set it has ended. A setting set together with
    /// others reads text other than `''` where the request sets it, and one
    /// every request sets may read `''`.
    fn text(&self, nullified: bool) -> Evaluation<CatalogType> {
        let empty = PgValue::Text(String::new());
        let mut excluded = Unlisted::any();
        excluded.excluded.insert(empty.clone());
        let set =
            Evaluation::new(self.text.clone(), false, Raises::Never, Values::Unlisted(excluded));
        let empty = if nullified {
            Evaluation::null(self.text.clone())
        } else {
            Evaluation::new(
                self.text.clone(),
                false,
                Raises::Never,
                Values::Listed(BTreeSet::from([empty])),
            )
        };
        let unset =
            if nullified { empty.clone() } else { empty.clone().with_null(self.missing_ok) };
        let unset = unset.with_raises(self.unset_raises());
        match self.held {
            Held::Always => set.join(&empty),
            Held::Set => set,
            Held::Unset => unset,
            Held::Either => set.join(&unset),
        }
    }

    /// What reading the setting raises on a connection that never set it,
    /// `42704` without `missing_ok`.
    fn unset_raises(&self) -> Raises {
        Raises::Only(pg::UNDEFINED_OBJECT).when(!self.missing_ok)
    }

    /// The text a request holding no value sets the setting to, where the
    /// request read sets it. A request setting a group set together reads
    /// text other than `''`.
    fn absent(&self) -> Option<&'d str> {
        let absent = self.setting.absent_value()?;
        match self.held {
            Held::Always | Held::Either => Some(absent),
            Held::Set => (!absent.is_empty()).then_some(absent),
            Held::Unset => None,
        }
    }

    /// Whether `target` is the setting's declared type with the same
    /// modifiers, whose canonical rendering a set setting's text is.
    fn casts_to_declared(&self, target: &DataType) -> bool {
        let SettingContent::Value(value) = self.setting.content() else { return false };
        let Some(declared) = value.single_type() else { return false };
        let modifier = type_modifier::declared(declared);
        PgType::of(declared) == PgType::of(target)
            && modifier.is_some()
            && modifier == type_modifier::declared(target)
    }

    /// What casting the read, or `NULLIF` of it and `''` when `nullified`,
    /// to `ty`, the setting's declared type, gives, a set setting's text or
    /// the declared absent text, whose cast `absent` gives. `''` raises the
    /// cast.
    ///
    /// # Errors
    ///
    /// Returns the lookup errors `absent` returns.
    fn typed(
        &self,
        ty: Option<Type<CatalogType>>,
        nullified: bool,
        absent: impl FnOnce(&str, &Type<CatalogType>) -> Result<Evaluation<CatalogType>, LookupError>,
    ) -> Result<Evaluation<CatalogType>, LookupError> {
        let set =
            Evaluation::new(ty.clone(), false, Raises::Never, Values::Unlisted(Unlisted::any()));
        let set = match (self.absent(), &ty) {
            (Some(text), Some(target)) => set.join(&absent(text, target)?),
            _ => set,
        };
        // Casting `''` raises an error whose SQLSTATE depends on the type.
        let unset = match (nullified, self.missing_ok) {
            (true, _) => Evaluation::null(ty).with_raises(self.unset_raises()),
            (false, true) => Evaluation::null(ty).with_raises(Raises::Any),
            (false, false) => Evaluation::raising(ty, None),
        };
        Ok(match self.held {
            // A type whose rendering may be `''` reads `NULL` through
            // `NULLIF`.
            Held::Always => set.with_null(nullified),
            Held::Set => set,
            Held::Unset => unset,
            Held::Either => set.join(&unset),
        })
    }
}
