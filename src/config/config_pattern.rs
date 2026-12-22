//! Bounded compilation of regular expressions that come from configuration.
//!
//! The regex engine is linear-time at match time, but compiling a pattern
//! costs memory and CPU that its text length does not show: a counted
//! repetition or a Unicode class expands to thousands of automaton states. The
//! engine's own limit (10 MiB) applies to one pattern, so it says nothing
//! about a configuration that carries many of them.
//!
//! Every pattern that arrives in configuration is therefore compiled here. A
//! pattern is parsed first and given a deterministic *cost* (an estimate, in
//! bytes, of the automaton it compiles to), and that cost is charged before
//! anything is compiled:
//!
//! * [`MAX_PATTERN_COST`] bounds one pattern;
//! * [`MAX_PLUGIN_PATTERN_COST`] bounds all patterns one plugin instance
//!   compiles ([`with_plugin_budget`], opened by the plugin factory);
//! * [`MAX_NAMESPACE_PATTERN_COST`] bounds one namespace
//!   ([`NamespacePatternBudgets`], opened by the config validators and by
//!   admin admission). The first [`NAMESPACE_FREE_COST_PER_RESOURCE`] bytes of
//!   each resource are not counted, so a namespace with very many ordinary
//!   resources is never refused for its size.
//!
//! The budgets are thread-local scopes, because plugin constructors are
//! synchronous and reach their compile calls through many layers. A scope that
//! refused a pattern stays exhausted, and whoever opened it reports the
//! refusal even if the constructor swallowed the error.
//!
//! `Regex::new` and its siblings must not be called on configuration directly;
//! `tests/unit/config/config_pattern_tests.rs` scans `src/` for it. Patterns
//! that ship with the gateway use [`compile_builtin`] or a [`PatternSet`] with
//! [`PatternSet::builtin`], which charge nothing.

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::fmt;

use regex::{Regex, RegexBuilder, RegexSet, RegexSetBuilder, bytes};
use regex_syntax::ast::{self, Ast};
use regex_syntax::hir::translate::TranslatorBuilder;
use regex_syntax::hir::{Class, Hir, HirKind};
use regex_syntax::utf8::Utf8Sequences;
use serde_json::Value;

/// Highest cost of one configured pattern.
pub const MAX_PATTERN_COST: u64 = 4 * 1024 * 1024;
/// Highest total cost of the patterns one plugin instance compiles.
pub const MAX_PLUGIN_PATTERN_COST: u64 = 32 * 1024 * 1024;
/// Highest total cost of the configured patterns in one namespace.
pub const MAX_NAMESPACE_PATTERN_COST: u64 = 128 * 1024 * 1024;
/// Cost each resource may have before it counts against its namespace.
pub const NAMESPACE_FREE_COST_PER_RESOURCE: u64 = 64 * 1024;
/// Longest configured pattern, in bytes; the bound keeps the parse itself small.
pub const MAX_PATTERN_BYTES: usize = 64 * 1024;

/// The engine's own compiled-size limit, as a backstop behind the cost bound.
/// This is the engine default, stated so that it cannot move by itself.
const ENGINE_SIZE_LIMIT: usize = 10 * 1024 * 1024;
/// The engine's lazy-DFA cache limit (its default, stated for the same reason).
const ENGINE_DFA_SIZE_LIMIT: usize = 2 * 1024 * 1024;
/// The engine's default nesting limit.
const ENGINE_NEST_LIMIT: u32 = 250;

/// Cost of one automaton state.
const STATE_COST: u64 = 32;
/// Cost of one byte-range step of a class that needs multi-byte UTF-8.
const UTF8_STEP_COST: u64 = 16;
/// Cost of one range of a single-byte class.
const BYTE_RANGE_COST: u64 = 8;
/// Cost of expanding one named class (`\w`, `\d`, `\p{..}`) from its table.
const UNICODE_TABLE_COST: u64 = 8 * 1024;
/// Code points case folding visits for one unit of cost.
const FOLDED_CODE_POINTS_PER_COST: u64 = 4;
/// The whole code-point range, which a negated class may expand to.
const CODE_POINTS: u64 = 0x11_0000;
/// About how many code points `\w` names.
const WORD_CODE_POINTS: u64 = 150_000;

/// Why a configured pattern was refused. Never carries the pattern text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatternError {
    /// Not a valid pattern, or beyond an engine limit.
    Invalid,
    /// Over the per-pattern bound.
    PatternTooLarge,
    /// The plugin's patterns together are over the per-plugin bound.
    PluginBudget,
    /// The namespace's patterns together are over the per-namespace bound.
    NamespaceBudget,
}

impl fmt::Display for PatternError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid => f.write_str("the regular expression is invalid or too complex"),
            Self::PatternTooLarge => write!(
                f,
                "the regular expression is too large to compile (limit {MAX_PATTERN_COST} bytes \
                 compiled, {MAX_PATTERN_BYTES} bytes of text)"
            ),
            Self::PluginBudget => write!(
                f,
                "the regular expressions of this plugin config are together too large to compile \
                 (limit {MAX_PLUGIN_PATTERN_COST} bytes compiled)"
            ),
            Self::NamespaceBudget => write!(
                f,
                "the regular expressions configured in this namespace are together too large to \
                 compile (limit {MAX_NAMESPACE_PATTERN_COST} bytes compiled)"
            ),
        }
    }
}

impl std::error::Error for PatternError {}

// ---- Budget scopes ----

struct Scope {
    limit: u64,
    used: u64,
    /// The error a charge over `limit` reports.
    refusal: PatternError,
    exhausted: bool,
    /// A single pattern was over [`MAX_PATTERN_COST`] while this was open.
    oversized_pattern: bool,
}

/// What happened inside one closed scope.
struct ScopeOutcome {
    used: u64,
    exhausted: bool,
    oversized_pattern: bool,
}

thread_local! {
    static SCOPES: RefCell<Vec<Scope>> = const { RefCell::new(Vec::new()) };
}

thread_local! {
    static NAMESPACE_BUDGET_SUSPENDED: Cell<bool> = const { Cell::new(false) };
}

/// Run `work` without the per-namespace bound; the other bounds still apply.
///
/// For admin admission, which has already compared the namespace before and
/// after the write. Applying the bound again would refuse the write that
/// repairs a namespace already over it. The Kubernetes publication gate uses it
/// too, to find the generated configs that are refused on their own account.
pub(crate) fn with_namespace_budget_already_checked<T>(work: impl FnOnce() -> T) -> T {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            NAMESPACE_BUDGET_SUSPENDED.with(|suspended| suspended.set(self.0));
        }
    }
    let _restore = Restore(NAMESPACE_BUDGET_SUSPENDED.with(|suspended| suspended.replace(true)));
    work()
}

/// Closes a scope on every exit, including an unwinding constructor.
struct ScopeGuard {
    depth: usize,
}

impl ScopeGuard {
    fn open(limit: u64, refusal: PatternError) -> Self {
        SCOPES.with(|scopes| {
            let mut scopes = scopes.borrow_mut();
            let depth = scopes.len();
            scopes.push(Scope {
                limit,
                used: 0,
                refusal,
                exhausted: false,
                oversized_pattern: false,
            });
            Self { depth }
        })
    }

    fn close(self) -> ScopeOutcome {
        SCOPES.with(|scopes| {
            let scopes = scopes.borrow();
            let scope = scopes.get(self.depth);
            ScopeOutcome {
                used: scope.map_or(0, |scope| scope.used),
                exhausted: scope.is_some_and(|scope| scope.exhausted),
                oversized_pattern: scope.is_some_and(|scope| scope.oversized_pattern),
            }
        })
    }
}

impl Drop for ScopeGuard {
    fn drop(&mut self) {
        SCOPES.with(|scopes| scopes.borrow_mut().truncate(self.depth));
    }
}

/// Run `work` inside a budget scope.
fn run_scoped<T>(limit: u64, refusal: PatternError, work: impl FnOnce() -> T) -> (T, ScopeOutcome) {
    let guard = ScopeGuard::open(limit, refusal);
    let result = work();
    (result, guard.close())
}

/// Record that one pattern was over the per-pattern bound, so the plugin that
/// carries it is refused with that reason rather than a generic one.
fn oversized() -> PatternError {
    SCOPES.with(|scopes| {
        for scope in scopes.borrow_mut().iter_mut() {
            scope.oversized_pattern = true;
        }
    });
    PatternError::PatternTooLarge
}

/// Charge `cost` to every open scope, or refuse it without charging any.
fn charge(cost: u64) -> Result<(), PatternError> {
    SCOPES.with(|scopes| {
        let mut scopes = scopes.borrow_mut();
        let mut refusal = None;
        for scope in scopes.iter_mut().rev() {
            if scope.exhausted || scope.used.saturating_add(cost) > scope.limit {
                scope.exhausted = true;
                refusal.get_or_insert(scope.refusal);
            }
        }
        if let Some(refusal) = refusal {
            return Err(refusal);
        }
        for scope in scopes.iter_mut() {
            scope.used = scope.used.saturating_add(cost);
        }
        Ok(())
    })
}

/// Run one plugin's construction or validation under the per-plugin budget.
///
/// Nested calls on one thread share the outermost budget: validation enters
/// here and then goes through the factory, which enters here too.
pub fn with_plugin_budget<T>(
    plugin_name: &str,
    work: impl FnOnce() -> Result<T, String>,
) -> Result<T, String> {
    let already_open = SCOPES.with(|scopes| {
        scopes
            .borrow()
            .iter()
            .any(|scope| scope.refusal == PatternError::PluginBudget)
    });
    if already_open {
        return work();
    }
    let (result, outcome) = run_scoped(MAX_PLUGIN_PATTERN_COST, PatternError::PluginBudget, work);
    if outcome.exhausted {
        return Err(format!("{plugin_name}: {}", PatternError::PluginBudget));
    }
    result.map_err(|error| {
        let reason = PatternError::PatternTooLarge.to_string();
        if outcome.oversized_pattern && !error.contains(&reason) {
            format!("{error}: {reason}")
        } else {
            error
        }
    })
}

/// Total cost `work` charges, whether or not it succeeds.
pub fn measure<T>(work: impl FnOnce() -> T) -> (T, u64) {
    let (result, outcome) = run_scoped(u64::MAX, PatternError::NamespaceBudget, work);
    (result, outcome.used)
}

/// The part of a resource's cost that counts against its namespace.
pub fn namespace_share(cost: u64) -> u64 {
    cost.saturating_sub(NAMESPACE_FREE_COST_PER_RESOURCE)
}

/// Running per-namespace totals for one sweep over a configuration.
#[derive(Debug, Default)]
pub struct NamespacePatternBudgets {
    used: HashMap<String, u64>,
}

/// One resource's share of a namespace budget, open until [`Self::finish`].
/// Dropping it closes the scope without charging the namespace.
pub struct NamespaceScope<'b> {
    budgets: &'b mut NamespacePatternBudgets,
    namespace: String,
    guard: ScopeGuard,
}

impl NamespaceScope<'_> {
    /// Close the scope, charge the namespace, and report a refused pattern
    /// even when the resource swallowed the error.
    pub fn finish<T>(self, result: Result<T, String>) -> Result<T, String> {
        let outcome = self.guard.close();
        let share = namespace_share(outcome.used);
        if share > 0 {
            let used = self.budgets.used.entry(self.namespace).or_insert(0);
            *used = used.saturating_add(share);
        }
        if outcome.exhausted {
            return Err(PatternError::NamespaceBudget.to_string());
        }
        result
    }
}

impl NamespacePatternBudgets {
    /// Open the scope for one resource of `namespace`. Everything compiled on
    /// this thread until [`NamespaceScope::finish`] belongs to that resource.
    pub fn enter(&mut self, namespace: &str) -> NamespaceScope<'_> {
        let used = self.used.get(namespace).copied().unwrap_or(0);
        let limit = if NAMESPACE_BUDGET_SUSPENDED.with(Cell::get) {
            u64::MAX
        } else {
            MAX_NAMESPACE_PATTERN_COST
                .saturating_sub(used)
                .saturating_add(NAMESPACE_FREE_COST_PER_RESOURCE)
        };
        NamespaceScope {
            guard: ScopeGuard::open(limit, PatternError::NamespaceBudget),
            budgets: self,
            namespace: namespace.to_string(),
        }
    }

    /// Validate or construct one resource of `namespace`, refusing it once the
    /// namespace's patterns are together over [`MAX_NAMESPACE_PATTERN_COST`].
    pub fn run<T>(
        &mut self,
        namespace: &str,
        work: impl FnOnce() -> Result<T, String>,
    ) -> Result<T, String> {
        let scope = self.enter(namespace);
        let result = work();
        scope.finish(result)
    }

    /// Charge `namespace` for a route pattern that the route table compiles
    /// later. Reports only an exhausted namespace: field validation refuses an
    /// invalid or oversized pattern itself, and one mistake is one error.
    pub fn charge_route(&mut self, namespace: &str, pattern: &str) -> Result<(), String> {
        self.run(namespace, || {
            let _ = charge_deferred(pattern);
            Ok(())
        })
    }
}

// ---- Cost ----

/// Estimated compiled size of a parsed pattern, in bytes.
///
/// Follows how the engine lays out its automaton: one state per literal byte,
/// one step per UTF-8 byte range of a class, and a full copy of the repeated
/// expression per counted repetition. Recursion depth is bounded by the
/// parser's nesting limit.
fn hir_cost(hir: &Hir) -> u64 {
    match hir.kind() {
        HirKind::Empty | HirKind::Look(_) => STATE_COST,
        HirKind::Literal(literal) => (literal.0.len() as u64).saturating_mul(STATE_COST),
        HirKind::Class(class) => class_cost(class),
        HirKind::Capture(capture) => {
            hir_cost(&capture.sub).saturating_add(STATE_COST.saturating_mul(2))
        }
        HirKind::Repetition(repetition) => {
            let copies = u64::from(repetition.max.unwrap_or(repetition.min).max(1));
            hir_cost(&repetition.sub)
                .saturating_add(STATE_COST)
                .saturating_mul(copies)
        }
        HirKind::Concat(parts) | HirKind::Alternation(parts) => parts
            .iter()
            .map(|part| hir_cost(part).saturating_add(BYTE_RANGE_COST))
            .fold(STATE_COST, u64::saturating_add),
    }
}

fn class_cost(class: &Class) -> u64 {
    match class {
        Class::Unicode(class) if !class.is_ascii() => class
            .ranges()
            .iter()
            .flat_map(|range| Utf8Sequences::new(range.start(), range.end()))
            .map(|sequence| (sequence.len() as u64).saturating_mul(UTF8_STEP_COST))
            .fold(STATE_COST.saturating_mul(2), u64::saturating_add),
        Class::Unicode(class) => single_byte_class_cost(class.ranges().len()),
        Class::Bytes(class) => single_byte_class_cost(class.ranges().len()),
    }
}

fn single_byte_class_cost(ranges: usize) -> u64 {
    (ranges as u64)
        .saturating_mul(BYTE_RANGE_COST)
        .saturating_add(STATE_COST)
}

/// How a pattern is parsed; mirrors the builder options the engine gets.
#[derive(Debug, Clone, Copy)]
struct Syntax {
    case_insensitive: bool,
    /// `false` for `regex::bytes`, which may match invalid UTF-8.
    utf8: bool,
    nest_limit: u32,
}

impl Default for Syntax {
    fn default() -> Self {
        Self {
            case_insensitive: false,
            utf8: true,
            nest_limit: ENGINE_NEST_LIMIT,
        }
    }
}

/// Parse `pattern` and return its cost, refusing one over the per-pattern
/// bound. Nothing is compiled.
///
/// The syntax tree is weighed before it is translated: expanding a class is
/// itself work, and its result (one merged range list) no longer shows it.
fn pattern_cost(pattern: &str, syntax: Syntax) -> Result<u64, PatternError> {
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(oversized());
    }
    let ast = ast::parse::ParserBuilder::new()
        .nest_limit(syntax.nest_limit)
        .build()
        .parse(pattern)
        .map_err(|_| PatternError::Invalid)?;
    let Ok(class_cost) = ast::visit(&ast, ClassWork::new(syntax.case_insensitive));
    if class_cost > MAX_PATTERN_COST {
        return Err(oversized());
    }
    let hir = TranslatorBuilder::new()
        .case_insensitive(syntax.case_insensitive)
        .utf8(syntax.utf8)
        .build()
        .translate(pattern, &ast)
        .map_err(|_| PatternError::Invalid)?;
    let cost = hir_cost(&hir).saturating_add(class_cost).max(1);
    if cost > MAX_PATTERN_COST {
        return Err(oversized());
    }
    Ok(cost)
}

/// The work of expanding the character classes a pattern names.
///
/// Three things are not visible in the expanded result: every named Unicode
/// class is copied from a table of hundreds of ranges, the items of a bracketed
/// class are merged one by one, and case folding visits every code point of
/// every range.
struct ClassWork {
    folds_case: bool,
    cost: u64,
    /// Code points case folding visits, if the pattern folds at all.
    folded_code_points: u64,
}

impl ClassWork {
    fn new(folds_case: bool) -> Self {
        Self {
            folds_case,
            cost: 0,
            folded_code_points: 0,
        }
    }

    fn flags(&mut self, flags: &ast::Flags) {
        self.folds_case |= flags.flag_state(ast::Flag::CaseInsensitive) == Some(true);
    }

    fn named_class(&mut self, code_points: u64) {
        self.cost = self.cost.saturating_add(UNICODE_TABLE_COST);
        self.fold(code_points);
    }

    fn fold(&mut self, code_points: u64) {
        self.folded_code_points = self.folded_code_points.saturating_add(code_points);
    }
}

impl ast::Visitor for ClassWork {
    type Output = u64;
    type Err = Infallible;

    fn finish(self) -> Result<u64, Infallible> {
        Ok(if self.folds_case {
            self.cost
                .saturating_add(self.folded_code_points / FOLDED_CODE_POINTS_PER_COST)
        } else {
            self.cost
        })
    }

    fn visit_pre(&mut self, ast: &Ast) -> Result<(), Infallible> {
        match ast {
            Ast::Flags(set) => self.flags(&set.flags),
            Ast::Group(group) => {
                if let Some(flags) = group.flags() {
                    self.flags(flags);
                }
            }
            Ast::ClassUnicode(_) => self.named_class(CODE_POINTS),
            // Closed under case folding, so outside brackets it is never folded.
            Ast::ClassPerl(_) => self.named_class(0),
            _ => {}
        }
        Ok(())
    }

    fn visit_class_set_item_pre(&mut self, item: &ast::ClassSetItem) -> Result<(), Infallible> {
        match item {
            ast::ClassSetItem::Range(range) => {
                let span = u32::from(range.end.c).saturating_sub(u32::from(range.start.c));
                self.fold(u64::from(span).saturating_add(1));
            }
            ast::ClassSetItem::Unicode(_) => self.named_class(CODE_POINTS),
            ast::ClassSetItem::Perl(class) => self.named_class(match class.kind {
                _ if class.negated => CODE_POINTS,
                ast::ClassPerlKind::Word => WORD_CODE_POINTS,
                ast::ClassPerlKind::Digit | ast::ClassPerlKind::Space => 0,
            }),
            ast::ClassSetItem::Bracketed(class) if class.negated => self.fold(CODE_POINTS),
            ast::ClassSetItem::Union(union) => {
                let items = union.items.len() as u64;
                self.cost = self.cost.saturating_add(items.saturating_mul(items));
            }
            _ => {}
        }
        Ok(())
    }
}

/// Whether `pattern` parses as an engine pattern. Cheap: nothing is compiled.
/// A pattern too long to be admitted is reported as parseable, so callers that
/// only choose between spellings leave its refusal to the compile step.
pub(crate) fn parses(pattern: &str) -> bool {
    !matches!(
        pattern_cost(pattern, Syntax::default()),
        Err(PatternError::Invalid)
    )
}

/// Validate a configured pattern under the per-pattern bound without compiling
/// it, and return its cost. Charges nothing: use it where the pattern is
/// compiled elsewhere (a combined set, or the plugin a translator emits).
pub fn check(pattern: &str) -> Result<u64, PatternError> {
    pattern_cost(pattern, Syntax::default())
}

/// [`check`], and charge the open budgets although nothing is compiled here:
/// for a pattern whose compile happens later, outside the sweep.
pub fn charge_deferred(pattern: &str) -> Result<(), PatternError> {
    charge(check(pattern)?)
}

/// [`check`] for a pattern matched against raw bytes.
pub fn check_bytes(pattern: &str) -> Result<u64, PatternError> {
    pattern_cost(
        pattern,
        Syntax {
            utf8: false,
            ..Syntax::default()
        },
    )
}

// ---- Compilation ----

/// One configured pattern and the options it is compiled with.
#[derive(Debug, Clone, Copy)]
pub struct ConfigPattern<'a> {
    pattern: &'a str,
    syntax: Syntax,
    size_limit: usize,
    dfa_size_limit: usize,
}

impl<'a> ConfigPattern<'a> {
    pub fn new(pattern: &'a str) -> Self {
        Self {
            pattern,
            syntax: Syntax::default(),
            size_limit: ENGINE_SIZE_LIMIT,
            dfa_size_limit: ENGINE_DFA_SIZE_LIMIT,
        }
    }

    pub fn case_insensitive(mut self, yes: bool) -> Self {
        self.syntax.case_insensitive = yes;
        self
    }

    /// A tighter engine size limit than the shared one.
    pub fn size_limit(mut self, bytes: usize) -> Self {
        self.size_limit = bytes.min(ENGINE_SIZE_LIMIT);
        self
    }

    /// A tighter lazy-DFA cache limit than the shared one.
    pub fn dfa_size_limit(mut self, bytes: usize) -> Self {
        self.dfa_size_limit = bytes.min(ENGINE_DFA_SIZE_LIMIT);
        self
    }

    /// A tighter nesting limit than the engine's.
    pub fn nest_limit(mut self, limit: u32) -> Self {
        self.syntax.nest_limit = limit.min(ENGINE_NEST_LIMIT);
        self
    }

    /// Charge the open budgets, then compile.
    pub fn compile(self) -> Result<Regex, PatternError> {
        charge(pattern_cost(self.pattern, self.syntax)?)?;
        RegexBuilder::new(self.pattern)
            .case_insensitive(self.syntax.case_insensitive)
            .nest_limit(self.syntax.nest_limit)
            .size_limit(self.size_limit)
            .dfa_size_limit(self.dfa_size_limit)
            .build()
            .map_err(|_| PatternError::Invalid)
    }
}

/// Compile one configured pattern with the default options.
pub fn compile(pattern: &str) -> Result<Regex, PatternError> {
    ConfigPattern::new(pattern).compile()
}

/// Compile a pattern that ships with the gateway. Not charged to any budget.
pub fn compile_builtin(pattern: &str) -> Result<Regex, PatternError> {
    RegexBuilder::new(pattern)
        .size_limit(ENGINE_SIZE_LIMIT)
        .dfa_size_limit(ENGINE_DFA_SIZE_LIMIT)
        .build()
        .map_err(|_| PatternError::Invalid)
}

/// Several patterns compiled into one set. The set is a second automaton
/// beside any individually compiled patterns, so it is charged on its own.
#[derive(Debug, Clone, Copy)]
pub struct PatternSet<'a, S> {
    patterns: &'a [S],
    builtin: &'a [bool],
    case_insensitive: bool,
}

impl<'a, S: AsRef<str>> PatternSet<'a, S> {
    pub fn new(patterns: &'a [S]) -> Self {
        Self {
            patterns,
            builtin: &[],
            case_insensitive: false,
        }
    }

    pub fn case_insensitive(mut self, yes: bool) -> Self {
        self.case_insensitive = yes;
        self
    }

    /// Mark, by position, the patterns that ship with the gateway. They are
    /// not charged; a position beyond the slice counts as configured.
    pub fn builtin(mut self, builtin: &'a [bool]) -> Self {
        self.builtin = builtin;
        self
    }

    fn charge(&self, utf8: bool) -> Result<(), PatternError> {
        let syntax = Syntax {
            case_insensitive: self.case_insensitive,
            utf8,
            ..Syntax::default()
        };
        for (index, pattern) in self.patterns.iter().enumerate() {
            if self.builtin.get(index).copied().unwrap_or(false) {
                continue;
            }
            charge(pattern_cost(pattern.as_ref(), syntax)?)?;
        }
        Ok(())
    }

    /// Charge the open budgets, then compile a set matched against text.
    pub fn compile(self) -> Result<RegexSet, PatternError> {
        self.charge(true)?;
        RegexSetBuilder::new(self.patterns)
            .case_insensitive(self.case_insensitive)
            .size_limit(ENGINE_SIZE_LIMIT)
            .dfa_size_limit(ENGINE_DFA_SIZE_LIMIT)
            .build()
            .map_err(|_| PatternError::Invalid)
    }

    /// Charge the open budgets, then compile a set matched against raw bytes.
    pub fn compile_bytes(self) -> Result<bytes::RegexSet, PatternError> {
        self.charge(false)?;
        bytes::RegexSetBuilder::new(self.patterns)
            .case_insensitive(self.case_insensitive)
            .size_limit(ENGINE_SIZE_LIMIT)
            .dfa_size_limit(ENGINE_DFA_SIZE_LIMIT)
            .build()
            .map_err(|_| PatternError::Invalid)
    }
}

/// Compile a set of configured patterns with the default options.
pub fn compile_set<S: AsRef<str>>(patterns: &[S]) -> Result<RegexSet, PatternError> {
    PatternSet::new(patterns).compile()
}

// ---- JSON Schema ----

/// Build a JSON Schema validator for a schema that came from configuration.
///
/// The schema library compiles every `pattern` and `patternProperties` name
/// itself, so those are charged here first and the library is given the same
/// engine limits.
///
/// Schemas an upstream sends at run time come through here too. Outside a
/// plugin's construction each one gets a per-plugin budget of its own.
pub fn build_schema_validator(
    options: jsonschema::ValidationOptions<'_>,
    schema: &Value,
) -> Result<jsonschema::Validator, String> {
    with_plugin_budget("JSON Schema", || {
        let mut seen = HashSet::new();
        charge_schema_patterns(schema, false, &mut seen).map_err(|error| error.to_string())?;
        options
            .with_pattern_options(
                jsonschema::PatternOptions::fancy_regex()
                    .size_limit(ENGINE_SIZE_LIMIT)
                    .dfa_size_limit(ENGINE_DFA_SIZE_LIMIT),
            )
            .build(schema)
            .map_err(|error| error.to_string())
    })
}

/// Charge each distinct pattern under `value` once; the library compiles a
/// repeated pattern once per build. `names_are_free` is set inside keywords
/// whose object keys are names rather than keywords. A reference may point
/// anywhere in the document, so no keyword is skipped.
fn charge_schema_patterns<'a>(
    value: &'a Value,
    names_are_free: bool,
    seen: &mut HashSet<&'a str>,
) -> Result<(), PatternError> {
    match value {
        Value::Array(items) => {
            for item in items {
                charge_schema_patterns(item, false, seen)?;
            }
        }
        Value::Object(object) => {
            for (key, child) in object {
                if names_are_free {
                    charge_schema_patterns(child, false, seen)?;
                    continue;
                }
                match (key.as_str(), child) {
                    ("pattern", Value::String(pattern)) => charge_schema_pattern(pattern, seen)?,
                    ("patternProperties", Value::Object(patterns)) => {
                        for pattern in patterns.keys() {
                            charge_schema_pattern(pattern, seen)?;
                        }
                        charge_schema_patterns(child, true, seen)?;
                    }
                    (
                        "properties" | "$defs" | "definitions" | "dependentSchemas"
                        | "dependencies",
                        Value::Object(_),
                    ) => charge_schema_patterns(child, true, seen)?,
                    _ => charge_schema_patterns(child, false, seen)?,
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn charge_schema_pattern<'a>(
    pattern: &'a str,
    seen: &mut HashSet<&'a str>,
) -> Result<(), PatternError> {
    if !seen.insert(pattern) {
        return Ok(());
    }
    if pattern.len() > MAX_PATTERN_BYTES {
        return Err(oversized());
    }
    let cost = match pattern_cost(&ecma_pattern_for_cost(pattern), Syntax::default()) {
        Ok(cost) => cost,
        // Syntax this parser does not know. The schema library decides whether
        // it is valid; its size is unknown, so it counts as the largest.
        Err(PatternError::Invalid) => MAX_PATTERN_COST,
        Err(error) => return Err(error),
    };
    charge(cost)
}

/// Rewrite an ECMA-262 pattern into one this parser accepts and that costs
/// about as much as what the schema library compiles: ASCII `\d` and `\w`,
/// look-around as a plain group, and no back-references. Used only to compute
/// a cost; the original text is what the library compiles.
fn ecma_pattern_for_cost(pattern: &str) -> String {
    let mut out = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while let Some(ch) = rest.chars().next() {
        if ch == '\\' {
            let escaped = &rest[1..];
            let Some(next) = escaped.chars().next() else {
                out.push(ch);
                break;
            };
            rest = &escaped[next.len_utf8()..];
            match next {
                'd' => out.push_str("[0-9]"),
                'D' => out.push_str("[^0-9]"),
                'w' => out.push_str("[0-9A-Za-z_]"),
                'W' => out.push_str("[^0-9A-Za-z_]"),
                '1'..='9' => rest = rest.trim_start_matches(|c: char| c.is_ascii_digit()),
                'k' if rest.starts_with('<') => {
                    rest = rest.split_once('>').map_or("", |(_, after)| after);
                }
                'c' => {
                    out.push_str(r"\x01");
                    let mut chars = rest.chars();
                    if chars.next().is_some_and(|c| c.is_ascii_alphabetic()) {
                        rest = chars.as_str();
                    }
                }
                _ => {
                    out.push('\\');
                    out.push(next);
                }
            }
            continue;
        }
        if let Some(after) = ["(?=", "(?!", "(?<=", "(?<!", "(?>"]
            .into_iter()
            .find_map(|opener| rest.strip_prefix(opener))
        {
            out.push_str("(?:");
            rest = after;
            continue;
        }
        out.push(ch);
        rest = &rest[ch.len_utf8()..];
    }
    out
}
