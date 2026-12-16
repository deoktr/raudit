use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

use super::parallel;
use super::types::{Check, DependencyFn, Report, Severity, SkipFn};
use crate::context::Ctx;

/// Separator of the alternative groups of a tag selector.
const TAG_UNION: char = ',';

/// Separator intersecting the tags of a single selector group.
const TAG_INTERSECT: char = '+';

/// Selection of checks by tags: a list of alternative groups, a check matches
/// when it carries every tag of at least one group.
///
/// `sysctl,workstation` selects the union of both tags, `sysctl+workstation`
/// their intersection (both must be present).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TagSelector(Vec<Vec<String>>);

impl TagSelector {
    /// Parse a selector such as `sysctl+server,ssh`.
    pub fn parse(selector: &str) -> Result<Self, String> {
        let parsed = Self::from_values(selector.split(TAG_UNION));
        if parsed.is_empty() {
            return Err(format!("empty tag selector `{}`", selector));
        }
        Ok(parsed)
    }

    /// Build a selector from values already split on the comma separator,
    /// each of them becomes a group, and [`TAG_INTERSECT`] adds tags to it.
    pub fn from_values<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        TagSelector(
            values
                .into_iter()
                .filter_map(|value| {
                    let group: Vec<String> = value
                        .as_ref()
                        .split(TAG_INTERSECT)
                        .map(str::trim)
                        .filter(|tag| !tag.is_empty())
                        .map(str::to_string)
                        .collect();
                    (!group.is_empty()).then_some(group)
                })
                .collect(),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Return true if `tags` matches at least one group.
    pub fn matches(&self, tags: &[&str]) -> bool {
        self.0
            .iter()
            .any(|group| group.iter().all(|tag| tags.contains(&tag.as_str())))
    }
}

/// Checks registered for one run, narrowed down by the selection, then run
/// into a [`Report`].
#[derive(Clone, Default)]
pub struct Registry {
    checks: Vec<Check>,
    wanted: Vec<&'static str>,
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Declare a key a registered check will query in a large source (a
    /// kernel build option...): parsers only keep the wanted keys, see
    /// [`Ctx::wanted`].
    pub fn want(&mut self, key: &'static str) {
        if let Err(idx) = self.wanted.binary_search(&key) {
            self.wanted.insert(idx, key);
        }
    }

    /// Keys declared with [`Registry::want`], sorted.
    pub fn wanted(&self) -> &[&'static str] {
        &self.wanted
    }

    /// Add a check, see [`Check::register`].
    pub fn add(&mut self, check: Check) {
        self.checks.push(check);
    }

    pub fn checks(&self) -> &[Check] {
        &self.checks
    }

    pub fn len(&self) -> usize {
        self.checks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.checks.is_empty()
    }

    /// Keep a single check per ID among variants.
    ///
    /// For every ID registered more than once, the first check whose variant
    /// is in `selected` is kept, otherwise the first registered one (the
    /// default). Checks with a unique ID are untouched. Returns the selected
    /// variant names that no check declares, so the caller can reject typos.
    pub fn resolve_variants(&mut self, selected: &[String]) -> Vec<String> {
        let unknown = selected
            .iter()
            .filter(|name| {
                !self
                    .checks
                    .iter()
                    .any(|c| c.variant.as_deref() == Some(name.as_str()))
            })
            .cloned()
            .collect();

        // id -> (index kept, whether it was explicitly selected)
        let mut chosen: HashMap<&str, (usize, bool)> = HashMap::new();
        for (i, check) in self.checks.iter().enumerate() {
            let is_selected = check
                .variant
                .as_ref()
                .is_some_and(|v| selected.iter().any(|s| s == v));
            match chosen.get(&*check.id) {
                None => {
                    chosen.insert(&check.id, (i, is_selected));
                }
                Some((_, false)) if is_selected => {
                    chosen.insert(&check.id, (i, true));
                }
                Some(_) => (),
            }
        }

        let keep: HashSet<usize> = chosen.into_values().map(|(i, _)| i).collect();
        let mut index = 0;
        self.checks.retain(|_| {
            let kept = keep.contains(&index);
            index += 1;
            kept
        });

        unknown
    }

    /// Keep the checks matching `selector`, all of them when it is empty.
    pub fn filter_tags(&mut self, selector: &TagSelector) {
        if !selector.is_empty() {
            self.checks.retain(|check| selector.matches(&check.tags));
        }
    }

    /// Drop the checks matching `selector`.
    pub fn filter_tags_exclude(&mut self, selector: &TagSelector) {
        if !selector.is_empty() {
            self.checks.retain(|check| !selector.matches(&check.tags));
        }
    }

    /// Keep the checks whose ID starts with one of `prefixes`.
    pub fn filter_id(&mut self, prefixes: &[String]) {
        if !prefixes.is_empty() {
            self.checks
                .retain(|check| prefixes.iter().any(|prefix| check.id.starts_with(prefix)));
        }
    }

    /// Drop the checks whose ID starts with one of `prefixes`.
    pub fn filter_id_exclude(&mut self, prefixes: &[String]) {
        if !prefixes.is_empty() {
            self.checks
                .retain(|check| !prefixes.iter().any(|prefix| check.id.starts_with(prefix)));
        }
    }

    /// Keep the checks of severity `min` or above.
    pub fn filter_severity(&mut self, min: Severity) {
        self.checks.retain(|check| check.severity >= min);
    }

    /// Keep the checks of exactly one of `levels`.
    pub fn filter_severity_exact(&mut self, levels: &[Severity]) {
        if !levels.is_empty() {
            self.checks.retain(|check| levels.contains(&check.severity));
        }
    }

    /// Drop the checks a skip rule applies to on the audited system.
    pub fn remove_skipped(&mut self, ctx: &Ctx, parallel: bool) {
        let unique: HashSet<SkipFn> = self
            .checks
            .iter()
            .flat_map(|c| c.skip_if.iter().copied())
            .collect();

        if unique.is_empty() {
            return;
        }

        let fns: Vec<SkipFn> = unique.into_iter().collect();
        let cache: HashMap<SkipFn, bool> = if parallel {
            parallel::map(&fns, |f| (*f, f(ctx))).into_iter().collect()
        } else {
            fns.iter().map(|f| (*f, f(ctx))).collect()
        };

        self.checks
            .retain(|check| !check.skip_if.iter().any(|f| cache[f]));
    }

    /// Run the checks against `ctx`, each one as soon as its own dependencies
    /// are collected.
    ///
    /// Every dependency runs once: the first check (or task) needing it runs
    /// it, the others needing it wait for it. A slow dependency only delays
    /// the checks using it, not the whole run.
    pub fn run(mut self, ctx: &Ctx, parallel: bool) -> Report {
        // unique dependencies, in order of first use
        let mut deps: Vec<DependencyFn> = Vec::new();
        let mut done: HashMap<DependencyFn, OnceLock<()>> = HashMap::new();
        for dep in self.checks.iter().flat_map(|check| &check.dependencies) {
            if done.insert(*dep, OnceLock::new()).is_none() {
                deps.push(*dep);
            }
        }
        let ensure = |dep: DependencyFn| {
            done[&dep].get_or_init(|| dep(ctx));
        };
        let run = |check: &mut Check| {
            check.dependencies.iter().for_each(|dep| ensure(*dep));
            check.run(ctx);
        };

        if parallel {
            // dependencies are queued first, workers start them before the checks
            let mut tasks: Vec<Task> = deps
                .into_iter()
                .map(Task::Dependency)
                .chain(self.checks.iter_mut().map(Task::Check))
                .collect();
            parallel::for_each_mut(&mut tasks, |task| match task {
                Task::Dependency(dep) => ensure(*dep),
                Task::Check(check) => run(check),
            });
        } else {
            self.checks.iter_mut().for_each(run);
        }

        Report::new(self.checks)
    }
}

/// Work item of a parallel run.
enum Task<'a> {
    /// Start a dependency early, so slow ones overlap with checks.
    Dependency(DependencyFn),
    Check(&'a mut Check),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{CheckReturn, CheckState, State};

    static VALUE: State<u32> = State::new("value");

    fn init_value(ctx: &Ctx) {
        VALUE.init(ctx, || {
            ctx.audit_users()
                .map(|users| users.len() as u32)
                .ok_or("no users")
        });
    }

    fn check_value(ctx: &Ctx) -> CheckReturn {
        VALUE.with(ctx, |v| (CheckState::Pass, Some(v.to_string())))
    }

    fn registry() -> Registry {
        let mut registry = Registry::new();
        Check::new(
            "T_001",
            "t",
            Severity::Low,
            vec!["a"],
            check_value,
            vec![init_value],
        )
        .register(&mut registry);
        Check::new(
            "T_002",
            "t",
            Severity::High,
            vec!["a", "b"],
            check_value,
            vec![init_value],
        )
        .register(&mut registry);
        registry
    }

    #[test]
    fn test_tag_selector() {
        let selector = TagSelector::parse("a+b, c").unwrap();
        assert!(selector.matches(&["a", "b"]));
        assert!(selector.matches(&["c"]));
        assert!(!selector.matches(&["a"]));
        assert!(TagSelector::parse(" , ").is_err());
    }

    #[test]
    fn test_filters() {
        let mut r = registry();
        r.filter_tags(&TagSelector::parse("b").unwrap());
        assert_eq!(r.len(), 1);

        let mut r = registry();
        r.filter_severity(Severity::Medium);
        assert_eq!(&*r.checks()[0].id, "T_002");
    }

    #[test]
    fn test_runs_are_independent() {
        for parallel in [false, true] {
            let ctx = Ctx::new().with_users(vec!["a".into()]);
            let report = registry().run(&ctx, parallel);
            assert_eq!(report.findings()[0].message(), Some("1"));

            let ctx = Ctx::new().with_users(vec!["a".into(), "b".into()]);
            let report = registry().run(&ctx, parallel);
            assert_eq!(report.findings()[1].message(), Some("2"));
            assert_eq!(report.stats().pass, 2);
        }
    }
}
