use std::collections::HashMap;
use std::sync::OnceLock;

use super::parallel;
use super::types::{Check, DependencyFn, REPORT};

/// Work item of a parallel run.
enum Task<'a> {
    /// Start a dependency early, so slow ones overlap with checks.
    Dependency(DependencyFn),
    Check(&'a mut Check),
}

/// Run checks, each one as soon as its own dependencies are collected.
///
/// Every dependency runs once: the first check (or task) needing it runs it,
/// the others needing it wait for it. A slow dependency only delays the
/// checks using it, not the whole run.
pub fn run_checks(parallel: bool) {
    let mut report = REPORT.lock().unwrap();

    // unique dependencies, in order of first use
    let mut deps: Vec<DependencyFn> = Vec::new();
    let mut done: HashMap<DependencyFn, OnceLock<()>> = HashMap::new();
    for dep in report.checks.iter().flat_map(|check| &check.dependencies) {
        if done.insert(*dep, OnceLock::new()).is_none() {
            deps.push(*dep);
        }
    }
    let ensure = |dep: DependencyFn| {
        done[&dep].get_or_init(dep);
    };
    let run = |check: &mut Check| {
        check.dependencies.iter().for_each(|dep| ensure(*dep));
        check.run();
    };

    if !parallel {
        report.checks.iter_mut().for_each(run);
        return;
    }

    // dependencies are queued first, workers start them before the checks
    let mut tasks: Vec<Task> = deps
        .into_iter()
        .map(Task::Dependency)
        .chain(report.checks.iter_mut().map(Task::Check))
        .collect();
    parallel::for_each_mut(&mut tasks, |task| match task {
        Task::Dependency(dep) => ensure(*dep),
        Task::Check(check) => run(check),
    });
}
