use rayon::iter::{IntoParallelRefIterator, IntoParallelRefMutIterator, ParallelIterator};

use std::collections::HashSet;

use super::types::{DependencyFn, REPORT};

/// Run checks.
pub fn run_checks(parallel: bool) {
    let mut report = REPORT.lock().unwrap();

    if parallel {
        report.checks.par_iter_mut().for_each(|check| check.run());
    } else {
        report.checks.iter_mut().for_each(|check| check.run());
    }
}

/// Run dependencies.
pub fn run_dependencies(parallel: bool) {
    let report = REPORT.lock().unwrap();
    let mut unique_deps: HashSet<DependencyFn> = HashSet::new();

    for check in report.checks.iter() {
        for dep in &check.dependencies {
            unique_deps.insert(*dep);
        }
    }

    if parallel {
        unique_deps.par_iter().for_each(|dep| dep());
    } else {
        unique_deps.iter().for_each(|dep| dep());
    }
}
