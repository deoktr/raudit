use std::collections::{HashMap, HashSet};

use super::parallel;
use super::types::{REPORT, Severity, SkipFn};

/// Separator intersecting the tags of a single selector group.
const TAG_INTERSECT: char = '+';

type TagSelector = Vec<Vec<String>>;

/// Parse raw tag values into a selector, a list of tag groups.
///
/// A group is a set of tags that must all be present on a check, and groups are
/// alternatives of each other. Values are already split on the comma separator,
/// so each of them becomes a group, and [`TAG_INTERSECT`] adds tags to it. So
/// `["sysctl", "workstation"]` selects the union of both tags, while
/// `["sysctl+workstation"]` selects their intersection (both must be present).
pub fn parse_tag_selector(values: &[String]) -> TagSelector {
    values
        .iter()
        .filter_map(|value| {
            let group: Vec<String> = value
                .split(TAG_INTERSECT)
                .map(|tag| tag.trim())
                .filter(|tag| !tag.is_empty())
                .map(|tag| tag.to_string())
                .collect();
            (!group.is_empty()).then_some(group)
        })
        .collect()
}

/// Return true if `tags` matches at least one group of `selector`.
fn matches_selector(tags: &[&str], selector: &[Vec<String>]) -> bool {
    selector
        .iter()
        .any(|group| group.iter().all(|tag| tags.contains(&tag.as_str())))
}

/// Keep a single check per ID among variants.
///
/// For every ID registered more than once, the first check whose variant is in
/// `selected` is kept, otherwise the first registered one (the default). Checks
/// with a unique ID are untouched. Returns the selected variant names that no
/// check declares, so the caller can reject typos.
pub fn resolve_variants(selected: &[String]) -> Vec<String> {
    let mut report = REPORT.lock().unwrap();

    let unknown = selected
        .iter()
        .filter(|name| {
            !report
                .checks
                .iter()
                .any(|c| c.variant.as_deref() == Some(name.as_str()))
        })
        .cloned()
        .collect();

    // id -> (index kept, whether it was explicitly selected)
    let mut chosen: HashMap<&str, (usize, bool)> = HashMap::new();
    for (i, check) in report.checks.iter().enumerate() {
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
    report.checks.retain(|_| {
        let kept = keep.contains(&index);
        index += 1;
        kept
    });

    unknown
}

/// Filter checks by their tags.
pub fn filter_tags(selector: TagSelector) {
    if selector.is_empty() {
        return;
    }

    let mut report = REPORT.lock().unwrap();
    report
        .checks
        .retain(|check| matches_selector(&check.tags, &selector));
}

/// Filter out checks by their tags.
pub fn filter_tags_exclude(selector: TagSelector) {
    if selector.is_empty() {
        return;
    }

    let mut report = REPORT.lock().unwrap();
    report
        .checks
        .retain(|check| !matches_selector(&check.tags, &selector));
}

/// Filter checks by their ID prefix.
pub fn filter_id(prefixes: Vec<String>) {
    if prefixes.is_empty() {
        return;
    }

    let mut report = REPORT.lock().unwrap();
    report
        .checks
        .retain(|check| prefixes.iter().any(|prefix| check.id.starts_with(prefix)));
}

/// Filter out checks by their ID prefix.
pub fn filter_id_exclude(prefixes: Vec<String>) {
    if prefixes.is_empty() {
        return;
    }

    let mut report = REPORT.lock().unwrap();
    report
        .checks
        .retain(|check| !prefixes.iter().any(|prefix| check.id.starts_with(prefix)));
}

/// Filter checks by minimum severity level.
pub fn filter_severity(min: Severity) {
    let mut report = REPORT.lock().unwrap();
    report.checks.retain(|check| check.severity >= min);
}

/// Filter checks by exact severity levels.
pub fn filter_severity_exact(levels: Vec<Severity>) {
    if levels.is_empty() {
        return;
    }

    let mut report = REPORT.lock().unwrap();
    report
        .checks
        .retain(|check| levels.contains(&check.severity));
}

/// Exclude skipped checks.
pub fn remove_skipped(parallel: bool) {
    let mut report = REPORT.lock().unwrap();

    let unique: HashSet<SkipFn> = report
        .checks
        .iter()
        .flat_map(|c| c.skip_if.iter().copied())
        .collect();

    if unique.is_empty() {
        return;
    }

    let cache: HashMap<usize, bool> = if parallel {
        let fns: Vec<SkipFn> = unique.into_iter().collect();
        parallel::map(&fns, |f| (*f as usize, f()))
            .into_iter()
            .collect()
    } else {
        unique.iter().map(|f| (*f as usize, f())).collect()
    };

    report.checks.retain(|check| {
        !check
            .skip_if
            .iter()
            .any(|f| cache.get(&(*f as usize)).copied().unwrap_or(false))
    });
}
