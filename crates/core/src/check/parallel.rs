//! Minimal data-parallel helpers built on scoped threads.
//!
//! Workers pull the next item index from a shared atomic counter, so slow
//! items do not stall a statically assigned chunk.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// Number of worker threads to spawn for `n` items.
fn workers(n: usize) -> usize {
    thread::available_parallelism()
        .map_or(1, |p| p.get())
        .min(n)
        .max(1)
}

/// Run `f` on every item in parallel, with mutable access.
pub fn for_each_mut<T: Send>(items: &mut [T], f: impl Fn(&mut T) + Sync) {
    let slots: Vec<Mutex<&mut T>> = items.iter_mut().map(Mutex::new).collect();
    let next = AtomicUsize::new(0);

    thread::scope(|s| {
        for _ in 0..workers(slots.len()) {
            s.spawn(|| {
                while let Some(slot) = slots.get(next.fetch_add(1, Ordering::Relaxed)) {
                    f(&mut slot.lock().unwrap());
                }
            });
        }
    });
}

/// Map every item in parallel, preserving input order.
pub fn map<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let out: Vec<Mutex<Option<R>>> = items.iter().map(|_| Mutex::new(None)).collect();
    let next = AtomicUsize::new(0);

    thread::scope(|s| {
        for _ in 0..workers(items.len()) {
            s.spawn(|| {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(i) else { break };
                    *out[i].lock().unwrap() = Some(f(item));
                }
            });
        }
    });

    out.into_iter()
        .map(|m| m.into_inner().unwrap().expect("every item is mapped"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn for_each_mut_visits_all() {
        let mut v: Vec<u32> = (0..1000).collect();
        for_each_mut(&mut v, |x| *x *= 2);
        assert_eq!(v, (0..1000).map(|x| x * 2).collect::<Vec<_>>());
    }

    #[test]
    fn map_preserves_order() {
        let v: Vec<u32> = (0..1000).collect();
        assert_eq!(map(&v, |x| x + 1), (1..1001).collect::<Vec<_>>());
    }

    #[test]
    fn empty_input() {
        let mut v: Vec<u32> = Vec::new();
        for_each_mut(&mut v, |_| unreachable!());
        assert!(map(&v, |x| *x).is_empty());
    }
}
