//! Compact, deterministic, stable $O(n \log n)$ slice sorting for WASM size efficiency.
//!
//! Rust's standard `slice::sort` / `slice::sort_by` monomorphizes a ~10-15 KiB
//! driftsort state machine per `(T, F)` call site. Across Fora's contract types
//! that adds 100-330 KiB of WASM code per contract.
//!
//! This module sorts an index permutation using a single non-generic heapsort
//! over `usize` (breaking ties by original index for 100% stability and guaranteed
//! $O(n \log n)$ worst-case complexity with no adversarial inputs), then applies
//! the permutation in-place with a tiny cycle-swap loop.

use std::cmp::Ordering;

/// Non-generic heapsort over `idx` using a dynamic comparator.
/// Compiled once per binary (~400 bytes) regardless of how many types are sorted.
#[inline(never)]
fn heapsort_indices(idx: &mut [usize], cmp: &mut dyn FnMut(usize, usize) -> Ordering) {
    let n = idx.len();
    if n <= 1 {
        return;
    }

    // Build max-heap (largest element according to `cmp` + index tie-break at root).
    let mut start = n / 2;
    while start > 0 {
        start -= 1;
        sift_down(idx, start, n, cmp);
    }

    // Extract elements from max-heap to the back of `idx`.
    let mut end = n;
    while end > 1 {
        end -= 1;
        idx.swap(0, end);
        sift_down(idx, 0, end, cmp);
    }
}

#[inline(never)]
fn sift_down(
    idx: &mut [usize],
    mut root: usize,
    end: usize,
    cmp: &mut dyn FnMut(usize, usize) -> Ordering,
) {
    loop {
        let left = root * 2 + 1;
        if left >= end {
            break;
        }
        let mut largest = root;
        if compare_stable(idx[largest], idx[left], cmp) == Ordering::Less {
            largest = left;
        }
        let right = left + 1;
        if right < end && compare_stable(idx[largest], idx[right], cmp) == Ordering::Less {
            largest = right;
        }
        if largest == root {
            break;
        }
        idx.swap(root, largest);
        root = largest;
    }
}

#[inline]
fn compare_stable(
    a: usize,
    b: usize,
    cmp: &mut dyn FnMut(usize, usize) -> Ordering,
) -> Ordering {
    cmp(a, b).then_with(|| a.cmp(&b))
}

/// Apply an index permutation `perm` (`new[i] = old[perm[i]]`) to `slice` in place.
#[inline(never)]
fn apply_permutation<T>(slice: &mut [T], perm: &mut [usize]) {
    debug_assert_eq!(slice.len(), perm.len());
    for i in 0..perm.len() {
        if perm[i] == i {
            continue;
        }
        let mut cur = i;
        loop {
            let next = perm[cur];
            perm[cur] = cur;
            if next == i {
                break;
            }
            slice.swap(cur, next);
            cur = next;
        }
    }
}

/// Stable, deterministic $O(n \log n)$ replacement for `slice.sort_by(cmp)`.
pub fn sort_by<T, F>(slice: &mut [T], mut cmp: F)
where
    F: FnMut(&T, &T) -> Ordering,
{
    let n = slice.len();
    if n <= 1 {
        return;
    }
    let mut perm: Vec<usize> = (0..n).collect();
    heapsort_indices(&mut perm, &mut |i, j| cmp(&slice[i], &slice[j]));
    apply_permutation(slice, &mut perm);
}

/// Stable, deterministic $O(n \log n)$ replacement for `slice.sort_by_key(f)`.
pub fn sort_by_key<T, K, F>(slice: &mut [T], mut f: F)
where
    K: Ord,
    F: FnMut(&T) -> K,
{
    sort_by(slice, |a, b| f(a).cmp(&f(b)));
}

/// Stable, deterministic $O(n \log n)$ replacement for `slice.sort_by_cached_key(f)`.
pub fn sort_by_cached_key<T, K, F>(slice: &mut [T], mut f: F)
where
    K: Ord,
    F: FnMut(&T) -> K,
{
    let n = slice.len();
    if n <= 1 {
        return;
    }
    let keys: Vec<K> = slice.iter().map(&mut f).collect();
    let mut perm: Vec<usize> = (0..n).collect();
    heapsort_indices(&mut perm, &mut |i, j| keys[i].cmp(&keys[j]));
    apply_permutation(slice, &mut perm);
}

/// Stable, deterministic $O(n \log n)$ replacement for `slice.sort()`.
pub fn sort<T: Ord>(slice: &mut [T]) {
    sort_by(slice, Ord::cmp);
}

/// Convenience extension trait for slices/Vecs so existing `.sort*` call sites
/// can opt into compact sorting without instantiating Rust's driftsort.
pub trait CompactSort<T> {
    fn compact_sort(&mut self)
    where
        T: Ord;
    fn compact_sort_by<F: FnMut(&T, &T) -> Ordering>(&mut self, cmp: F);
    fn compact_sort_by_key<K: Ord, F: FnMut(&T) -> K>(&mut self, f: F);
    fn compact_sort_by_cached_key<K: Ord, F: FnMut(&T) -> K>(&mut self, f: F);
}

impl<T> CompactSort<T> for [T] {
    #[inline]
    fn compact_sort(&mut self)
    where
        T: Ord,
    {
        sort(self);
    }

    #[inline]
    fn compact_sort_by<F: FnMut(&T, &T) -> Ordering>(&mut self, cmp: F) {
        sort_by(self, cmp);
    }

    #[inline]
    fn compact_sort_by_key<K: Ord, F: FnMut(&T) -> K>(&mut self, f: F) {
        sort_by_key(self, f);
    }

    #[inline]
    fn compact_sort_by_cached_key<K: Ord, F: FnMut(&T) -> K>(&mut self, f: F) {
        sort_by_cached_key(self, f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sort_by_is_stable_and_matches_std() {
        let mut items: Vec<(u32, usize)> = vec![
            (3, 0),
            (1, 1),
            (4, 2),
            (1, 3),
            (5, 4),
            (9, 5),
            (2, 6),
            (6, 7),
            (5, 8),
            (3, 9),
            (5, 10),
            (1, 11),
        ];
        let mut expected = items.clone();
        expected.sort_by_key(|x| x.0);
        sort_by_key(&mut items, |x| x.0);
        assert_eq!(items, expected);
    }

    #[test]
    fn sort_edge_cases() {
        let mut empty: Vec<i32> = vec![];
        sort(&mut empty);
        assert!(empty.is_empty());

        let mut single = vec![42];
        sort(&mut single);
        assert_eq!(single, vec![42]);

        let mut rev: Vec<usize> = (0..257).rev().collect();
        sort(&mut rev);
        assert_eq!(rev, (0..257).collect::<Vec<_>>());
    }
}
