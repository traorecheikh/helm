//! A faithful port of the parts of Python's `difflib` the config watchdog uses: `SequenceMatcher` (no junk
//! function, with or without the "popular element" heuristic), `get_opcodes`, `get_grouped_opcodes` and the hunks
//! of `unified_diff`. A generic diff crate finds a different (equally valid) alignment; the phone shows the exact
//! counts and hunks Python computed, so the algorithm is reproduced instead.

use std::collections::HashMap;

/// One opcode: tag and the `a[i1..i2]` / `b[j1..j2]` ranges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Op {
    pub tag: Tag,
    pub i1: usize,
    pub i2: usize,
    pub j1: usize,
    pub j2: usize,
}

/// Opcode tags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tag {
    Equal,
    Replace,
    Delete,
    Insert,
}

/// Python `SequenceMatcher(None, a, b, autojunk)`.
pub struct SequenceMatcher<'a> {
    a: &'a [&'a str],
    b: &'a [&'a str],
    b2j: HashMap<&'a str, Vec<usize>>,
}

impl<'a> SequenceMatcher<'a> {
    /// Builds the matcher (Python `__chain_b`).
    pub fn new(a: &'a [&'a str], b: &'a [&'a str], autojunk: bool) -> Self {
        let mut b2j: HashMap<&'a str, Vec<usize>> = HashMap::new();
        for (i, elt) in b.iter().enumerate() {
            b2j.entry(*elt).or_default().push(i);
        }
        let n = b.len();
        if autojunk && n >= 200 {
            let ntest = n / 100 + 1;
            b2j.retain(|_, idxs| idxs.len() <= ntest);
        }
        Self { a, b, b2j }
    }

    fn eq_at(&self, i: usize, j: usize) -> bool {
        matches!((self.a.get(i), self.b.get(j)), (Some(x), Some(y)) if x == y)
    }

    /// Python `find_longest_match(alo, ahi, blo, bhi)`.
    fn find_longest_match(&self, alo: usize, ahi: usize, blo: usize, bhi: usize) -> (usize, usize, usize) {
        let (mut besti, mut bestj, mut bestsize) = (alo, blo, 0usize);
        let mut j2len: HashMap<usize, usize> = HashMap::new();
        for i in alo..ahi {
            let mut newj2len: HashMap<usize, usize> = HashMap::new();
            if let Some(js) = self.a.get(i).and_then(|x| self.b2j.get(x)) {
                for &j in js {
                    if j < blo {
                        continue;
                    }
                    if j >= bhi {
                        break;
                    }
                    let prev = if j == 0 { 0 } else { j2len.get(&(j - 1)).copied().unwrap_or(0) };
                    let k = prev + 1;
                    newj2len.insert(j, k);
                    if k > bestsize {
                        besti = i + 1 - k;
                        bestj = j + 1 - k;
                        bestsize = k;
                    }
                }
            }
            j2len = newj2len;
        }
        // Extend over equal elements the popular-element heuristic removed from b2j (no junk function: every element
        // is "not junk" for these loops).
        while besti > alo && bestj > blo && self.eq_at(besti - 1, bestj - 1) {
            besti -= 1;
            bestj -= 1;
            bestsize += 1;
        }
        while besti + bestsize < ahi && bestj + bestsize < bhi && self.eq_at(besti + bestsize, bestj + bestsize) {
            bestsize += 1;
        }
        (besti, bestj, bestsize)
    }

    /// Python `get_matching_blocks()`.
    pub fn matching_blocks(&self) -> Vec<(usize, usize, usize)> {
        let (la, lb) = (self.a.len(), self.b.len());
        let mut queue = vec![(0, la, 0, lb)];
        let mut blocks = Vec::new();
        while let Some((alo, ahi, blo, bhi)) = queue.pop() {
            let (i, j, k) = self.find_longest_match(alo, ahi, blo, bhi);
            if k > 0 {
                blocks.push((i, j, k));
                if alo < i && blo < j {
                    queue.push((alo, i, blo, j));
                }
                if i + k < ahi && j + k < bhi {
                    queue.push((i + k, ahi, j + k, bhi));
                }
            }
        }
        blocks.sort_unstable();
        let (mut i1, mut j1, mut k1) = (0, 0, 0);
        let mut out = Vec::new();
        for (i2, j2, k2) in blocks {
            if i1 + k1 == i2 && j1 + k1 == j2 {
                k1 += k2;
            } else {
                if k1 > 0 {
                    out.push((i1, j1, k1));
                }
                (i1, j1, k1) = (i2, j2, k2);
            }
        }
        if k1 > 0 {
            out.push((i1, j1, k1));
        }
        out.push((la, lb, 0));
        out
    }

    /// Python `get_opcodes()`.
    pub fn opcodes(&self) -> Vec<Op> {
        let (mut i, mut j) = (0, 0);
        let mut out = Vec::new();
        for (ai, bj, size) in self.matching_blocks() {
            let tag = if i < ai && j < bj {
                Some(Tag::Replace)
            } else if i < ai {
                Some(Tag::Delete)
            } else if j < bj {
                Some(Tag::Insert)
            } else {
                None
            };
            if let Some(tag) = tag {
                out.push(Op { tag, i1: i, i2: ai, j1: j, j2: bj });
            }
            (i, j) = (ai + size, bj + size);
            if size > 0 {
                out.push(Op { tag: Tag::Equal, i1: ai, i2: i, j1: bj, j2: j });
            }
        }
        out
    }

    /// Python `get_grouped_opcodes(n)`.
    pub fn grouped_opcodes(&self, n: usize) -> Vec<Vec<Op>> {
        let mut codes = self.opcodes();
        if codes.is_empty() {
            codes.push(Op { tag: Tag::Equal, i1: 0, i2: 1, j1: 0, j2: 1 });
        }
        if let Some(first) = codes.first_mut()
            && first.tag == Tag::Equal
        {
            first.i1 = first.i1.max(first.i2.saturating_sub(n));
            first.j1 = first.j1.max(first.j2.saturating_sub(n));
        }
        if let Some(last) = codes.last_mut()
            && last.tag == Tag::Equal
        {
            last.i2 = last.i2.min(last.i1 + n);
            last.j2 = last.j2.min(last.j1 + n);
        }
        let nn = n + n;
        let mut groups = Vec::new();
        let mut group = Vec::new();
        for mut op in codes {
            if op.tag == Tag::Equal && op.i2 - op.i1 > nn {
                group.push(Op { tag: Tag::Equal, i1: op.i1, i2: op.i2.min(op.i1 + n), j1: op.j1, j2: op.j2.min(op.j1 + n) });
                groups.push(std::mem::take(&mut group));
                op.i1 = op.i1.max(op.i2.saturating_sub(n));
                op.j1 = op.j1.max(op.j2.saturating_sub(n));
            }
            group.push(op);
        }
        if !group.is_empty() && !(group.len() == 1 && group.first().is_some_and(|g| g.tag == Tag::Equal)) {
            groups.push(group);
        }
        groups
    }
}

/// Python `_format_range_unified(start, stop)`: the range text and the first line number it names.
pub fn format_range_unified(start: usize, stop: usize) -> (String, usize) {
    let mut beginning = start + 1;
    let length = stop - start;
    if length == 1 {
        return (beginning.to_string(), beginning);
    }
    if length == 0 {
        beginning -= 1;
    }
    (format!("{beginning},{length}"), beginning)
}

/// Python `diff_counts(old, new)`: lines added and removed (`autojunk=False`).
pub fn diff_counts(old: &[&str], new: &[&str]) -> (i64, i64) {
    let (mut added, mut removed) = (0i64, 0i64);
    for op in SequenceMatcher::new(old, new, false).opcodes() {
        if op.tag != Tag::Equal {
            removed += (op.i2 - op.i1) as i64;
            added += (op.j2 - op.j1) as i64;
        }
    }
    (added, removed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_like_python() {
        assert_eq!(diff_counts(&[], &[]), (0, 0));
        assert_eq!(diff_counts(&["a"], &["a"]), (0, 0));
        assert_eq!(diff_counts(&[], &["a", "b"]), (2, 0));
        assert_eq!(diff_counts(&["a", "b"], &[]), (0, 2));
        assert_eq!(diff_counts(&["a", "b", "c"], &["a", "B", "c", "d"]), (2, 1));
        let old = vec!["x"; 300];
        let mut new = vec!["x"; 299];
        new.push("y");
        assert_eq!(diff_counts(&old, &new), (1, 1), "no junk heuristic on long files");
    }

    #[test]
    fn opcodes_like_python() {
        // python3 -c 'import difflib; print(difflib.SequenceMatcher(None, "abxcd", "abcd").get_opcodes())'
        let a: Vec<&str> = "a b x c d".split(' ').collect();
        let b: Vec<&str> = "a b c d".split(' ').collect();
        let ops = SequenceMatcher::new(&a, &b, true).opcodes();
        assert_eq!(
            ops,
            [
                Op { tag: Tag::Equal, i1: 0, i2: 2, j1: 0, j2: 2 },
                Op { tag: Tag::Delete, i1: 2, i2: 3, j1: 2, j2: 2 },
                Op { tag: Tag::Equal, i1: 3, i2: 5, j1: 2, j2: 4 }
            ]
        );
        // qabxcd -> abycdf: [('delete',0,1,0,0), ('equal',1,3,0,2), ('replace',3,4,2,3), ('equal',4,6,3,5), ('insert',6,6,5,6)]
        let a: Vec<&str> = "q a b x c d".split(' ').collect();
        let b: Vec<&str> = "a b y c d f".split(' ').collect();
        let tags: Vec<_> = SequenceMatcher::new(&a, &b, true).opcodes().iter().map(|o| (o.tag, o.i1, o.i2, o.j1, o.j2)).collect();
        assert_eq!(
            tags,
            [
                (Tag::Delete, 0, 1, 0, 0),
                (Tag::Equal, 1, 3, 0, 2),
                (Tag::Replace, 3, 4, 2, 3),
                (Tag::Equal, 4, 6, 3, 5),
                (Tag::Insert, 6, 6, 5, 6)
            ]
        );
    }

    #[test]
    fn ranges() {
        assert_eq!(format_range_unified(0, 3).0, "1,3");
        assert_eq!(format_range_unified(0, 1).0, "1");
        assert_eq!(format_range_unified(0, 0), ("0,0".to_owned(), 0));
        assert_eq!(format_range_unified(4, 4), ("4,0".to_owned(), 4));
    }

    #[test]
    fn identical_inputs_have_no_groups() {
        let a = ["x", "y"];
        assert!(SequenceMatcher::new(&a, &a, true).grouped_opcodes(3).is_empty());
        let e: [&str; 0] = [];
        assert!(SequenceMatcher::new(&e, &e, true).grouped_opcodes(3).is_empty());
    }
}
