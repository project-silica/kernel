use crate::mem::Paddr;
use core::cell::Cell;

pub struct Root {
    pub(crate) top: Cell<Paddr>,
}

impl Root {
    ctor! {
        pub fn new() -> Root {
            Root { top: Cell::new(0) }
        }
    }
}

impl Default for Root {
    fn default() -> Root {
        Root::new()
    }
}

#[repr(C)]
pub(crate) struct Links {
    pub left: Cell<Paddr>,
    pub right: Cell<Paddr>,
    pub up: Cell<Paddr>,
    pub meta: Cell<u64>,
}

pub(crate) struct Node<'a> {
    pub left: &'a Cell<Paddr>,
    pub right: &'a Cell<Paddr>,
    pub up: &'a Cell<Paddr>,
    pub meta: &'a Cell<u64>,
}

impl Links {
    #[inline(always)]
    pub(crate) fn as_node(&self) -> Node<'_> {
        Node { left: &self.left, right: &self.right, up: &self.up, meta: &self.meta }
    }
}

pub(crate) trait Tree {
    fn node(&self, t: Paddr) -> Node<'_>;
    fn key(&self, t: Paddr) -> u64;
    fn root(&self) -> &Root;
    fn first(&self) -> &Cell<Paddr>;
    fn last(&self) -> &Cell<Paddr>;
}

#[inline(always)]
fn height<T: Tree>(tr: &T, t: Paddr) -> u64 {
    if t == 0 { 0 } else { tr.node(t).meta.get() }
}

#[inline(always)]
fn goes_before<T: Tree>(tr: &T, t: Paddr, at: Paddr, first: bool) -> bool {
    let (k, ka) = (tr.key(t), tr.key(at));
    if first { k <= ka } else { k < ka }
}

#[inline(always)]
fn replace_child<T: Tree>(tr: &T, parent: Paddr, old: Paddr, new: Paddr) {
    if parent == 0 {
        tr.root().top.set(new);
    } else {
        let p = tr.node(parent);
        if p.left.get() == old { p.left.set(new) } else { p.right.set(new) }
    }
    if new != 0 {
        tr.node(new).up.set(parent);
    }
}

fn set_height<T: Tree>(tr: &T, t: Paddr) -> u64 {
    let n = tr.node(t);
    let h = 1 + height(tr, n.left.get()).max(height(tr, n.right.get()));
    n.meta.set(h);
    h
}

fn rotate_left<T: Tree>(tr: &T, x: Paddr) -> Paddr {
    let nx = tr.node(x);
    let y = nx.right.get();
    let ny = tr.node(y);
    let b = ny.left.get();
    replace_child(tr, nx.up.get(), x, y);
    nx.right.set(b);
    if b != 0 {
        tr.node(b).up.set(x);
    }
    ny.left.set(x);
    nx.up.set(y);
    set_height(tr, x);
    set_height(tr, y);
    y
}

fn rotate_right<T: Tree>(tr: &T, x: Paddr) -> Paddr {
    let nx = tr.node(x);
    let y = nx.left.get();
    let ny = tr.node(y);
    let b = ny.right.get();
    replace_child(tr, nx.up.get(), x, y);
    nx.left.set(b);
    if b != 0 {
        tr.node(b).up.set(x);
    }
    ny.right.set(x);
    nx.up.set(y);
    set_height(tr, x);
    set_height(tr, y);
    y
}

fn balance<T: Tree>(tr: &T, t: Paddr) -> Paddr {
    let n = tr.node(t);
    let (l, r) = (n.left.get(), n.right.get());
    let (hl, hr) = (height(tr, l), height(tr, r));
    if hl > hr + 1 {
        let nl = tr.node(l);
        if height(tr, nl.left.get()) < height(tr, nl.right.get()) {
            rotate_left(tr, l);
        }
        rotate_right(tr, t)
    } else if hr > hl + 1 {
        let nr = tr.node(r);
        if height(tr, nr.right.get()) < height(tr, nr.left.get()) {
            rotate_right(tr, r);
        }
        rotate_left(tr, t)
    } else {
        n.meta.set(1 + hl.max(hr));
        t
    }
}

fn rebalance<T: Tree>(tr: &T, mut t: Paddr) {
    while t != 0 {
        let before = tr.node(t).meta.get();
        let s = balance(tr, t);
        if tr.node(s).meta.get() == before {
            return;
        }
        t = tr.node(s).up.get();
    }
}

pub(crate) fn next<T: Tree>(tr: &T, t: Paddr) -> Paddr {
    let mut r = tr.node(t).right.get();
    if r != 0 {
        while tr.node(r).left.get() != 0 {
            r = tr.node(r).left.get();
        }
        return r;
    }
    let mut c = t;
    let mut p = tr.node(t).up.get();
    while p != 0 && tr.node(p).right.get() == c {
        c = p;
        p = tr.node(p).up.get();
    }
    p
}

fn prev<T: Tree>(tr: &T, t: Paddr) -> Paddr {
    let mut l = tr.node(t).left.get();
    if l != 0 {
        while tr.node(l).right.get() != 0 {
            l = tr.node(l).right.get();
        }
        return l;
    }
    let mut c = t;
    let mut p = tr.node(t).up.get();
    while p != 0 && tr.node(p).left.get() == c {
        c = p;
        p = tr.node(p).up.get();
    }
    p
}

#[inline]
pub(crate) fn insert<T: Tree>(tr: &T, t: Paddr, first: bool) {
    let n = tr.node(t);
    n.left.set(0);
    n.right.set(0);
    n.meta.set(1);
    let last = tr.last().get();
    if last == 0 {
        n.up.set(0);
        tr.root().top.set(t);
        tr.first().set(t);
        tr.last().set(t);
        return;
    }
    let parent = if !goes_before(tr, t, last, first) {
        tr.node(last).right.set(t);
        tr.last().set(t);
        last
    } else if goes_before(tr, t, tr.first().get(), first) {
        let head = tr.first().get();
        tr.node(head).left.set(t);
        tr.first().set(t);
        head
    } else {
        insert_inside(tr, t, first)
    };
    n.up.set(parent);
    grown_under(tr, parent);
}

#[inline(always)]
pub(crate) fn push_last<T: Tree>(tr: &T, t: Paddr) {
    let n = tr.node(t);
    n.left.set(0);
    n.right.set(0);
    n.meta.set(1);
    let last = tr.last().get();
    tr.last().set(t);
    n.up.set(last);
    if last == 0 {
        tr.root().top.set(t);
        tr.first().set(t);
        return;
    }
    debug_assert!(tr.key(t) >= tr.key(last));
    tr.node(last).right.set(t);
    grown_under(tr, last);
}

#[inline(always)]
fn grown_under<T: Tree>(tr: &T, parent: Paddr) {
    let p = tr.node(parent);
    if p.meta.get() == 1 {
        p.meta.set(2);
        let above = p.up.get();
        if above != 0 {
            rebalance(tr, above);
        }
    }
}

#[inline(never)]
fn insert_inside<T: Tree>(tr: &T, t: Paddr, first: bool) -> Paddr {
    let mut at = tr.root().top.get();
    loop {
        let a = tr.node(at);
        let link = if goes_before(tr, t, at, first) { a.left } else { a.right };
        if link.get() == 0 {
            link.set(t);
            return at;
        }
        at = link.get();
    }
}

pub(crate) fn remove<T: Tree>(tr: &T, t: Paddr) {
    if tr.first().get() == t {
        pop(tr);
        return;
    }
    if tr.last().get() == t {
        tr.last().set(prev(tr, t));
    }
    let n = tr.node(t);
    let (l, r, up) = (n.left.get(), n.right.get(), n.up.get());
    let from;
    if l == 0 || r == 0 {
        replace_child(tr, up, t, if l != 0 { l } else { r });
        from = up;
    } else {
        let mut s = r;
        while tr.node(s).left.get() != 0 {
            s = tr.node(s).left.get();
        }
        let ns = tr.node(s);
        if s == r {
            from = s;
        } else {
            from = ns.up.get();
            replace_child(tr, from, s, ns.right.get());
            ns.right.set(r);
            tr.node(r).up.set(s);
        }
        ns.left.set(l);
        tr.node(l).up.set(s);
        replace_child(tr, up, t, s);
        ns.meta.set(n.meta.get());
    }
    n.left.set(0);
    n.right.set(0);
    n.up.set(0);
    rebalance(tr, from);
}

#[inline(always)]
pub(crate) fn pop<T: Tree>(tr: &T) -> Paddr {
    let t = tr.first().get();
    if t == 0 {
        return 0;
    }
    let n = tr.node(t);
    let (r, up) = (n.right.get(), n.up.get());
    replace_child(tr, up, t, r);
    let mut f = if r != 0 { r } else { up };
    if r != 0 {
        while tr.node(f).left.get() != 0 {
            f = tr.node(f).left.get();
        }
    }
    tr.first().set(f);
    if f == 0 {
        tr.last().set(0);
    }
    n.right.set(0);
    n.up.set(0);
    if up != 0 {
        rebalance(tr, up);
    }
    t
}

pub(crate) fn check<T: Tree>(tr: &T, most: usize) -> Result<usize, &'static str> {
    fn walk<T: Tree>(tr: &T, t: Paddr, up: Paddr, n: &mut usize, most: usize) -> Result<u64, &'static str> {
        if t == 0 {
            return Ok(0);
        }
        *n += 1;
        if *n > most {
            return Err("an ordered tree does not end");
        }
        let node = tr.node(t);
        if node.up.get() != up {
            return Err("an ordered tree's parent link is wrong");
        }
        let (l, r) = (node.left.get(), node.right.get());
        if (l != 0 && tr.key(l) > tr.key(t)) || (r != 0 && tr.key(t) > tr.key(r)) {
            return Err("an ordered tree is out of order");
        }
        let (hl, hr) = (walk(tr, l, t, n, most)?, walk(tr, r, t, n, most)?);
        if hl.abs_diff(hr) > 1 {
            return Err("an ordered tree is out of balance");
        }
        let h = 1 + hl.max(hr);
        if node.meta.get() != h {
            return Err("an ordered tree's height is wrong");
        }
        Ok(h)
    }
    let mut n = 0;
    let top = tr.root().top.get();
    walk(tr, top, 0, &mut n, most)?;
    let (mut f, mut l) = (top, top);
    while f != 0 && tr.node(f).left.get() != 0 {
        f = tr.node(f).left.get();
    }
    while l != 0 && tr.node(l).right.get() != 0 {
        l = tr.node(l).right.get();
    }
    if tr.first().get() != f || tr.last().get() != l {
        return Err("an ordered tree's first or last node is wrong");
    }
    let (mut t, mut last) = (f, 0);
    while t != 0 {
        if tr.key(t) < last {
            return Err("an ordered tree is out of order");
        }
        last = tr.key(t);
        t = next(tr, t);
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    extern crate std;
    use std::vec::Vec;
    use std::{assert, assert_eq};

    struct Arena {
        links: Vec<[Cell<u64>; 4]>,
        keys: Vec<Cell<u64>>,
        root: Root,
        first: Cell<Paddr>,
        last: Cell<Paddr>,
    }

    impl Tree for Arena {
        fn node(&self, t: Paddr) -> Node<'_> {
            let l = &self.links[t as usize - 1];
            Node { left: &l[0], right: &l[1], up: &l[2], meta: &l[3] }
        }
        fn key(&self, t: Paddr) -> u64 {
            self.keys[t as usize - 1].get()
        }
        fn root(&self) -> &Root {
            &self.root
        }
        fn first(&self) -> &Cell<Paddr> {
            &self.first
        }
        fn last(&self) -> &Cell<Paddr> {
            &self.last
        }
    }

    fn arena(n: usize) -> Arena {
        Arena {
            links: (0..n).map(|_| core::array::from_fn(|_| Cell::new(0))).collect(),
            keys: (0..n).map(|_| Cell::new(0)).collect(),
            root: Root::new(),
            first: Cell::new(0),
            last: Cell::new(0),
        }
    }

    fn in_order(a: &Arena) -> Vec<Paddr> {
        let mut v = Vec::new();
        let mut t = a.first.get();
        while t != 0 {
            v.push(t);
            t = next(a, t);
        }
        v
    }

    #[test]
    fn matches_an_ordered_list() {
        let (n, ops) = if cfg!(miri) { (24, 60) } else { (300, 20_000) };
        let a = arena(n);
        let mut model: Vec<Paddr> = Vec::new();
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rand = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..ops {
            let t = (rand() % n as u64) + 1;
            if let Some(i) = model.iter().position(|m| *m == t) {
                model.remove(i);
                remove(&a, t);
            } else {
                let k = rand() % 16;
                let first = rand() % 3 == 0;
                a.keys[t as usize - 1].set(k);
                let at = if first {
                    model.iter().position(|m| a.key(*m) >= k).unwrap_or(model.len())
                } else {
                    model.iter().position(|m| a.key(*m) > k).unwrap_or(model.len())
                };
                model.insert(at, t);
                insert(&a, t, first);
            }
            assert_eq!(check(&a, n), Ok(model.len()));
            assert_eq!(in_order(&a), model);
        }
        while let Some(&f) = model.first() {
            assert_eq!(pop(&a), f);
            model.remove(0);
            assert_eq!(check(&a, n), Ok(model.len()));
        }
        assert_eq!(pop(&a), 0);
    }

    #[test]
    fn stays_shallow() {
        let n = if cfg!(miri) { 64 } else { 10_000 };
        let a = arena(n);
        for t in 1..=n as u64 {
            a.keys[t as usize - 1].set(t / 3);
            insert(&a, t, false);
        }
        assert_eq!(check(&a, n), Ok(n));
        assert!(height(&a, a.root.top.get()) <= 20);
        assert!(height(&a, a.root.top.get()) as f64 <= 1.45 * (n as f64).log2() + 1.0);
    }
}
