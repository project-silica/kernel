pub const MAGIC: u32 = 0xD00D_FEED;
pub const HEADER: usize = 40;
const VERSION: u32 = 17;
const DEPTH: usize = 16;
const BEGIN: u32 = 1;
const END: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const DONE: u32 = 9;

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn be64(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

fn text(b: &[u8], at: usize) -> Option<&[u8]> {
    let rest = b.get(at..)?;
    rest.get(..rest.iter().position(|&c| c == 0)?)
}

pub fn total_size(header: &[u8]) -> Option<usize> {
    (be32(header, 0)? == MAGIC).then_some(be32(header, 4)? as usize).filter(|&n| n >= HEADER)
}

pub fn strings(value: &[u8]) -> impl Iterator<Item = &[u8]> {
    value.split(|&c| c == 0).filter(|s| !s.is_empty())
}

pub fn cells(value: &[u8]) -> impl Iterator<Item = u32> {
    value.as_chunks::<4>().0.iter().map(|w| u32::from_be_bytes(*w))
}

pub fn number(value: &[u8]) -> Option<u64> {
    match value.len() {
        4 => be32(value, 0).map(u64::from),
        8 => be64(value, 0),
        _ => None,
    }
}

enum Token<'a> {
    Begin(&'a [u8]),
    End,
    Prop(&'a [u8], &'a [u8]),
    Done,
}

#[derive(Clone, Copy)]
struct Cursor<'a> {
    structure: &'a [u8],
    strings: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn next(&mut self) -> Option<Token<'a>> {
        loop {
            let tag = be32(self.structure, self.at)?;
            let body = self.at + 4;
            match tag {
                NOP => self.at = body,
                BEGIN => {
                    let name = text(self.structure, body)?;
                    self.at = (body + name.len() + 1).next_multiple_of(4);
                    return Some(Token::Begin(name));
                }
                END => {
                    self.at = body;
                    return Some(Token::End);
                }
                PROP => {
                    let len = be32(self.structure, body)? as usize;
                    let name = text(self.strings, be32(self.structure, body + 4)? as usize)?;
                    let value = self.structure.get(body + 8..(body + 8).checked_add(len)?)?;
                    self.at = (body + 8 + len).next_multiple_of(4);
                    return Some(Token::Prop(name, value));
                }
                DONE => return Some(Token::Done),
                _ => return None,
            }
        }
    }
}

#[derive(Clone, Copy)]
struct Level {
    address: u32,
    size: u32,
    plain: bool,
}

#[derive(Clone, Copy)]
pub struct Node<'a> {
    pub name: &'a [u8],
    pub depth: usize,
    props: Cursor<'a>,
    parent: Level,
}

impl<'a> Node<'a> {
    pub fn prop(&self, name: &str) -> Option<&'a [u8]> {
        let mut c = self.props;
        while let Some(Token::Prop(n, value)) = c.next() {
            if n == name.as_bytes() {
                return Some(value);
            }
        }
        None
    }

    pub fn is(&self, compatible: &str) -> bool {
        self.prop("compatible").is_some_and(|v| strings(v).any(|s| s == compatible.as_bytes()))
    }

    pub fn enabled(&self) -> bool {
        self.prop("status").is_none_or(|v| strings(v).next().is_some_and(|s| s == b"okay" || s == b"ok"))
    }

    pub fn whole_reg(&self) -> Option<impl Iterator<Item = (u64, u64)> + use<'a>> {
        let entry = (self.parent.address + self.parent.size) as usize * 4;
        let given = self.prop("reg").map_or(0, <[u8]>::len);
        (given == 0 || entry != 0 && given == self.reg().count() * entry).then(|| self.reg())
    }

    pub fn reg(&self) -> impl Iterator<Item = (u64, u64)> + use<'a> {
        let (address, size) = (self.parent.address as usize, self.parent.size as usize);
        let known = self.parent.plain && matches!(address, 1 | 2) && size <= 2;
        let value = if known { self.prop("reg").unwrap_or(&[]) } else { &[] };
        value.chunks_exact((address + size).clamp(1, 4) * 4).filter_map(move |entry| {
            let (base, len) = entry.split_at(address * 4);
            Some((number(base)?, if size == 0 { 0 } else { number(len)? }))
        })
    }

    fn below(&self) -> Level {
        let cell = |name, default| self.prop(name).and_then(|v| be32(v, 0)).unwrap_or(default);
        Level {
            address: cell("#address-cells", 2),
            size: cell("#size-cells", 1),
            plain: self.parent.plain
                && match self.prop("ranges") {
                    Some(ranges) => ranges.is_empty(),
                    None => self.depth == 0 || self.depth == 1 && matches!(self.name, b"cpus" | b"reserved-memory"),
                },
        }
    }
}

pub struct Nodes<'a> {
    cursor: Cursor<'a>,
    levels: [Level; DEPTH],
    depth: usize,
}

impl<'a> Iterator for Nodes<'a> {
    type Item = Node<'a>;

    fn next(&mut self) -> Option<Node<'a>> {
        loop {
            match self.cursor.next()? {
                Token::Begin(name) => {
                    let node = Node { name, depth: self.depth, props: self.cursor, parent: *self.levels.get(self.depth)? };
                    self.depth += 1;
                    if let Some(level) = self.levels.get_mut(self.depth) {
                        *level = node.below();
                    }
                    return Some(node);
                }
                Token::End => self.depth = self.depth.checked_sub(1)?,
                Token::Prop(..) => {}
                Token::Done => return None,
            }
        }
    }
}

#[derive(Clone, Copy)]
pub struct Tree<'a> {
    cursor: Cursor<'a>,
    reservations: &'a [u8],
}

impl<'a> Tree<'a> {
    pub fn new(blob: &'a [u8]) -> Option<Tree<'a>> {
        let blob = blob.get(..total_size(blob)?)?;
        let word = |i: usize| be32(blob, i * 4);
        if word(5)? < VERSION || word(6)? > VERSION {
            return None;
        }
        let part = |at: u32, len: u32| blob.get(at as usize..(at as usize).checked_add(len as usize)?);
        let tree = Tree {
            cursor: Cursor { structure: part(word(2)?, word(9)?)?, strings: part(word(3)?, word(8)?)?, at: 0 },
            reservations: blob.get(word(4)? as usize..)?,
        };
        tree.whole().then_some(tree)
    }

    fn whole(&self) -> bool {
        let (mut c, mut depth, mut roots, mut children) = (self.cursor, 0usize, 0, false);
        loop {
            match c.next() {
                Some(Token::Begin(_)) => {
                    roots += (depth == 0) as usize;
                    depth += 1;
                    children = false;
                }
                Some(Token::End) if depth > 0 => {
                    depth -= 1;
                    children = true;
                }
                Some(Token::Prop(..)) if depth > 0 && !children => {}
                Some(Token::Done) => return depth == 0 && roots == 1,
                _ => return false,
            }
            if depth > DEPTH {
                return false;
            }
        }
    }

    pub fn reserved(&self) -> impl Iterator<Item = (u64, u64)> + use<'a> {
        let table = self.reservations;
        (0..table.len() / 16)
            .map_while(move |i| Some((be64(table, i * 16)?, be64(table, i * 16 + 8)?)))
            .take_while(|&(base, len)| (base, len) != (0, 0))
    }

    pub fn nodes(&self) -> Nodes<'a> {
        Nodes { cursor: self.cursor, levels: [Level { address: 2, size: 1, plain: true }; DEPTH], depth: 0 }
    }

    pub fn find(&self, path: &[u8]) -> Option<Node<'a>> {
        let mut parts = path.split(|&c| c == b'/').filter(|p| !p.is_empty());
        let mut want = parts.next();
        let mut at = 1;
        for node in self.nodes() {
            let Some(name) = want else { return Some(node) };
            if node.depth != 0 && node.depth < at {
                return None;
            }
            if node.depth == at && node.name == name {
                want = parts.next();
                if want.is_none() {
                    return Some(node);
                }
                at += 1;
            }
        }
        None
    }

    pub fn children(&self, path: &str) -> impl Iterator<Item = Node<'a>> + use<'a> {
        let parent = self.find(path.as_bytes());
        let depth = parent.map_or(0, |p| p.depth + 1);
        let below = parent.map(|p| Nodes { cursor: p.props, levels: [p.below(); DEPTH], depth });
        below.into_iter().flat_map(move |nodes| nodes.take_while(move |n| n.depth >= depth).filter(move |n| n.depth == depth))
    }
}
