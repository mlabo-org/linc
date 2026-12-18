use super::layout::align_up;

struct TrieNode {
    /// Byte offset of the exported symbol from the start of the Mach-O image (`text_offset + fn_off`).
    export_offset: Option<u64>,
    /// Outgoing edges sorted lexicographically by non-empty edge label (distinct first bytes).
    children: Vec<(Vec<u8>, usize)>,
}

/// Builds a deterministic, 8-byte-padded Mach-O `LC_DYLD_EXPORTS_TRIE` payload from
/// `(macho_symbol_name, image_offset)` pairs (e.g. `("_add_i64", text_offset + fn_off)`).
pub(crate) fn build_export_trie(exports: &[(String, u64)]) -> Vec<u8> {
    if exports.is_empty() {
        return Vec::new();
    }

    let mut sorted: Vec<(&str, u64)> = exports.iter().map(|(s, off)| (s.as_str(), *off)).collect();
    sorted.sort_by(|a, b| a.0.cmp(b.0));

    let mut nodes = vec![TrieNode {
        export_offset: None,
        children: Vec::new(),
    }];
    for (name, addr) in sorted {
        debug_assert!(!name.bytes().any(|b| b == 0));
        insert(&mut nodes, 0, name.as_bytes(), addr);
    }

    // Converge forward-referenced ULEB128 child offsets via fixed-point iteration.
    let mut offsets = vec![0usize; nodes.len()];
    let total_len = loop {
        let mut cur = 0usize;
        let mut changed = false;
        for (i, node) in nodes.iter().enumerate() {
            if offsets[i] != cur {
                offsets[i] = cur;
                changed = true;
            }
            cur += node_size(node, &offsets);
        }
        if !changed {
            break cur;
        }
    };

    let mut buf = Vec::with_capacity(align_up(total_len, 8));
    for node in &nodes {
        match node.export_offset {
            Some(addr) => {
                let payload = 1 + uleb128_len(addr); // flags (0x00) + uleb128(addr)
                push_uleb128(&mut buf, payload as u64);
                buf.push(0); // EXPORT_SYMBOL_FLAGS_KIND_REGULAR
                push_uleb128(&mut buf, addr);
            }
            None => {
                buf.push(0); // terminalSize = 0
            }
        }
        debug_assert!(node.children.len() <= u8::MAX as usize);
        buf.push(node.children.len() as u8);
        for (edge, child_idx) in &node.children {
            buf.extend_from_slice(edge);
            buf.push(0);
            push_uleb128(&mut buf, offsets[*child_idx] as u64);
        }
    }
    debug_assert_eq!(buf.len(), total_len);
    buf.resize(align_up(buf.len(), 8), 0);
    buf
}

fn insert(nodes: &mut Vec<TrieNode>, mut cur: usize, mut rem: &[u8], addr: u64) {
    loop {
        if rem.is_empty() {
            nodes[cur].export_offset = Some(addr);
            return;
        }
        let first = rem[0];
        let pos = nodes[cur]
            .children
            .iter()
            .position(|(edge, _)| edge[0] == first);
        match pos {
            None => {
                let leaf_idx = nodes.len();
                nodes.push(TrieNode {
                    export_offset: Some(addr),
                    children: Vec::new(),
                });
                nodes[cur].children.push((rem.to_vec(), leaf_idx));
                nodes[cur].children.sort_by(|a, b| a.0.cmp(&b.0));
                return;
            }
            Some(idx) => {
                let (common, edge_len, child_idx) = {
                    let (edge, child) = &nodes[cur].children[idx];
                    let c = edge
                        .iter()
                        .zip(rem.iter())
                        .take_while(|(a, b)| a == b)
                        .count();
                    (c, edge.len(), *child)
                };
                if common == edge_len {
                    cur = child_idx;
                    rem = &rem[common..];
                } else {
                    let tail = nodes[cur].children[idx].0.split_off(common);
                    let mid_idx = nodes.len();
                    nodes.push(TrieNode {
                        export_offset: None,
                        children: vec![(tail, child_idx)],
                    });
                    nodes[cur].children[idx].1 = mid_idx;
                    cur = mid_idx;
                    rem = &rem[common..];
                }
            }
        }
    }
}

fn node_size(node: &TrieNode, offsets: &[usize]) -> usize {
    let term_len = match node.export_offset {
        Some(addr) => {
            let payload = 1 + uleb128_len(addr);
            uleb128_len(payload as u64) + payload
        }
        None => 1,
    };
    let mut sz = term_len + 1; // + childCount
    for (edge, child_idx) in &node.children {
        sz += edge.len() + 1;
        sz += uleb128_len(offsets[*child_idx] as u64);
    }
    sz
}

fn uleb128_len(mut val: u64) -> usize {
    let mut n = 1usize;
    while val >= 0x80 {
        val >>= 7;
        n += 1;
    }
    n
}

fn push_uleb128(buf: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if val == 0 {
            break;
        }
    }
}
