use std::collections::HashMap;
use std::fmt::Write as _;

use super::CompiledImage;

/// Formats a `CompiledImage` instruction listing for `linc disasm`.
pub fn format_disasm(img: &CompiledImage) -> String {
    let sym_map: HashMap<usize, &str> =
        img.symbols.iter().map(|(n, off)| (*off, n.as_str())).collect();
    let mut out = String::new();
    for (off, word, text) in &img.listing {
        if let Some(sym) = sym_map.get(off) {
            let _ = writeln!(out, "\n<{}>:", sym);
        }
        let _ = writeln!(out, "  {:04x}: {:08x}   {}", off, word, text);
    }
    out
}
