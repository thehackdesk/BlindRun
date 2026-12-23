// BlindRun walker (Rust): fast recursive folder inventory with a
// content fingerprint (FNV-1a) per file, so Python can spot duplicate
// twins and changed files without re-reading everything. JSON lines out.
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::io::Read;
use std::path::Path;

fn esc(s: &str) -> String { s.replace('\\', "\\\\").replace('"', "\\\"") }

fn walk(dir: &Path, root: &Path, count: &mut usize) {
    let entries = match std::fs::read_dir(dir) { Ok(e) => e, Err(_) => return };
    let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let name = p.file_name().unwrap_or_default().to_string_lossy().to_string();
        if name == ".git" || name == "node_modules" { continue; }
        if p.is_dir() && !p.is_symlink() { walk(&p, root, count); continue; }
        if !p.is_file() || p.is_symlink() { continue; }
        let size = p.metadata().map(|m| m.len()).unwrap_or(0);
        let mut hash = 0u64;
        if size <= 5_000_000 {
            if let Ok(mut f) = std::fs::File::open(&p) {
                let mut buf = Vec::new();
                if f.read_to_end(&mut buf).is_ok() {
                    let mut h = DefaultHasher::new(); buf.hash(&mut h); hash = h.finish();
                }
            }
        }
        let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().to_string();
        println!("{{\"engine\":\"rust\",\"path\":\"{}\",\"size\":{},\"fingerprint\":\"{:016x}\"}}", esc(&rel), size, hash);
        *count += 1;
        if *count >= 20000 { return; }
    }
}

fn main() {
    let arg = std::env::args().nth(1).unwrap_or_else(|| ".".into());
    let root = Path::new(&arg);
    let mut count = 0usize;
    walk(root, root, &mut count);
    eprintln!("rust walker: {} files", count);
}
