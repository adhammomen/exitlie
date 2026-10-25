//! No shipped file, by name or by content, contains a term from a fixed list.
//!
//! The terms are held only as sha256 digests of their lowercased token runs,
//! so this file names none of them and is scanned like every other. Files
//! that are notes, not the product, are left out by the digest of their name.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Digests of the lowercased names of files that are not shipped.
const NOT_SHIPPED: &[&str] = &[
    "12680dc716b00eb0b8bfebcc6c0395eb6b06194c1566489d626dcd0b9a229a0c",
    "22c2a3755137d3855db905740872b5b57673166f657825f7b3b97046867d51e0",
];

/// Digests of lowercased name prefixes of `.md` files that are not shipped.
const NOT_SHIPPED_PREFIX: &[&str] = &[
    "e4d81af1562da8291024daaa8c42f1772c16763fbc576d22cf952b82bfa46033",
    "f9664557a618902f59150b565e5129d4230629232066e7bb8fc8ad8b2255df60",
];

/// Digests of banned token runs. A line is lowercased and cut at every
/// character that is not a letter, a digit, `_`, white space, `-`, `.` or
/// `/`; each piece is split into tokens (runs of `a`-`z`, runs of digits
/// written `#`, and single `-`, `.` or `/`); every run of one to four
/// consecutive tokens within a piece, joined by single spaces, is hashed and
/// looked up here.
const BANNED: &[&str] = &[
    "013d426819a5cd93d518009f3053258614768e890d62662beab80f5602879d38",
    "029885843950156ecc6c9d50e766800eec8670412c411b04414bf86bdeb95abf",
    "09cf980b5ff304ac11b7f6d2c5c263da2a867425798ef5cc5d2ebcf55c4fcd23",
    "0eac387649ed731c6fa3b9f92bee8919a01f0845013f7edd5c8f8ffb717bada5",
    "30f70ea187c4d53001caf1fd2431b9cbf6852daf454b46c89eee9884569afe7c",
    "39af1188d0b37515a486ec33e3ed6bea835782fd67ef890207dcc09b14834de1",
    "4097889236a2af26c293033feb964c4cf118c0224e0d063fec0a89e9d0569ef2",
    "59458508a0827cff5f80ed091ebd8808fbe67c97357b58ca00a278e7359dec20",
    "6a83f9222c780a1d2078c3827941447c6e31cf12d68dfdb62c1b847d496d885a",
    "6caf478de5dc7edd3f52963a47802c95a71fa387bab113d517b7f6c42ce9937d",
    "8f383ccddc6f17eb57a96c711523e4a8072d8e791b4a773ea0153e0d993d03e1",
    "a58b3dc3ce2ffef71cb51742a2044fbaa72bb1cb370f4bc473b1e6d47ca56fec",
    "aa82c33012cb406130158c841ae4f553ab23f6209852fe2aa7464e0b29970c9e",
    "ab573e8139691e9cd11b24bc78f1d689c3d703129d0f21f278291dfae3b00f22",
    "f771c95127690d40a773992a4fe69ac08b40f4d60a48bd80d6934e0c6eccbcef",
];

const LONGEST: usize = 4;

/// SHA-256 (FIPS 180-4) of `data`, as lower-case hex.
fn sha256(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in msg.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter().map(|x| format!("{x:08x}")).collect()
}

/// Hashes token runs, remembering each digest: the same short runs recur.
struct Scanner<'a> {
    banned: &'a [&'a str],
    seen: HashMap<String, bool>,
}

impl<'a> Scanner<'a> {
    fn new(banned: &'a [&'a str]) -> Self {
        Scanner {
            banned,
            seen: HashMap::new(),
        }
    }

    fn is_banned(&mut self, run: String) -> bool {
        let banned = self.banned;
        *self
            .seen
            .entry(run)
            .or_insert_with_key(|r| banned.contains(&sha256(r.as_bytes()).as_str()))
    }

    fn line_is_banned(&mut self, line: &str) -> bool {
        let lower = line.to_lowercase();
        let cut =
            |c: char| !(c.is_alphanumeric() || c == '_' || c.is_whitespace() || "-./".contains(c));
        for piece in lower.split(cut) {
            let tokens = tokens(piece);
            for n in 1..=LONGEST {
                for run in tokens.windows(n) {
                    if self.is_banned(run.join(" ")) {
                        return true;
                    }
                }
            }
        }
        false
    }
}

fn tokens(piece: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = piece.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            let digit = c.is_ascii_digit();
            let mut word = String::new();
            while let Some(&d) = chars.peek() {
                if (digit && d.is_ascii_digit()) || (!digit && d.is_ascii_lowercase()) {
                    word.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            out.push(if digit { "#".into() } else { word });
        } else {
            if "-./".contains(c) {
                out.push(c.to_string());
            }
            chars.next();
        }
    }
    out
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn not_shipped(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    NOT_SHIPPED.contains(&sha256(name.as_bytes()).as_str())
        || (name.ends_with(".md")
            && (1..=name.len())
                .filter(|&k| name.is_char_boundary(k))
                .any(|k| NOT_SHIPPED_PREFIX.contains(&sha256(&name.as_bytes()[..k]).as_str())))
}

/// Tracked and untracked-but-not-ignored files, so a new file is checked
/// before it is committed. Without git (an exported tarball), walk the tree.
fn public_files() -> Vec<String> {
    let git = Command::new("git")
        .args([
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ])
        .current_dir(root())
        .output();
    let mut files: Vec<String> = match git {
        Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout)
            .split('\0')
            .filter(|p| !p.is_empty())
            .map(str::to_string)
            .collect(),
        _ => {
            let mut v = Vec::new();
            walk(&root(), "", &mut v);
            v
        }
    };
    files.retain(|f| !not_shipped(f) && root().join(f).is_file());
    files.sort();
    files.dedup();
    files
}

fn walk(dir: &Path, prefix: &str, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "target" || name == ".git" {
            continue;
        }
        let rel = format!("{prefix}{name}");
        if e.path().is_dir() {
            walk(&e.path(), &format!("{rel}/"), out);
        } else {
            out.push(rel);
        }
    }
}

#[test]
fn sha256_matches_the_standard_vectors() {
    assert_eq!(
        sha256(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
}

#[test]
fn the_tokeniser_sees_terms_across_case_hyphens_and_numbers() {
    // Built from neutral words, so the check of the mechanism names nothing
    // it guards.
    let digests = [
        sha256(b"alpha - beta"),
        sha256(b"gamma #"),
        sha256(b"/ delta /"),
    ];
    let banned: Vec<&str> = digests.iter().map(String::as_str).collect();
    let mut s = Scanner::new(&banned);
    assert!(s.line_is_banned("see ALPHA-beta.txt"));
    assert!(s.line_is_banned("in Gamma 12 we"));
    assert!(s.line_is_banned("under /delta/x"));
    assert!(!s.line_is_banned("alpha beta"));
    assert!(!s.line_is_banned("gamma-12"));
    assert!(!s.line_is_banned("per gamma — 12 of them"));
    assert!(!s.line_is_banned("the gammas 12"));
}

#[test]
fn the_scan_covers_the_published_tree_and_itself() {
    let files = public_files();
    for f in ["README.md", "Cargo.toml", "tests/public_vocabulary.rs"] {
        assert!(
            files.iter().any(|x| x == f),
            "{f} is not scanned: {files:?}"
        );
    }
    assert!(files.iter().any(|x| x.starts_with(".github/")));
}

#[test]
fn no_shipped_file_carries_a_banned_term() {
    let mut s = Scanner::new(BANNED);
    let mut hits = Vec::new();
    for f in public_files() {
        if s.line_is_banned(&f) {
            hits.push(format!("{f}: in the file name"));
        }
        let bytes = std::fs::read(root().join(&f)).unwrap();
        for (n, line) in String::from_utf8_lossy(&bytes).lines().enumerate() {
            if s.line_is_banned(line) {
                // The line number only: echoing the line would print the term.
                hits.push(format!("{f}:{}", n + 1));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "a banned term in a shipped file, at:\n{}",
        hits.join("\n")
    );
}
