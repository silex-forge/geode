// Tests de la compilation : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::text::TextErrorKind;
use alloc::format;
use alloc::vec;
use core::net::{Ipv4Addr, Ipv6Addr};
use geode_format::card::{Field, MAX_MEMORY, Rule};

const NOTES: &str = "\
id              = org.silex.notes
publisher       = silex
version         = 1.2.0
release         = 7
binary          = bin/notes
helpers         = [bin/notes-sync]
icon            = icon.svg
single_instance = true
requests        = [network, files, ipc, launch:org.silex.viewer]
handles         = [text/plain, text/markdown]
[requires]
abi  = 1.0
arch = x86_64
[quota]
memory = 64M
cpu    = 25%
cpus   = 1
config = 1M
cache  = 64M
data   = 16M
[network]
connect = [\"udp 53 dns\", \"tcp 443,80,81-90,91 internet\", \"tcp 22 hosts(git.exemple.org,a.org)\"]
listen  = [\"tcp 8000-8010 ranges(fd00::/8,192.168.0.0/16)\"]
rate    = 1M
[ipc]
provides = [sync]
talks    = [org.silex.files/pick]
[l10n]
languages = [fr, en]
fallback  = en
[provenance]
source    = abababababababababababababababababababab
lockfile  = 0101010101010101010101010101010101010101010101010101010101010101
toolchain = \"pyrite 0.1.0\"
recipe    = 0202020202020202020202020202020202020202020202020202020202020202
";

fn file(path: &str, size: u64) -> FileInfo {
    FileInfo {
        path: path.into(),
        size,
        id: CrystalId([u8::try_from(path.len()).unwrap(); 32]),
    }
}

fn files() -> Vec<FileInfo> {
    vec![
        file("share/help.txt", 3),
        file("l10n/fr.ftl", 30),
        file("bin/notes", 70_000),
        file("icon.svg", 900),
        file("bin/notes-sync", 9_000),
        file("l10n/en.ftl", 30),
    ]
}

fn compiled(text: &str) -> Result<Card> {
    compile(text.as_bytes(), &files())
}

/// `NOTES` où la ligne qui commence par `prefix` devient `line`.
fn with(prefix: &str, line: &str) -> String {
    NOTES
        .lines()
        .map(|l| if l.starts_with(prefix) { line } else { l })
        .collect::<Vec<_>>()
        .join("\n")
}

/// `NOTES` sans la section `name`.
fn without_section(name: &str) -> String {
    let mut out = Vec::new();
    let mut skip = false;
    for l in NOTES.lines() {
        if l.starts_with('[') {
            skip = l == format!("[{name}]");
        }
        if !skip {
            out.push(l);
        }
    }
    out.join("\n")
}

#[test]
fn compiles_and_normalizes() {
    let card = compiled(NOTES).unwrap();
    assert_eq!(card.id, "org.silex.notes");
    assert_eq!(card.release, 7);
    assert_eq!(card.abi, (1, 0));
    assert!(card.declarations.single_instance);
    let other = compiled(&with("single_instance", "single_instance = false")).unwrap();
    assert!(!other.declarations.single_instance);
    assert_eq!(
        card.declarations.requests,
        [
            Resource::Files,
            Resource::Network,
            Resource::Ipc,
            Resource::Launch("org.silex.viewer".into())
        ]
    );
    assert_eq!(card.declarations.handles, ["text/markdown", "text/plain"]);
    assert_eq!(card.languages, ["en", "fr"]);
    // Entrées triées, genres attribués.
    let kinds: Vec<(&str, EntryKind)> = card
        .entries
        .iter()
        .map(|e| (e.path.as_str(), e.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("bin/notes", EntryKind::Binary),
            ("bin/notes-sync", EntryKind::Binary),
            ("icon.svg", EntryKind::Icon),
            ("l10n/en.ftl", EntryKind::L10n),
            ("l10n/fr.ftl", EntryKind::L10n),
            ("share/help.txt", EntryKind::Resource),
        ]
    );
    // Ports triés et fusionnés (80, 81-90, 91 se touchent), règles triées.
    let connect = &card.declarations.connect;
    assert_eq!(connect.len(), 3);
    assert_eq!(connect[0].scope, Scope::Internet);
    assert_eq!(
        connect[0].ports,
        [
            PortRange { start: 80, end: 91 },
            PortRange {
                start: 443,
                end: 443
            }
        ]
    );
    assert_eq!(
        connect[1].scope,
        Scope::Hosts(vec!["a.org".into(), "git.exemple.org".into()])
    );
    assert_eq!(connect[2].protocol, Protocol::Udp);
    assert_eq!(
        card.declarations.listen[0].scope,
        Scope::Cidrs(vec![
            Cidr {
                addr: IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)),
                prefix: 16
            },
            Cidr {
                addr: IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0)),
                prefix: 8
            },
        ])
    );
    let provenance = card.provenance.as_ref().unwrap();
    assert_eq!(provenance.source, [0xab; 20]);
    assert_eq!(provenance.toolchain, "pyrite 0.1.0");
    // La fiche se relit à l'identique.
    let bytes = card.encode().unwrap();
    assert_eq!(Card::decode(&bytes).unwrap(), card);
}

#[test]
fn order_of_the_text_and_of_the_files_does_not_matter() {
    let mut reordered = files();
    reordered.reverse();
    let shuffled = with("languages", "languages = [en, fr]");
    assert_eq!(
        compile(shuffled.as_bytes(), &reordered).unwrap(),
        compiled(NOTES).unwrap()
    );
}

#[test]
fn schema_refusals() {
    assert_eq!(
        compiled(&format!("{NOTES}[why]\nfiles = x\n")),
        Err(CompileError::UnknownSection { line: 36 })
    );
    assert_eq!(
        compiled(&with("publisher", "name = Bonjour")),
        Err(CompileError::UnknownKey { line: 2 })
    );
    assert_eq!(
        compiled(&with("publisher", "# rien")),
        Err(CompileError::MissingKey {
            section: "",
            key: "publisher"
        })
    );
    assert_eq!(
        compiled(&without_section("quota")),
        Err(CompileError::MissingSection { section: "quota" })
    );
    assert_eq!(
        compiled(&with("cpus", "# rien")),
        Err(CompileError::MissingKey {
            section: "quota",
            key: "cpus"
        })
    );
    assert_eq!(
        compiled(&with("id", "id = [org.silex.notes]")),
        Err(CompileError::BadValue { line: 1 })
    );
    assert_eq!(
        compiled(&with("helpers", "helpers = bin/notes-sync")),
        Err(CompileError::BadValue { line: 6 })
    );
    assert!(matches!(
        compiled("id = a\nid = b"),
        Err(CompileError::Text(TextError {
            line: 2,
            kind: TextErrorKind::DuplicateKey
        }))
    ));
}

#[test]
fn duplicates_are_refused() {
    assert_eq!(
        compiled(&with("requests", "requests = [files, network, files, ipc]")),
        Err(CompileError::Duplicate { line: 9 })
    );
    assert_eq!(
        compiled(&with("languages", "languages = [fr, fr]")),
        Err(CompileError::Duplicate { line: 29 })
    );
    assert_eq!(
        compiled(&with(
            "connect",
            "connect = [\"tcp 443 internet\", \"tcp 80 internet\"]"
        )),
        Err(CompileError::Duplicate { line: 22 })
    );
    assert_eq!(
        compiled(&with(
            "connect",
            "connect = [\"tcp 22 hosts(a.org,a.org)\"]"
        )),
        Err(CompileError::BadValue { line: 22 })
    );
    let mut twice = files();
    twice.push(file("icon.svg", 900));
    assert_eq!(
        compile(NOTES.as_bytes(), &twice),
        Err(CompileError::DuplicateFile {
            path: "icon.svg".into()
        })
    );
}

#[test]
fn bad_values() {
    for (prefix, line, n) in [
        ("release", "release = 07", 4),
        ("release", "release = -1", 4),
        ("release", "release = 18446744073709551616", 4),
        ("single_instance", "single_instance = yes", 8),
        ("requests", "requests = [gps]", 9),
        ("abi", "abi = 1", 12),
        ("abi", "abi = 1.65536", 12),
        ("arch", "arch = aarch64", 13),
        ("memory", "memory = 64MB", 15),
        ("memory", "memory = 17179869184G", 15),
        ("memory", "memory = 99999999999999999999", 15),
        ("memory", "memory = M", 15),
        ("cpu ", "cpu = 25", 16),
        ("cpu ", "cpu = 65536%", 16),
        ("cpus", "cpus = 1.5", 17),
        ("connect", "connect = [\"tcp internet\"]", 22),
        ("connect", "connect = [\"tcp 0 internet\"]", 22),
        ("connect", "connect = [\"tcp 65536 internet\"]", 22),
        ("connect", "connect = [\"tcp 9-8 internet\"]", 22),
        ("connect", "connect = [\"tcp 80 partout\"]", 22),
        ("connect", "connect = [\"sctp 80 internet\"]", 22),
        ("connect", "connect = [\"tcp 80 internet x\"]", 22),
        ("connect", "connect = [\"icmp 80 internet\"]", 22),
        ("connect", "connect = [\"tcp 80 ranges(10.0.0.0)\"]", 22),
        ("connect", "connect = [\"tcp 80 ranges(10.0.0.0/x)\"]", 22),
        ("connect", "connect = [\"tcp 80 hosts\"]", 22),
        ("rate", "rate = 1T", 24),
        ("source", "source = ABAB", 32),
        ("lockfile", "lockfile = 01", 33),
        ("recipe", "recipe = zz", 35),
    ] {
        assert_eq!(
            compiled(&with(prefix, line)),
            Err(CompileError::BadValue { line: n }),
            "{line}"
        );
    }
}

#[test]
fn card_rules_are_reported() {
    assert_eq!(
        compiled(&with("id", "id = Org.silex.notes")),
        Err(CompileError::Card(CardError::Invalid {
            field: Field::AppId
        }))
    );
    assert_eq!(
        compiled(&with("memory", "memory = 5G")),
        Err(CompileError::Card(CardError::Limit {
            field: Field::Memory,
            value: 5 << 30
        }))
    );
    assert!(compiled(&with("memory", "memory = 4G")).is_ok());
    assert_eq!(MAX_MEMORY, 4 << 30);
    assert_eq!(
        compiled(&with("cpu ", "cpu = 101%")),
        Err(CompileError::Card(CardError::Rule(Rule::CpuAboveCpus)))
    );
    assert_eq!(
        compiled(&without_section("network")),
        Err(CompileError::Card(CardError::Rule(
            Rule::NetworkDeclaration
        )))
    );
    assert_eq!(
        compiled(&with("binary", "binary = bin/absent")),
        Err(CompileError::Card(CardError::Rule(Rule::BinaryEntries)))
    );
    assert_eq!(
        compiled(&with(
            "connect",
            "connect = [\"tcp 80 ranges(10.0.0.1/8)\"]"
        )),
        Err(CompileError::Card(CardError::Rule(Rule::CidrHostBits)))
    );
    let mut extra = files();
    extra.push(file("l10n/de.ftl", 1));
    assert_eq!(
        compile(NOTES.as_bytes(), &extra),
        Err(CompileError::Card(CardError::Rule(Rule::CatalogEntries)))
    );
}

#[test]
fn sizes_and_percents() {
    assert_eq!(size("0"), Some(0));
    assert_eq!(size("1K"), Some(1024));
    assert_eq!(size("3M"), Some(3 << 20));
    assert_eq!(size("2G"), Some(2 << 30));
    assert_eq!(size("18446744073709551615"), Some(u64::MAX));
    assert_eq!(size("17179869183G"), Some(17_179_869_183 << 30));
    assert_eq!(size("17179869184G"), None);
    for bad in ["", "K", "1k", "01", "1KB", " 1", "1 K", "-1", "+1"] {
        assert_eq!(size(bad), None, "{bad}");
    }
    assert_eq!(percent("0%"), Some(0));
    assert_eq!(percent("100%"), Some(100));
    assert_eq!(percent("65535%"), Some(65_535));
    assert_eq!(percent("65536%"), None);
    assert_eq!(percent("10"), None);
    assert_eq!(percent("%"), None);
}

#[test]
fn size_never_overflows() {
    // Propriété : pour tout nombre et toute unité, la taille vaut le
    // produit exact ou est refusée, sans débordement.
    let mut state = 0x6765_6f64_u64;
    for _ in 0..if cfg!(miri) { 200 } else { 20_000 } {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let n = state >> (state % 64);
        let (unit, shift) = [("", 0u32), ("K", 10), ("M", 20), ("G", 30)][(state % 4) as usize];
        let expected = n.checked_mul(1u64 << shift);
        assert_eq!(size(&format!("{n}{unit}")), expected);
    }
}

#[test]
fn icmp_and_scopes() {
    let rule = net_rule("icmp internet").unwrap();
    assert!(rule.ports.is_empty());
    assert_eq!(net_rule("icmp"), None);
    assert_eq!(net_rule("tcp 80 loopback").unwrap().scope, Scope::Loopback);
    assert_eq!(net_rule("tcp 80 local").unwrap().scope, Scope::Local);
    assert_eq!(
        net_rule("udp 1-65535,7 internet").unwrap().ports,
        [PortRange {
            start: 1,
            end: 65_535
        }]
    );
    assert_eq!(net_rule("tcp 80 ranges(10.0.0.0/8,10.0.0.0/8)"), None);
}
