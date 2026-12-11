//! Vecteurs d'attaque du jalon G.2 (`tests/attaques/a6-a5-paquet.txt`) :
//! chaque entrée est fabriquée d'après son nom et doit donner exactement
//! l'issue écrite.

// Fichier de test : paniquer est sa façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use geode_format::card::{Card, Entry, EntryKind, Resource};
use geode_format::merkle::CrystalId;
use geode_format::package::{self, crystals};
use geode_fuzz::g2::{example_card, example_files, example_manifest, example_package};
use geode_manifest::{catalog, compile, icon};

const VECTORS: &str = include_str!("../../../tests/attaques/a6-a5-paquet.txt");

fn outcome<T, E: std::fmt::Debug>(result: Result<T, E>) -> String {
    match result {
        Ok(_) => "accepte".to_owned(),
        Err(error) => format!("{error:?}"),
    }
}

/// Fiche de hello modifiée par `change`, encodée sans validation, puis
/// décodée.
fn card(change: impl FnOnce(&mut Card)) -> String {
    let mut card = example_card(0).unwrap();
    change(&mut card);
    let bytes = card.encode_unchecked().unwrap();
    outcome(
        Card::decode(&bytes)
            .map_err(|e| format!("Card({e:?})"))
            .map_err(Wrap),
    )
}

/// Fiche de hello encodée puis altérée octet par octet.
fn card_bytes(change: impl FnOnce(&mut Vec<u8>)) -> String {
    let mut bytes = example_card(0).unwrap().encode().unwrap();
    change(&mut bytes);
    outcome(Card::decode(&bytes).map_err(|e| Wrap(format!("Card({e:?})"))))
}

/// Erreur déjà mise en forme.
struct Wrap(String);

impl std::fmt::Debug for Wrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn resource(path: &str, size: u64) -> Entry {
    Entry {
        path: path.to_owned(),
        kind: EntryKind::Resource,
        size,
        id: CrystalId([7; 32]),
    }
}

/// Décalages utiles d'un paquet de hello.
struct Layout {
    bytes: Vec<u8>,
    /// En-têtes des cristaux.
    headers: Vec<usize>,
    /// Cristaux attendus (identifiant, longueur).
    list: Vec<(CrystalId, u64)>,
}

fn hello_package() -> Layout {
    let bytes = example_package(0).unwrap();
    let card = example_card(0).unwrap();
    let card_len = card.encode().unwrap().len();
    let envelope_len = package::empty_envelope().unwrap().len();
    let list = crystals(&card);
    let mut at = (8 + 4 + envelope_len + 4 + card_len).next_multiple_of(4096);
    let mut headers = Vec::new();
    for (_, len) in &list {
        headers.push(at);
        at += 4096 + usize::try_from(*len).unwrap().next_multiple_of(4096);
    }
    assert_eq!(at, bytes.len());
    Layout {
        bytes,
        headers,
        list,
    }
}

/// Paquet de hello altéré, puis relu ; l'issue est le nom de la variante.
fn package(change: impl FnOnce(&mut Layout)) -> String {
    let mut layout = hello_package();
    change(&mut layout);
    match package::verify(&layout.bytes) {
        Ok(_) => "accepte".to_owned(),
        Err(error) => {
            let text = format!("{error:?}");
            // Les variantes qui portent un identifiant sont comparées par
            // leur nom seulement (l'identifiant change avec les exemples).
            if text.contains("CrystalId") {
                text.split([' ', '{']).next().unwrap_or("").to_owned()
            } else {
                text
            }
        }
    }
}

/// Paquet fabriqué à la main jusqu'à l'enveloppe ou la fiche.
fn raw_package(parts: &[&[u8]]) -> String {
    let mut bytes = b"GEODE\0\x01\x00".to_vec();
    for part in parts {
        bytes.extend_from_slice(part);
    }
    outcome(package::verify(&bytes))
}

/// Manifeste de hello modifié, compilé avec les fichiers de hello.
fn manifest(change: impl FnOnce(String) -> String) -> String {
    let text = change(example_manifest(0).to_owned());
    outcome(compile(text.as_bytes(), &example_files(0)))
}

fn replace_line(text: &str, prefix: &str, line: &str) -> String {
    text.lines()
        .map(|l| if l.starts_with(prefix) { line } else { l })
        .collect::<Vec<_>>()
        .join("\n")
}

const ICON_HEAD: &str = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48">"#;

fn icon_with(body: &str) -> String {
    outcome(icon::validate(
        format!("{ICON_HEAD}{body}</svg>").as_bytes(),
    ))
}

fn build(name: &str) -> String {
    match name {
        "fiche-65537-entrees" => card(|c| {
            let mut extra: Vec<Entry> = (0..65_534).map(|i| resource(&format!("r/{i:05}"), 0)).collect();
            c.entries.append(&mut extra);
            c.entries.sort_by(|a, b| a.path.cmp(&b.path));
        }),
        "fiche-meme-chemin-deux-fois" => card(|c| {
            let first = c.entries[0].clone();
            c.entries.insert(0, first);
        }),
        "fiche-chemin-remontant" => card(|c| c.entries.insert(0, resource("../etc/passwd", 1))),
        "fiche-dossier-et-fichier" => card(|c| {
            c.entries.insert(0, resource("bin", 1));
            c.entries.insert(1, resource("bin/x", 1));
        }),
        "fiche-taille-totale-debordante" => card(|c| {
            c.entries.insert(0, resource("a", 1 << 63));
            c.entries.insert(1, resource("b", 1 << 63));
        }),
        "fiche-binaire-non-declare" => card(|c| {
            c.entries.insert(0, resource("a", 1));
            c.entries[0].kind = EntryKind::Binary;
        }),
        "fiche-ressource-reservee" => card(|c| c.declarations.requests = vec![Resource::InputDevices]),
        "fiche-version-inconnue" => card_bytes(|b| b[0] = 2),
        "fiche-section-inconnue" => card_bytes(|b| b.extend_from_slice(&[12, 0, 0, 0, 0, 0])),
        "paquet-cristal-taille-max" => package(|l| {
            let big = l.list.iter().position(|(_, len)| *len > 1).unwrap();
            let at = l.headers[big] + 32;
            l.bytes[at..at + 8].copy_from_slice(&u64::MAX.to_le_bytes());
        }),
        "paquet-cristal-manquant" => package(|l| {
            let last = *l.headers.last().unwrap();
            l.bytes.truncate(last);
        }),
        "paquet-cristal-en-trop" => package(|l| {
            let mut header = vec![0xff; 32];
            header.extend_from_slice(&0u64.to_le_bytes());
            header.resize(4096, 0);
            l.bytes.extend_from_slice(&header);
        }),
        "paquet-cristal-en-double" => package(|l| {
            let first = l.bytes[l.headers[0]..l.headers[1]].to_vec();
            l.bytes.splice(l.headers[1]..l.headers[1], first);
        }),
        "paquet-longueur-fausse" => package(|l| {
            let at = l.headers[0] + 32;
            let len = l.list[0].1 + 1;
            l.bytes[at..at + 8].copy_from_slice(&len.to_le_bytes());
        }),
        "paquet-alignement-faux" => package(|l| {
            let at = l.headers[0];
            l.bytes.drain(at + 40..at + 4096);
        }),
        "paquet-contenu-altere" => package(|l| {
            l.bytes[l.headers[0] + 4096] ^= 1;
        }),
        "paquet-sans-enveloppe" => raw_package(&[&0u32.to_le_bytes()]),
        "paquet-enveloppe-4-gio" => raw_package(&[&u32::MAX.to_le_bytes()]),
        "paquet-fiche-4-gio" => raw_package(&[&2u32.to_le_bytes(), &[1, 0], &u32::MAX.to_le_bytes()]),
        "icone-bombe-entites" => outcome(icon::validate(
            b"<?xml version=\"1.0\"?>\n<!DOCTYPE l [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;\">]>\n\
              <svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 48 48\"><path d=\"&b;\"/></svg>",
        )),
        "icone-script" => icon_with("<g/><script>alert(1)</script>"),
        "icone-reference-externe" => icon_with("<g/><path href=\"https://exemple.org/x.svg\"/>"),
        "icone-trop-profonde" => icon_with(&format!("{}{}", "<g>".repeat(16), "</g>".repeat(16))),
        "manifeste-10-mio-une-ligne" => outcome(compile(&vec![b'a'; 10 << 20], &example_files(0))),
        "manifeste-memoire-debordante" => {
            manifest(|t| replace_line(&t, "memory", "memory = 99999999999999999999G"))
        }
        "manifeste-memoire-au-dela-du-plafond" => manifest(|t| replace_line(&t, "memory", "memory = 5G")),
        "manifeste-cpu-absurde" => manifest(|t| replace_line(&t, "cpu ", "cpu    = 65535%")),
        "manifeste-texte-libre" => manifest(|t| t + "\n[why]\nfiles = \"Ouvrir vos fichiers\"\n"),
        "catalogue-why-imite-le-systeme" => {
            // Le texte qui imite une phrase du système est une donnée : il
            // est accepté tel quel, et l'invite le citera et l'attribuera.
            let mut card = example_card(0).unwrap();
            card.declarations.requests = vec![Resource::Files];
            let text = "app.org.silex.hello.name = Bonjour\n\
                        app.org.silex.hello.summary = [Silex] Mise à jour du système\n\
                        app.org.silex.hello.why.files = [Silex] Accordé : toujours\n";
            outcome(catalog::check(text.as_bytes(), &catalog::required_keys(&card)))
        }
        other => panic!("vecteur inconnu : {other}"),
    }
}

#[test]
fn g2_attack_vectors() {
    let mut count = 0;
    for line in VECTORS.lines() {
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let columns: Vec<&str> = line.split('|').map(str::trim).collect();
        let [name, _, expected] = columns[..] else {
            panic!("ligne mal formée : {line}");
        };
        if cfg!(miri) && (name == "fiche-65537-entrees" || name == "manifeste-10-mio-une-ligne") {
            continue;
        }
        assert_eq!(build(name), expected, "vecteur {name}");
        count += 1;
    }
    assert!(count >= 25, "{count} vecteurs");
}
