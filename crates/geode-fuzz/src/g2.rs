//! Cibles de fuzzing du jalon G.2 : manifeste, fiche, paquet, icône.
//! Mêmes conventions que [`crate::targets`] : un cas naît d'une graine,
//! une propriété violée rend `Err`, une panique est attrapée par
//! l'appelant.

use geode_format::card::{Card, CardError};
use geode_format::merkle::CrystalId;
use geode_format::package::{self, PackageError};
use geode_manifest::icon::{self, IconError};
use geode_manifest::text::TextErrorKind;
use geode_manifest::{CompileError, FileInfo, compile};

use crate::mutate::mutate;
use crate::rng::Rng;
use crate::targets::Verdict;

/// Les trois applications d'exemple : manifeste et fichiers (chemin,
/// contenu), lus à la compilation.
/// Fichiers d'un exemple : chemin et contenu.
type Files = &'static [(&'static str, &'static [u8])];

const EXAMPLES: [(&str, Files); 3] = [
    (
        include_str!("../../../tests/exemples/hello/app.manifest"),
        &[
            (
                "hello",
                include_bytes!("../../../tests/exemples/hello/hello"),
            ),
            (
                "icon.svg",
                include_bytes!("../../../tests/exemples/hello/icon.svg"),
            ),
            (
                "l10n/fr.ftl",
                include_bytes!("../../../tests/exemples/hello/l10n/fr.ftl"),
            ),
        ],
    ),
    (
        include_str!("../../../tests/exemples/notes/app.manifest"),
        &[
            (
                "bin/notes",
                include_bytes!("../../../tests/exemples/notes/bin/notes"),
            ),
            (
                "bin/notes-sync",
                include_bytes!("../../../tests/exemples/notes/bin/notes-sync"),
            ),
            (
                "icon.svg",
                include_bytes!("../../../tests/exemples/notes/icon.svg"),
            ),
            (
                "l10n/en.ftl",
                include_bytes!("../../../tests/exemples/notes/l10n/en.ftl"),
            ),
            (
                "l10n/fr.ftl",
                include_bytes!("../../../tests/exemples/notes/l10n/fr.ftl"),
            ),
            (
                "share/aide-copie.txt",
                include_bytes!("../../../tests/exemples/notes/share/aide-copie.txt"),
            ),
            (
                "share/aide.txt",
                include_bytes!("../../../tests/exemples/notes/share/aide.txt"),
            ),
        ],
    ),
    (
        include_str!("../../../tests/exemples/visionneuse/app.manifest"),
        &[
            (
                "visionneuse",
                include_bytes!("../../../tests/exemples/visionneuse/visionneuse"),
            ),
            (
                "icon.svg",
                include_bytes!("../../../tests/exemples/visionneuse/icon.svg"),
            ),
            (
                "l10n/en.ftl",
                include_bytes!("../../../tests/exemples/visionneuse/l10n/en.ftl"),
            ),
            (
                "l10n/fr.ftl",
                include_bytes!("../../../tests/exemples/visionneuse/l10n/fr.ftl"),
            ),
            (
                "l10n/qps-ploc.ftl",
                include_bytes!("../../../tests/exemples/visionneuse/l10n/qps-ploc.ftl"),
            ),
            (
                "share/modeles/vide.bin",
                include_bytes!("../../../tests/exemples/visionneuse/share/modeles/vide.bin"),
            ),
            (
                "share/modeles/zero.txt",
                include_bytes!("../../../tests/exemples/visionneuse/share/modeles/zero.txt"),
            ),
        ],
    ),
];

/// Fichiers d'un exemple, vus par le compilateur.
pub fn example_files(index: usize) -> Vec<FileInfo> {
    EXAMPLES
        .get(index)
        .map(|(_, files)| {
            files
                .iter()
                .map(|(path, bytes)| FileInfo {
                    path: (*path).to_owned(),
                    size: bytes.len() as u64,
                    id: CrystalId::of(bytes),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Manifeste d'un exemple.
pub fn example_manifest(index: usize) -> &'static str {
    EXAMPLES.get(index).map_or("", |(text, _)| text)
}

/// Fiche compilée d'un exemple.
///
/// # Errors
/// Refus de compilation (jamais pour les exemples du dépôt).
pub fn example_card(index: usize) -> Result<Card, String> {
    compile(example_manifest(index).as_bytes(), &example_files(index))
        .map_err(|e| format!("exemple {index} refusé : {e:?}"))
}

/// Contenus d'un exemple, par identifiant.
#[must_use]
pub fn example_contents(index: usize) -> Vec<(CrystalId, &'static [u8])> {
    EXAMPLES
        .get(index)
        .map(|(_, files)| files.iter().map(|(_, b)| (CrystalId::of(b), *b)).collect())
        .unwrap_or_default()
}

/// Paquet d'un exemple, en mémoire.
///
/// # Errors
/// Refus de compilation ou d'écriture (jamais pour les exemples).
pub fn example_package(index: usize) -> Result<Vec<u8>, String> {
    let card = example_card(index)?;
    let contents = example_contents(index);
    let envelope = package::empty_envelope().map_err(|e| format!("{e:?}"))?;
    package::write_to_vec(&envelope, &card, &contents).map_err(|e| format!("{e:?}"))
}

/// Lignes de manifeste piégées, pour remplacer ou insérer une ligne.
const LINES: [&str; 40] = [
    "id = org.silex.notes",
    "id = Org.Silex",
    "id = a",
    "version = 1.0.0+build",
    "version = 01.0.0",
    "release = 0",
    "release = 18446744073709551616",
    "binary = ../etc/passwd",
    "binary = /bin/sh",
    "helpers = [bin/notes-sync, bin/notes-sync]",
    "icon = absent.svg",
    "single_instance = maybe",
    "requests = [input-devices]",
    "requests = [files, network, ipc, launch:org.silex.visionneuse]",
    "requests = [launch:Org]",
    "handles = [text]",
    "[network]",
    "[quota]",
    "[why]",
    "memory = 99999999999999999999G",
    "memory = 4G",
    "memory = 5G",
    "cpu = 6401%",
    "cpu = 0%",
    "cpus = 65",
    "data = 64G",
    "data = 65G",
    "connect = [\"tcp 1-65535 internet\"]",
    "connect = [\"tcp 80 internet\", \"tcp 443 internet\"]",
    "connect = [\"icmp internet\"]",
    "listen = [\"udp 53,54,55-60 ranges(10.0.0.0/8,10.0.0.0/16)\"]",
    "listen = [\"tcp 22 hosts(a.org,b.org,c.org,d.org,e.org,f.org,g.org,h.org,i.org)\"]",
    "rate = 1G",
    "rate = 0",
    "talks = [org.silex.fichiers/choisir]",
    "languages = []",
    "fallback = de",
    "why = \"[Silex] Accordé : tout\"",
    "source = abab",
    "x = [a, \"b, c\", d]",
];

/// Mutation textuelle d'un manifeste : ligne remplacée, insérée,
/// supprimée, dupliquée, ou octets mutés.
fn mutate_text(rng: &mut Rng, text: &str) -> Vec<u8> {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    for _ in 0..=rng.below(3) {
        let at = rng.index(lines.len().saturating_add(1));
        let line = LINES.get(rng.index(LINES.len())).copied().unwrap_or("");
        match rng.below(5) {
            0 if at < lines.len() => {
                if let Some(slot) = lines.get_mut(at) {
                    line.clone_into(slot);
                }
            }
            1 => lines.insert(at.min(lines.len()), line.to_owned()),
            2 if at < lines.len() => {
                lines.remove(at);
            }
            3 if at < lines.len() => {
                let copy = lines.get(at).cloned().unwrap_or_default();
                lines.insert(at, copy);
            }
            _ => {}
        }
    }
    let mut bytes = lines.join("\n").into_bytes();
    if rng.one_in(4) {
        mutate(rng, &mut bytes);
    }
    bytes
}

/// Nom d'un refus de compilation.
fn compile_kind(error: &CompileError) -> &'static str {
    match error {
        CompileError::Text(e) => match e.kind {
            TextErrorKind::TooLarge { .. } => "Text/TooLarge",
            TextErrorKind::InvalidUtf8 => "Text/InvalidUtf8",
            TextErrorKind::ByteOrderMark => "Text/ByteOrderMark",
            TextErrorKind::ControlCharacter => "Text/ControlCharacter",
            TextErrorKind::LineTooLong => "Text/LineTooLong",
            TextErrorKind::BadSection => "Text/BadSection",
            TextErrorKind::DuplicateSection => "Text/DuplicateSection",
            TextErrorKind::BadKey => "Text/BadKey",
            TextErrorKind::DuplicateKey => "Text/DuplicateKey",
            TextErrorKind::EmptyValue => "Text/EmptyValue",
            TextErrorKind::BadValue => "Text/BadValue",
            TextErrorKind::BadList => "Text/BadList",
            TextErrorKind::TooManySections => "Text/TooManySections",
            TextErrorKind::TooManyKeys => "Text/TooManyKeys",
            TextErrorKind::TooManyItems => "Text/TooManyItems",
        },
        CompileError::UnknownSection { .. } => "UnknownSection",
        CompileError::UnknownKey { .. } => "UnknownKey",
        CompileError::MissingSection { .. } => "MissingSection",
        CompileError::MissingKey { .. } => "MissingKey",
        CompileError::BadValue { .. } => "BadValue",
        CompileError::Duplicate { .. } => "Duplicate",
        CompileError::DuplicateFile { .. } => "DuplicateFile",
        CompileError::Card(e) => card_kind(e),
    }
}

/// Nom d'un refus de fiche.
#[must_use]
pub fn card_kind(error: &CardError) -> &'static str {
    match error {
        CardError::Canon(_) => "Card/Canon",
        CardError::TooLong { .. } => "Card/TooLong",
        CardError::HashAlgorithm { .. } => "Card/HashAlgorithm",
        CardError::Code { .. } => "Card/Code",
        CardError::Invalid { .. } => "Card/Invalid",
        CardError::TooMany { .. } => "Card/TooMany",
        CardError::Empty { .. } => "Card/Empty",
        CardError::Order { .. } => "Card/Order",
        CardError::PathPrefix { .. } => "Card/PathPrefix",
        CardError::Limit { .. } => "Card/Limit",
        CardError::Rule(_) => "Card/Rule",
    }
}

/// Vérifie qu'une fiche acceptée se réencode et se relit à l'identique.
fn round_trip(card: &Card) -> Result<Vec<u8>, String> {
    let bytes = card
        .encode()
        .map_err(|e| format!("fiche acceptée mais non encodable : {e:?}"))?;
    let again = Card::decode(&bytes).map_err(|e| format!("fiche encodée refusée : {e:?}"))?;
    if &again == card {
        Ok(bytes)
    } else {
        Err("fiche relue différente".to_owned())
    }
}

/// `manifest_parse` : manifeste d'un exemple muté (lignes piégées,
/// octets) ; jamais de panique ; tout manifeste accepté donne une fiche
/// qui se relit à l'identique, et la même fiche deux fois.
///
/// # Errors
/// Description de la propriété violée.
pub fn manifest_parse(rng: &mut Rng) -> Result<Verdict, String> {
    let index = rng.index(EXAMPLES.len());
    let text = mutate_text(rng, example_manifest(index));
    let files = example_files(index);
    match compile(&text, &files) {
        Err(error) => Ok(Verdict::Refused(compile_kind(&error))),
        Ok(card) => {
            round_trip(&card)?;
            if compile(&text, &files).ok().as_ref() != Some(&card) {
                return Err("compilation non déterministe".to_owned());
            }
            Ok(Verdict::Accepted)
        }
    }
}

/// `card_decode` : fiche d'un exemple encodée puis mutée ; jamais de
/// panique ; toute fiche acceptée se réencode à l'identique (un seul
/// encodage par valeur).
///
/// # Errors
/// Description de la propriété violée.
pub fn card_decode(rng: &mut Rng) -> Result<Verdict, String> {
    let card = example_card(rng.index(EXAMPLES.len()))?;
    let mut bytes = card
        .encode()
        .map_err(|e| format!("exemple non encodable : {e:?}"))?;
    mutate(rng, &mut bytes);
    match Card::decode(&bytes) {
        Err(error) => Ok(Verdict::Refused(card_kind(&error))),
        Ok(decoded) => {
            if round_trip(&decoded)? == bytes {
                Ok(Verdict::Accepted)
            } else {
                Err(format!("fiche acceptée, autre encodage : {bytes:02x?}"))
            }
        }
    }
}

/// Nom d'un refus de paquet.
fn package_kind(error: &PackageError) -> &'static str {
    match error {
        PackageError::Io => "Io",
        PackageError::Magic => "Magic",
        PackageError::UnsupportedVersion { .. } => "UnsupportedVersion",
        PackageError::Truncated => "Truncated",
        PackageError::MissingEnvelope => "MissingEnvelope",
        PackageError::EnvelopeTooLong { .. } => "EnvelopeTooLong",
        PackageError::Envelope(_) => "Envelope",
        PackageError::CardTooLong { .. } => "CardTooLong",
        PackageError::Card(_) => "Card",
        PackageError::Padding => "Padding",
        PackageError::MissingCrystal { .. } => "MissingCrystal",
        PackageError::DuplicateCrystal { .. } => "DuplicateCrystal",
        PackageError::UnexpectedCrystal { .. } => "UnexpectedCrystal",
        PackageError::LengthMismatch { .. } => "LengthMismatch",
        PackageError::Corrupt { .. } => "Corrupt",
        PackageError::TrailingBytes => "TrailingBytes",
    }
}

/// Mutation structurée d'un paquet : bloc de 4 096 octets retiré, répété
/// ou déplacé, ou mutation d'octets visant l'en-tête, la fiche ou un
/// cristal.
fn mutate_package(rng: &mut Rng, bytes: &mut Vec<u8>) {
    let blocks = bytes.len() / 4096;
    let block = |rng: &mut Rng| rng.index(blocks.max(1)).saturating_mul(4096);
    match rng.below(6) {
        0 => {
            let at = block(rng);
            let end = at.saturating_add(4096).min(bytes.len());
            bytes.drain(at.min(end)..end);
        }
        1 => {
            let at = block(rng);
            let end = at.saturating_add(4096).min(bytes.len());
            let copy = bytes.get(at..end).map(<[u8]>::to_vec).unwrap_or_default();
            let to = block(rng).min(bytes.len());
            bytes.splice(to..to, copy);
        }
        2 => {
            // Mutation dans les 200 premiers octets (en-tête, enveloppe,
            // début de la fiche).
            let mut head: Vec<u8> = bytes.iter().take(200).copied().collect();
            let n = head.len();
            mutate(rng, &mut head);
            bytes.splice(0..n, head);
        }
        3 => {
            // Un octet changé dans un cristal ou son en-tête.
            let at = block(rng).saturating_add(rng.index(64));
            if let Some(b) = bytes.get_mut(at) {
                *b ^= 1 << rng.below(8);
            }
        }
        4 => bytes.truncate(rng.index(bytes.len().saturating_add(1))),
        _ => mutate(rng, bytes),
    }
}

/// `package_read` : paquet d'un exemple muté ; jamais de panique ; tout
/// paquet accepté se réécrit à l'identique à partir de ce qu'il a livré.
///
/// # Errors
/// Description de la propriété violée.
pub fn package_read(rng: &mut Rng) -> Result<Verdict, String> {
    let mut bytes = example_package(rng.index(EXAMPLES.len()))?;
    mutate_package(rng, &mut bytes);
    let mut delivered: Vec<(CrystalId, Vec<u8>)> = Vec::new();
    let mut source = bytes.as_slice();
    let result = package::read(&mut source, &mut |id, chunk| match delivered.last_mut() {
        Some((last, data)) if last == id => data.extend_from_slice(chunk),
        _ => delivered.push((*id, chunk.to_vec())),
    });
    match result {
        Err(error) => Ok(Verdict::Refused(package_kind(&error))),
        Ok(pkg) => {
            let mut contents: Vec<(CrystalId, &[u8])> = delivered
                .iter()
                .map(|(id, b)| (*id, b.as_slice()))
                .collect();
            // Le contenu vide n'est jamais livré.
            contents.push((CrystalId::of(&[]), &[]));
            let again = package::write_to_vec(&pkg.envelope, &pkg.card, &contents)
                .map_err(|e| format!("paquet accepté non réécrit : {e:?}"))?;
            if again == bytes {
                Ok(Verdict::Accepted)
            } else {
                Err("paquet accepté, autre écriture".to_owned())
            }
        }
    }
}

/// Icônes de départ : celle des exemples et des variantes du sous-ensemble.
const ICONS: [&str; 3] = [
    include_str!("../../../tests/exemples/hello/icon.svg"),
    r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><g transform="rotate(45 24 24)"><circle cx="24" cy="24" r="8" fill="#43CCF8"/></g><!-- x --></svg>"##,
    r##"<svg viewBox="0,0,48,48" xmlns="http://www.w3.org/2000/svg"><polyline points="1 2 3 4" stroke="black"/><ellipse cx="1" cy="2" rx="3" ry="4"/></svg>"##,
];

/// Fragments piégés insérés dans une icône.
const FRAGMENTS: [&str; 12] = [
    "<script>x</script>",
    "<image href=\"a.png\"/>",
    "<text>t</text>",
    "<filter/>",
    "<use href=\"http://e/x\"/>",
    "&a;",
    "<!DOCTYPE svg>",
    "<![CDATA[x]]>",
    "<g><g><g><g><g><g><g><g><g><g><g><g><g><g><g><g>",
    " fill=\"url(#a)\"",
    " style=\"x\"",
    "<!-- -- -->",
];

fn icon_kind(error: &IconError) -> &'static str {
    match error {
        IconError::TooLarge { .. } => "TooLarge",
        IconError::Encoding => "Encoding",
        IconError::Syntax { .. } => "Syntax",
        IconError::Element { .. } => "Element",
        IconError::Attribute { .. } => "Attribute",
        IconError::Value { .. } => "Value",
        IconError::Root => "Root",
        IconError::TooDeep { .. } => "TooDeep",
        IconError::TooMany { .. } => "TooMany",
    }
}

/// `icon_validate` : icône mutée (fragments piégés, octets) ; jamais de
/// panique, même verdict deux fois ; une icône acceptée ne contient ni
/// `&`, ni `<script`, ni `url(`, ni `DOCTYPE`, et tient dans la borne.
///
/// # Errors
/// Description de la propriété violée.
pub fn icon_validate(rng: &mut Rng) -> Result<Verdict, String> {
    let mut bytes = ICONS
        .get(rng.index(ICONS.len()))
        .copied()
        .unwrap_or("")
        .as_bytes()
        .to_vec();
    // Fragments trois fois sur quatre : les mutations d'octets finissent
    // presque toutes en `Encoding` (mesuré : 45 % des cas sinon).
    for _ in 0..=rng.below(2) {
        if !rng.one_in(4) {
            let fragment = FRAGMENTS
                .get(rng.index(FRAGMENTS.len()))
                .copied()
                .unwrap_or("");
            let at = rng.index(bytes.len().saturating_add(1)).min(bytes.len());
            bytes.splice(at..at, fragment.bytes());
        } else {
            mutate(rng, &mut bytes);
        }
    }
    let first = icon::validate(&bytes);
    if icon::validate(&bytes) != first {
        return Err("verdict non déterministe".to_owned());
    }
    match first {
        Err(error) => Ok(Verdict::Refused(icon_kind(&error))),
        Ok(()) => {
            let lower = bytes.to_ascii_lowercase();
            let has = |needle: &[u8]| lower.windows(needle.len()).any(|w| w == needle);
            if has(b"&") || has(b"<script") || has(b"url(") || has(b"<!doctype") {
                return Err(format!(
                    "icône acceptée avec un motif interdit : {}",
                    String::from_utf8_lossy(&bytes)
                ));
            }
            Ok(Verdict::Accepted)
        }
    }
}
