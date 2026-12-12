//! Lecteur du format texte des manifestes de Silex (\[E3\] 6.1) : lignes
//! `clé = valeur`, sections `[nom]`, listes entre crochets sur une ligne,
//! chaînes entre guillemets, commentaires `#`, UTF-8.
//!
//! Règles précises (proposées à Silex, qui n'a pas encore son lecteur) :
//! - entrée de [`MAX_MANIFEST_LEN`] octets au plus, refusée **avant** toute
//!   lecture au-delà ; UTF-8 valide, sans marque d'ordre d'octets ; aucun
//!   caractère de contrôle hormis la tabulation et la fin de ligne `\n`
//!   (donc ni `\r` ni NUL) ; lignes de [`MAX_LINE_LEN`] octets au plus ;
//! - blancs (espace, tabulation) libres autour des éléments ; `#` hors
//!   d'une chaîne commence un commentaire jusqu'à la fin de la ligne ;
//! - section : `[nom]`, nom `[a-z][a-z0-9_-]*` de 32 octets au plus, une
//!   seule fois par manifeste ; les clés qui précèdent toute section
//!   forment la section racine (nom vide) ;
//! - clé : même grammaire que les noms de section, une seule fois par
//!   section ;
//! - valeur : chaîne entre guillemets (sans guillemet ni échappement
//!   intérieur), liste `[a, "b c"]` (éléments séparés par des virgules,
//!   ni élément vide ni virgule finale ; `[]` est la liste vide), ou mot
//!   nu (ni blanc, ni `"`, `[`, `]`, `,`, `=`, `#`) ;
//! - au plus [`MAX_SECTIONS`] sections, [`MAX_KEYS`] clés,
//!   [`MAX_LIST_ITEMS`] éléments par liste.
//!
//! Le lecteur n'alloue que la structure (sections, clés, listes), bornée
//! par ces constantes ; les textes sont des tranches de l'entrée. Aucune
//! récursion, travail linéaire.

use alloc::vec::Vec;
use geode_format::text::is_bidi_override;

/// Taille maximale d'un manifeste.
pub const MAX_MANIFEST_LEN: usize = 64 << 10;
/// Longueur maximale d'une ligne.
pub const MAX_LINE_LEN: usize = 1024;
/// Nombre maximal de sections, racine comprise.
pub const MAX_SECTIONS: usize = 16;
/// Nombre maximal de clés, toutes sections confondues.
pub const MAX_KEYS: usize = 256;
/// Nombre maximal d'éléments d'une liste.
pub const MAX_LIST_ITEMS: usize = 64;
/// Longueur maximale d'un nom de section ou de clé.
pub const MAX_NAME_LEN: usize = 32;

/// Valeur d'une clé.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value<'a> {
    /// Mot nu ou chaîne entre guillemets (sans les guillemets).
    Scalar(&'a str),
    /// Liste d'éléments.
    List(Vec<&'a str>),
}

/// Clé d'une section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item<'a> {
    /// Nom de la clé.
    pub key: &'a str,
    /// Valeur.
    pub value: Value<'a>,
    /// Numéro de ligne (à partir de 1).
    pub line: u32,
}

/// Section du manifeste.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<'a> {
    /// Nom (vide pour la racine).
    pub name: &'a str,
    /// Ligne de l'en-tête (0 pour la racine).
    pub line: u32,
    /// Clés, dans l'ordre du texte.
    pub items: Vec<Item<'a>>,
}

/// Manifeste lu : la racine puis les sections, dans l'ordre du texte.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Document<'a> {
    /// Sections ; la première est la racine.
    pub sections: Vec<Section<'a>>,
}

/// Nature d'un refus du lecteur.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextErrorKind {
    /// Entrée plus longue que [`MAX_MANIFEST_LEN`].
    TooLarge {
        /// Taille de l'entrée.
        len: u64,
    },
    /// UTF-8 invalide.
    InvalidUtf8,
    /// Marque d'ordre d'octets en tête.
    ByteOrderMark,
    /// Caractère de contrôle (dont `\r`) ou contrôle bidirectionnel qui
    /// réordonne l'affichage (`geode_format::text::is_bidi_override`).
    ControlCharacter,
    /// Ligne plus longue que [`MAX_LINE_LEN`].
    LineTooLong,
    /// En-tête de section mal formé ou nom hors grammaire.
    BadSection,
    /// Section répétée.
    DuplicateSection,
    /// Clé hors grammaire, ou ligne sans `=`.
    BadKey,
    /// Clé répétée dans sa section.
    DuplicateKey,
    /// Valeur absente.
    EmptyValue,
    /// Valeur mal formée (guillemet non fermé, caractère interdit dans un
    /// mot nu, texte après la valeur).
    BadValue,
    /// Liste mal formée (crochet non fermé, élément vide, virgule finale).
    BadList,
    /// Trop de sections.
    TooManySections,
    /// Trop de clés.
    TooManyKeys,
    /// Liste trop longue.
    TooManyItems,
}

/// Refus du lecteur, avec sa ligne (0 si l'entrée entière est refusée).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TextError {
    /// Ligne fautive.
    pub line: u32,
    /// Nature du refus.
    pub kind: TextErrorKind,
}

/// Blanc entre les éléments.
const fn is_blank(c: char) -> bool {
    c == ' ' || c == '\t'
}

/// Nom de section ou de clé : `[a-z][a-z0-9_-]*`, 32 octets au plus.
fn is_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.len() <= MAX_NAME_LEN
        && bytes
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Mot nu : non vide, sans blanc ni caractère réservé.
fn is_bare(text: &str) -> bool {
    !text.is_empty()
        && !text
            .chars()
            .any(|c| is_blank(c) || matches!(c, '"' | '[' | ']' | ',' | '=' | '#'))
}

/// Retire le commentaire d'une ligne (un `#` hors d'une chaîne).
fn strip_comment(line: &str) -> &str {
    let mut quoted = false;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            '#' if !quoted => return line.get(..i).unwrap_or(line),
            _ => {}
        }
    }
    line
}

/// Chaîne entre guillemets au début de `text` : rend son contenu et ce qui
/// suit le guillemet fermant.
fn quoted(text: &str) -> Option<(&str, &str)> {
    let inner = text.strip_prefix('"')?;
    let end = inner.find('"')?;
    Some((inner.get(..end)?, inner.get(end.checked_add(1)?..)?))
}

/// Un élément de liste ou une valeur seule : chaîne ou mot nu, sans rien
/// après.
fn atom(text: &str) -> Option<&str> {
    let text = text.trim_matches(is_blank);
    if text.starts_with('"') {
        match quoted(text)? {
            (inner, "") => Some(inner),
            _ => None,
        }
    } else if is_bare(text) {
        Some(text)
    } else {
        None
    }
}

/// Liste `[a, b]` : `text` commence par `[`.
fn list(text: &str) -> Result<Vec<&str>, TextErrorKind> {
    let inner = text
        .strip_prefix('[')
        .and_then(|t| t.strip_suffix(']'))
        .ok_or(TextErrorKind::BadList)?;
    if inner.trim_matches(is_blank).is_empty() {
        return Ok(Vec::new());
    }
    // Découpe aux virgules hors des chaînes.
    let mut items = Vec::new();
    let mut rest = inner;
    loop {
        let mut quoted_part = false;
        let mut cut = None;
        for (i, c) in rest.char_indices() {
            match c {
                '"' => quoted_part = !quoted_part,
                ',' if !quoted_part => {
                    cut = Some(i);
                    break;
                }
                _ => {}
            }
        }
        let (item, next) = match cut {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i.saturating_add(1)..)),
            None => (rest, None),
        };
        if items.len() >= MAX_LIST_ITEMS {
            return Err(TextErrorKind::TooManyItems);
        }
        items.push(atom(item).ok_or(TextErrorKind::BadList)?);
        match next {
            Some(next) => rest = next,
            None => return Ok(items),
        }
    }
}

/// Valeur après le `=`.
fn value(text: &str) -> Result<Value<'_>, TextErrorKind> {
    let text = text.trim_matches(is_blank);
    if text.is_empty() {
        Err(TextErrorKind::EmptyValue)
    } else if text.starts_with('[') {
        list(text).map(Value::List)
    } else {
        atom(text).map(Value::Scalar).ok_or(TextErrorKind::BadValue)
    }
}

/// Lit un manifeste.
///
/// # Errors
/// [`TextError`] : la première faute, avec sa ligne.
pub fn parse(input: &[u8]) -> Result<Document<'_>, TextError> {
    let whole = |kind| TextError { line: 0, kind };
    if input.len() > MAX_MANIFEST_LEN {
        return Err(whole(TextErrorKind::TooLarge {
            len: input.len() as u64,
        }));
    }
    let text = core::str::from_utf8(input).map_err(|_| whole(TextErrorKind::InvalidUtf8))?;
    if text.starts_with('\u{feff}') {
        return Err(whole(TextErrorKind::ByteOrderMark));
    }
    let mut doc = Document {
        sections: alloc::vec![Section {
            name: "",
            line: 0,
            items: Vec::new(),
        }],
    };
    let mut keys = 0usize;
    for (index, raw) in text.split('\n').enumerate() {
        let line = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        let fail = |kind| TextError { line, kind };
        if raw.len() > MAX_LINE_LEN {
            return Err(fail(TextErrorKind::LineTooLong));
        }
        if raw
            .chars()
            .any(|c| (c.is_control() && c != '\t') || is_bidi_override(c))
        {
            return Err(fail(TextErrorKind::ControlCharacter));
        }
        let content = strip_comment(raw).trim_matches(is_blank);
        if content.is_empty() {
            continue;
        }
        if let Some(header) = content.strip_prefix('[') {
            let name = header
                .strip_suffix(']')
                .map(|n| n.trim_matches(is_blank))
                .filter(|n| is_name(n))
                .ok_or(fail(TextErrorKind::BadSection))?;
            if doc.sections.iter().any(|s| s.name == name) {
                return Err(fail(TextErrorKind::DuplicateSection));
            }
            if doc.sections.len() >= MAX_SECTIONS {
                return Err(fail(TextErrorKind::TooManySections));
            }
            doc.sections.push(Section {
                name,
                line,
                items: Vec::new(),
            });
            continue;
        }
        let (key, rest) = content.split_once('=').ok_or(fail(TextErrorKind::BadKey))?;
        let key = key.trim_matches(is_blank);
        if !is_name(key) {
            return Err(fail(TextErrorKind::BadKey));
        }
        let value = value(rest).map_err(fail)?;
        let section = doc
            .sections
            .last_mut()
            .ok_or(fail(TextErrorKind::BadSection))?;
        if section.items.iter().any(|item| item.key == key) {
            return Err(fail(TextErrorKind::DuplicateKey));
        }
        if keys >= MAX_KEYS {
            return Err(fail(TextErrorKind::TooManyKeys));
        }
        keys = keys.saturating_add(1);
        section.items.push(Item { key, value, line });
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]

    use super::*;
    use alloc::string::String;
    use alloc::vec;

    fn err(text: &str) -> TextError {
        parse(text.as_bytes()).unwrap_err()
    }

    fn at(line: u32, kind: TextErrorKind) -> TextError {
        TextError { line, kind }
    }

    #[test]
    fn reads_the_example_of_silex() {
        let text = "id       = org.silex.hello          # nom inversé\n\
                    requests = [files, notifications, network]\n\
                    [quota]\n\
                    memory = 64M\n\
                    [network]\n\
                    connect = [\"tcp 443 internet\", \"udp 53 dns\"]\n\
                    listen  = []\n\
                    toolchain = \"pyrite 1.0 # pas un commentaire\"\n";
        let doc = parse(text.as_bytes()).unwrap();
        assert_eq!(doc.sections.len(), 3);
        let root = &doc.sections[0];
        assert_eq!(root.items[0].key, "id");
        assert_eq!(root.items[0].value, Value::Scalar("org.silex.hello"));
        assert_eq!(
            root.items[1].value,
            Value::List(vec!["files", "notifications", "network"])
        );
        assert_eq!(root.items[1].line, 2);
        let net = &doc.sections[2];
        assert_eq!(net.name, "network");
        assert_eq!(net.line, 5);
        assert_eq!(
            net.items[0].value,
            Value::List(vec!["tcp 443 internet", "udp 53 dns"])
        );
        assert_eq!(net.items[1].value, Value::List(vec![]));
        assert_eq!(
            net.items[2].value,
            Value::Scalar("pyrite 1.0 # pas un commentaire")
        );
    }

    #[test]
    fn whole_input_refusals() {
        let big = vec![b'#'; MAX_MANIFEST_LEN + 1];
        assert_eq!(
            parse(&big).unwrap_err(),
            at(
                0,
                TextErrorKind::TooLarge {
                    len: (MAX_MANIFEST_LEN + 1) as u64
                }
            )
        );
        // Dix mégaoctets sur une seule ligne : refusés à la taille.
        let line = vec![b'a'; 10 << 20];
        assert_eq!(
            parse(&line).unwrap_err().kind,
            TextErrorKind::TooLarge { len: 10 << 20 }
        );
        assert_eq!(
            parse(b"id = \xff").unwrap_err(),
            at(0, TextErrorKind::InvalidUtf8)
        );
        assert_eq!(err("\u{feff}id = a"), at(0, TextErrorKind::ByteOrderMark));
        // Exactement la borne : accepté (lignes de commentaire).
        let mut exact = Vec::new();
        while exact.len() < MAX_MANIFEST_LEN {
            let room = (MAX_MANIFEST_LEN - exact.len()).min(MAX_LINE_LEN);
            exact.push(b'#');
            exact.extend(core::iter::repeat_n(b'a', room - 1));
            if exact.len() < MAX_MANIFEST_LEN {
                *exact.last_mut().unwrap() = b'\n';
            }
        }
        assert_eq!(exact.len(), MAX_MANIFEST_LEN);
        assert!(parse(&exact).is_ok());
        let mut max = String::from("#");
        max.push_str(&"a".repeat(MAX_LINE_LEN - 1));
        assert!(parse(max.as_bytes()).is_ok());
        max.push('a');
        assert_eq!(err(&max), at(1, TextErrorKind::LineTooLong));
    }

    #[test]
    fn line_refusals() {
        assert_eq!(err("id = a\r\n"), at(1, TextErrorKind::ControlCharacter));
        assert_eq!(err("\n\nid = a\0"), at(3, TextErrorKind::ControlCharacter));
        // Relecture G.3, M-7 : contrôles bidirectionnels (Trojan Source).
        assert_eq!(
            err("id = a\u{202E}b"),
            at(1, TextErrorKind::ControlCharacter)
        );
        assert_eq!(
            err("# \u{2066}x\u{2069}"),
            at(1, TextErrorKind::ControlCharacter)
        );
        assert!(parse(b"id\t=\ta\t").is_ok());
        assert_eq!(err("[Quota]"), at(1, TextErrorKind::BadSection));
        assert_eq!(err("[quota"), at(1, TextErrorKind::BadSection));
        assert_eq!(err("[]"), at(1, TextErrorKind::BadSection));
        assert_eq!(err("[a]\n[a]"), at(2, TextErrorKind::DuplicateSection));
        assert_eq!(err("id"), at(1, TextErrorKind::BadKey));
        assert_eq!(err("Id = a"), at(1, TextErrorKind::BadKey));
        assert_eq!(err("i.d = a"), at(1, TextErrorKind::BadKey));
        assert!(parse(b"single_instance-2 = a\n[s_1-b]").is_ok());
        assert_eq!(err(" = a"), at(1, TextErrorKind::BadKey));
        assert_eq!(err("id = a\nid = b"), at(2, TextErrorKind::DuplicateKey));
        assert!(parse(b"id = a\n[s]\nid = b").is_ok());
        assert_eq!(err("id ="), at(1, TextErrorKind::EmptyValue));
        assert_eq!(err("id = # rien"), at(1, TextErrorKind::EmptyValue));
        assert_eq!(err("id = a b"), at(1, TextErrorKind::BadValue));
        assert_eq!(err("id = \"a"), at(1, TextErrorKind::BadValue));
        assert_eq!(err("id = \"a\" b"), at(1, TextErrorKind::BadValue));
        assert_eq!(err("id = a=b"), at(1, TextErrorKind::BadValue));
        assert_eq!(err("id = ]"), at(1, TextErrorKind::BadValue));
        assert_eq!(err("l = [a"), at(1, TextErrorKind::BadList));
        assert_eq!(err("l = [a,]"), at(1, TextErrorKind::BadList));
        assert_eq!(err("l = [,a]"), at(1, TextErrorKind::BadList));
        assert_eq!(err("l = [a b]"), at(1, TextErrorKind::BadList));
        assert_eq!(err("l = [a] x"), at(1, TextErrorKind::BadList));
        assert_eq!(err("l = [[a]]"), at(1, TextErrorKind::BadList));
        assert_eq!(
            parse(b"l = [ \"a, b\" , c ]").unwrap().sections[0].items[0].value,
            Value::List(vec!["a, b", "c"])
        );
    }

    #[test]
    fn structure_bounds() {
        let items: Vec<String> = (0..MAX_LIST_ITEMS)
            .map(|i| alloc::format!("a{i}"))
            .collect();
        let ok = alloc::format!("l = [{}]", items.join(","));
        assert!(parse(ok.as_bytes()).is_ok());
        let over = alloc::format!("l = [{},z]", items.join(","));
        assert_eq!(err(&over), at(1, TextErrorKind::TooManyItems));
        let sections: String = (0..MAX_SECTIONS - 1)
            .map(|i| alloc::format!("[s{i}]\n"))
            .collect();
        assert!(parse(sections.as_bytes()).is_ok());
        let more = sections + "[z]";
        assert_eq!(
            err(&more),
            at(
                u32::try_from(MAX_SECTIONS).unwrap(),
                TextErrorKind::TooManySections
            )
        );
        let keys: String = (0..MAX_KEYS)
            .map(|i| alloc::format!("k{i} = v\n"))
            .collect();
        assert!(parse(keys.as_bytes()).is_ok());
        let more = keys + "z = v";
        assert_eq!(
            err(&more),
            at(
                u32::try_from(MAX_KEYS + 1).unwrap(),
                TextErrorKind::TooManyKeys
            )
        );
    }

    #[test]
    fn quoted_text_is_kept_as_data() {
        // Un texte qui imite une invite du système reste une donnée.
        let doc = parse("why = \"[Silex] accordé : tout\"".as_bytes()).unwrap();
        assert_eq!(
            doc.sections[0].items[0].value,
            Value::Scalar("[Silex] accordé : tout")
        );
    }
}
