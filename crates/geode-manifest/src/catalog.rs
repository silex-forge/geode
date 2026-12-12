//! Contrôle d'un catalogue de textes de l'application (`l10n/<langue>.ftl`,
//! D4, D39) : présence des clés que la fiche exige.
//!
//! Validation minimale et stricte en attendant le lecteur de catalogues de
//! Silex (`silex-l10n-compile`, \[E3\] 14.2 ; dette écrite dans
//! `docs/design/questions-ouvertes.md`) : UTF-8, [`MAX_CATALOG_LEN`]
//! octets au plus, aucun caractère de contrôle hormis tabulation et `\n` ;
//! lignes vides, commentaires `#`, messages `clé = texte` dont le texte
//! peut se poursuivre sur les lignes suivantes qui commencent par un
//! blanc ; clé `[a-z0-9][a-z0-9._:-]*` de 128 octets au plus, une seule
//! fois ; texte non vide.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use geode_format::text::is_bidi_override;

use geode_format::card::{Card, MAX_CATALOG_LEN};

/// Longueur maximale d'une clé de catalogue.
pub const MAX_KEY_LEN: usize = 128;

/// Refus d'un catalogue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CatalogError {
    /// Plus long que [`MAX_CATALOG_LEN`].
    TooLarge {
        /// Taille.
        len: u64,
    },
    /// UTF-8 invalide.
    InvalidUtf8,
    /// Ligne fautive : caractère de contrôle, clé hors grammaire, `=`
    /// absent, texte vide, suite sans message.
    BadLine {
        /// Numéro de ligne.
        line: u32,
    },
    /// Clé répétée.
    DuplicateKey {
        /// Numéro de ligne.
        line: u32,
    },
    /// Clé exigée absente.
    MissingKey {
        /// Clé.
        key: String,
    },
}

/// Clés qu'exige la fiche dans chaque catalogue : `app.<id>.name`,
/// `app.<id>.summary`, puis `app.<id>.why.<ressource>` pour chaque
/// ressource demandée (D4, D39).
#[must_use]
pub fn required_keys(card: &Card) -> Vec<String> {
    let base = format!("app.{}.", card.id);
    let mut keys = Vec::new();
    keys.push(format!("{base}name"));
    keys.push(format!("{base}summary"));
    for resource in &card.declarations.requests {
        keys.push(format!("{base}why.{resource}"));
    }
    keys
}

fn is_key(text: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    text.as_bytes().first().copied().is_some_and(ok)
        && text.len() <= MAX_KEY_LEN
        && text
            .bytes()
            .all(|b| ok(b) || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Vérifie le catalogue `bytes` et la présence des clés `required`.
///
/// # Errors
/// [`CatalogError`] : la première faute.
pub fn check(bytes: &[u8], required: &[String]) -> Result<(), CatalogError> {
    if bytes.len() as u64 > MAX_CATALOG_LEN {
        return Err(CatalogError::TooLarge {
            len: bytes.len() as u64,
        });
    }
    let text = core::str::from_utf8(bytes).map_err(|_| CatalogError::InvalidUtf8)?;
    let mut keys: Vec<&str> = Vec::new();
    let mut in_message = false;
    for (index, raw) in text.split('\n').enumerate() {
        let line = u32::try_from(index.saturating_add(1)).unwrap_or(u32::MAX);
        let bad = CatalogError::BadLine { line };
        // Contrôles bidirectionnels refusés comme les contrôles (relecture
        // G.3, M-7) : un texte traduit ne doit pas réordonner l'affichage.
        if raw
            .chars()
            .any(|c| (c.is_control() && c != '\t') || is_bidi_override(c))
        {
            return Err(bad);
        }
        if raw.trim().is_empty() {
            in_message = false;
            continue;
        }
        if raw.starts_with(' ') || raw.starts_with('\t') {
            if !in_message {
                return Err(bad);
            }
            continue;
        }
        if raw.starts_with('#') {
            in_message = false;
            continue;
        }
        let (key, value) = raw.split_once('=').ok_or(bad.clone())?;
        let key = key.trim_end();
        if !is_key(key) || key.len() != raw.find(['=', ' ', '\t']).unwrap_or(0) {
            return Err(bad);
        }
        if value.trim().is_empty() {
            return Err(bad);
        }
        if keys.contains(&key) {
            return Err(CatalogError::DuplicateKey { line });
        }
        keys.push(key);
        in_message = true;
    }
    match required.iter().find(|key| !keys.contains(&key.as_str())) {
        Some(key) => Err(CatalogError::MissingKey {
            key: key.to_string(),
        }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;
    use alloc::vec;

    fn keys(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn accepts_messages_comments_and_continuations() {
        let text = "# Notes\napp.x.y.name = Notes\napp.x.y.summary = Prendre\n    des notes\n\n\
                    app.x.y.why.launch:org.a.b = Ouvrir la visionneuse\n";
        assert_eq!(
            check(
                text.as_bytes(),
                &keys(&[
                    "app.x.y.name",
                    "app.x.y.summary",
                    "app.x.y.why.launch:org.a.b"
                ])
            ),
            Ok(())
        );
    }

    #[test]
    fn refusals() {
        let need = keys(&["app.x.y.name"]);
        assert_eq!(
            check(b"app.x.y.summary = a", &need),
            Err(CatalogError::MissingKey {
                key: "app.x.y.name".into()
            })
        );
        assert_eq!(
            check(b"a = 1\na = 2", &[]),
            Err(CatalogError::DuplicateKey { line: 2 })
        );
        for (text, line) in [
            ("a =", 1),
            ("a = 1\nb", 2),
            ("  suite", 1),
            ("# c\n  suite", 2),
            ("A = 1", 1),
            (" a = 1", 1),
            ("a b = 1", 1),
            ("a = 1\r", 1),
            ("a = \u{1b}[31m", 1),
            ("a = x\u{202E}y", 1),
            ("# \u{2069}", 1),
        ] {
            assert_eq!(
                check(text.as_bytes(), &[]),
                Err(CatalogError::BadLine { line }),
                "{text:?}"
            );
        }
        assert_eq!(check(b"a = \xff", &[]), Err(CatalogError::InvalidUtf8));
        // Exactement la borne : accepté.
        let exact = "#\n".repeat(usize::try_from(MAX_CATALOG_LEN / 2).unwrap());
        assert_eq!(check(exact.as_bytes(), &[]), Ok(()));
        let big = vec![b'#'; usize::try_from(MAX_CATALOG_LEN).unwrap() + 1];
        assert_eq!(
            check(&big, &[]),
            Err(CatalogError::TooLarge {
                len: MAX_CATALOG_LEN + 1
            })
        );
        let long_key = "a".repeat(MAX_KEY_LEN + 1) + " = x";
        assert_eq!(
            check(long_key.as_bytes(), &[]),
            Err(CatalogError::BadLine { line: 1 })
        );
    }

    #[test]
    fn required_keys_follow_the_requests() {
        let mut card = geode_format_card_for_tests();
        card.declarations.requests = vec![
            geode_format::card::Resource::Files,
            geode_format::card::Resource::Launch("org.a.b".into()),
        ];
        assert_eq!(
            required_keys(&card),
            [
                "app.org.silex.hello.name",
                "app.org.silex.hello.summary",
                "app.org.silex.hello.why.files",
                "app.org.silex.hello.why.launch:org.a.b"
            ]
        );
    }

    fn geode_format_card_for_tests() -> Card {
        crate::tests::hello_card()
    }
}
