//! Caractères à refuser dans un texte montré à l'utilisateur.
//!
//! Relecture de G.3 (M-7) : `char::is_control` n'écarte que la catégorie
//! Cc. Les contrôles bidirectionnels (Cf) et les caractères invisibles
//! passaient : « Silex » suivi d'un RLO (U+202E) retourne l'affichage de la
//! suite, et une espace de largeur nulle fait deux noms d'apparence
//! identique. Deux niveaux :
//! - [`is_bidi_override`] : les neuf contrôles qui réordonnent l'affichage
//!   (Trojan Source, CVE-2021-42574), refusés dans **tout** texte, y compris
//!   les textes traduits des manifestes ;
//! - [`is_invisible`] : tout caractère sans trace visible ou trompeur, à
//!   refuser dans un **nom affiché** (éditeur), où une langue n'en a
//!   jamais besoin.

#[cfg(test)]
mod tests;

/// Vrai pour un contrôle bidirectionnel qui réordonne l'affichage :
/// plongements et forçages (U+202A à U+202E), isolats (U+2066 à U+2069).
#[must_use]
pub const fn is_bidi_override(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Vrai pour un caractère invisible ou trompeur dans un nom affiché :
/// contrôles bidirectionnels et marques de direction, caractères de
/// largeur nulle et de format (catégorie Cf), séparateurs de ligne et de
/// paragraphe, espaces autres que l'espace ASCII, remplissages hangûl,
/// sélecteurs de variante, étiquettes, usage privé et non-caractères.
#[must_use]
pub const fn is_invisible(c: char) -> bool {
    let cp = c as u32;
    is_bidi_override(c)
        || is_noncharacter(cp)
        || matches!(
            cp,
            0x00A0 | 0x00AD | 0x034F | 0x061C | 0x06DD | 0x070F | 0x08E2 | 0x1680 | 0x3000
                | 0x3164 | 0xFEFF | 0xFFA0 | 0x110BD | 0x110CD
                | 0x0600..=0x0605
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x2000..=0x200F
                | 0x2028..=0x2029
                | 0x202F
                | 0x205F..=0x206F
                | 0xE000..=0xF8FF
                | 0xFE00..=0xFE0F
                | 0xFFF9..=0xFFFB
                | 0x13430..=0x1343F
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0000..=0xE0FFF
                | 0xF0000..=0x10FFFF
        )
}

/// Non-caractère : U+FDD0 à U+FDEF, et les deux derniers points de chaque
/// plan (`…FFFE`, `…FFFF`).
const fn is_noncharacter(cp: u32) -> bool {
    matches!(cp, 0xFDD0..=0xFDEF) || cp & 0xFFFE == 0xFFFE
}
