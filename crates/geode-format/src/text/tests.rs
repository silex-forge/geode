#![allow(clippy::unwrap_used)]

use super::*;

/// Contrôles bidirectionnels qui réordonnent l'affichage (Trojan Source,
/// CVE-2021-42574) : plongements, forçages et isolats.
const OVERRIDES: [char; 9] = [
    '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}', '\u{2068}',
    '\u{2069}',
];

#[test]
#[cfg_attr(
    miri,
    ignore = "parcourt les 1,1 million de points de code : des heures sous Miri ; code sûr, sans dépendance"
)]
fn bidi_overrides_are_exactly_the_nine_reordering_controls() {
    for c in OVERRIDES {
        assert!(is_bidi_override(c), "{:04X}", c as u32);
    }
    let all = (0..=0x10_FFFF_u32).filter_map(char::from_u32);
    assert_eq!(
        all.filter(|&c| is_bidi_override(c)).count(),
        OVERRIDES.len()
    );
}

#[test]
fn invisible_characters_are_refused_in_display_names() {
    // Preuve p9 du relecteur : un RLO retourne l'affichage, une espace de
    // largeur nulle coupe un nom sans se voir, un isolat l'encadre.
    for c in OVERRIDES {
        assert!(is_invisible(c));
    }
    for cp in [
        0x00A0, // espace insécable
        0x00AD, // trait d'union conditionnel
        0x034F, // liant graphémique
        0x061C, // marque de lettre arabe
        0x115F, 0x1160, 0x3164, 0xFFA0, // remplissages hangûl
        0x17B4, 0x17B5, // voyelles khmères muettes
        0x180B, 0x180E, 0x180F, // sélecteurs et séparateur mongols
        0x1680, // espace ogham
        0x2000, 0x200A, // espaces typographiques
        0x200B, 0x200C, 0x200D, 0x200E, 0x200F, // largeur nulle, marques
        0x2028, 0x2029, // séparateurs de ligne et de paragraphe
        0x202F, 0x205F, 0x3000, // espaces étroite, mathématique, idéographique
        0x2060, 0x2064, 0x206A, 0x206F, // liant de mot, invisibles, obsolètes
        0x0600, 0x0605, 0x06DD, 0x070F, 0x08E2, // formats arabes et syriaque
        0x110BD, 0x110CD, 0x13430, 0x1343F, 0x1BCA0, 0x1BCA3, 0x1D173, 0x1D17A, 0xFE00, 0xFE0F,
        0xE0100, 0xE01EF, // sélecteurs de variante
        0xFEFF,  // indicateur d'ordre des octets
        0xFFF9, 0xFFFB, // annotations interlinéaires
        0xE0001, 0xE0020, 0xE007F, // étiquettes
        0xE000, 0xF8FF, 0xF0000, 0x10FFFD, // usage privé
        0xFDD0, 0xFDEF, 0xFFFE, 0xFFFF, 0x1FFFE, 0x10FFFF, // non-caractères
    ] {
        let c = char::from_u32(cp).unwrap();
        assert!(is_invisible(c), "{cp:04X}");
    }
}

#[test]
fn visible_characters_pass() {
    for c in [
        'a', 'Z', '0', ' ', '-', 'é', 'ß', 'Ж', 'あ', '中', 'ع', 'ש', '한', '🙂', '\u{FFFD}',
        '\u{0300}',
    ] {
        assert!(!is_invisible(c), "{:04X}", c as u32);
    }
    // Bornes des plages : juste dehors.
    for cp in [
        0x05FF, 0x0606, 0x06DC, 0x06DE, 0x115E, 0x1161, 0x17B3, 0x17B6, 0x180A, 0x1810, 0x1FFF,
        0x2010, 0x2027, 0x2030, 0x205E, 0x2070, 0x3163, 0x3165, 0xD7FF, 0xF900, 0xFDCF, 0xFDF0,
        0xFE10, 0xFEFE, 0xFF00, 0xFFF8, 0xFFFC, 0x1FFFD, 0x13429, 0x13440, 0x1BC9F, 0x1BCA4,
        0x1D172, 0x1D17B, 0xDFFFD, 0xE1000, 0xEFFFD,
    ] {
        let c = char::from_u32(cp).unwrap();
        assert!(!is_invisible(c), "{cp:04X}");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "parcourt les 1,1 million de points de code : des heures sous Miri ; code sûr, sans dépendance"
)]
fn ascii_space_is_the_only_visible_space() {
    let all = (0..=0x10_FFFF_u32).filter_map(char::from_u32);
    let spaces: alloc::vec::Vec<char> = all
        .filter(|c| c.is_whitespace() && !c.is_control() && !is_invisible(*c))
        .collect();
    assert_eq!(spaces, [' ']);
}
