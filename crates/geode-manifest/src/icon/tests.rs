// Tests de l'icône : paniquer est leur façon d'échouer.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use alloc::format;
use alloc::string::String;
use alloc::vec;

const HEAD: &str =
    r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48" width="48" height="48">"#;

/// Icône IconPark typique (trichrome : contour, remplissage, accent).
const GOOD: &str = r##"<?xml version="1.0" encoding="UTF-8"?>
<!-- IconPark : note -->
<svg width="48" height="48" viewBox="0 0 48 48" fill="none" xmlns="http://www.w3.org/2000/svg">
  <rect width="48" height="48" fill="white" fill-opacity="0.01"/>
  <g>
    <path d="M8 6H40V42H8Z" fill="#2F88FF" stroke="#000" stroke-width="4" stroke-linejoin="round"/>
    <circle cx='24' cy='24' r="4" fill="#43CCF8"/>
    <line x1="16" y1="16" x2="32" y2="16" stroke="#000000" stroke-linecap="round"/>
    <polygon points="1,2 3,4 5,6" transform="rotate(45 24 24)"/>
  </g>
</svg>
"##;

fn icon(body: &str) -> String {
    format!("{HEAD}{body}</svg>")
}

#[test]
fn accepts_an_iconpark_icon() {
    assert_eq!(validate(GOOD.as_bytes()), Ok(()));
    assert_eq!(validate(icon("").as_bytes()), Ok(()));
    assert_eq!(
        validate(br#"<svg viewBox="0,0,48,48" xmlns="http://www.w3.org/2000/svg"/>"#),
        Ok(())
    );
}

#[test]
fn refuses_what_the_plan_names() {
    for (body, kind) in [
        ("<script>alert(1)</script>", "Element"),
        ("<image href=\"x.png\"/>", "Element"),
        ("<text>Bonjour</text>", "Element"),
        ("<filter/>", "Element"),
        ("<use href=\"https://exemple.org/a.svg#x\"/>", "Element"),
        ("<path href=\"https://exemple.org/\"/>", "Attribute"),
        ("<path xlink:href=\"#a\"/>", "Attribute"),
        ("<path fill=\"url(#g)\"/>", "Value"),
        ("<path d=\"M0 0\" style=\"fill:red\"/>", "Attribute"),
        ("<path onload=\"x()\"/>", "Attribute"),
        ("<path fill=\"red\"/>", "Value"),
        ("<path d=\"&amp;\"/>", "Value"),
        ("<path transform=\"url(x)\"/>", "Value"),
        ("&ent;", "Syntax"),
        ("texte", "Syntax"),
        ("<![CDATA[x]]>", "Syntax"),
        ("<?php ?>", "Syntax"),
        ("<!-- a -- b -->", "Syntax"),
        // Cas 0x67656f6465667af5 du fuzzing : balisage dans un commentaire.
        ("<!-- <!DOCTYPE svg> -->", "Syntax"),
        ("<!-- &a; -->", "Syntax"),
        // Cas 0x67656f6465667f56 : `url(` dans un commentaire.
        ("<!-- fill=\"url(#a)\" -->", "Syntax"),
        // Cas 0x67656f6465993d70 : balisage dans une valeur.
        ("<ellipse ry=\">!DOCTYPE svg>4\"/>", "Value"),
        ("<path d=\"M0 0;\"/>", "Value"),
        ("<g>", "Syntax"),
        ("<g></path>", "Syntax"),
        ("<path fill=\"none\" fill=\"none\"/>", "Attribute"),
        ("<path d=x/>", "Syntax"),
        ("<pathd=\"x\"/>", "Element"),
        ("<svg viewBox=\"0 0 48 48\"/>", "Element"),
    ] {
        let err = validate(icon(body).as_bytes()).unwrap_err();
        let name = format!("{err:?}");
        assert!(name.starts_with(kind), "{body} : {name}");
    }
}

#[test]
fn entity_bomb_is_refused_at_the_doctype() {
    let bomb = "<?xml version=\"1.0\"?>\n<!DOCTYPE lol [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\">]>\n\
                <svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 48 48\"><path d=\"&b;\"/></svg>";
    assert_eq!(validate(bomb.as_bytes()), Err(IconError::Syntax { at: 22 }));
}

#[test]
fn declaration_is_strict() {
    // Cas 0x67656f64656675bd du fuzzing : un attribut glissé dans la
    // déclaration passait.
    let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"/>"#;
    for (decl, ok) in [
        ("<?xml version=\"1.0\"?>", true),
        (
            "<?xml version='1.0' encoding='utf-8' standalone=\"no\"?>",
            true,
        ),
        (
            "<?xml version=\"1.0 fill=\"url(#a)\"\" encoding=\"UTF-8\"?>",
            false,
        ),
        ("<?xml encoding=\"UTF-8\" version=\"1.0\"?>", false),
        ("<?xml version=\"1.1\"?>", false),
        ("<?xml ?>", false),
        ("<?xml version=\"1.0\" x=\"y\"?>", false),
        // Jeton inconnu de la longueur d'un pseudo-attribut permis.
        ("<?xml version=\"1.0\" xxxxxxxx=\"UTF-8\"?>", false),
        // Autre chose qu'un guillemet à la place des guillemets.
        ("<?xml version=x1.0x?>", false),
        ("<?xml version='1.0\"?>", false),
    ] {
        let result = validate(format!("{decl}{svg}").as_bytes());
        assert_eq!(result.is_ok(), ok, "{decl} : {result:?}");
        if !ok {
            assert_eq!(result, Err(IconError::Syntax { at: 0 }), "{decl}");
        }
    }
}

#[test]
fn declaration_only_at_the_very_start() {
    let svg = r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"/>"#;
    for prefix in [" ", "<!-- c -->", "\n"] {
        let text = format!("{prefix}<?xml version=\"1.0\"?>{svg}");
        assert!(validate(text.as_bytes()).is_err(), "{prefix:?}");
    }
}

#[test]
fn root_rules() {
    for bad in [
        r#"<svg viewBox="0 0 48 48"/>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg"/>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"/>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48 1"/>"#,
        r#"<g/>"#,
    ] {
        assert_eq!(validate(bad.as_bytes()), Err(IconError::Root), "{bad}");
    }
    assert!(matches!(
        validate(br#"<svg xmlns="http://evil" viewBox="0 0 48 48"/>"#),
        Err(IconError::Value { .. })
    ));
    let after = format!("{}<svg/>", icon(""));
    assert!(matches!(
        validate(after.as_bytes()),
        Err(IconError::Syntax { .. })
    ));
    let trailing = format!("{} \n<!-- fin -->\n", icon(""));
    assert_eq!(validate(trailing.as_bytes()), Ok(()));
    assert!(matches!(validate(b""), Err(IconError::Syntax { .. })));
    assert!(matches!(validate(b"  "), Err(IconError::Syntax { .. })));
}

#[test]
fn bounds() {
    let nest = |n: usize| icon(&format!("{}{}", "<g>".repeat(n), "</g>".repeat(n)));
    assert_eq!(validate(nest(MAX_DEPTH - 1).as_bytes()), Ok(()));
    assert!(matches!(
        validate(nest(MAX_DEPTH).as_bytes()),
        Err(IconError::TooDeep { .. })
    ));
    let many = |n: usize| icon(&"<g/>".repeat(n));
    assert_eq!(validate(many(MAX_ELEMENTS - 1).as_bytes()), Ok(()));
    assert!(matches!(
        validate(many(MAX_ELEMENTS).as_bytes()),
        Err(IconError::TooMany { .. })
    ));
    let mut big = icon("");
    big.insert_str(
        HEAD.len(),
        &" ".repeat(usize::try_from(MAX_ICON_LEN).unwrap()),
    );
    assert_eq!(
        validate(big.as_bytes()),
        Err(IconError::TooLarge {
            len: big.len() as u64
        })
    );
    let exact = usize::try_from(MAX_ICON_LEN).unwrap() - icon("").len();
    let mut fits = icon("");
    fits.insert_str(HEAD.len(), &" ".repeat(exact));
    assert_eq!(validate(fits.as_bytes()), Ok(()));
    assert_eq!(validate(b"<svg \xff"), Err(IconError::Encoding));
    assert_eq!(validate(b"<svg \x00"), Err(IconError::Encoding));
}

#[test]
fn every_truncation_and_byte_flip_is_refused_or_valid_without_panic() {
    let bytes = GOOD.as_bytes();
    for cut in 0..bytes.len() {
        let _ = validate(&bytes[..cut]);
    }
    let step = if cfg!(miri) { 37 } else { 1 };
    for at in (0..bytes.len()).step_by(step) {
        for value in [b'<', b'>', b'"', b'&', b'/', 0] {
            let mut bad = vec![0; bytes.len()];
            bad.copy_from_slice(bytes);
            bad[at] = value;
            let _ = validate(&bad);
        }
    }
}
