//! Validation minimale et stricte d'une icône (D12) en attendant le
//! lecteur commun du sous-ensemble SVG (`jaspe-svg-subset`, dont ce
//! module reprend la liste blanche ; interface voulue et dette dans
//! `docs/design/questions-ouvertes.md`).
//!
//! Acceptée seulement si :
//! - au plus [`MAX_ICON_LEN`] octets, UTF-8, sans caractère de contrôle
//!   hormis blancs et fins de ligne ;
//! - en tête, facultativement, une déclaration `<?xml …?>` ; puis la racine
//!   `<svg>` avec `xmlns="http://www.w3.org/2000/svg"` et
//!   `viewBox="0 0 48 48"` ; rien après sa fermeture que des blancs ;
//! - éléments de la liste blanche seulement (`svg`, `g`, `path`, `rect`,
//!   `circle`, `ellipse`, `line`, `polyline`, `polygon`), profondeur ≤
//!   [`MAX_DEPTH`], au plus [`MAX_ELEMENTS`] éléments ;
//! - attributs de la liste blanche de chaque élément (géométrie propre,
//!   attributs de présentation, `id`), au plus [`MAX_ATTRS`] par élément,
//!   valeurs entre guillemets faites de `[A-Za-z0-9]`, blancs et
//!   `.,#%()+-`, sans `url(` ;
//! - couleurs (`fill`, `stroke`) : `none` ou l'une des couleurs gabarits
//!   d'IconPark (contour, remplissage, accent et fond), remplacées par le
//!   thème ;
//! - aucun texte, entité, `DOCTYPE`, `CDATA`, instruction de traitement
//!   hors de la déclaration, ni commentaire contenant `--`, `<`, `&`, `url(` ou
//!   un octet non ASCII ;
//!   déclaration limitée à `version`, `encoding` (UTF-8) et `standalone`.
//!
//! Pas d'analyse de la géométrie (chemins, transformations) : c'est le
//! rôle du lecteur commun. Lecture itérative, sans récursion ni
//! allocation, travail linéaire en la taille.

use geode_format::card::MAX_ICON_LEN;

/// Profondeur maximale, racine comprise.
pub const MAX_DEPTH: usize = 16;
/// Nombre maximal d'éléments, racine comprise.
pub const MAX_ELEMENTS: usize = 512;
/// Nombre maximal d'attributs d'un élément.
pub const MAX_ATTRS: usize = 32;

/// Refus d'une icône, avec le décalage fautif dans l'entrée.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IconError {
    /// Plus longue que [`MAX_ICON_LEN`].
    TooLarge {
        /// Taille.
        len: u64,
    },
    /// UTF-8 invalide ou caractère de contrôle.
    Encoding,
    /// Syntaxe hors du sous-ensemble (texte, entité, `DOCTYPE`, balise mal
    /// formée, fermeture qui ne correspond pas…).
    Syntax {
        /// Décalage.
        at: u32,
    },
    /// Élément hors de la liste blanche.
    Element {
        /// Décalage.
        at: u32,
    },
    /// Attribut hors de la liste blanche, ou répété.
    Attribute {
        /// Décalage.
        at: u32,
    },
    /// Valeur d'attribut interdite (couleur hors gabarit, `url(`, `&`…).
    Value {
        /// Décalage.
        at: u32,
    },
    /// Racine qui n'est pas `<svg xmlns=… viewBox="0 0 48 48">`.
    Root,
    /// Plus de [`MAX_DEPTH`] niveaux.
    TooDeep {
        /// Décalage.
        at: u32,
    },
    /// Plus de [`MAX_ELEMENTS`] éléments ou de [`MAX_ATTRS`] attributs.
    TooMany {
        /// Décalage.
        at: u32,
    },
}

const SVG_NS: &[u8] = b"http://www.w3.org/2000/svg";

/// Attributs de présentation, permis sur tout élément.
const PRESENTATION: [&[u8]; 11] = [
    b"fill",
    b"fill-rule",
    b"fill-opacity",
    b"clip-rule",
    b"stroke",
    b"stroke-width",
    b"stroke-linejoin",
    b"stroke-linecap",
    b"stroke-miterlimit",
    b"transform",
    b"id",
];

/// Attributs propres à chaque élément de la liste blanche.
fn geometry(element: &[u8]) -> Option<&'static [&'static [u8]]> {
    Some(match element {
        b"svg" => &[b"viewBox", b"width", b"height", b"version", b"xmlns"],
        b"g" => &[],
        b"path" => &[b"d"],
        b"rect" => &[b"x", b"y", b"width", b"height", b"rx", b"ry"],
        b"circle" => &[b"cx", b"cy", b"r"],
        b"ellipse" => &[b"cx", b"cy", b"rx", b"ry"],
        b"line" => &[b"x1", b"y1", b"x2", b"y2"],
        b"polyline" | b"polygon" => &[b"points"],
        _ => return None,
    })
}

/// Couleur permise : `none` ou une couleur gabarit d'IconPark.
fn is_paint(value: &[u8]) -> bool {
    const PAINTS: [&[u8]; 8] = [
        b"none", b"black", b"#000", b"#000000", b"#2f88ff", b"white", b"#fff", b"#ffffff",
    ];
    let lower = |a: &[u8], b: &[u8]| a.eq_ignore_ascii_case(b);
    PAINTS.iter().any(|p| lower(p, value)) || lower(value, b"#43ccf8")
}

/// Valeur d'attribut permise : nombres, commandes de chemin, mots-clés,
/// couleurs et transformations n'emploient que `[A-Za-z0-9]`, blancs et
/// `.,#%()+-` ; jamais `url(` (constats du fuzzing de G.2).
fn is_safe_value(value: &[u8]) -> bool {
    value.iter().all(|&b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b' ' | b'\t'
                    | b'\n'
                    | b'\r'
                    | b'.'
                    | b','
                    | b'#'
                    | b'%'
                    | b'('
                    | b')'
                    | b'+'
                    | b'-'
            )
    }) && !has_url(value)
}

/// Vrai si `text` contient `url(` (casse indifférente).
fn has_url(text: &[u8]) -> bool {
    text.windows(4).any(|w| w.eq_ignore_ascii_case(b"url("))
}

/// Texte de commentaire permis : ASCII imprimable et blancs, sans `<`,
/// `>`, `&` ni `url(`.
fn is_safe_comment(text: &[u8]) -> bool {
    text.iter().all(|&b| {
        ((b' '..=b'~').contains(&b) || matches!(b, b'\t' | b'\n' | b'\r'))
            && !matches!(b, b'<' | b'>' | b'&')
    }) && !has_url(text)
}

/// `viewBox` de 0 0 48 48 (séparateurs : blancs ou virgules).
fn is_view_box(value: &[u8]) -> bool {
    let mut parts = value
        .split(|&b| matches!(b, b' ' | b',' | b'\t' | b'\n' | b'\r'))
        .filter(|p| !p.is_empty());
    [b"0".as_slice(), b"0", b"48", b"48"]
        .iter()
        .all(|expected| parts.next() == Some(expected))
        && parts.next().is_none()
}

const fn is_ws(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

const fn is_name(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.')
}

/// Curseur sur l'entrée.
struct Cursor<'a> {
    s: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn at(&self) -> u32 {
        u32::try_from(self.pos).unwrap_or(u32::MAX)
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.pos).copied()
    }

    fn bump(&mut self, n: usize) {
        self.pos = self.pos.saturating_add(n).min(self.s.len());
    }

    fn rest(&self) -> &'a [u8] {
        self.s.get(self.pos..).unwrap_or(&[])
    }

    fn skip_ws(&mut self) {
        while self.peek().is_some_and(is_ws) {
            self.bump(1);
        }
    }

    fn name(&mut self) -> &'a [u8] {
        let start = self.pos;
        while self.peek().is_some_and(is_name) {
            self.bump(1);
        }
        self.s.get(start..self.pos).unwrap_or(&[])
    }

    /// Avance jusqu'après `end` ; rend ce qui précède.
    fn until(&mut self, end: &[u8]) -> Option<&'a [u8]> {
        let rest = self.rest();
        let i = rest.windows(end.len()).position(|w| w == end)?;
        self.bump(i.saturating_add(end.len()));
        rest.get(..i)
    }

    fn syntax(&self) -> IconError {
        IconError::Syntax { at: self.at() }
    }
}

/// Pseudo-attributs permis dans la déclaration XML (constat du fuzzing de
/// G.2 : un contenu quelconque y passait), entre guillemets doubles ou
/// simples, séparés par des blancs.
const DECLARATION: [&[u8]; 5] = [
    b"version=\"1.0\"",
    b"encoding=\"UTF-8\"",
    b"encoding=\"utf-8\"",
    b"standalone=\"yes\"",
    b"standalone=\"no\"",
];

/// Corps d'une déclaration `<?xml …?>` : seulement des pseudo-attributs
/// de [`DECLARATION`] (ou leur forme à guillemets simples), `version` en
/// premier.
fn is_declaration(body: &[u8]) -> bool {
    let mut tokens = body.split(|&b| is_ws(b)).filter(|t| !t.is_empty());
    let known = |token: &[u8]| {
        // Tel quel, ou avec tous ses guillemets doubles changés en simples
        // (jamais un mélange des deux).
        DECLARATION.iter().any(|d| {
            *d == token
                || (d.len() == token.len()
                    && d.iter().zip(token).all(
                        |(&a, &b)| {
                            if a == b'"' { b == b'\'' } else { a == b }
                        },
                    ))
        })
    };
    tokens
        .next()
        .is_some_and(|t| t.starts_with(b"version=") && known(t))
        && tokens.all(known)
}

/// Saute blancs, commentaires (sans `--` intérieur) et, au tout premier
/// octet seulement, la déclaration `<?xml …?>`.
fn skip_misc(c: &mut Cursor<'_>) -> Result<(), IconError> {
    loop {
        c.skip_ws();
        let rest = c.rest();
        if rest.starts_with(b"<!--") {
            c.bump(4);
            let body = c.until(b"-->").ok_or(c.syntax())?;
            // Ni `--`, ni rien qu'une valeur d'attribut refuserait (`<`,
            // `&`, `url(` : constats du fuzzing de G.2) : un lecteur moins
            // strict en aval ne doit rien y trouver à interpréter.
            if body.windows(2).any(|w| w == b"--") || body.ends_with(b"-") || !is_safe_comment(body)
            {
                return Err(c.syntax());
            }
        } else if c.at() == 0
            && rest.starts_with(b"<?xml")
            && rest.get(5).copied().is_some_and(is_ws)
        {
            let at = c.at();
            let body = c.until(b"?>").ok_or(c.syntax())?;
            if !is_declaration(body.get(5..).unwrap_or(&[])) {
                return Err(IconError::Syntax { at });
            }
        } else {
            return Ok(());
        }
    }
}

/// Lit les attributs d'une balise ouvrante de `element` ; rend
/// `(auto-fermante, viewBox correct, xmlns correct)`.
fn attributes(c: &mut Cursor<'_>, element: &[u8]) -> Result<(bool, bool, bool), IconError> {
    let own = geometry(element).ok_or(IconError::Element { at: c.at() })?;
    let mut seen: [&[u8]; MAX_ATTRS] = [&[]; MAX_ATTRS];
    let mut count = 0usize;
    let (mut view_box, mut xmlns) = (false, false);
    loop {
        let had_ws = c.peek().is_some_and(is_ws);
        c.skip_ws();
        match c.peek() {
            Some(b'>') => {
                c.bump(1);
                return Ok((false, view_box, xmlns));
            }
            Some(b'/') => {
                c.bump(1);
                if c.peek() != Some(b'>') {
                    return Err(c.syntax());
                }
                c.bump(1);
                return Ok((true, view_box, xmlns));
            }
            _ => {}
        }
        if !had_ws {
            return Err(c.syntax());
        }
        let at = c.at();
        let name = c.name();
        if name.is_empty() {
            return Err(c.syntax());
        }
        if !own.contains(&name) && !PRESENTATION.contains(&name) {
            return Err(IconError::Attribute { at });
        }
        if seen.get(..count).unwrap_or(&[]).contains(&name) {
            return Err(IconError::Attribute { at });
        }
        let slot = seen.get_mut(count).ok_or(IconError::TooMany { at })?;
        *slot = name;
        count = count.saturating_add(1);
        c.skip_ws();
        if c.peek() != Some(b'=') {
            return Err(c.syntax());
        }
        c.bump(1);
        c.skip_ws();
        let quote = c
            .peek()
            .filter(|&q| q == b'"' || q == b'\'')
            .ok_or(c.syntax())?;
        c.bump(1);
        let value_at = c.at();
        let value = c.until(&[quote]).ok_or(c.syntax())?;
        let value_err = IconError::Value { at: value_at };
        // L'espace de noms est la seule valeur hors de l'alphabet sûr : elle
        // est comparée exactement.
        if name != b"xmlns" && !is_safe_value(value) {
            return Err(value_err);
        }
        match name {
            b"fill" | b"stroke" if !is_paint(value) => return Err(value_err),
            b"viewBox" => view_box = is_view_box(value),
            b"xmlns" => {
                if value != SVG_NS {
                    return Err(value_err);
                }
                xmlns = true;
            }
            _ => {}
        }
    }
}

/// Valide l'icône `bytes`.
///
/// # Errors
/// [`IconError`] : la première faute.
pub fn validate(bytes: &[u8]) -> Result<(), IconError> {
    if bytes.len() as u64 > MAX_ICON_LEN {
        return Err(IconError::TooLarge {
            len: bytes.len() as u64,
        });
    }
    let text = core::str::from_utf8(bytes).map_err(|_| IconError::Encoding)?;
    if text
        .chars()
        .any(|ch| ch.is_control() && !matches!(ch, '\t' | '\n' | '\r'))
    {
        return Err(IconError::Encoding);
    }
    let mut c = Cursor { s: bytes, pos: 0 };
    let mut stack: [&[u8]; MAX_DEPTH] = [&[]; MAX_DEPTH];
    let mut depth = 0usize;
    let mut elements = 0usize;
    loop {
        // Blancs et commentaires (et la déclaration, au tout début).
        skip_misc(&mut c)?;
        if depth == 0 && elements > 0 {
            return if c.rest().is_empty() {
                Ok(())
            } else {
                Err(c.syntax())
            };
        }
        if c.peek() != Some(b'<') {
            // Texte : refusé (sauf les blancs, déjà sautés).
            return Err(c.syntax());
        }
        let at = c.at();
        c.bump(1);
        if c.peek() == Some(b'/') {
            c.bump(1);
            let name = c.name();
            c.skip_ws();
            if c.peek() != Some(b'>') {
                return Err(c.syntax());
            }
            c.bump(1);
            depth = depth.checked_sub(1).ok_or(IconError::Syntax { at })?;
            if stack.get(depth) != Some(&name) {
                return Err(IconError::Syntax { at });
            }
            continue;
        }
        let name = c.name();
        if name.is_empty() {
            // `<!DOCTYPE`, `<![CDATA[`, `<?…?>` hors tête : refusés.
            return Err(IconError::Syntax { at });
        }
        if geometry(name).is_none() {
            return Err(IconError::Element { at });
        }
        if (elements == 0) != (name == b"svg") {
            return Err(if elements == 0 {
                IconError::Root
            } else {
                IconError::Element { at }
            });
        }
        elements = elements.saturating_add(1);
        if elements > MAX_ELEMENTS {
            return Err(IconError::TooMany { at });
        }
        let (empty, view_box, xmlns) = attributes(&mut c, name)?;
        if elements == 1 && !(view_box && xmlns) {
            return Err(IconError::Root);
        }
        if !empty {
            let slot = stack.get_mut(depth).ok_or(IconError::TooDeep { at })?;
            *slot = name;
            depth = depth.saturating_add(1);
        }
    }
}

#[cfg(test)]
mod tests;
