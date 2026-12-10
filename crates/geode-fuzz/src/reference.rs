//! Décodeur de référence du schéma d'essai [`Doc`], écrit directement
//! d'après la règle de l'encodage canonique (conception D3), sans passer
//! par `geode_format::canon` : il sert d'oracle différentiel à la cible
//! `canon_decode` (même acceptation, même valeur, même nombre de sections
//! ignorées). Naïf exprès : indices et tranches, aucun partage de code
//! avec le lecteur qu'il juge.

use crate::schema::{Doc, Inner};

/// Curseur sur des octets ; `None` dès qu'une lecture dépasse la fin.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(n)?;
        let taken = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn uint(&mut self, n: usize) -> Option<u64> {
        let bytes = self.take(n)?;
        let mut buffer = [0u8; 8];
        buffer.get_mut(..n)?.copy_from_slice(bytes);
        Some(u64::from_le_bytes(buffer))
    }

    fn prefixed(&mut self) -> Option<&'a [u8]> {
        let len = usize::try_from(self.uint(4)?).ok()?;
        self.take(len)
    }

    fn text(&mut self) -> Option<String> {
        String::from_utf8(self.prefixed()?.to_vec()).ok()
    }

    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }

    /// Le reste, découpé en sections `(étiquette, charge)` strictement
    /// croissantes.
    fn sections(&mut self) -> Option<Vec<(u16, &'a [u8])>> {
        let mut out: Vec<(u16, &'a [u8])> = Vec::new();
        while !self.done() {
            let tag = u16::try_from(self.uint(2)?).ok()?;
            let payload = self.prefixed()?;
            if out.last().is_some_and(|(last, _)| *last >= tag) {
                return None;
            }
            out.push((tag, payload));
        }
        Some(out)
    }
}

/// Garde les sections connues, compte les impaires inconnues, refuse les
/// paires inconnues.
fn known<'a>(
    sections: Vec<(u16, &'a [u8])>,
    tags: &[u16],
    skipped: &mut usize,
) -> Option<Vec<(u16, &'a [u8])>> {
    let mut kept = Vec::new();
    for (tag, payload) in sections {
        if tags.contains(&tag) {
            kept.push((tag, payload));
        } else if tag % 2 == 1 {
            *skipped = skipped.checked_add(1)?;
        } else {
            return None;
        }
    }
    Some(kept)
}

fn find<'a>(sections: &[(u16, &'a [u8])], tag: u16) -> Option<&'a [u8]> {
    sections.iter().find(|(t, _)| *t == tag).map(|(_, p)| *p)
}

/// Charge entière lue par `read`, sinon `None`.
fn whole<T>(payload: &[u8], read: impl FnOnce(&mut Cursor<'_>) -> Option<T>) -> Option<T> {
    let mut cursor = Cursor {
        bytes: payload,
        at: 0,
    };
    let value = read(&mut cursor)?;
    cursor.done().then_some(value)
}

fn inner(payload: &[u8], skipped: &mut usize) -> Option<Inner> {
    let mut c = Cursor {
        bytes: payload,
        at: 0,
    };
    let id = c.uint(8)?;
    let label = c.text()?;
    let sections = known(c.sections()?, &[0, 10], skipped)?;
    let deep = match find(&sections, 0) {
        Some(p) => Some(u32::try_from(whole(p, |c| c.uint(4))?).ok()?),
        None => None,
    };
    let extra = match find(&sections, 10) {
        Some(p) => Some(whole(p, |c| c.prefixed().map(<[u8]>::to_vec))?),
        None => None,
    };
    Some(Inner {
        id,
        label,
        deep,
        extra,
    })
}

/// Décodage de référence : la valeur et le nombre de sections impaires
/// inconnues ignorées, ou `None` si l'entrée doit être refusée.
#[must_use]
pub fn decode_doc(bytes: &[u8]) -> Option<(Doc, usize)> {
    let mut c = Cursor { bytes, at: 0 };
    let version = u8::try_from(c.uint(1)?).ok()?;
    let flags = u16::try_from(c.uint(2)?).ok()?;
    let count = u32::try_from(c.uint(4)?).ok()?;
    let size = c.uint(8)?;
    let name = c.text()?;
    let blob = c.prefixed()?.to_vec();
    let mut skipped = 0;
    let sections = known(c.sections()?, &[2, 4, 7], &mut skipped)?;
    let inner = inner(find(&sections, 2)?, &mut skipped)?;
    let tags = match find(&sections, 4) {
        Some(p) => Some(whole(p, |c| c.prefixed().map(<[u8]>::to_vec))?),
        None => None,
    };
    let note = match find(&sections, 7) {
        Some(p) => Some(whole(p, |c| c.text())?),
        None => None,
    };
    Some((
        Doc {
            version,
            flags,
            count,
            size,
            name,
            blob,
            inner,
            tags,
            note,
        },
        skipped,
    ))
}
