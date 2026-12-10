//! Écrivain canonique : produit l'unique encodage d'une valeur (D3).
//!
//! Miroir du lecteur : champs dans l'ordre du schéma, puis au plus une
//! liste de sections d'étiquettes strictement croissantes. Les erreurs de
//! l'écrivain sont des erreurs du schéma qui écrit (ordre, champ après les
//! sections) ou des valeurs trop longues pour leur préfixe `u32`.

use alloc::vec::Vec;

use super::{CanonError, Result, len_u64};

/// Écrivain d'un enregistrement.
#[derive(Debug, Default)]
pub struct Writer {
    /// Octets écrits.
    out: Vec<u8>,
    /// Vrai une fois la liste de sections écrite : plus aucun champ.
    sealed: bool,
}

/// Préfixe `u32` d'une valeur de `len` octets.
fn prefix(len: usize) -> Result<u32> {
    u32::try_from(len).map_err(|_| CanonError::TooLong { len: len_u64(len) })
}

impl Writer {
    /// Écrivain vide.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Ajoute des octets de champ.
    fn field(&mut self, bytes: &[u8]) -> Result<()> {
        if self.sealed {
            return Err(CanonError::FieldAfterSections);
        }
        self.out.extend_from_slice(bytes);
        Ok(())
    }

    /// Écrit un `u8`.
    ///
    /// # Errors
    /// [`CanonError::FieldAfterSections`].
    pub fn u8(&mut self, value: u8) -> Result<()> {
        self.field(&value.to_le_bytes())
    }

    /// Écrit un `u16` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::FieldAfterSections`].
    pub fn u16(&mut self, value: u16) -> Result<()> {
        self.field(&value.to_le_bytes())
    }

    /// Écrit un `u32` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::FieldAfterSections`].
    pub fn u32(&mut self, value: u32) -> Result<()> {
        self.field(&value.to_le_bytes())
    }

    /// Écrit un `u64` petit-boutiste.
    ///
    /// # Errors
    /// [`CanonError::FieldAfterSections`].
    pub fn u64(&mut self, value: u64) -> Result<()> {
        self.field(&value.to_le_bytes())
    }

    /// Écrit des octets préfixés de leur longueur en `u32`.
    ///
    /// # Errors
    /// [`CanonError::TooLong`], [`CanonError::FieldAfterSections`].
    pub fn bytes(&mut self, value: &[u8]) -> Result<()> {
        self.u32(prefix(value.len())?)?;
        self.field(value)
    }

    /// Écrit une chaîne préfixée de sa longueur en `u32`.
    ///
    /// # Errors
    /// Ceux de [`Writer::bytes`].
    pub fn str(&mut self, value: &str) -> Result<()> {
        self.bytes(value.as_bytes())
    }

    /// Écrit la liste de sections de l'enregistrement, par `write` ; plus
    /// aucun champ ne peut suivre.
    ///
    /// # Errors
    /// Ceux de `write` ; [`CanonError::FieldAfterSections`] si une liste a
    /// déjà été écrite.
    pub fn sections(
        &mut self,
        write: impl FnOnce(&mut SectionsWriter<'_>) -> Result<()>,
    ) -> Result<()> {
        if self.sealed {
            return Err(CanonError::FieldAfterSections);
        }
        self.sealed = true;
        write(&mut SectionsWriter {
            out: &mut self.out,
            last: None,
        })
    }

    /// Octets écrits.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.out
    }
}

/// Écrivain d'une liste de sections.
#[derive(Debug)]
pub struct SectionsWriter<'w> {
    /// Octets de l'enregistrement qui contient la liste.
    out: &'w mut Vec<u8>,
    /// Étiquette de la dernière section écrite.
    last: Option<u16>,
}

impl SectionsWriter<'_> {
    /// Écrit la section `tag`, de charge écrite par `write`.
    ///
    /// # Errors
    /// [`CanonError::DuplicateSection`], [`CanonError::SectionOrder`] si
    /// `tag` ne suit pas strictement la section précédente ;
    /// [`CanonError::TooLong`] ; ceux de `write`.
    pub fn section(
        &mut self,
        tag: u16,
        write: impl FnOnce(&mut Writer) -> Result<()>,
    ) -> Result<()> {
        match self.last {
            Some(previous) if tag == previous => {
                return Err(CanonError::DuplicateSection { tag });
            }
            Some(previous) if tag < previous => {
                return Err(CanonError::SectionOrder {
                    previous,
                    found: tag,
                });
            }
            _ => {}
        }
        let mut payload = Writer::new();
        write(&mut payload)?;
        let payload = payload.into_bytes();
        let len = prefix(payload.len())?;
        self.out.extend_from_slice(&tag.to_le_bytes());
        self.out.extend_from_slice(&len.to_le_bytes());
        self.out.extend_from_slice(&payload);
        self.last = Some(tag);
        Ok(())
    }
}

/// Encode un enregistrement entier par `write`.
///
/// # Errors
/// Ceux de `write`.
pub fn encode(write: impl FnOnce(&mut Writer) -> Result<()>) -> Result<Vec<u8>> {
    let mut writer = Writer::new();
    write(&mut writer)?;
    Ok(writer.into_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canon::decode;
    use alloc::vec;

    #[test]
    fn writes_little_endian_fields() {
        let bytes = encode(|w| {
            w.u8(1)?;
            w.u16(0x0302)?;
            w.u32(0x0706_0504)?;
            w.u64(0x0f0e_0d0c_0b0a_0908)?;
            w.bytes(b"ab")?;
            w.str("é")
        });
        let mut expected: Vec<u8> = (1..=15).collect();
        expected.extend_from_slice(&[2, 0, 0, 0, b'a', b'b', 2, 0, 0, 0, 0xc3, 0xa9]);
        assert_eq!(bytes, Ok(expected));
    }

    #[test]
    fn prefix_is_bounded_by_u32() {
        assert_eq!(prefix(0), Ok(0));
        assert_eq!(prefix(u32::MAX as usize), Ok(u32::MAX));
        assert_eq!(
            prefix(u32::MAX as usize + 1),
            Err(CanonError::TooLong {
                len: u64::from(u32::MAX) + 1
            })
        );
    }

    #[test]
    fn writes_sections_with_headers() {
        let bytes = encode(|w| {
            w.u8(9)?;
            w.sections(|s| {
                s.section(1, |w| w.u16(0x0201))?;
                s.section(4, |_| Ok(()))
            })
        });
        assert_eq!(bytes, Ok(vec![9, 1, 0, 2, 0, 0, 0, 1, 2, 4, 0, 0, 0, 0, 0]));
    }

    #[test]
    fn section_order_is_enforced() {
        assert_eq!(
            encode(|w| w.sections(|s| {
                s.section(2, |_| Ok(()))?;
                s.section(2, |_| Ok(()))
            })),
            Err(CanonError::DuplicateSection { tag: 2 })
        );
        assert_eq!(
            encode(|w| w.sections(|s| {
                s.section(5, |_| Ok(()))?;
                s.section(3, |_| Ok(()))
            })),
            Err(CanonError::SectionOrder {
                previous: 5,
                found: 3
            })
        );
    }

    #[test]
    fn no_field_after_sections() {
        assert_eq!(
            encode(|w| {
                w.sections(|_| Ok(()))?;
                w.u8(1)
            }),
            Err(CanonError::FieldAfterSections)
        );
        assert_eq!(
            encode(|w| {
                w.sections(|_| Ok(()))?;
                w.sections(|_| Ok(()))
            }),
            Err(CanonError::FieldAfterSections)
        );
    }

    #[test]
    fn nested_sections_round_trip() {
        let bytes = encode(|w| {
            w.str("racine")?;
            w.sections(|s| {
                s.section(2, |w| {
                    w.u64(u64::MAX)?;
                    w.sections(|s| s.section(0, |w| w.bytes(&[0xff; 3])))
                })?;
                s.section(6, |w| w.str(""))
            })
        })
        .unwrap();
        let decoded = decode(&bytes, |r| {
            let name = r.str()?;
            r.sections(|s| {
                let inner = s.required(2, |r| {
                    let n = r.u64()?;
                    let deep = r.sections(|s| s.required(0, |r| r.bytes()))?;
                    Ok((n, deep))
                })?;
                let last = s.required(6, |r| r.str())?;
                Ok((name, inner, last))
            })
        });
        assert_eq!(decoded, Ok(("racine", (u64::MAX, &[0xff; 3][..]), "")));
    }

    #[test]
    fn empty_sections_list_writes_nothing() {
        assert_eq!(encode(|w| w.sections(|_| Ok(()))), Ok(Vec::new()));
    }
}
