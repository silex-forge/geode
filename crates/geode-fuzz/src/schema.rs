//! Schéma d'essai de l'encodage canonique : chaque sorte de champ, des
//! sections exigées et facultatives, d'étiquettes paires et impaires, et
//! une liste de sections imbriquée. Il sert aux propriétés d'aller-retour et à la cible
//! de fuzzing `canon_decode`, en attendant les vrais schémas de G.2.

use geode_format::canon::{self, Reader, Result, Writer};

use crate::rng::Rng;

/// Enregistrement d'essai.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Doc {
    /// Champ `u8`.
    pub version: u8,
    /// Champ `u16`.
    pub flags: u16,
    /// Champ `u32`.
    pub count: u32,
    /// Champ `u64`.
    pub size: u64,
    /// Chaîne.
    pub name: String,
    /// Octets.
    pub blob: Vec<u8>,
    /// Section 2, exigée.
    pub inner: Inner,
    /// Section 4, facultative.
    pub tags: Option<Vec<u8>>,
    /// Section 7, facultative (étiquette impaire : la parité ne joue
    /// plus aucun rôle).
    pub note: Option<String>,
}

/// Charge de la section 2 de [`Doc`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inner {
    /// Champ `u64`.
    pub id: u64,
    /// Chaîne.
    pub label: String,
    /// Section 0, facultative.
    pub deep: Option<u32>,
    /// Section 10, facultative.
    pub extra: Option<Vec<u8>>,
}

impl Inner {
    fn write(&self, w: &mut Writer) -> Result<()> {
        w.u64(self.id)?;
        w.str(&self.label)?;
        w.sections(|s| {
            if let Some(deep) = self.deep {
                s.section(0, |w| w.u32(deep))?;
            }
            if let Some(extra) = &self.extra {
                s.section(10, |w| w.bytes(extra))?;
            }
            Ok(())
        })
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let id = r.u64()?;
        let label = r.str()?.to_owned();
        r.sections(|s| {
            let deep = s.section(0, |r| r.u32())?;
            let extra = s.section(10, |r| r.bytes().map(<[u8]>::to_vec))?;
            Ok(Self {
                id,
                label,
                deep,
                extra,
            })
        })
    }
}

impl Doc {
    /// Encodage canonique.
    ///
    /// # Errors
    /// Aucune en pratique (valeurs courtes, sections dans l'ordre).
    pub fn encode(&self) -> Result<Vec<u8>> {
        canon::encode(|w| {
            w.u8(self.version)?;
            w.u16(self.flags)?;
            w.u32(self.count)?;
            w.u64(self.size)?;
            w.str(&self.name)?;
            w.bytes(&self.blob)?;
            w.sections(|s| {
                s.section(2, |w| self.inner.write(w))?;
                if let Some(tags) = &self.tags {
                    s.section(4, |w| w.bytes(tags))?;
                }
                if let Some(note) = &self.note {
                    s.section(7, |w| w.str(note))?;
                }
                Ok(())
            })
        })
    }

    /// Décode `bytes`, qui doit être exactement l'encodage de la valeur.
    ///
    /// # Errors
    /// Les refus de l'encodage canonique.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        canon::decode(bytes, |r| {
            let version = r.u8()?;
            let flags = r.u16()?;
            let count = r.u32()?;
            let size = r.u64()?;
            let name = r.str()?.to_owned();
            let blob = r.bytes()?.to_vec();
            r.sections(|s| {
                let inner = s.required(2, Inner::read)?;
                let tags = s.section(4, |r| r.bytes().map(<[u8]>::to_vec))?;
                let note = s.section(7, |r| r.str().map(str::to_owned))?;
                Ok(Self {
                    version,
                    flags,
                    count,
                    size,
                    name,
                    blob,
                    inner,
                    tags,
                    note,
                })
            })
        })
    }

    /// Valeur quelconque tirée de `rng` (chaînes avec des caractères de 1
    /// à 4 octets, champs facultatifs présents ou non, valeurs extrêmes).
    pub fn arbitrary(rng: &mut Rng) -> Self {
        Self {
            version: rng.byte(),
            flags: extreme(rng, u64::from(u16::MAX)).try_into().unwrap_or(0),
            count: extreme(rng, u64::from(u32::MAX)).try_into().unwrap_or(0),
            size: extreme(rng, u64::MAX),
            name: text(rng),
            blob: bytes(rng),
            inner: Inner {
                id: extreme(rng, u64::MAX),
                label: text(rng),
                deep: rng
                    .one_in(2)
                    .then(|| extreme(rng, u64::from(u32::MAX)).try_into().unwrap_or(0)),
                extra: rng.one_in(2).then(|| bytes(rng)),
            },
            tags: rng.one_in(2).then(|| bytes(rng)),
            note: rng.one_in(2).then(|| text(rng)),
        }
    }
}

/// Entier jusqu'à `max`, souvent une borne (0, 1, `max`, `max - 1`).
fn extreme(rng: &mut Rng, max: u64) -> u64 {
    match rng.below(6) {
        0 => 0,
        1 => 1,
        2 => max,
        3 => max.saturating_sub(1),
        _ => rng.next_u64() & max,
    }
}

/// Octets quelconques, de 0 à 40.
fn bytes(rng: &mut Rng) -> Vec<u8> {
    let len = rng.index(41);
    rng.bytes(len)
}

/// Chaîne de 0 à 12 caractères d'une à quatre unités UTF-8.
fn text(rng: &mut Rng) -> String {
    const CHARS: [char; 8] = ['a', 'Z', '0', '.', 'é', 'ß', '€', '𝄞'];
    let len = rng.index(13);
    (0..len).map(|_| rng.pick(&CHARS, 'a')).collect()
}
