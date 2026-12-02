// SPDX-License-Identifier: MIT
// Shared implementation from Edge P10 portable admission; retain MIT attribution.
//! Opt-in JSMT/1 portable admission. Does not change existing receipt bytes.
use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use std::{collections::BTreeSet, fmt};

struct Strict;
impl<'de> Deserialize<'de> for Strict {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(StrictVisitor)
    }
}
struct StrictVisitor;
impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Strict;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("duplicate-free JSON in the portable numeric domain")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Strict, E> {
        Ok(Strict)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Strict, E> {
        Ok(Strict)
    }
    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Strict, E> {
        if v > i64::MAX as u64 {
            Err(E::custom("portable_integer_range"))
        } else {
            Ok(Strict)
        }
    }
    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Strict, E> {
        // Conservative exact dyadic grid; no exponent-format thresholds.
        // Larger integers remain admissible as integer tokens (sequence/nanos).
        if !v.is_finite() || v.abs() > 1_048_576.0 || (v * 256.0).fract() != 0.0 {
            Err(E::custom("portable_float_range"))
        } else {
            Ok(Strict)
        }
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Strict, E> {
        Ok(Strict)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Strict, E> {
        Ok(Strict)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
        while a.next_element::<Strict>()?.is_some() {}
        Ok(Strict)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Strict, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = a.next_key::<String>()? {
            if !seen.insert(key) {
                return Err(de::Error::custom("duplicate_json_key"));
            }
            a.next_value::<Strict>()?;
        }
        Ok(Strict)
    }
}
pub(crate) fn check(raw: &[u8]) -> Result<(), String> {
    if raw.is_empty() || raw.len() > super::MAX_BODY {
        return Err("payload_bounds".into());
    }
    serde_json::from_slice::<Strict>(raw).map_err(|_| String::from("portable_json"))?;
    Ok(())
}
