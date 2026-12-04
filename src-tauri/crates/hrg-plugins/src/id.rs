//! Идентификатор плагина.
//!
//! ID входит в путь URL (`/<id>/…`) и в CSP, поэтому формат намеренно узкий:
//! 1–64 символа `a-z`, `0-9` и `-`, начинается с буквы, без `--` и `-` в конце.

use std::fmt;

/// Максимальная длина ID плагина.
pub const MAX_LEN: usize = 64;

/// Проверенный ID плагина.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PluginId(String);

/// ID плагина не соответствует формату.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPluginId;

impl fmt::Display for InvalidPluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ID плагина должен состоять из a-z, 0-9 и '-' и начинаться с буквы")
    }
}

impl std::error::Error for InvalidPluginId {}

impl PluginId {
    /// Проверяет строку и возвращает ID.
    ///
    /// # Errors
    /// [`InvalidPluginId`], если строка не соответствует формату.
    pub fn parse(s: &str) -> Result<Self, InvalidPluginId> {
        let bytes = s.as_bytes();
        let valid_chars = bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-');
        let ok = !s.is_empty()
            && s.len() <= MAX_LEN
            && valid_chars
            && bytes[0].is_ascii_lowercase()
            && !s.ends_with('-')
            && !s.contains("--");
        if ok {
            Ok(Self(s.to_owned()))
        } else {
            Err(InvalidPluginId)
        }
    }

    /// Строковое представление ID.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PluginId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_ids() {
        for id in ["probe", "sample-audit", "a", "a1-b2", &"a".repeat(MAX_LEN)] {
            assert!(PluginId::parse(id).is_ok(), "{id}");
        }
    }

    #[test]
    fn rejects_invalid_ids() {
        let too_long = "a".repeat(MAX_LEN + 1);
        for id in [
            "",
            "1abc",
            "-abc",
            "abc-",
            "a--b",
            "ABC",
            "a.b",
            "a/b",
            "..",
            "a b",
            "плагин",
            &too_long,
        ] {
            assert!(PluginId::parse(id).is_err(), "{id:?}");
        }
    }
}
