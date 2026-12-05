//! Общие значения журнала аудита (spec `audit-log`).

use serde::{Deserialize, Serialize};
use specta::Type;

/// Инициатор действий оператора; у плагинов инициатор — ID плагина.
pub const INITIATOR_USER: &str = "user";

/// Типы действий в журнале аудита.
pub mod action {
    /// Создание профиля шлюза.
    pub const PROFILE_CREATE: &str = "profile.create";
    /// Изменение профиля шлюза.
    pub const PROFILE_UPDATE: &str = "profile.update";
    /// Удаление профиля шлюза.
    pub const PROFILE_DELETE: &str = "profile.delete";
    /// Создание профиля импортом из Hermes Desktop.
    pub const PROFILE_IMPORT: &str = "profile.import";
}

/// Итог действия.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Type)]
#[serde(rename_all = "lowercase")]
pub enum AuditOutcome {
    /// Выполнено.
    Succeeded,
    /// Ошибка.
    Failed,
    /// Отклонено политикой или брокером возможностей.
    Denied,
    /// Итог неизвестен (например, обрыв связи после отправки команды).
    Unknown,
}

impl AuditOutcome {
    /// Все итоги.
    pub const ALL: &'static [Self] = &[Self::Succeeded, Self::Failed, Self::Denied, Self::Unknown];

    /// Имя итога в журнале.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Denied => "denied",
            Self::Unknown => "unknown",
        }
    }

    /// Итог по имени.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|o| o.as_str() == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcome_names_round_trip() {
        for outcome in AuditOutcome::ALL {
            assert_eq!(AuditOutcome::parse(outcome.as_str()), Some(*outcome));
            let json = serde_json::to_value(outcome).expect("serialize");
            assert_eq!(json, outcome.as_str());
        }
        assert_eq!(AuditOutcome::parse("ok"), None);
    }
}
