//! Реестр установленных плагинов и их разрешений.
//!
//! Прототип: набор плагинов задан в коде. Установка, включение и отключение,
//! чтение manifest — задачи 8.1–8.3.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::PluginId;

/// Разрешение (capability), которое плагин получает при установке.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Capability {
    /// Чтение состояния шлюза.
    GatewayRead,
}

impl Capability {
    /// Имя разрешения в manifest (`gateway.read`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GatewayRead => "gateway.read",
        }
    }
}

/// Запись реестра о плагине.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginEntry {
    /// ID плагина.
    pub id: PluginId,
    /// Выданные разрешения.
    pub capabilities: BTreeSet<Capability>,
    /// Включён ли плагин.
    pub enabled: bool,
}

/// Реестр плагинов.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    entries: BTreeMap<PluginId, PluginEntry>,
}

impl Registry {
    /// Пустой реестр.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Реестр прототипа (задача 1.6):
    /// - `probe` — зонд изоляции без разрешений;
    /// - `sample-audit` — пример с разрешением `gateway.read`.
    ///
    /// # Panics
    /// Не паникует: ID заданы константами корректного формата.
    #[must_use]
    pub fn prototype() -> Self {
        let mut registry = Self::new();
        for (id, caps) in [
            ("probe", &[][..]),
            ("sample-audit", &[Capability::GatewayRead][..]),
        ] {
            let id = PluginId::parse(id).expect("ID прототипа корректен");
            registry.insert(PluginEntry {
                id,
                capabilities: caps.iter().copied().collect(),
                enabled: true,
            });
        }
        registry
    }

    /// Добавляет или заменяет запись.
    pub fn insert(&mut self, entry: PluginEntry) {
        self.entries.insert(entry.id.clone(), entry);
    }

    /// Запись о плагине, если он установлен.
    #[must_use]
    pub fn get(&self, id: &PluginId) -> Option<&PluginEntry> {
        self.entries.get(id)
    }
}
