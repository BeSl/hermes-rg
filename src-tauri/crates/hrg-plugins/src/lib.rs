//! Реестр плагинов, проверка manifest и подписей, брокер возможностей (design.md D8, D9).
//!
//! Сейчас здесь прототип изоляции из задачи 1.6 (`docs/adr/0001-plugin-isolation.md`):
//! - [`id`] — формат ID плагина;
//! - [`registry`] — реестр с разрешениями (пока статический, полноценный — задача 8.3);
//! - [`protocol`] — раздача файлов плагина по схеме `hrgplugin` со строгой CSP;
//! - [`broker`] — проверка вызовов плагина в Rust.

#![forbid(unsafe_code)]

pub mod broker;
pub mod id;
pub mod protocol;
pub mod registry;

pub use broker::{Broker, BrokerError, BrokerErrorCode};
pub use id::PluginId;
pub use registry::{Capability, PluginEntry, Registry};
