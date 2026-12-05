//! Экспоненциальная задержка переподключения (spec `gateway-session`).
//!
//! Номинальная задержка удваивается с каждой попыткой от 1 до 60 секунд,
//! фактическая отличается от номинальной на случайную долю до ±20%, чтобы
//! клиенты не переподключались к шлюзу одновременно.

use std::time::Duration;

/// Параметры задержки переподключения.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Backoff {
    /// Номинальная задержка перед первой попыткой.
    pub initial: Duration,
    /// Наибольшая номинальная задержка.
    pub max: Duration,
    /// Доля случайного разброса (0.2 — ±20%).
    pub jitter: f64,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            initial: Duration::from_secs(1),
            max: Duration::from_secs(60),
            jitter: 0.2,
        }
    }
}

impl Backoff {
    /// Номинальная задержка перед попыткой `attempt` (с нуля): `initial · 2^attempt`,
    /// не больше `max`.
    #[must_use]
    pub fn nominal(&self, attempt: u32) -> Duration {
        let factor = 1_u32.checked_shl(attempt).unwrap_or(u32::MAX);
        self.initial.saturating_mul(factor).min(self.max)
    }

    /// Фактическая задержка: номинальная с разбросом. `unit` — случайное
    /// число из `[-1, 1]` (значения вне диапазона приводятся к нему).
    #[must_use]
    pub fn delay(&self, attempt: u32, unit: f64) -> Duration {
        let unit = if unit.is_finite() {
            unit.clamp(-1.0, 1.0)
        } else {
            0.0
        };
        let jitter = if self.jitter.is_finite() {
            self.jitter.clamp(0.0, 1.0)
        } else {
            0.0
        };
        self.nominal(attempt).mul_f64(1.0 + jitter * unit)
    }
}

/// Случайное число из `[-1, 1)` для разброса задержки.
#[must_use]
pub fn random_unit() -> f64 {
    fastrand::f64().mul_add(2.0, -1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nominal_doubles_from_one_to_sixty_seconds() {
        let backoff = Backoff::default();
        let secs: Vec<u64> = (0..10).map(|n| backoff.nominal(n).as_secs()).collect();
        assert_eq!(secs, [1, 2, 4, 8, 16, 32, 60, 60, 60, 60]);
        assert_eq!(backoff.nominal(u32::MAX), Duration::from_secs(60));
    }

    #[test]
    fn jitter_is_twenty_percent_both_ways() {
        let backoff = Backoff::default();
        assert_eq!(backoff.delay(3, -1.0), Duration::from_millis(6400));
        assert_eq!(backoff.delay(3, 0.0), Duration::from_secs(8));
        assert_eq!(backoff.delay(3, 1.0), Duration::from_millis(9600));
        assert_eq!(backoff.delay(10, 1.0), Duration::from_secs(72));
        assert_eq!(backoff.delay(0, -1.0), Duration::from_millis(800));
        // Вне диапазона и не число — к границам и к номиналу.
        assert_eq!(backoff.delay(3, 5.0), Duration::from_millis(9600));
        assert_eq!(backoff.delay(3, f64::NAN), Duration::from_secs(8));
    }

    #[test]
    fn random_delays_stay_within_bounds() {
        let backoff = Backoff::default();
        for attempt in 0..8 {
            let nominal = backoff.nominal(attempt).as_secs_f64();
            for _ in 0..1000 {
                let unit = random_unit();
                assert!((-1.0..1.0).contains(&unit), "{unit}");
                let delay = backoff.delay(attempt, unit).as_secs_f64();
                assert!(delay >= nominal * 0.8 - 1e-9, "{attempt}: {delay}");
                assert!(delay <= nominal * 1.2 + 1e-9, "{attempt}: {delay}");
            }
        }
    }
}
