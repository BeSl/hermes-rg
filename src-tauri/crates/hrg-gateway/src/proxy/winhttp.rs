//! Системный прокси Windows через WinHTTP: PAC, WPAD и статические настройки
//! текущего пользователя.
//!
//! Единственное место крейта с `unsafe`: вызовы WinHTTP (FFI).

#![allow(unsafe_code)]

use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_NAMED_PROXY, WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_AUTO_DETECT_TYPE_DHCP,
    WINHTTP_AUTO_DETECT_TYPE_DNS_A, WINHTTP_AUTOPROXY_AUTO_DETECT, WINHTTP_AUTOPROXY_CONFIG_URL,
    WINHTTP_AUTOPROXY_OPTIONS, WINHTTP_CURRENT_USER_IE_PROXY_CONFIG, WINHTTP_PROXY_INFO,
    WinHttpCloseHandle, WinHttpGetIEProxyConfigForCurrentUser, WinHttpGetProxyForUrl, WinHttpOpen,
    WinHttpSetTimeouts,
};

use crate::CLIENT_NAME;

/// Прокси для URL: список WinHTTP и исключения.
#[derive(Debug)]
pub(super) struct SystemProxy {
    pub(super) proxy: String,
    pub(super) bypass: Option<String>,
}

/// Прокси для `url`; `None` — напрямую.
///
/// Сначала PAC/WPAD (если включены); при их сбое — статический прокси, как
/// рекомендует документация WinHTTP. Блокирующий вызов.
pub(super) fn proxy_for_url(url: &str, timeout: Duration) -> Option<SystemProxy> {
    let mut ie = WINHTTP_CURRENT_USER_IE_PROXY_CONFIG::default();
    // SAFETY: `ie` — инициализированная структура, WinHTTP только пишет в неё.
    let ok = unsafe { WinHttpGetIEProxyConfigForCurrentUser(&raw mut ie) } != 0;
    if !ok {
        return None;
    }
    let auto_detect = ie.fAutoDetect != 0;
    let pac = take(ie.lpszAutoConfigUrl);
    let proxy = take(ie.lpszProxy);
    let bypass = take(ie.lpszProxyBypass);

    if (auto_detect || pac.is_some())
        && let Some(found) = auto_proxy(url, auto_detect, pac.as_deref(), timeout)
    {
        return found;
    }
    proxy.map(|proxy| SystemProxy { proxy, bypass })
}

/// PAC/WPAD. Внешний `None` — сбой (переход к статическим настройкам),
/// внутренний `None` — напрямую.
fn auto_proxy(
    url: &str,
    auto_detect: bool,
    pac: Option<&str>,
    timeout: Duration,
) -> Option<Option<SystemProxy>> {
    let agent = wide(CLIENT_NAME);
    // SAFETY: `agent` — строка с NUL, живёт до конца вызова; NULL допустим для
    // имени прокси и списка исключений.
    let handle = unsafe {
        WinHttpOpen(
            agent.as_ptr(),
            WINHTTP_ACCESS_TYPE_NO_PROXY,
            ptr::null(),
            ptr::null(),
            0,
        )
    };
    if handle.is_null() {
        return None;
    }
    let session = Session(handle);
    let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
    // SAFETY: `session.0` — открытый дескриптор сессии.
    unsafe { WinHttpSetTimeouts(session.0, ms, ms, ms, ms) };

    let url = wide(url);
    let pac = pac.map(wide);
    let mut options = WINHTTP_AUTOPROXY_OPTIONS {
        fAutoLogonIfChallenged: 1,
        ..WINHTTP_AUTOPROXY_OPTIONS::default()
    };
    if auto_detect {
        options.dwFlags |= WINHTTP_AUTOPROXY_AUTO_DETECT;
        options.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
    }
    if let Some(pac) = &pac {
        options.dwFlags |= WINHTTP_AUTOPROXY_CONFIG_URL;
        options.lpszAutoConfigUrl = pac.as_ptr();
    }
    let mut info = WINHTTP_PROXY_INFO::default();
    // SAFETY: строки с NUL живут до конца вызова, структуры инициализированы.
    let ok =
        unsafe { WinHttpGetProxyForUrl(session.0, url.as_ptr(), &raw mut options, &raw mut info) }
            != 0;
    if !ok {
        return None;
    }
    let proxy = take(info.lpszProxy);
    let bypass = take(info.lpszProxyBypass);
    Some(if info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY {
        proxy.map(|proxy| SystemProxy { proxy, bypass })
    } else {
        None
    })
}

/// Дескриптор сессии WinHTTP.
struct Session(*mut core::ffi::c_void);

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: дескриптор открыт `WinHttpOpen` и закрывается один раз.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Строка WinHTTP (NUL-terminated, выделена `GlobalAlloc`); освобождает её.
fn take(value: *mut u16) -> Option<String> {
    if value.is_null() {
        return None;
    }
    // SAFETY: WinHTTP возвращает строку UTF-16 с завершающим NUL.
    let text = unsafe {
        let mut len = 0;
        while *value.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(value, len))
    };
    // SAFETY: память выделена WinHTTP через `GlobalAlloc` и освобождается один раз.
    unsafe { GlobalFree(value.cast()) };
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_current_user_settings_without_crashing() {
        // Результат зависит от машины; проверяется, что вызовы и освобождение
        // памяти не падают.
        let _ = proxy_for_url("https://gw.example.com/", Duration::from_secs(2));
    }
}
