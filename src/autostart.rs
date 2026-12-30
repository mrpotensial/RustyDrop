//! Windows startup Run entry management (`--uninstall` cleans it up cleanly).

use windows::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteValueW, RegSetValueExW,
};
use windows::core::PCWSTR;

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "RustyDrop";

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn sync_run_entry(enable: bool) {
    if !enable {
        remove_run_entry();
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let cmd = format!("\"{}\" --background", exe.display());
    let key_w = to_wide(RUN_KEY);
    let val_w = to_wide(RUN_VALUE);
    let data_w = to_wide(&cmd);
    let bytes = unsafe {
        std::slice::from_raw_parts(data_w.as_ptr() as *const u8, data_w.len() * size_of::<u16>())
    };
    let mut hkey = HKEY::default();
    if unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(key_w.as_ptr()),
            None,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    }
    .is_ok()
    {
        let _ = unsafe { RegSetValueExW(hkey, PCWSTR(val_w.as_ptr()), None, REG_SZ, Some(bytes)) };
        let _ = unsafe { RegCloseKey(hkey) };
    }
}

pub fn remove_run_entry() {
    let key_w = to_wide(RUN_KEY);
    let val_w = to_wide(RUN_VALUE);
    let mut hkey = HKEY::default();
    if unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(key_w.as_ptr()),
            None,
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut hkey,
            None,
        )
    }
    .is_ok()
    {
        let _ = unsafe { RegDeleteValueW(hkey, PCWSTR(val_w.as_ptr())) };
        let _ = unsafe { RegCloseKey(hkey) };
    }
}
