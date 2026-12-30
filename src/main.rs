#![windows_subsystem = "windows"]

mod autostart;
mod discovery;
mod look;
mod pdf;
mod sandbox;
mod security;
mod server;
mod settings;

use std::sync::Arc;
use tokio::sync::Mutex;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DispatchMessageW, GetCursorPos, GetMessageW, HICON, ICONINFO, IDI_APPLICATION,
    LoadIconW, MENU_ITEM_FLAGS, MF_SEPARATOR, MF_STRING, MSG, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RETURNCMD, TrackPopupMenu,
    TranslateMessage, WM_DESTROY, WM_LBUTTONDBLCLK, WM_RBUTTONUP, WNDCLASSW,
};
use windows::core::{PCWSTR, w};

const WM_TRAY: u32 = 0x8001;
const IDM_OPEN: usize = 101;
const IDM_TOGGLE_SERVER: usize = 102;
const IDM_COPY_LINK: usize = 103;
const IDM_QUIT: usize = 104;

static mut HOST_URL_GLOBAL: Option<String> = None;
static mut RUNTIME_HANDLE: Option<tokio::runtime::Handle> = None;
static mut SHARED_STATE: Option<server::SharedState> = None;

/// Builds a crisp 32x32 ARGB rounded blue gradient tray icon with a white drop arrow.
fn create_tray_icon() -> HICON {
    const S: usize = 32;
    let mut pixels = vec![0u32; S * S];
    let dist_to_seg = |px: f32, py: f32, x1: f32, y1: f32, x2: f32, y2: f32| -> f32 {
        let dx = x2 - x1;
        let dy = y2 - y1;
        let len_sq = dx * dx + dy * dy;
        let t = if len_sq > 0.0 {
            (((px - x1) * dx + (py - y1) * dy) / len_sq).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let cx = x1 + t * dx;
        let cy = y1 + t * dy;
        ((px - cx) * (px - cx) + (py - cy) * (py - cy)).sqrt()
    };

    for y in 0..S {
        for x in 0..S {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            // Rounded square SDF (center 16,16, half-size 14.5, radius 7.5)
            let qx = (fx - 16.0).abs() - 7.0;
            let qy = (fy - 16.0).abs() - 7.0;
            let ox = qx.max(0.0);
            let oy = qy.max(0.0);
            let sd = (ox * ox + oy * oy).sqrt() + qx.max(qy).min(0.0) - 7.5;
            let bg_a = (0.5 - sd).clamp(0.0, 1.0);
            if bg_a <= 0.0 {
                continue;
            }
            // Blue gradient (#60A5FA -> #2563EB)
            let t = ((fx + fy) / (S as f32 * 2.0)).clamp(0.0, 1.0);
            let mut r = 96.0 * (1.0 - t) + 37.0 * t;
            let mut g = 165.0 * (1.0 - t) + 99.0 * t;
            let mut b = 250.0 * (1.0 - t) + 235.0 * t;

            // Crisp white drop arrow + base line
            let d1 = dist_to_seg(fx, fy, 16.0, 7.5, 16.0, 19.5);
            let d2 = dist_to_seg(fx, fy, 10.5, 14.5, 16.0, 20.0);
            let d3 = dist_to_seg(fx, fy, 21.5, 14.5, 16.0, 20.0);
            let d4 = dist_to_seg(fx, fy, 9.5, 23.8, 22.5, 23.8);
            let d = d1.min(d2).min(d3).min(d4);
            let fg_a = (1.65 - d).clamp(0.0, 1.0);
            r = r * (1.0 - fg_a) + 255.0 * fg_a;
            g = g * (1.0 - fg_a) + 255.0 * fg_a;
            b = b * (1.0 - fg_a) + 255.0 * fg_a;

            let a8 = (bg_a * 255.0).round() as u32;
            let r8 = (r * bg_a).round() as u32;
            let g8 = (g * bg_a).round() as u32;
            let b8 = (b * bg_a).round() as u32;
            pixels[y * S + x] = (a8 << 24) | (r8 << 16) | (g8 << 8) | b8;
        }
    }

    unsafe {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: S as i32,
                biHeight: -(S as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let Ok(color_bmp) = CreateDIBSection(None, &bmi, DIB_RGB_COLORS, &mut bits, None, 0) else {
            return LoadIconW(None, IDI_APPLICATION).unwrap_or_default();
        };
        if !bits.is_null() {
            std::ptr::copy_nonoverlapping(pixels.as_ptr() as *const u8, bits as *mut u8, S * S * 4);
        }
        let mask_bytes = [0u8; S * S / 8];
        let mask_bmp = CreateBitmap(S as i32, S as i32, 1, 1, Some(mask_bytes.as_ptr() as *const _));
        let info = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp,
            hbmColor: color_bmp,
        };
        let hicon = CreateIconIndirect(&info).unwrap_or_else(|_| LoadIconW(None, IDI_APPLICATION).unwrap_or_default());
        let _ = DeleteObject(color_bmp.into());
        let _ = DeleteObject(mask_bmp.into());
        hicon
    }
}

fn open_host_window(url: &str) {
    // Prefer Edge app-mode for a clean frameless desktop window; fall back to default browser.
    let edge_candidates = [
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    ];
    for edge in edge_candidates {
        if std::path::Path::new(edge).is_file() {
            let arg = format!("--app={url}");
            if std::process::Command::new(edge).arg(arg).arg("--window-size=1100,760").spawn().is_ok() {
                return;
            }
        }
    }
    let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn();
}

unsafe extern "system" fn tray_wnd_proc(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    match msg {
        WM_TRAY => {
            let event = (lp.0 & 0xFFFF) as u32;
            if event == WM_LBUTTONDBLCLK {
                let url = unsafe { (*std::ptr::addr_of!(HOST_URL_GLOBAL)).clone() };
                if let Some(u) = url {
                    open_host_window(&u);
                }
            } else if event == WM_RBUTTONUP {
                let Ok(menu) = (unsafe { CreatePopupMenu() }) else { return LRESULT(0) };
                let is_running = unsafe {
                    if let (Some(rt), Some(st)) = (
                        (*std::ptr::addr_of!(RUNTIME_HANDLE)).as_ref(),
                        (*std::ptr::addr_of!(SHARED_STATE)).as_ref(),
                    ) {
                        rt.block_on(async { st.lock().await.lan_running })
                    } else {
                        false
                    }
                };
                let open_w = w!("Open RustyDrop");
                let tog_w = if is_running { w!("Stop Server") } else { w!("Start Server") };
                let copy_w = w!("Copy Share Link");
                let quit_w = w!("Quit");
                unsafe {
                    let _ = AppendMenuW(menu, MENU_ITEM_FLAGS(MF_STRING.0), IDM_OPEN, open_w);
                    let _ = AppendMenuW(menu, MENU_ITEM_FLAGS(MF_STRING.0), IDM_TOGGLE_SERVER, tog_w);
                    if is_running {
                        let _ = AppendMenuW(menu, MENU_ITEM_FLAGS(MF_STRING.0), IDM_COPY_LINK, copy_w);
                    }
                    let _ = AppendMenuW(menu, MENU_ITEM_FLAGS(MF_SEPARATOR.0), 0, PCWSTR::null());
                    let _ = AppendMenuW(menu, MENU_ITEM_FLAGS(MF_STRING.0), IDM_QUIT, quit_w);
                }
                let mut pt = POINT::default();
                let _ = unsafe { GetCursorPos(&mut pt) };
                let _ = unsafe { SetForegroundWindow(hwnd) };
                let cmd = unsafe {
                    TrackPopupMenu(menu, TPM_RETURNCMD | TPM_BOTTOMALIGN | TPM_LEFTALIGN, pt.x, pt.y, None, hwnd, None).0
                        as usize
                };
                let _ = unsafe { DestroyMenu(menu) };
                match cmd {
                    IDM_OPEN => {
                        let url = unsafe { (*std::ptr::addr_of!(HOST_URL_GLOBAL)).clone() };
                        if let Some(u) = url {
                            open_host_window(&u);
                        }
                    }
                    IDM_TOGGLE_SERVER => unsafe {
                        if let (Some(rt), Some(st)) = (
                            (*std::ptr::addr_of!(RUNTIME_HANDLE)).as_ref(),
                            (*std::ptr::addr_of!(SHARED_STATE)).as_ref(),
                        ) {
                            let st_c = st.clone();
                            rt.spawn(async move {
                                if is_running {
                                    server::stop_lan_server(st_c).await;
                                } else {
                                    let _ = server::start_lan_server(st_c).await;
                                }
                            });
                        }
                    },
                    IDM_COPY_LINK => unsafe {
                        if let (Some(rt), Some(st)) = (
                            (*std::ptr::addr_of!(RUNTIME_HANDLE)).as_ref(),
                            (*std::ptr::addr_of!(SHARED_STATE)).as_ref(),
                        ) {
                            let url = rt.block_on(async { st.lock().await.share_url() });
                            let _ = std::process::Command::new("clip")
                                .stdin(std::process::Stdio::piped())
                                .spawn()
                                .and_then(|mut child| {
                                    use std::io::Write;
                                    if let Some(mut s) = child.stdin.take() {
                                        let _ = s.write_all(url.as_bytes());
                                    }
                                    child.wait()
                                });
                        }
                    },
                    IDM_QUIT => unsafe { PostQuitMessage(0) },
                    _ => {}
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wp, lp) },
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.iter().any(|a| a == "--uninstall") {
        autostart::remove_run_entry();
        return;
    }

    let mut theme_override: Option<String> = None;
    let mut background = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--theme" => {
                if let Some(v) = args.get(i + 1) {
                    theme_override = Some(v.clone());
                    i += 1;
                }
            }
            "--background" => background = true,
            _ => {}
        }
        i += 1;
    }

    let cfg = settings::load();
    if cfg.start_with_windows {
        autostart::sync_run_entry(true);
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let host_secret = security::random_token_128();
    let state: server::SharedState = Arc::new(Mutex::new(server::AppState {
        settings: cfg,
        look: look::load(theme_override.as_deref()),
        theme_override,
        host_secret: host_secret.clone(),
        host_port: 0,
        lan_ip: security::local_lan_ip(),
        lan_running: false,
        lan_token: security::random_token_128(),
        pin: security::random_pin_6(),
        expire_at: None,
        lan_shutdown: None,
        auth: security::AuthState::default(),
        incoming: Vec::new(),
        next_incoming_id: 1,
        discovery: None,
    }));

    let host_port = rt
        .block_on(server::start_host_server(state.clone()))
        .expect("start host server");
    let host_url = format!("http://127.0.0.1:{host_port}/host/{host_secret}");

    unsafe {
        HOST_URL_GLOBAL = Some(host_url.clone());
        RUNTIME_HANDLE = Some(rt.handle().clone());
        SHARED_STATE = Some(state.clone());
    }

    if !background {
        open_host_window(&host_url);
    }

    // Native hidden message window + System Tray icon
    let hinst = unsafe { GetModuleHandleW(None).expect("GetModuleHandleW") };
    let class = w!("RustyDropTray");
    unsafe {
        RegisterClassW(&WNDCLASSW {
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: hinst.into(),
            lpszClassName: class,
            ..Default::default()
        });
    }
    let hwnd = unsafe {
        CreateWindowExW(Default::default(), class, w!("RustyDrop"), Default::default(), 0, 0, 0, 0, None, None, Some(hinst.into()), None)
            .expect("tray hwnd")
    };

    let mut nid = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAY,
        hIcon: create_tray_icon(),
        ..Default::default()
    };
    let tip: Vec<u16> = "RustyDrop — LAN Drop & Shared Folders".encode_utf16().collect();
    for (dst, &src) in nid.szTip.iter_mut().zip(tip.iter()) {
        *dst = src;
    }
    let _ = unsafe { Shell_NotifyIconW(NIM_ADD, &nid) };

    let mut msg = MSG::default();
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
    }
    rt.block_on(server::stop_lan_server(state));
}
