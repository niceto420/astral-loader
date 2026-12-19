#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
#[allow(dead_code)]
mod embedded_jvm;
mod hwid;
mod launcher;
#[allow(dead_code)]
mod mc_runtime;
mod security;
mod theme;

use api::{AuthResponse, BackendApi};
use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, Margin, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Vec2,
};
use hwid::HardwareSnapshot;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use theme::{
    approach, build_app_icon, font_bold, font_regular, font_semibold, format_license_time_left,
    in_out_cubic, lerp_color, paint_banner_stars, paint_flow_logo, paint_h_gradient_rect,
    paint_icon_close, paint_icon_eye, paint_icon_minimize, paint_icon_play, paint_icon_sliders,
    paint_minecraft_icon, snap_pos, with_alpha, ACCENT_LEFT, ACCENT_RIGHT, BANNER_H, BTN_RADIUS,
    CTRL_BG, CTRL_HOVER, CTRL_RADIUS, GROUP_BG, GROUP_BORDER, GROUP_HDR_BG, GROUP_RADIUS, SHELL_BG,
    STATUS_ERR, TEXT_LABEL, TEXT_MUTED, TEXT_OFF, TEXT_ON, WIN_RADIUS,
};

const WIN_W: f32 = 424.0;
const LOGIN_MSG_SLOT_H: f32 = 35.0;
const WIN_H_LOGIN: f32 = 351.0;
const WIN_H_CONFIG: f32 = 257.0;
const WIN_H_DASHBOARD: f32 = 416.0;
const CLIENT_VERSION: &str = "26.4.1";
const OPEN_DURATION: f32 = 0.18;
const VIEW_TRANSITION_DURATION: f32 = 0.28;
const PROGRESS_ANIM_DURATION: f32 = 0.45;
const AUTO_CLOSE_DELAY_MS: u64 = 900;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveView {
    Login,
    Dashboard,
    Launching,
    Config,
}

#[cfg(not(debug_assertions))]
#[cfg(windows)]
fn show_error_dialog(title: &str, message: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        MessageBoxW, MB_ICONERROR, MB_OK, MB_SETFOREGROUND, MB_TOPMOST,
    };
    let title_w: Vec<u16> = title.encode_utf16().chain(std::iter::once(0)).collect();
    let msg_w: Vec<u16> = message.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        MessageBoxW(
            std::ptr::null_mut(),
            msg_w.as_ptr(),
            title_w.as_ptr(),
            MB_OK | MB_ICONERROR | MB_SETFOREGROUND | MB_TOPMOST,
        );
    }
}

#[cfg(not(debug_assertions))]
#[cfg(not(windows))]
fn show_error_dialog(title: &str, message: &str) {
    eprintln!("[{title}] {message}");
}

#[cfg(not(debug_assertions))]
fn ensure_period(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() {
        String::new()
    } else if t.ends_with('.') || t.ends_with('!') || t.ends_with('?') {
        t.to_string()
    } else {
        format!("{t}.")
    }
}

#[cfg(not(debug_assertions))]
fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix) {
        Some(s[prefix.len()..].trim())
    } else {
        None
    }
}

#[cfg(not(debug_assertions))]
fn format_auth_error_dialog(raw: &str) -> (&'static str, String) {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();

    let body = if lower.contains("hwid mismatch") {
        "Hardware ID mismatch.\n\nContact support to request an HWID reset.".to_string()
    } else if lower.contains("hardware is blacklisted") {
        "Your hardware has been blacklisted.\n\nContact support if you believe this is a mistake."
            .to_string()
    } else if lower.contains("concurrent login") {
        "Your account has been locked for security review.\nReason: Concurrent login from another device.\n\nContact support if you believe this is a mistake."
            .to_string()
    } else if lower.contains("account locked") {
        let reason = strip_prefix_ci(trimmed, "account locked for security review:")
            .or_else(|| strip_prefix_ci(trimmed, "account locked:"))
            .filter(|r| !r.is_empty());
        match reason {
            Some(r) => format!(
                "Your account has been locked for security review.\nReason: {}\n\nContact support if you believe this is a mistake.",
                ensure_period(r)
            ),
            None => "Your account has been locked for security review.\n\nContact support for assistance."
                .to_string(),
        }
    } else if lower.contains("account banned") || lower.contains("banned") {
        let reason = strip_prefix_ci(trimmed, "account banned:")
            .or_else(|| strip_prefix_ci(trimmed, "banned:"))
            .filter(|r| !r.is_empty());
        match reason {
            Some(r) => format!(
                "Your account has been banned.\nReason: {}\n\nContact support if you believe this is a mistake.",
                ensure_period(r)
            ),
            None => "Your account has been banned.\n\nContact support if you believe this is a mistake."
                .to_string(),
        }
    } else if lower.contains("subscription has expired") || lower.contains("expired") {
        "Your subscription has expired.\n\nRenew or redeem a new license key on astral.cc."
            .to_string()
    } else if lower.contains("no active license") {
        "You don't have an active subscription.\n\nPurchase or redeem a license key on astral.cc."
            .to_string()
    } else if lower.contains("loader token") || lower.contains("revoked") {
        "This loader session is no longer valid.\n\nPlease re-download the loader from astral.cc."
            .to_string()
    } else if lower.contains("maintenance") {
        "Astral is currently under maintenance.\n\nPlease try again later.".to_string()
    } else if lower.contains("outdated") {
        "This loader version is outdated.\n\nPlease re-download the loader from astral.cc."
            .to_string()
    } else if lower.contains("error sending request")
        || lower.contains("connection")
        || lower.contains("timed out")
        || lower.contains("dns")
    {
        "Could not connect to the Astral servers.\n\nCheck your internet connection and try again."
            .to_string()
    } else {
        ensure_period(trimmed)
    };

    ("astral", body)
}

fn resolve_startup_config() -> (String, String, Option<String>) {
    let embedded = security::read_embedded_config();
    let backend_url = std::env::var("ASTRAL_BACKEND_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            embedded
                .as_ref()
                .and_then(|c| c.backend_url.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            option_env!("ASTRAL_BACKEND_URL")
                .filter(|s| !s.trim().is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "https://golden-enhanced-empirical-caution.trycloudflare.com".to_string());
    let pinned_pubkey = std::env::var("ASTRAL_PUBKEY_HEX")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            embedded
                .as_ref()
                .and_then(|c| c.pinned_pubkey.clone())
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| security::compile_time_pinned_pubkey().map(str::to_string))
        .unwrap_or_default();
    let loader_token = std::env::var("ASTRAL_LOADER_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            embedded
                .as_ref()
                .and_then(|c| c.loader_token.clone())
                .filter(|s| !s.trim().is_empty())
        });
    (backend_url, pinned_pubkey, loader_token)
}

#[cfg(not(debug_assertions))]
fn perform_silent_auto_login(
    backend_url: &str,
    pinned_pubkey: &str,
    mut token: String,
) -> Result<(HardwareSnapshot, AuthResponse), String> {
    let hw = hwid::collect_hardware();
    let env_flags = security::scan_environment_flags();
    if env_flags != 0 {
        if let Ok(api) = BackendApi::new(backend_url, Some(pinned_pubkey)) {
            api.report_tamper(None, Some(&hw.composite_hwid), env_flags);
        }
        zeroize::Zeroize::zeroize(&mut token);
        return Err("Unable to sign in right now".to_string());
    }

    let result = (|| -> Result<AuthResponse, String> {
        let mut api = BackendApi::new(backend_url, Some(pinned_pubkey))?;
        api.ensure_secure_channel()?;
        api.login_with_loader_token(&token, &hw.composite_hwid, &hw.profile)
    })();
    zeroize::Zeroize::zeroize(&mut token);

    result.map(|auth| (hw, auth))
}

enum WorkerEvent {
    HardwareReady(HardwareSnapshot),
    LoginSuccess(AuthResponse),
    LoginError(String),
    LaunchStage(String, String, f32),
    LaunchStarted(String, Option<isize>),
    ClientExited(Option<i32>),
    LaunchSuccess(String),
    LaunchError(String),
    ReadyForEmbeddedLaunch(Box<embedded_jvm::PendingJvmLaunch>),
    DirectoryPicked(Option<String>),
}

struct AstralLoaderApp {
    username: String,
    password: String,
    show_password: bool,
    backend_url: String,
    astral_dir: String,
    pinned_pubkey: String,
    game_dir: String,
    jvm_args: String,
    browsing_dir: bool,
    show_settings: bool,

    hw: Option<HardwareSnapshot>,
    session: Option<AuthResponse>,
    busy: bool,
    launching: bool,
    client_running: bool,
    launch_stage_title: String,
    launch_stage_detail: String,
    launch_progress_start: f32,
    launch_progress_target: f32,
    launch_progress_anim: f32,
    ready_since: Option<Instant>,
    mc_hwnd: Option<isize>,
    status_text: String,
    status_is_error: bool,

    // Animation state (matches Astral ClickGUI + ESP Preview)
    start_instant: Instant,
    last_frame: Instant,
    open_raw: f32,
    closing: bool,
    current_view: ActiveView,
    view_anim: f32,
    view_slide_dir: f32,
    last_viewport_h: f32,
    anims: HashMap<&'static str, f32>,

    rx: Receiver<WorkerEvent>,
    tx: mpsc::Sender<WorkerEvent>,
    pending_jvm_launch: Arc<Mutex<Option<embedded_jvm::PendingJvmLaunch>>>,
}

impl AstralLoaderApp {
    fn new(
        cc: &eframe::CreationContext<'_>,
        default_backend: String,
        pinned_pubkey: String,
        pre_auth: Option<(HardwareSnapshot, AuthResponse)>,
        pending_jvm_launch: Arc<Mutex<Option<embedded_jvm::PendingJvmLaunch>>>,
    ) -> Self {
        theme::install_fonts(&cc.egui_ctx);

        let mut visuals = egui::Visuals::dark();
        visuals.window_fill = Color32::TRANSPARENT;
        visuals.panel_fill = Color32::TRANSPARENT;
        visuals.extreme_bg_color = Color32::TRANSPARENT;
        visuals.widgets.noninteractive.bg_fill = GROUP_BG;
        visuals.widgets.inactive.bg_fill = Color32::TRANSPARENT;
        visuals.widgets.inactive.bg_stroke = Stroke::NONE;
        visuals.widgets.hovered.bg_fill = Color32::TRANSPARENT;
        visuals.widgets.hovered.bg_stroke = Stroke::NONE;
        visuals.widgets.active.bg_fill = Color32::TRANSPARENT;
        visuals.widgets.active.bg_stroke = Stroke::NONE;
        visuals.selection.bg_fill = with_alpha(ACCENT_LEFT, 0.32);
        visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_LEFT);
        visuals.text_cursor.stroke = Stroke::new(1.5_f32, TEXT_ON);
        cc.egui_ctx.set_visuals(visuals);

        let (tx, rx) = mpsc::channel();
        let (initial_hw, initial_session) = match pre_auth {
            Some((hw, session)) => (Some(hw), Some(session)),
            None => {
                let hw_tx = tx.clone();
                let ctx_clone = cc.egui_ctx.clone();
                thread::spawn(move || {
                    let snap = hwid::collect_hardware();
                    let _ = hw_tx.send(WorkerEvent::HardwareReady(snap));
                    ctx_clone.request_repaint();
                });
                (None, None)
            }
        };

        let default_dir = std::env::var("ASTRAL_CLIENT_DIR")
            .unwrap_or_else(|_| r"D:\JAVA-Projects\Astral".to_string());

        // Spawn continuous anti-debug / anti-dump watchdog thread (hidden from debuggers)
        let guard_url = default_backend.clone();
        thread::spawn(move || {
            security::hide_current_thread();
            loop {
                let flags = security::scan_environment_flags();
                if flags != 0 {
                    if let Ok(api) = BackendApi::new(&guard_url, None) {
                        api.report_tamper(None, None, flags);
                    }
                    std::process::exit(0x5E);
                }
                thread::sleep(Duration::from_secs(5));
            }
        });

        let prefs = launcher::load_launch_prefs();
        let now = Instant::now();
        let start_on_dashboard = initial_session.is_some();
        Self {
            username: String::new(),
            password: String::new(),
            show_password: false,
            backend_url: default_backend,
            astral_dir: default_dir,
            pinned_pubkey,
            game_dir: prefs.game_dir,
            jvm_args: prefs.jvm_args,
            browsing_dir: false,
            show_settings: false,
            hw: initial_hw,
            session: initial_session,
            busy: false,
            launching: false,
            client_running: false,
            launch_stage_title: "Connecting".to_string(),
            launch_stage_detail: "Signing in".to_string(),
            launch_progress_start: 0.0,
            launch_progress_target: 0.0,
            launch_progress_anim: 1.0,
            ready_since: None,
            mc_hwnd: None,
            status_text: if start_on_dashboard {
                "Ready".to_string()
            } else {
                "Starting up...".to_string()
            },
            status_is_error: false,
            start_instant: now,
            last_frame: now,
            open_raw: 0.0,
            closing: false,
            current_view: if start_on_dashboard {
                ActiveView::Dashboard
            } else {
                ActiveView::Login
            },
            view_anim: 1.0,
            view_slide_dir: 1.0,
            last_viewport_h: if start_on_dashboard {
                WIN_H_DASHBOARD
            } else {
                WIN_H_LOGIN
            },
            anims: HashMap::new(),
            rx,
            tx,
            pending_jvm_launch,
        }
    }

    fn anim(&mut self, key: &'static str, target: f32, speed: f32, dt: f32) -> (f32, bool) {
        let cur = *self.anims.get(key).unwrap_or(&0.0);
        let next = approach(cur, target, speed, dt);
        self.anims.insert(key, next);
        (next, (next - target).abs() > 0.001)
    }

    fn current_launch_progress(&self) -> f32 {
        let t = in_out_cubic(self.launch_progress_anim);
        (self.launch_progress_start
            + (self.launch_progress_target - self.launch_progress_start) * t)
            .clamp(0.0, 1.0)
    }

    fn set_launch_progress(&mut self, target: f32) {
        let clamped = target.clamp(0.0, 1.0);
        if clamped > self.launch_progress_target + 0.0005 {
            self.launch_progress_start = self.current_launch_progress();
            self.launch_progress_target = clamped;
            self.launch_progress_anim = 0.0;
        }
    }

    fn target_view(&self) -> ActiveView {
        if self.show_settings {
            ActiveView::Config
        } else if self.launching || self.client_running {
            ActiveView::Launching
        } else if self.session.is_some() {
            ActiveView::Dashboard
        } else {
            ActiveView::Login
        }
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::HardwareReady(snap) => {
                    self.hw = Some(snap);
                    if self.status_text == "Starting up..." {
                        self.status_text = "Ready".to_string();
                    }
                }
                WorkerEvent::LoginSuccess(auth) => {
                    self.busy = false;
                    zeroize::Zeroize::zeroize(&mut self.password);
                    self.show_password = false;
                    self.status_text = "Ready".to_string();
                    self.status_is_error = false;
                    self.session = Some(auth);
                }
                WorkerEvent::LoginError(err) => {
                    self.busy = false;
                    self.status_text = err;
                    self.status_is_error = true;
                }
                WorkerEvent::LaunchStage(title, detail, progress) => {
                    self.launch_stage_title = title;
                    self.launch_stage_detail = detail;
                    self.set_launch_progress(progress);
                }
                WorkerEvent::LaunchStarted(msg, hwnd) => {
                    self.busy = false;
                    self.launching = false;
                    self.client_running = true;
                    self.set_launch_progress(1.0);
                    self.launch_stage_title = "Ready".to_string();
                    self.launch_stage_detail = "Minecraft is running".to_string();
                    self.ready_since = None;
                    self.mc_hwnd = hwnd;
                    self.status_text = msg;
                    self.status_is_error = false;
                }
                WorkerEvent::ClientExited(code) => {
                    self.busy = false;
                    self.launching = false;
                    self.client_running = false;
                    self.ready_since = None;
                    match code {
                        Some(0) | None => {
                            self.status_text = "Game closed".to_string();
                            self.status_is_error = false;
                        }
                        Some(c) => {
                            self.status_text = format!("Game exited (code {c})");
                            self.status_is_error = true;
                        }
                    }
                }
                WorkerEvent::LaunchSuccess(msg) => {
                    self.busy = false;
                    self.launching = false;
                    self.ready_since = None;
                    self.status_text = msg;
                    self.status_is_error = false;
                }
                WorkerEvent::LaunchError(err) => {
                    let _ = std::fs::write(
                        launcher::loader_data_dir().join("last_error.log"),
                        &err,
                    );
                    self.busy = false;
                    self.launching = false;
                    self.client_running = false;
                    self.ready_since = None;
                    self.status_text = err;
                    self.status_is_error = true;
                }
                WorkerEvent::ReadyForEmbeddedLaunch(pending) => {
                    self.busy = false;
                    self.launching = false;
                    self.client_running = true;
                    self.set_launch_progress(1.0);
                    self.launch_stage_title = "Starting Minecraft".to_string();
                    self.launch_stage_detail = "Launching game".to_string();
                    self.status_text = "Starting Minecraft".to_string();
                    self.status_is_error = false;
                    if let Ok(mut slot) = self.pending_jvm_launch.lock() {
                        *slot = Some(*pending);
                    }
                    self.closing = true;
                }
                WorkerEvent::DirectoryPicked(picked) => {
                    self.browsing_dir = false;
                    if let Some(dir) = picked {
                        self.game_dir = dir;
                        self.save_prefs();
                    }
                }
            }
        }
    }

    fn save_prefs(&self) {
        launcher::save_launch_prefs(&launcher::LaunchPrefs {
            game_dir: self.game_dir.clone(),
            jvm_args: self.jvm_args.clone(),
        });
    }

    fn trigger_browse_game_dir(&mut self, ctx: &egui::Context) {
        if self.browsing_dir {
            return;
        }
        self.browsing_dir = true;
        let initial = self.game_dir.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();
        thread::spawn(move || {
            let picked = launcher::pick_directory_dialog(&initial);
            let _ = tx.send(WorkerEvent::DirectoryPicked(picked));
            ctx_clone.request_repaint();
        });
    }

    fn trigger_login(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let Some(hw) = self.hw.clone() else {
            self.status_text = "Please wait a moment...".to_string();
            self.status_is_error = true;
            return;
        };
        let username = self.username.trim().to_string();
        let password = self.password.clone();
        if username.is_empty() || password.is_empty() {
            self.status_text = "Enter username and password".to_string();
            self.status_is_error = true;
            return;
        }

        self.busy = true;
        self.status_text = "Signing in...".to_string();
        self.status_is_error = false;

        let url = self.backend_url.clone();
        let pubkey = self.pinned_pubkey.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let result = (|| -> Result<AuthResponse, String> {
                let env_flags = security::scan_environment_flags();
                if env_flags != 0 {
                    if let Ok(api) = BackendApi::new(&url, Some(&pubkey)) {
                        api.report_tamper(None, Some(&hw.composite_hwid), env_flags);
                    }
                    return Err("Unable to sign in right now".to_string());
                }
                let mut api = BackendApi::new(&url, Some(&pubkey))?;
                api.ensure_secure_channel()?;
                api.login(&username, &password, &hw.composite_hwid, &hw.profile)
            })();

            match result {
                Ok(auth) => {
                    let _ = tx.send(WorkerEvent::LoginSuccess(auth));
                }
                Err(e) => {
                    let _ = tx.send(WorkerEvent::LoginError(e));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    fn trigger_launch(&mut self, ctx: &egui::Context) {
        if self.busy || self.launching || self.client_running {
            return;
        }
        let Some(session) = self.session.clone() else {
            return;
        };

        self.busy = true;
        self.launching = true;
        self.launch_stage_title = "Connecting".to_string();
        self.launch_stage_detail = "Signing in".to_string();
        self.launch_progress_start = 0.0;
        self.launch_progress_target = 0.06;
        self.launch_progress_anim = 0.0;
        self.ready_since = None;
        self.mc_hwnd = None;
        self.status_text = "Launching...".to_string();
        self.status_is_error = false;

        let url = self.backend_url.clone();
        let pubkey = self.pinned_pubkey.clone();
        let astral_dir = self.astral_dir.clone();
        let game_dir = self.game_dir.clone();
        let jvm_args = self.jvm_args.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let emit_stage = |title: &str, detail: &str, progress: f32| {
                let _ = tx.send(WorkerEvent::LaunchStage(
                    title.to_string(),
                    detail.to_string(),
                    progress,
                ));
                ctx_clone.request_repaint();
            };

            let pre_existing_java_pids = launcher::snapshot_java_pids();

            let result = (|| -> Result<launcher::LaunchOutcome, String> {
                let env_flags = security::scan_environment_flags();
                if env_flags != 0 {
                    if let Ok(api) = BackendApi::new(&url, Some(&pubkey)) {
                        api.report_tamper(Some(&session.access_token), None, env_flags);
                    }
                    return Err("Unable to launch right now".to_string());
                }

                emit_stage("Connecting", "Signing in", 0.10);
                let mut api = BackendApi::new(&url, Some(&pubkey))?;
                api.ensure_secure_channel()?;

                emit_stage("Checking updates", "Verifying client files", 0.20);
                let in_memory_payload =
                    if let Some(manifest) = api.fetch_manifest(&session.access_token)? {
                        emit_stage("Downloading files", "Fetching latest build", 0.30);
                        Some(api.download_jar(&session.access_token, &manifest.sha256)?)
                    } else {
                        None
                    };

                #[cfg(debug_assertions)]
                {
                    emit_stage("Authorizing", "Validating session", 0.40);
                    let lt = api.issue_launch_token(&session.access_token, session.user.uid)?;
                    let effective_pk = api.verifying_key_hex().map(str::to_string);

                    emit_stage("Starting Minecraft", "Launching game", 0.50);
                    launcher::launch_client(
                        &lt.launch_token,
                        &url,
                        &astral_dir,
                        effective_pk.as_deref(),
                        in_memory_payload,
                        Some(&game_dir),
                        Some(&jvm_args),
                    )
                }

                #[cfg(not(debug_assertions))]
                {
                    let _ = &astral_dir;
                    let payload = in_memory_payload.ok_or_else(|| {
                        "Client build is not configured on the server".to_string()
                    })?;

                    let runtime = mc_runtime::prepare_runtime(&emit_stage)?;

                    emit_stage("Authorizing", "Validating session", 0.80);
                    let lt = api.issue_launch_token(&session.access_token, session.user.uid)?;
                    let effective_pk = api.verifying_key_hex().map(str::to_string);

                    emit_stage("Starting Minecraft", "Launching game", 0.92);
                    Ok(launcher::LaunchOutcome::Embedded(Box::new(
                        embedded_jvm::PendingJvmLaunch {
                            runtime,
                            launch_token: lt.launch_token,
                            backend_url: url.clone(),
                            pinned_pubkey_hex: effective_pk,
                            payload_bytes: payload,
                            game_dir: game_dir.clone(),
                            jvm_args: jvm_args.clone(),
                        },
                    )))
                }
            })();

            match result {
                Ok(launcher::LaunchOutcome::Running(mut child, log_path)) => {
                    let mut log_offset: u64 = 0;
                    let mut current_prog: f32 = 0.50;
                    let mut mc_window_logged_at: Option<Instant> = None;

                    loop {
                        // Read newly appended log lines to track real startup milestones
                        if let Ok(mut file) = File::open(&log_path) {
                            if file.seek(SeekFrom::Start(log_offset)).is_ok() {
                                let mut chunk = String::new();
                                if let Ok(n) = file.read_to_string(&mut chunk) {
                                    if n > 0 {
                                        log_offset += n as u64;
                                        for line in chunk.lines() {
                                            if (line.contains("> Configure project")
                                                || line.contains("> Task :compileJava")
                                                || line.contains("> Task :processResources")
                                                || line.contains("> Task :downloadAssets")
                                                || line.contains("> Task :configureClientLaunch"))
                                                && current_prog < 0.60
                                            {
                                                current_prog = 0.60;
                                                emit_stage(
                                                    "Preparing client",
                                                    "Setting up environment",
                                                    current_prog,
                                                );
                                            } else if (line.contains("> Task :runClient")
                                                || line.contains("Loading Minecraft"))
                                                && current_prog < 0.70
                                            {
                                                current_prog = 0.70;
                                                emit_stage(
                                                    "Loading Minecraft",
                                                    "Starting engine",
                                                    current_prog,
                                                );
                                            } else if (line.contains("SpongePowered MIXIN")
                                                || (line.contains("Loading ")
                                                    && line.contains(" mods")))
                                                && current_prog < 0.80
                                            {
                                                current_prog = 0.80;
                                                emit_stage(
                                                    "Loading mods",
                                                    "Initializing Fabric",
                                                    current_prog,
                                                );
                                            } else if (line.contains("Setting user:")
                                                || line.contains("Backend library: LWJGL")
                                                || line.contains("Using graphics backend"))
                                                && current_prog < 0.88
                                            {
                                                current_prog = 0.88;
                                                emit_stage(
                                                    "Initializing graphics",
                                                    "Starting renderer",
                                                    current_prog,
                                                );
                                            } else if line.contains(
                                                "Created window using SDL video driver",
                                            ) || line.contains("Reloading ResourceManager:")
                                                || line.contains("Sound engine started")
                                                || line.contains("OpenAL initialized")
                                            {
                                                mc_window_logged_at.get_or_insert_with(Instant::now);
                                                if current_prog < 0.95 {
                                                    current_prog = 0.95;
                                                    emit_stage(
                                                        "Opening window",
                                                        "Almost there",
                                                        current_prog,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // Confirm Minecraft window & process are open before marking Ready
                        let found_hwnd = launcher::find_minecraft_window(&pre_existing_java_pids);
                        let log_fallback_ready = mc_window_logged_at
                            .map(|t| t.elapsed() >= Duration::from_millis(1500))
                            .unwrap_or(false)
                            && launcher::has_new_java_process(&pre_existing_java_pids);

                        if found_hwnd.is_some() || log_fallback_ready {
                            let _ = tx.send(WorkerEvent::LaunchStarted(
                                "Ready".to_string(),
                                found_hwnd,
                            ));
                            ctx_clone.request_repaint();
                            return;
                        }

                        // Detect early exit / crash before Minecraft ever opened
                        if let Ok(Some(status)) = child.try_wait() {
                            if status.success() {
                                let _ = tx.send(WorkerEvent::ClientExited(Some(0)));
                            } else {
                                let code = status.code().unwrap_or(-1);
                                let _ = tx.send(WorkerEvent::LaunchError(format!(
                                    "Minecraft failed to start (code {code})"
                                )));
                            }
                            ctx_clone.request_repaint();
                            return;
                        }

                        thread::sleep(Duration::from_millis(120));
                    }
                }
                Ok(launcher::LaunchOutcome::Embedded(pending)) => {
                    let _ = tx.send(WorkerEvent::ReadyForEmbeddedLaunch(pending));
                }
                Ok(launcher::LaunchOutcome::TokenOnly(msg)) => {
                    let _ = tx.send(WorkerEvent::LaunchSuccess(msg));
                }
                Err(e) => {
                    let _ = tx.send(WorkerEvent::LaunchError(e));
                }
            }
            ctx_clone.request_repaint();
        });
    }

    // -----------------------------------------------------------------------
    // Styled Reusable Controls (Astral ClickGUI + CloudConfigsPanel grammar)
    // -----------------------------------------------------------------------
    fn draw_groupbox(
        painter: &egui::Painter,
        rect: Rect,
        title: &str,
        right_tag: Option<&str>,
        alpha: f32,
    ) -> Rect {
        let rect = Rect::from_min_max(snap_pos(rect.min), snap_pos(rect.max));
        let hdr_h = 36.0;
        let r_all = CornerRadius::same(GROUP_RADIUS as u8);
        let r_top = CornerRadius {
            nw: GROUP_RADIUS as u8,
            ne: GROUP_RADIUS as u8,
            sw: 0,
            se: 0,
        };

        painter.rect_filled(rect, r_all, with_alpha(GROUP_BG, alpha));
        let hdr_rect = Rect::from_min_size(rect.min, Vec2::new(rect.width(), hdr_h));
        painter.rect_filled(hdr_rect, r_top, with_alpha(GROUP_HDR_BG, alpha));
        painter.line_segment(
            [
                Pos2::new(rect.left() + 1.0, hdr_rect.bottom()),
                Pos2::new(rect.right() - 1.0, hdr_rect.bottom()),
            ],
            Stroke::new(1.0_f32, with_alpha(GROUP_BORDER, alpha)),
        );
        painter.rect_stroke(
            rect,
            r_all,
            Stroke::new(1.0_f32, with_alpha(GROUP_BORDER, alpha)),
            StrokeKind::Inside,
        );

        painter.text(
            snap_pos(Pos2::new(hdr_rect.left() + 14.0, hdr_rect.center().y)),
            Align2::LEFT_CENTER,
            title,
            font_bold(14.5),
            with_alpha(TEXT_ON, alpha),
        );

        if let Some(tag) = right_tag {
            painter.text(
                snap_pos(Pos2::new(hdr_rect.right() - 14.0, hdr_rect.center().y)),
                Align2::RIGHT_CENTER,
                tag,
                font_regular(13.0),
                with_alpha(TEXT_OFF, alpha),
            );
        }

        Rect::from_min_max(
            Pos2::new(rect.left() + 14.0, rect.top() + hdr_h + 14.0),
            Pos2::new(rect.right() - 14.0, rect.bottom() - 14.0),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_input(
        &mut self,
        ui: &mut egui::Ui,
        key: &'static str,
        label: &str,
        value: &mut String,
        hint: &str,
        is_password: bool,
        show_eye: bool,
        alpha: f32,
        dt: f32,
        needs_repaint: &mut bool,
    ) -> egui::Response {
        ui.label(
            RichText::new(label)
                .font(font_regular(13.0))
                .color(with_alpha(TEXT_LABEL, alpha)),
        );
        ui.add_space(6.0);

        let full_w = ui.available_width().round().max(0.0);
        let height = 38.0;
        let (raw_rect, _) = ui.allocate_exact_size(Vec2::new(full_w, height), Sense::hover());
        let rect = Rect::from_min_max(snap_pos(raw_rect.min), snap_pos(raw_rect.max));

        let hov_now = ui.rect_contains_pointer(rect);
        let focus_id = ui.id().with(key);
        let focused = ui.ctx().memory(|m| m.has_focus(focus_id));

        let (hov_t, anim_h) = self.anim(key, if hov_now || focused { 1.0 } else { 0.0 }, 15.0, dt);
        let focus_key: &'static str = match key {
            "in_user" => "foc_user",
            "in_pass" => "foc_pass",
            "in_url" => "foc_url",
            "in_dir" => "foc_dir",
            _ => "foc_pk",
        };
        let (foc_t, anim_f) = self.anim(focus_key, if focused { 1.0 } else { 0.0 }, 15.0, dt);
        *needs_repaint |= anim_h || anim_f;

        let bg = lerp_color(CTRL_BG, CTRL_HOVER, hov_t * 0.75);
        let bot_r = ((1.0 - foc_t) * CTRL_RADIUS).round() as u8;
        let radii = CornerRadius {
            nw: CTRL_RADIUS as u8,
            ne: CTRL_RADIUS as u8,
            sw: bot_r,
            se: bot_r,
        };
        ui.painter().rect_filled(rect, radii, with_alpha(bg, alpha));

        let right_pad = if show_eye { 34.0 } else { 12.0 };
        let edit_rect = Rect::from_min_max(
            Pos2::new((rect.left() + 12.0).round(), (rect.top() + 2.0).round()),
            Pos2::new((rect.right() - right_pad).round(), (rect.bottom() - 2.0).round()),
        );

        let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(edit_rect));
        let mut edit = egui::TextEdit::singleline(value)
            .id(focus_id)
            .frame(false)
            .font(font_regular(13.5))
            .text_color(with_alpha(TEXT_ON, alpha))
            .hint_text(
                RichText::new(hint)
                    .font(font_regular(13.5))
                    .color(with_alpha(TEXT_MUTED, alpha)),
            )
            .vertical_align(egui::Align::Center)
            .margin(Margin::ZERO);
        if is_password && !self.show_password {
            edit = edit.password(true);
        }
        let resp = child_ui.add_sized(edit_rect.size(), edit);

        if show_eye {
            let eye_rect = Rect::from_center_size(
                snap_pos(Pos2::new(rect.right() - 18.0, rect.center().y)),
                Vec2::new(24.0, 24.0),
            );
            let eye_resp = ui.interact(eye_rect, ui.id().with("pass_eye"), Sense::click());
            let (eye_t, anim_e) =
                self.anim("eye_hov", if eye_resp.hovered() { 1.0 } else { 0.0 }, 15.0, dt);
            let (eye_open_t, anim_o) = self.anim(
                "eye_open",
                if self.show_password { 1.0 } else { 0.0 },
                16.0,
                dt,
            );
            *needs_repaint |= anim_e || anim_o;
            if eye_resp.hovered() {
                ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
            }
            if eye_resp.clicked() {
                self.show_password = !self.show_password;
            }
            let eye_col = with_alpha(
                lerp_color(TEXT_OFF, TEXT_ON, (eye_t * 0.75 + eye_open_t * 0.25).min(1.0)),
                alpha,
            );
            paint_icon_eye(
                ui.painter(),
                eye_rect.center(),
                eye_open_t,
                eye_t,
                with_alpha(bg, alpha),
                eye_col,
            );
        }

        // Animated center-out Astral gradient focus underline
        if foc_t > 0.01 {
            let half_w = rect.width() * 0.5 * in_out_cubic(foc_t);
            let cx = rect.center().x;
            let bar = Rect::from_min_max(
                Pos2::new(cx - half_w, rect.bottom() - 2.0),
                Pos2::new(cx + half_w, rect.bottom()),
            );
            paint_h_gradient_rect(
                ui.painter(),
                bar,
                CornerRadius::ZERO,
                ACCENT_LEFT,
                ACCENT_RIGHT,
                alpha * foc_t,
            );
        }

        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_primary_button(
        &mut self,
        ui: &mut egui::Ui,
        key: &'static str,
        label: &str,
        enabled: bool,
        show_play: bool,
        show_progress: bool,
        alpha: f32,
        dt: f32,
        elapsed: f32,
        needs_repaint: &mut bool,
    ) -> bool {
        let w = ui.available_width().round().max(0.0);
        let h = 40.0;
        let (raw_rect, resp) = ui.allocate_exact_size(
            Vec2::new(w, h),
            if enabled { Sense::click() } else { Sense::hover() },
        );
        let rect = Rect::from_min_max(snap_pos(raw_rect.min), snap_pos(raw_rect.max));

        let hovered = enabled && resp.hovered();
        let pressed = enabled && resp.is_pointer_button_down_on();
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }

        let (hov_t, anim_h) = self.anim(key, if hovered { 1.0 } else { 0.0 }, 15.0, dt);
        *needs_repaint |= anim_h;

        let radii = CornerRadius::same(BTN_RADIUS as u8);
        let draw_rect = if pressed {
            rect.translate(Vec2::new(0.0, 1.0))
        } else {
            rect
        };

        if enabled {
            let l = lerp_color(ACCENT_LEFT, Color32::WHITE, hov_t * 0.12);
            let r = lerp_color(ACCENT_RIGHT, Color32::WHITE, hov_t * 0.12);
            paint_h_gradient_rect(ui.painter(), draw_rect, radii, l, r, alpha);
        } else {
            ui.painter()
                .rect_filled(draw_rect, radii, with_alpha(CTRL_BG, alpha));
        }

        if show_progress {
            *needs_repaint = true;
            let cycle = (elapsed * 0.95) % 1.0;
            let bar_w = draw_rect.width() * 0.36;
            let start_x =
                draw_rect.left() - bar_w + (draw_rect.width() + bar_w) * in_out_cubic(cycle);
            let bar = Rect::from_min_max(
                Pos2::new(start_x.max(draw_rect.left()), draw_rect.bottom() - 2.5),
                Pos2::new((start_x + bar_w).min(draw_rect.right()), draw_rect.bottom()),
            );
            paint_h_gradient_rect(
                ui.painter(),
                bar,
                CornerRadius::ZERO,
                ACCENT_LEFT,
                ACCENT_RIGHT,
                alpha,
            );
        }

        let text_col = if enabled {
            with_alpha(Color32::WHITE, alpha)
        } else {
            with_alpha(TEXT_OFF, alpha)
        };

        let btn_font = if enabled {
            font_semibold(14.0)
        } else {
            font_regular(14.0)
        };

        if show_play {
            let galley = ui
                .painter()
                .layout_no_wrap(label.to_string(), btn_font, text_col);
            let icon_size = 10.5;
            let gap = 7.5;
            let total_w = icon_size + gap + galley.size().x;
            let start_x = (draw_rect.center().x - total_w * 0.5).round();
            paint_icon_play(
                ui.painter(),
                Pos2::new(start_x + icon_size * 0.5, draw_rect.center().y + 0.5),
                icon_size,
                text_col,
            );
            ui.painter().galley(
                snap_pos(Pos2::new(
                    start_x + icon_size + gap,
                    draw_rect.center().y - galley.size().y * 0.5,
                )),
                galley,
                text_col,
            );
        } else {
            ui.painter().text(
                snap_pos(draw_rect.center()),
                Align2::CENTER_CENTER,
                label,
                btn_font,
                text_col,
            );
        }

        enabled && resp.clicked()
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_compact_input(
        &mut self,
        ui: &mut egui::Ui,
        rect: Rect,
        key: &'static str,
        focus_key: &'static str,
        value: &mut String,
        hint: &str,
        alpha: f32,
        dt: f32,
        needs_repaint: &mut bool,
    ) -> egui::Response {
        let rect = Rect::from_min_max(snap_pos(rect.min), snap_pos(rect.max));
        let hov_now = ui.rect_contains_pointer(rect);
        let focus_id = ui.id().with(key);
        let focused = ui.ctx().memory(|m| m.has_focus(focus_id));

        let (hov_t, anim_h) = self.anim(key, if hov_now || focused { 1.0 } else { 0.0 }, 15.0, dt);
        let (foc_t, anim_f) = self.anim(focus_key, if focused { 1.0 } else { 0.0 }, 15.0, dt);
        *needs_repaint |= anim_h || anim_f;

        let bg = lerp_color(CTRL_BG, CTRL_HOVER, hov_t * 0.75);
        let bot_r = ((1.0 - foc_t) * 4.0).round() as u8;
        let radii = CornerRadius {
            nw: 4,
            ne: 4,
            sw: bot_r,
            se: bot_r,
        };
        ui.painter().rect_filled(rect, radii, with_alpha(bg, alpha));

        let edit_rect = Rect::from_min_max(
            Pos2::new((rect.left() + 9.0).round(), (rect.top() + 2.0).round()),
            Pos2::new((rect.right() - 9.0).round(), (rect.bottom() - 2.0).round()),
        );
        let mut child_ui = ui.new_child(egui::UiBuilder::new().max_rect(edit_rect));
        let edit = egui::TextEdit::singleline(value)
            .id(focus_id)
            .frame(false)
            .font(font_regular(13.0))
            .text_color(with_alpha(TEXT_ON, alpha))
            .hint_text(
                RichText::new(hint)
                    .font(font_regular(13.5))
                    .color(with_alpha(TEXT_MUTED, alpha)),
            )
            .vertical_align(egui::Align::Center)
            .margin(Margin::ZERO);
        let resp = child_ui.add_sized(edit_rect.size(), edit);

        if foc_t > 0.01 {
            let half_w = rect.width() * 0.5 * in_out_cubic(foc_t);
            let cx = rect.center().x;
            let bar = Rect::from_min_max(
                Pos2::new(cx - half_w, rect.bottom() - 1.5),
                Pos2::new(cx + half_w, rect.bottom()),
            );
            paint_h_gradient_rect(
                ui.painter(),
                bar,
                CornerRadius::ZERO,
                ACCENT_LEFT,
                ACCENT_RIGHT,
                alpha * foc_t,
            );
        }

        resp
    }

    #[allow(clippy::too_many_arguments)]
    fn draw_secondary_button(
        &mut self,
        ui: &mut egui::Ui,
        rect: Rect,
        key: &'static str,
        label: &str,
        enabled: bool,
        alpha: f32,
        dt: f32,
        needs_repaint: &mut bool,
    ) -> egui::Response {
        let rect = Rect::from_min_max(snap_pos(rect.min), snap_pos(rect.max));
        let resp = ui.interact(
            rect,
            ui.id().with(key),
            if enabled { Sense::click() } else { Sense::hover() },
        );
        let hovered = enabled && resp.hovered();
        if hovered {
            ui.ctx().set_cursor_icon(CursorIcon::PointingHand);
        }
        let (hov_t, anim_h) = self.anim(key, if hovered { 1.0 } else { 0.0 }, 15.0, dt);
        *needs_repaint |= anim_h;

        let bg = lerp_color(CTRL_BG, CTRL_HOVER, hov_t);
        let text_col = if enabled {
            lerp_color(TEXT_LABEL, TEXT_ON, hov_t)
        } else {
            TEXT_MUTED
        };
        ui.painter()
            .rect_filled(rect, CornerRadius::same(6), with_alpha(bg, alpha));
        ui.painter().text(
            snap_pos(rect.center()),
            Align2::CENTER_CENTER,
            label,
            font_semibold(13.0),
            with_alpha(text_col, alpha),
        );
        resp
    }
}

impl eframe::App for AstralLoaderApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();

        let now = Instant::now();
        let dt = (now - self.last_frame).as_secs_f32().clamp(0.001, 0.05);
        self.last_frame = now;
        let elapsed = (now - self.start_instant).as_secs_f32();
        let mut needs_repaint = self.busy || self.launching || self.client_running;

        // Open / close transition (exact ClickGuiScreen timing)
        let open_step = dt / OPEN_DURATION;
        if !self.closing {
            if self.open_raw < 1.0 {
                self.open_raw = (self.open_raw + open_step).min(1.0);
                needs_repaint = true;
            }
        } else {
            self.open_raw = (self.open_raw - open_step).max(0.0);
            needs_repaint = true;
            if self.open_raw <= 0.005 {
                if let Some(hwnd) = self.mc_hwnd.take() {
                    launcher::focus_minecraft_window(hwnd);
                }
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                return;
            }
        }

        // View transition (ESP Preview style: IN_OUT_CUBIC slideX + alpha fade)
        let desired_view = self.target_view();
        if desired_view != self.current_view {
            self.view_slide_dir = match (self.current_view, desired_view) {
                (ActiveView::Login, ActiveView::Dashboard)
                | (ActiveView::Dashboard, ActiveView::Launching)
                | (_, ActiveView::Config) => 1.0,
                _ => -1.0,
            };
            self.current_view = desired_view;
            self.view_anim = 0.0;
            needs_repaint = true;
        }
        if self.view_anim < 1.0 {
            self.view_anim = (self.view_anim + dt / VIEW_TRANSITION_DURATION).min(1.0);
            needs_repaint = true;
        }

        // Fit window height tightly to the active view (and expand cleanly for wrapped login errors)
        let target_h = match self.current_view {
            ActiveView::Login => {
                if self.status_is_error && !self.status_text.is_empty() {
                    let inner_w = WIN_W - 32.0 - 28.0;
                    let err_h = ctx.fonts(|f| {
                        f.layout(
                            self.status_text.clone(),
                            font_regular(13.0),
                            STATUS_ERR,
                            inner_w,
                        )
                        .size()
                        .y
                        .ceil()
                    });
                    let overflow = (err_h + 14.0 - LOGIN_MSG_SLOT_H).max(0.0);
                    WIN_H_LOGIN + overflow
                } else {
                    WIN_H_LOGIN
                }
            }
            ActiveView::Config => WIN_H_CONFIG,
            ActiveView::Dashboard | ActiveView::Launching => WIN_H_DASHBOARD,
        };
        if (target_h - self.last_viewport_h).abs() > 0.5 {
            self.last_viewport_h = target_h;
            ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(Vec2::new(WIN_W, target_h)));
            needs_repaint = true;
        }
        if self.launch_progress_anim < 1.0 {
            self.launch_progress_anim =
                (self.launch_progress_anim + dt / PROGRESS_ANIM_DURATION).min(1.0);
            needs_repaint = true;
        }
        if self.client_running && !self.closing && self.current_launch_progress() >= 0.999 {
            let ready_at = *self.ready_since.get_or_insert(now);
            if now.duration_since(ready_at) >= Duration::from_millis(AUTO_CLOSE_DELAY_MS) {
                if let Some(hwnd) = self.mc_hwnd {
                    launcher::focus_minecraft_window(hwnd);
                }
                self.closing = true;
            }
            needs_repaint = true;
        }
        if self.closing && self.open_raw <= 0.005 {
            if let Some(hwnd) = self.mc_hwnd.take() {
                launcher::focus_minecraft_window(hwnd);
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }

        let win_alpha = in_out_cubic(self.open_raw);
        let view_t = in_out_cubic(self.view_anim);
        let content_alpha = win_alpha * view_t;
        let slide_x = if view_t >= 0.999 {
            0.0
        } else {
            ((1.0 - view_t) * 14.0 * self.view_slide_dir).round()
        };

        egui::CentralPanel::default()
            .frame(egui::Frame::NONE)
            .show(ctx, |ui| {
                let win_rect = ui.max_rect();
                if win_rect.width() < 64.0 || win_rect.height() < 64.0 {
                    return;
                }
                let painter = ui.painter().clone();

                // 1. Main opaque slate-charcoal window shell (NO outer gray border!)
                let win_radii = CornerRadius::same(WIN_RADIUS as u8);
                painter.rect_filled(win_rect, win_radii, with_alpha(SHELL_BG, win_alpha));

                // 2. Iconic luminous Astral gradient banner + 5-point stars
                let banner_rect =
                    Rect::from_min_size(win_rect.min, Vec2::new(win_rect.width(), BANNER_H));
                let banner_radii = CornerRadius {
                    nw: WIN_RADIUS as u8,
                    ne: WIN_RADIUS as u8,
                    sw: 0,
                    se: 0,
                };
                paint_h_gradient_rect(
                    &painter,
                    banner_rect,
                    banner_radii,
                    ACCENT_LEFT,
                    ACCENT_RIGHT,
                    win_alpha,
                );
                paint_banner_stars(&painter, banner_rect, win_alpha);

                // Left: Crisp analytical SDF Astral Flow emblem + lowercase "astral" bold
                let logo_size = 28.0;
                let logo_pos = snap_pos(Pos2::new(
                    banner_rect.left() + 14.0,
                    banner_rect.center().y - logo_size * 0.5,
                ));
                paint_flow_logo(
                    &painter,
                    logo_pos,
                    logo_size,
                    with_alpha(Color32::WHITE, win_alpha),
                );

                let brand_x = (logo_pos.x + logo_size + 7.0).round();
                let brand_galley = painter.layout_no_wrap(
                    "astral".to_string(),
                    font_bold(16.0),
                    with_alpha(Color32::WHITE, win_alpha),
                );
                painter.galley(
                    snap_pos(Pos2::new(
                        brand_x,
                        banner_rect.center().y - brand_galley.size().y * 0.5,
                    )),
                    brand_galley,
                    with_alpha(Color32::WHITE, win_alpha),
                );

                // Right: Crisp white utility buttons (Config, Minimize, Close)
                let btn_size = 26.0;
                let btn_gap = 6.0;
                let btn_y = (banner_rect.center().y - btn_size * 0.5).round();
                let close_x = (banner_rect.right() - 12.0 - btn_size).round();
                let min_x = close_x - btn_gap - btn_size;
                let cfg_x = min_x - btn_gap - btn_size;

                // Drag window from banner (excluding right utility buttons)
                let drag_rect = Rect::from_min_max(
                    banner_rect.min,
                    Pos2::new(cfg_x - 8.0, banner_rect.bottom()),
                );
                let drag_resp = ui.interact(
                    drag_rect,
                    ui.id().with("banner_drag"),
                    Sense::click_and_drag(),
                );
                if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                // Config button
                let cfg_rect = Rect::from_min_size(Pos2::new(cfg_x, btn_y), Vec2::splat(btn_size));
                let cfg_resp = ui.interact(cfg_rect, ui.id().with("hdr_cfg"), Sense::click());
                let (cfg_t, a1) = self.anim(
                    "hdr_cfg",
                    if cfg_resp.hovered() || self.show_settings {
                        1.0
                    } else {
                        0.0
                    },
                    15.0,
                    dt,
                );
                needs_repaint |= a1;
                if cfg_resp.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                if cfg_t > 0.01 {
                    let a = if self.show_settings { 0.25 } else { 0.18 } * cfg_t * win_alpha;
                    painter.rect_filled(
                        cfg_rect,
                        CornerRadius::same(5),
                        with_alpha(Color32::WHITE, a),
                    );
                }
                paint_icon_sliders(
                    &painter,
                    cfg_rect.center(),
                    0.90 + 0.10 * cfg_t,
                    with_alpha(Color32::WHITE, win_alpha),
                );
                if cfg_resp.clicked() {
                    self.show_settings = !self.show_settings;
                }

                // Minimize button
                let min_rect = Rect::from_min_size(Pos2::new(min_x, btn_y), Vec2::splat(btn_size));
                let min_resp = ui.interact(min_rect, ui.id().with("hdr_min"), Sense::click());
                let (min_t, a2) =
                    self.anim("hdr_min", if min_resp.hovered() { 1.0 } else { 0.0 }, 15.0, dt);
                needs_repaint |= a2;
                if min_resp.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                if min_t > 0.01 {
                    painter.rect_filled(
                        min_rect,
                        CornerRadius::same(5),
                        with_alpha(Color32::WHITE, 0.18 * min_t * win_alpha),
                    );
                }
                paint_icon_minimize(
                    &painter,
                    min_rect.center(),
                    0.90 + 0.10 * min_t,
                    with_alpha(Color32::WHITE, win_alpha),
                );
                if min_resp.clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                }

                // Close button
                let close_rect =
                    Rect::from_min_size(Pos2::new(close_x, btn_y), Vec2::splat(btn_size));
                let close_resp = ui.interact(close_rect, ui.id().with("hdr_close"), Sense::click());
                let (close_t, a3) = self.anim(
                    "hdr_close",
                    if close_resp.hovered() { 1.0 } else { 0.0 },
                    15.0,
                    dt,
                );
                needs_repaint |= a3;
                if close_resp.hovered() {
                    ctx.set_cursor_icon(CursorIcon::PointingHand);
                }
                if close_t > 0.01 {
                    painter.rect_filled(
                        close_rect,
                        CornerRadius::same(5),
                        with_alpha(Color32::WHITE, 0.22 * close_t * win_alpha),
                    );
                }
                paint_icon_close(
                    &painter,
                    close_rect.center(),
                    0.90 + 0.10 * close_t,
                    with_alpha(Color32::WHITE, win_alpha),
                );
                if close_resp.clicked() {
                    self.closing = true;
                    needs_repaint = true;
                }

                // 3. Content body area (no bottom footer strip)
                let body_rect = Rect::from_min_max(
                    Pos2::new(win_rect.left() + 16.0, banner_rect.bottom() + 16.0),
                    Pos2::new(win_rect.right() - 16.0, win_rect.bottom() - 16.0),
                );
                let shifted_body = body_rect.translate(Vec2::new(slide_x, 0.0));

                match self.current_view {
                    ActiveView::Config => {
                        let inner = Self::draw_groupbox(
                            &painter,
                            shifted_body,
                            "Configuration",
                            None,
                            content_alpha,
                        );
                        let mut content_ui = ui.new_child(egui::UiBuilder::new().max_rect(inner));
                        content_ui.set_clip_rect(body_rect);
                        content_ui.spacing_mut().item_spacing.y = 0.0;

                        let mut url_val = self.backend_url.clone();
                        self.draw_input(
                            &mut content_ui,
                            "in_url",
                            "Backend URL",
                            &mut url_val,
                            "https://golden-enhanced-empirical-caution.trycloudflare.com",
                            false,
                            false,
                            content_alpha,
                            dt,
                            &mut needs_repaint,
                        );
                        self.backend_url = url_val;

                        content_ui.add_space(16.0);
                        if self.draw_primary_button(
                            &mut content_ui,
                            "btn_cfg_done",
                            "Save & Return",
                            true,
                            false,
                            false,
                            content_alpha,
                            dt,
                            elapsed,
                            &mut needs_repaint,
                        ) {
                            self.show_settings = false;
                        }
                    }

                    // Neverlose CS2-style Launching / Running Screen
                    ActiveView::Launching => {
                        let card_rect = Rect::from_min_max(
                            snap_pos(shifted_body.min),
                            snap_pos(shifted_body.max),
                        );
                        let card_r = CornerRadius::same(GROUP_RADIUS as u8);
                        painter.rect_filled(card_rect, card_r, with_alpha(GROUP_BG, content_alpha));

                        let cx = card_rect.center().x.round();
                        let mid_y = (card_rect.top() + card_rect.height() * 0.42).round();

                        // Official Minecraft grass block icon
                        let icon_size = 58.0;
                        paint_minecraft_icon(
                            &painter,
                            Pos2::new(cx - icon_size * 0.5, mid_y - 36.0 - icon_size * 0.5),
                            icon_size,
                            content_alpha,
                        );

                        // Game Title
                        painter.text(
                            snap_pos(Pos2::new(cx, mid_y + 12.0)),
                            Align2::CENTER_CENTER,
                            "Minecraft",
                            font_bold(18.0),
                            with_alpha(TEXT_ON, content_alpha),
                        );

                        // Determinate left-to-right progress bar with smooth IN_OUT_CUBIC easing
                        let track_w = 228.0;
                        let track_h = 3.5;
                        let track_rect = Rect::from_center_size(
                            Pos2::new(cx, mid_y + 38.0),
                            Vec2::new(track_w, track_h),
                        );
                        painter.rect_filled(
                            track_rect,
                            CornerRadius::same(2),
                            with_alpha(CTRL_BG, content_alpha),
                        );

                        let prog = self.current_launch_progress();
                        if prog > 0.001 {
                            let fill_w = (track_w * prog).clamp(4.0, track_w);
                            let fill_rect = Rect::from_min_size(
                                track_rect.min,
                                Vec2::new(fill_w, track_h),
                            );
                            let right_col =
                                lerp_color(ACCENT_LEFT, ACCENT_RIGHT, prog.max(0.18));
                            paint_h_gradient_rect(
                                &painter,
                                fill_rect,
                                CornerRadius::same(2),
                                ACCENT_LEFT,
                                right_col,
                                content_alpha,
                            );

                            // Subtle luminous sweep inside the filled bar while still loading
                            if !self.client_running && fill_w > 18.0 {
                                let sweep_t = in_out_cubic((elapsed * 0.85) % 1.0);
                                let glow_w = (fill_w * 0.36).clamp(14.0, 56.0);
                                let glow_left =
                                    fill_rect.left() - glow_w + (fill_w + glow_w) * sweep_t;
                                let clamped_l = glow_left.max(fill_rect.left());
                                let clamped_r = (glow_left + glow_w).min(fill_rect.right());
                                if clamped_r > clamped_l + 1.0 {
                                    let shimmer_rect = Rect::from_min_max(
                                        Pos2::new(clamped_l, fill_rect.top()),
                                        Pos2::new(clamped_r, fill_rect.bottom()),
                                    );
                                    painter.rect_filled(
                                        shimmer_rect,
                                        CornerRadius::same(2),
                                        with_alpha(Color32::WHITE, 0.22 * content_alpha),
                                    );
                                }
                            }
                        }

                        // Bottom two-line live stage readout
                        let stage_y = (card_rect.bottom() - 48.0).round();
                        painter.text(
                            snap_pos(Pos2::new(cx, stage_y)),
                            Align2::CENTER_CENTER,
                            &self.launch_stage_title,
                            font_semibold(14.0),
                            with_alpha(TEXT_ON, content_alpha),
                        );
                        painter.text(
                            snap_pos(Pos2::new(cx, stage_y + 20.0)),
                            Align2::CENTER_CENTER,
                            &self.launch_stage_detail,
                            font_regular(13.0),
                            with_alpha(TEXT_OFF, content_alpha),
                        );
                    }

                    ActiveView::Dashboard => {
                        if let Some(session) = self.session.clone() {
                            let inner = Self::draw_groupbox(
                                &painter,
                                shifted_body,
                                &session.user.username,
                                None,
                                content_alpha,
                            );

                            let can_launch =
                                !self.busy && !self.launching && !self.client_running;

                            let mut content_ui =
                                ui.new_child(egui::UiBuilder::new().max_rect(inner));
                            content_ui.set_clip_rect(body_rect);

                            let role_label = if session.user.role.is_empty() {
                                "Stable".to_string()
                            } else {
                                let mut chars = session.user.role.chars();
                                match chars.next() {
                                    Some(first) => {
                                        first.to_uppercase().collect::<String>() + chars.as_str()
                                    }
                                    None => "Stable".to_string(),
                                }
                            };

                            let (time_left_str, time_col, is_ticking) = format_license_time_left(
                                session.user.expires_at.as_deref(),
                                session.user.licensed,
                            );
                            if is_ticking {
                                ctx.request_repaint_after(Duration::from_secs(1));
                            }

                            // Unified joined panel (Version | Build + Game directory + JVM arguments)
                            let panel_w = content_ui.available_width().round().max(0.0);
                            let meta_h = 36.0;
                            let field_section_h = 68.0;
                            let panel_h = meta_h + 1.0 + field_section_h + 1.0 + field_section_h;
                            let (raw_panel, _) = content_ui
                                .allocate_exact_size(Vec2::new(panel_w, panel_h), Sense::hover());
                            let panel =
                                Rect::from_min_max(snap_pos(raw_panel.min), snap_pos(raw_panel.max));
                            let panel_r = CornerRadius::same(CTRL_RADIUS as u8);

                            content_ui.painter().rect_filled(
                                panel,
                                panel_r,
                                with_alpha(GROUP_HDR_BG, content_alpha),
                            );
                            content_ui.painter().rect_stroke(
                                panel,
                                panel_r,
                                Stroke::new(1.0_f32, with_alpha(GROUP_BORDER, content_alpha)),
                                StrokeKind::Inside,
                            );

                            let divider_stroke =
                                Stroke::new(1.0_f32, with_alpha(GROUP_BORDER, content_alpha));

                            // Row 1: Joined 2-column strip (Version | Build)
                            let mid_x = panel.center().x.round();
                            let meta_bot_y = (panel.top() + meta_h).round();
                            let meta_cy = (panel.top() + meta_h * 0.5).round();

                            // Left cell: Version -> 26.4.1
                            content_ui.painter().text(
                                snap_pos(Pos2::new(panel.left() + 12.0, meta_cy)),
                                Align2::LEFT_CENTER,
                                "Version",
                                font_regular(13.0),
                                with_alpha(TEXT_OFF, content_alpha),
                            );
                            content_ui.painter().text(
                                snap_pos(Pos2::new(mid_x - 12.0, meta_cy)),
                                Align2::RIGHT_CENTER,
                                CLIENT_VERSION,
                                font_semibold(13.0),
                                with_alpha(TEXT_ON, content_alpha),
                            );

                            // Vertical divider between Version and Build
                            content_ui.painter().line_segment(
                                [
                                    Pos2::new(mid_x, panel.top() + 7.0),
                                    Pos2::new(mid_x, meta_bot_y - 7.0),
                                ],
                                divider_stroke,
                            );

                            // Right cell: Build -> Developer / Beta / Stable
                            content_ui.painter().text(
                                snap_pos(Pos2::new(mid_x + 12.0, meta_cy)),
                                Align2::LEFT_CENTER,
                                "Build",
                                font_regular(13.0),
                                with_alpha(TEXT_OFF, content_alpha),
                            );
                            content_ui.painter().text(
                                snap_pos(Pos2::new(panel.right() - 12.0, meta_cy)),
                                Align2::RIGHT_CENTER,
                                &role_label,
                                font_semibold(13.0),
                                with_alpha(TEXT_ON, content_alpha),
                            );

                            // Horizontal divider 1
                            content_ui.painter().line_segment(
                                [
                                    Pos2::new(panel.left() + 1.0, meta_bot_y),
                                    Pos2::new(panel.right() - 1.0, meta_bot_y),
                                ],
                                divider_stroke,
                            );

                            // Row 2: Game directory (Minecraft Launcher style)
                            let dir_top = meta_bot_y + 1.0;
                            content_ui.painter().text(
                                snap_pos(Pos2::new(panel.left() + 12.0, dir_top + 15.0)),
                                Align2::LEFT_CENTER,
                                "Game directory",
                                font_regular(13.0),
                                with_alpha(TEXT_OFF, content_alpha),
                            );

                            let input_h = 28.0;
                            let dir_input_y = (dir_top + 28.0).round();
                            let browse_w = 62.0;
                            let reset_w = 24.0;
                            let has_custom_dir = !self.game_dir.trim().is_empty();
                            let gap = 6.0;

                            let browse_x = (panel.right() - 12.0 - browse_w).round();
                            let dir_input_right = if has_custom_dir {
                                browse_x - gap - reset_w - gap
                            } else {
                                browse_x - gap
                            };
                            let dir_input_rect = Rect::from_min_max(
                                Pos2::new(panel.left() + 12.0, dir_input_y),
                                Pos2::new(dir_input_right, dir_input_y + input_h),
                            );

                            let mut dir_val = self.game_dir.clone();
                            let dir_resp = self.draw_compact_input(
                                &mut content_ui,
                                dir_input_rect,
                                "in_game_dir",
                                "foc_game_dir",
                                &mut dir_val,
                                "<Use default directory>",
                                content_alpha,
                                dt,
                                &mut needs_repaint,
                            );
                            if dir_resp.changed() {
                                self.game_dir = dir_val;
                                self.save_prefs();
                            }

                            if has_custom_dir {
                                let reset_rect = Rect::from_min_size(
                                    Pos2::new(browse_x - gap - reset_w, dir_input_y),
                                    Vec2::new(reset_w, input_h),
                                );
                                let reset_resp = self.draw_secondary_button(
                                    &mut content_ui,
                                    reset_rect,
                                    "btn_reset_dir",
                                    "×",
                                    true,
                                    content_alpha,
                                    dt,
                                    &mut needs_repaint,
                                );
                                if reset_resp.clicked() {
                                    self.game_dir.clear();
                                    self.save_prefs();
                                }
                            }

                            let browse_rect = Rect::from_min_size(
                                Pos2::new(browse_x, dir_input_y),
                                Vec2::new(browse_w, input_h),
                            );
                            let browse_resp = self.draw_secondary_button(
                                &mut content_ui,
                                browse_rect,
                                "btn_browse_dir",
                                if self.browsing_dir { "..." } else { "Browse" },
                                !self.browsing_dir && can_launch,
                                content_alpha,
                                dt,
                                &mut needs_repaint,
                            );
                            if browse_resp.clicked() && !self.browsing_dir && can_launch {
                                self.trigger_browse_game_dir(ctx);
                            }

                            // Horizontal divider 2
                            let jvm_div_y = (dir_top + field_section_h).round();
                            content_ui.painter().line_segment(
                                [
                                    Pos2::new(panel.left() + 1.0, jvm_div_y),
                                    Pos2::new(panel.right() - 1.0, jvm_div_y),
                                ],
                                divider_stroke,
                            );

                            // Row 3: JVM arguments (Minecraft Launcher style)
                            let jvm_top = jvm_div_y + 1.0;
                            content_ui.painter().text(
                                snap_pos(Pos2::new(panel.left() + 12.0, jvm_top + 15.0)),
                                Align2::LEFT_CENTER,
                                "JVM arguments",
                                font_regular(13.0),
                                with_alpha(TEXT_OFF, content_alpha),
                            );

                            let jvm_input_y = (jvm_top + 28.0).round();
                            let has_custom_jvm = !self.jvm_args.trim().is_empty();
                            let jvm_input_right = if has_custom_jvm {
                                panel.right() - 12.0 - reset_w - gap
                            } else {
                                panel.right() - 12.0
                            };
                            let jvm_input_rect = Rect::from_min_max(
                                Pos2::new(panel.left() + 12.0, jvm_input_y),
                                Pos2::new(jvm_input_right, jvm_input_y + input_h),
                            );

                            let mut jvm_val = self.jvm_args.clone();
                            let jvm_resp = self.draw_compact_input(
                                &mut content_ui,
                                jvm_input_rect,
                                "in_jvm_args",
                                "foc_jvm_args",
                                &mut jvm_val,
                                "-Xmx4G -XX:+UseG1GC",
                                content_alpha,
                                dt,
                                &mut needs_repaint,
                            );
                            if jvm_resp.changed() {
                                self.jvm_args = jvm_val;
                                self.save_prefs();
                            }

                            if has_custom_jvm {
                                let reset_jvm_rect = Rect::from_min_size(
                                    Pos2::new(panel.right() - 12.0 - reset_w, jvm_input_y),
                                    Vec2::new(reset_w, input_h),
                                );
                                let reset_jvm_resp = self.draw_secondary_button(
                                    &mut content_ui,
                                    reset_jvm_rect,
                                    "btn_reset_jvm",
                                    "×",
                                    true,
                                    content_alpha,
                                    dt,
                                    &mut needs_repaint,
                                );
                                if reset_jvm_resp.clicked() {
                                    self.jvm_args.clear();
                                    self.save_prefs();
                                }
                            }

                            // Subscription summary text (or error if launch failed)
                            content_ui.add_space(12.0);
                            let has_err = self.status_is_error && !self.status_text.is_empty();
                            let (sub_rect, sub_resp) = content_ui.allocate_exact_size(
                                Vec2::new(content_ui.available_width().round().max(0.0), 20.0),
                                if has_err { Sense::click() } else { Sense::hover() },
                            );
                            if has_err {
                                let mut job = egui::text::LayoutJob::single_section(
                                    self.status_text.clone(),
                                    egui::TextFormat {
                                        font_id: font_regular(12.5),
                                        color: with_alpha(STATUS_ERR, content_alpha),
                                        ..Default::default()
                                    },
                                );
                                job.wrap = egui::text::TextWrapping {
                                    max_width: (sub_rect.width() - 8.0).max(40.0),
                                    max_rows: 1,
                                    break_anywhere: true,
                                    overflow_character: Some('…'),
                                };
                                let galley = content_ui.painter().layout_job(job);
                                content_ui.painter().galley(
                                    snap_pos(Pos2::new(
                                        sub_rect.center().x - galley.size().x * 0.5,
                                        sub_rect.center().y - galley.size().y * 0.5,
                                    )),
                                    galley,
                                    Color32::WHITE,
                                );
                                if sub_resp.clicked() {
                                    ctx.copy_text(self.status_text.clone());
                                }
                                sub_resp.on_hover_text(format!(
                                    "{}\n\n(Click to copy)",
                                    self.status_text
                                ));
                            } else {
                                let mut job = egui::text::LayoutJob::default();
                                let muted_fmt = egui::TextFormat {
                                    font_id: font_regular(13.0),
                                    color: with_alpha(TEXT_OFF, content_alpha),
                                    ..Default::default()
                                };
                                let hi_col = if !session.user.licensed || time_left_str == "Expired"
                                {
                                    STATUS_ERR
                                } else {
                                    time_col
                                };
                                let hi_fmt = egui::TextFormat {
                                    font_id: font_bold(13.0),
                                    color: with_alpha(hi_col, content_alpha),
                                    ..Default::default()
                                };

                                if !session.user.licensed {
                                    job.append("You don't have an active subscription", 0.0, hi_fmt);
                                } else if time_left_str == "Expired" {
                                    job.append("Your subscription has ", 0.0, muted_fmt);
                                    job.append("expired", 0.0, hi_fmt);
                                } else if time_left_str == "LIFETIME" {
                                    job.append("Your ", 0.0, muted_fmt.clone());
                                    job.append("LIFETIME", 0.0, hi_fmt);
                                    job.append(" subscription is active", 0.0, muted_fmt);
                                } else {
                                    job.append("Your subscription expires in ", 0.0, muted_fmt);
                                    job.append(&time_left_str, 0.0, hi_fmt);
                                }

                                let galley = content_ui.painter().layout_job(job);
                                content_ui.painter().galley(
                                    snap_pos(Pos2::new(
                                        sub_rect.center().x - galley.size().x * 0.5,
                                        sub_rect.center().y - galley.size().y * 0.5,
                                    )),
                                    galley,
                                    Color32::WHITE,
                                );
                            }

                            content_ui.add_space(12.0);
                            if self.draw_primary_button(
                                &mut content_ui,
                                "btn_launch",
                                "Launch",
                                can_launch,
                                true,
                                false,
                                content_alpha,
                                dt,
                                elapsed,
                                &mut needs_repaint,
                            ) {
                                self.trigger_launch(ctx);
                            }
                        }
                    }

                    ActiveView::Login => {
                        let inner = Self::draw_groupbox(
                            &painter,
                            shifted_body,
                            "Sign in",
                            None,
                            content_alpha,
                        );
                        let mut content_ui = ui.new_child(egui::UiBuilder::new().max_rect(inner));
                        content_ui.set_clip_rect(body_rect);
                        content_ui.spacing_mut().item_spacing.y = 0.0;

                        let mut user_val = self.username.clone();
                        let user_resp = self.draw_input(
                            &mut content_ui,
                            "in_user",
                            "Username",
                            &mut user_val,
                            "Enter your username",
                            false,
                            false,
                            content_alpha,
                            dt,
                            &mut needs_repaint,
                        );
                        self.username = user_val;

                        content_ui.add_space(14.0);
                        let mut pass_val = self.password.clone();
                        let pass_resp = self.draw_input(
                            &mut content_ui,
                            "in_pass",
                            "Password",
                            &mut pass_val,
                            "Enter your password",
                            true,
                            true,
                            content_alpha,
                            dt,
                            &mut needs_repaint,
                        );
                        self.password = pass_val;

                        if (user_resp.lost_focus() || pass_resp.lost_focus())
                            && content_ui.input(|i| i.key_pressed(egui::Key::Enter))
                        {
                            self.trigger_login(ctx);
                        }

                        // Reserved message slot between Password and Continue (matches header-to-input spacing)
                        let inner_w = content_ui.available_width().round().max(0.0);
                        let err_galley = if self.status_is_error && !self.status_text.is_empty() {
                            Some(content_ui.painter().layout(
                                self.status_text.clone(),
                                font_regular(13.0),
                                with_alpha(STATUS_ERR, content_alpha),
                                inner_w,
                            ))
                        } else {
                            None
                        };
                        let slot_h = err_galley
                            .as_ref()
                            .map(|g| (g.size().y.ceil() + 14.0).max(LOGIN_MSG_SLOT_H))
                            .unwrap_or(LOGIN_MSG_SLOT_H);
                        let (msg_rect, _) = content_ui
                            .allocate_exact_size(Vec2::new(inner_w, slot_h), Sense::hover());
                        if let Some(galley) = err_galley {
                            let ty = (msg_rect.center().y - galley.size().y * 0.5).round();
                            content_ui.painter().galley(
                                snap_pos(Pos2::new(msg_rect.left(), ty)),
                                galley,
                                with_alpha(STATUS_ERR, content_alpha),
                            );
                        }

                        let can_login = !self.busy && self.hw.is_some();
                        let btn_label = if self.busy {
                            "Signing in..."
                        } else if self.hw.is_none() {
                            "Preparing..."
                        } else {
                            "Continue"
                        };
                        if self.draw_primary_button(
                            &mut content_ui,
                            "btn_login",
                            btn_label,
                            can_login,
                            false,
                            self.busy,
                            content_alpha,
                            dt,
                            elapsed,
                            &mut needs_repaint,
                        ) {
                            self.trigger_login(ctx);
                        }
                    }
                }
            });

        if needs_repaint {
            ctx.request_repaint();
        }
    }
}

fn main() -> eframe::Result<()> {
    let (backend_url, pinned_pubkey, loader_token) = resolve_startup_config();

    // Debug (developer) builds always require manual Sign in;
    // Release (user) builds authenticate silently before opening any window
    // and open directly on the Dashboard (or show a native error MessageBox and exit).
    #[cfg(debug_assertions)]
    let pre_auth: Option<(HardwareSnapshot, AuthResponse)> = {
        let _ = loader_token;
        None
    };

    #[cfg(not(debug_assertions))]
    let pre_auth: Option<(HardwareSnapshot, AuthResponse)> = match loader_token {
        Some(token) => match perform_silent_auto_login(&backend_url, &pinned_pubkey, token) {
            Ok(auth) => Some(auth),
            Err(err) => {
                let (title, message) = format_auth_error_dialog(&err);
                show_error_dialog(title, &message);
                return Ok(());
            }
        },
        None => {
            show_error_dialog(
                "astral",
                "Invalid loader build.\n\nPlease download the loader from your account on astral.cc.",
            );
            return Ok(());
        }
    };

    let initial_h = if pre_auth.is_some() {
        WIN_H_DASHBOARD
    } else {
        WIN_H_LOGIN
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([WIN_W, initial_h])
            .with_resizable(false)
            .with_decorations(false)
            .with_transparent(true)
            .with_icon(build_app_icon()),
        centered: true,
        ..Default::default()
    };

    let pending_jvm_launch: Arc<Mutex<Option<embedded_jvm::PendingJvmLaunch>>> =
        Arc::new(Mutex::new(None));
    let pending_for_app = Arc::clone(&pending_jvm_launch);

    let run_res = eframe::run_native(
        "astral",
        options,
        Box::new(move |cc| {
            Ok(Box::new(AstralLoaderApp::new(
                cc,
                backend_url,
                pinned_pubkey,
                pre_auth,
                pending_for_app,
            )))
        }),
    );

    if let Some(pending) = pending_jvm_launch.lock().ok().and_then(|mut g| g.take()) {
        if let Err(err) = embedded_jvm::launch_in_process(pending) {
            let _ = std::fs::write(launcher::loader_data_dir().join("last_error.log"), &err);
            #[cfg(not(debug_assertions))]
            show_error_dialog("astral", &err);
            #[cfg(debug_assertions)]
            eprintln!("[astral-loader] Embedded JVM launch failed: {err}");
        }
    }

    run_res
}
