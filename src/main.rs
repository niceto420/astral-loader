#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod api;
mod hwid;
mod launcher;
mod security;

use api::{AuthResponse, BackendApi};
use eframe::egui::{self, Color32, CornerRadius, Frame, Margin, RichText, Stroke, Vec2};
use hwid::HardwareSnapshot;
use std::sync::mpsc::{self, Receiver};
use std::thread;

const BG_WINDOW: Color32 = Color32::from_rgb(13, 15, 19);
const BG_SURFACE: Color32 = Color32::from_rgb(20, 23, 29);
const BG_INPUT: Color32 = Color32::from_rgb(17, 20, 26);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(36, 40, 50);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(240, 243, 248);
const TEXT_MUTED: Color32 = Color32::from_rgb(122, 130, 146);
const TEXT_ERROR: Color32 = Color32::from_rgb(228, 106, 106);
const TEXT_OK: Color32 = Color32::from_rgb(126, 204, 154);
const BTN_PRIMARY: Color32 = Color32::from_rgb(236, 240, 246);
const BTN_PRIMARY_TEXT: Color32 = Color32::from_rgb(13, 15, 19);

enum WorkerEvent {
    HardwareReady(HardwareSnapshot),
    LoginSuccess(AuthResponse),
    LoginError(String),
    LaunchStarted(String),
    ClientExited(Option<i32>),
    LaunchSuccess(String),
    LaunchError(String),
}

struct AstralLoaderApp {
    username: String,
    password: String,
    backend_url: String,
    astral_dir: String,
    pinned_pubkey: String,
    show_settings: bool,

    hw: Option<HardwareSnapshot>,
    session: Option<AuthResponse>,
    busy: bool,
    client_running: bool,
    status_text: String,
    status_is_error: bool,

    rx: Receiver<WorkerEvent>,
    tx: mpsc::Sender<WorkerEvent>,
}

impl AstralLoaderApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.window_fill = Color32::TRANSPARENT;
        visuals.panel_fill = Color32::TRANSPARENT;
        visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
        visuals.widgets.inactive.bg_fill = BG_INPUT;
        visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER_SUBTLE);
        visuals.widgets.inactive.corner_radius = CornerRadius::same(8);
        visuals.widgets.hovered.bg_fill = Color32::from_rgb(26, 30, 38);
        visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, Color32::from_rgb(58, 65, 80));
        visuals.widgets.hovered.corner_radius = CornerRadius::same(8);
        visuals.widgets.active.bg_fill = Color32::from_rgb(30, 35, 44);
        visuals.widgets.active.corner_radius = CornerRadius::same(8);
        visuals.selection.bg_fill = Color32::from_rgb(58, 66, 82);
        cc.egui_ctx.set_visuals(visuals);

        let (tx, rx) = mpsc::channel();
        let hw_tx = tx.clone();
        let ctx_clone = cc.egui_ctx.clone();
        thread::spawn(move || {
            let snap = hwid::collect_hardware();
            let _ = hw_tx.send(WorkerEvent::HardwareReady(snap));
            ctx_clone.request_repaint();
        });

        let embedded = security::read_embedded_config();
        let default_backend = std::env::var("ASTRAL_BACKEND_URL")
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
            .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
        let default_dir = std::env::var("ASTRAL_CLIENT_DIR")
            .unwrap_or_else(|_| r"D:\JAVA-Projects\Astral".to_string());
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
                thread::sleep(std::time::Duration::from_secs(5));
            }
        });

        Self {
            username: String::new(),
            password: String::new(),
            backend_url: default_backend,
            astral_dir: default_dir,
            pinned_pubkey,
            show_settings: false,
            hw: None,
            session: None,
            busy: false,
            client_running: false,
            status_text: "Initializing hardware profile...".to_string(),
            status_is_error: false,
            rx,
            tx,
        }
    }

    fn poll_events(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            match ev {
                WorkerEvent::HardwareReady(snap) => {
                    self.hw = Some(snap);
                    if self.status_text == "Initializing hardware profile..." {
                        self.status_text.clear();
                    }
                }
                WorkerEvent::LoginSuccess(auth) => {
                    self.busy = false;
                    zeroize::Zeroize::zeroize(&mut self.password);
                    self.status_text = "Ready to launch".to_string();
                    self.status_is_error = false;
                    self.session = Some(auth);
                }
                WorkerEvent::LoginError(err) => {
                    self.busy = false;
                    self.status_text = err;
                    self.status_is_error = true;
                }
                WorkerEvent::LaunchStarted(msg) => {
                    self.busy = false;
                    self.client_running = true;
                    self.status_text = msg;
                    self.status_is_error = false;
                }
                WorkerEvent::ClientExited(code) => {
                    self.busy = false;
                    self.client_running = false;
                    match code {
                        Some(0) => {
                            self.status_text = "Client closed".to_string();
                            self.status_is_error = false;
                        }
                        Some(c) => {
                            self.status_text = format!("Client exited with code {c}");
                            self.status_is_error = true;
                        }
                        None => {
                            self.status_text = "Client closed".to_string();
                            self.status_is_error = false;
                        }
                    }
                }
                WorkerEvent::LaunchSuccess(msg) => {
                    self.busy = false;
                    self.status_text = msg;
                    self.status_is_error = false;
                }
                WorkerEvent::LaunchError(err) => {
                    self.busy = false;
                    self.client_running = false;
                    self.status_text = err;
                    self.status_is_error = true;
                }
            }
        }
    }

    fn trigger_login(&mut self, ctx: &egui::Context) {
        if self.busy {
            return;
        }
        let Some(hw) = self.hw.clone() else {
            self.status_text = "Hardware profile still loading...".to_string();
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
                    return Err("Security environment check failed".to_string());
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
        if self.busy || self.client_running {
            return;
        }
        let Some(session) = self.session.clone() else {
            return;
        };

        self.busy = true;
        self.status_text = "Verifying signature & issuing launch token...".to_string();
        self.status_is_error = false;

        let url = self.backend_url.clone();
        let pubkey = self.pinned_pubkey.clone();
        let astral_dir = self.astral_dir.clone();
        let tx = self.tx.clone();
        let ctx_clone = ctx.clone();

        thread::spawn(move || {
            let result = (|| -> Result<launcher::LaunchOutcome, String> {
                let env_flags = security::scan_environment_flags();
                if env_flags != 0 {
                    if let Ok(api) = BackendApi::new(&url, Some(&pubkey)) {
                        api.report_tamper(Some(&session.access_token), None, env_flags);
                    }
                    return Err("Security environment check failed".to_string());
                }
                let mut api = BackendApi::new(&url, Some(&pubkey))?;
                api.ensure_secure_channel()?;

                // Download verified client payload STRICTLY IN MEMORY (zero disk cache!)
                let in_memory_payload = if let Some(manifest) = api.fetch_manifest(&session.access_token)? {
                    Some(api.download_jar(&session.access_token, &manifest.sha256)?)
                } else {
                    None
                };

                // Request single-use Ed25519-signed launch token bound to our IP (via E2EE envelope)
                let lt = api.issue_launch_token(&session.access_token, session.user.uid)?;
                let effective_pk = api.verifying_key_hex().map(str::to_string);
                launcher::launch_client(
                    &lt.launch_token,
                    &url,
                    &astral_dir,
                    effective_pk.as_deref(),
                    in_memory_payload,
                )
            })();

            match result {
                Ok(launcher::LaunchOutcome::Running(mut child)) => {
                    let _ = tx.send(WorkerEvent::LaunchStarted(
                        "Astral client is starting...".to_string(),
                    ));
                    ctx_clone.request_repaint();

                    let exit_code = child.wait().ok().and_then(|s| s.code());
                    let _ = tx.send(WorkerEvent::ClientExited(exit_code));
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
}

impl eframe::App for AstralLoaderApp {
    fn clear_color(&self, _visuals: &egui::Visuals) -> [f32; 4] {
        [0.0, 0.0, 0.0, 0.0]
    }

    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();

        let outer_frame = Frame::new()
            .fill(BG_WINDOW)
            .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
            .corner_radius(CornerRadius::same(16))
            .inner_margin(Margin::same(22));

        egui::CentralPanel::default()
            .frame(outer_frame)
            .show(ctx, |ui| {
                // Minimal frameless title bar with drag support
                let title_bar_rect = ui
                    .horizontal(|ui| {
                        ui.label(
                            RichText::new("ASTRAL")
                                .size(13.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.label(RichText::new("26.3").size(11.0).color(TEXT_MUTED));

                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("×").size(15.0).color(TEXT_MUTED),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                            }

                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new("—").size(12.0).color(TEXT_MUTED),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
                            }

                            let cfg_label = if self.show_settings { "Done" } else { "Config" };
                            if ui
                                .add(
                                    egui::Button::new(
                                        RichText::new(cfg_label).size(11.0).color(TEXT_MUTED),
                                    )
                                    .frame(false),
                                )
                                .clicked()
                            {
                                self.show_settings = !self.show_settings;
                            }
                        });
                    })
                    .response
                    .rect;

                // Drag window from top bar
                let drag_resp = ui.interact(
                    title_bar_rect.shrink2(Vec2::new(72.0, 0.0)),
                    ui.id().with("title_drag"),
                    egui::Sense::click_and_drag(),
                );
                if drag_resp.drag_started_by(egui::PointerButton::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::StartDrag);
                }

                ui.add_space(16.0);

                if self.show_settings {
                    ui.label(RichText::new("Backend URL").size(11.5).color(TEXT_MUTED));
                    ui.add_space(4.0);
                    ui.add_sized(
                        Vec2::new(ui.available_width(), 32.0),
                        egui::TextEdit::singleline(&mut self.backend_url)
                            .margin(Margin::symmetric(10, 7)),
                    );
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new("Astral Project Dir (localhost)")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        Vec2::new(ui.available_width(), 32.0),
                        egui::TextEdit::singleline(&mut self.astral_dir)
                            .margin(Margin::symmetric(10, 7)),
                    );
                    ui.add_space(10.0);

                    ui.label(
                        RichText::new("Pinned Ed25519 Public Key (optional)")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );
                    ui.add_space(4.0);
                    ui.add_sized(
                        Vec2::new(ui.available_width(), 32.0),
                        egui::TextEdit::singleline(&mut self.pinned_pubkey)
                            .hint_text("Auto-fetched in localhost dev")
                            .margin(Margin::symmetric(10, 7)),
                    );
                    return;
                }

                if let Some(session) = self.session.clone() {
                    // Authenticated minimal Launch screen
                    ui.add_space(18.0);
                    ui.vertical_centered(|ui| {
                        ui.label(
                            RichText::new(&session.user.username)
                                .size(20.0)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.add_space(4.0);
                        ui.label(
                            RichText::new(format!(
                                "{}  ·  {}",
                                session.user.role,
                                if session.user.licensed {
                                    "Licensed"
                                } else {
                                    "Unlicensed"
                                }
                            ))
                            .size(12.0)
                            .color(TEXT_MUTED),
                        );

                        ui.add_space(34.0);

                        let launch_label = if self.busy {
                            "Launching..."
                        } else if self.client_running {
                            "Running..."
                        } else {
                            "Launch"
                        };
                        let launch_btn = egui::Button::new(
                            RichText::new(launch_label)
                                .size(14.5)
                                .strong()
                                .color(BTN_PRIMARY_TEXT),
                        )
                        .fill(BTN_PRIMARY)
                        .corner_radius(CornerRadius::same(10))
                        .min_size(Vec2::new(220.0, 44.0));

                        if ui
                            .add_enabled(!self.busy && !self.client_running, launch_btn)
                            .clicked()
                        {
                            self.trigger_launch(ctx);
                        }

                        ui.add_space(14.0);

                        if ui
                            .add_enabled(
                                !self.busy && !self.client_running,
                                egui::Button::new(
                                    RichText::new("Sign out").size(11.5).color(TEXT_MUTED),
                                )
                                .frame(false),
                            )
                            .clicked()
                        {
                            let url = self.backend_url.clone();
                            let token = session.access_token.clone();
                            thread::spawn(move || {
                                if let Ok(api) = BackendApi::new(&url, None) {
                                    api.logout(&token);
                                }
                            });
                            self.session = None;
                            self.status_text.clear();
                            self.status_is_error = false;
                        }
                    });
                } else {
                    // Minimalist Login screen
                    ui.add_space(6.0);
                    ui.label(RichText::new("Sign in").size(19.0).strong().color(TEXT_PRIMARY));
                    ui.add_space(16.0);

                    ui.label(RichText::new("Username").size(11.5).color(TEXT_MUTED));
                    ui.add_space(4.0);
                    let user_resp = ui.add_sized(
                        Vec2::new(ui.available_width(), 34.0),
                        egui::TextEdit::singleline(&mut self.username)
                            .margin(Margin::symmetric(10, 8)),
                    );

                    ui.add_space(12.0);
                    ui.label(RichText::new("Password").size(11.5).color(TEXT_MUTED));
                    ui.add_space(4.0);
                    let pass_resp = ui.add_sized(
                        Vec2::new(ui.available_width(), 34.0),
                        egui::TextEdit::singleline(&mut self.password)
                            .password(true)
                            .margin(Margin::symmetric(10, 8)),
                    );

                    if (user_resp.lost_focus() || pass_resp.lost_focus())
                        && ui.input(|i| i.key_pressed(egui::Key::Enter))
                    {
                        self.trigger_login(ctx);
                    }

                    ui.add_space(18.0);
                    let login_btn = egui::Button::new(
                        RichText::new(if self.busy { "Signing in..." } else { "Continue" })
                            .size(13.5)
                            .strong()
                            .color(BTN_PRIMARY_TEXT),
                    )
                    .fill(BTN_PRIMARY)
                    .corner_radius(CornerRadius::same(10))
                    .min_size(Vec2::new(ui.available_width(), 40.0));

                    if ui
                        .add_enabled(!self.busy && self.hw.is_some(), login_btn)
                        .clicked()
                    {
                        self.trigger_login(ctx);
                    }
                }

                // Status / error line (placed cleanly below content so it never overlaps buttons)
                if !self.status_text.is_empty() {
                    ui.add_space(12.0);
                    let color = if self.status_is_error {
                        TEXT_ERROR
                    } else {
                        TEXT_OK
                    };
                    ui.vertical_centered(|ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&self.status_text).size(11.5).color(color),
                            )
                            .wrap(),
                        );
                    });
                }
            });
    }
}

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([360.0, 365.0])
            .with_resizable(false)
            .with_decorations(false)
            .with_transparent(true),
        ..Default::default()
    };

    eframe::run_native(
        "Astral Loader",
        options,
        Box::new(|cc| Ok(Box::new(AstralLoaderApp::new(cc)))),
    )
}
