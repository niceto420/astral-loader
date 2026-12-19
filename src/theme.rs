use eframe::egui::{
    self, Color32, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Mesh, Painter,
    Pos2, Rect, Shape, Stroke, Vec2,
};
use std::f32::consts::{PI, TAU};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

// ---------------------------------------------------------------------------
// Astral Web Portal Design Tokens (1:1 with Astral-Backend/web/index.html)
// ---------------------------------------------------------------------------
pub const SHELL_BG: Color32 = Color32::from_rgb(0x18, 0x19, 0x21);
pub const GROUP_BG: Color32 = Color32::from_rgb(0x1F, 0x21, 0x2B);
pub const GROUP_HDR_BG: Color32 = Color32::from_rgb(0x24, 0x26, 0x33);
pub const CTRL_BG: Color32 = Color32::from_rgb(0x28, 0x2B, 0x39);
pub const CTRL_HOVER: Color32 = Color32::from_rgb(0x31, 0x35, 0x46);
pub const GROUP_BORDER: Color32 = Color32::from_rgb(0x2A, 0x2D, 0x3B);

pub const TEXT_ON: Color32 = Color32::from_rgb(0xF1, 0xF3, 0xF9);
pub const TEXT_LABEL: Color32 = Color32::from_rgb(0xC6, 0xCA, 0xD8);
pub const TEXT_OFF: Color32 = Color32::from_rgb(0x93, 0x99, 0xB2);
pub const TEXT_MUTED: Color32 = Color32::from_rgb(0x93, 0x99, 0xB2);

// Astral Sky-Blue -> Lavender-Violet Gradient (matches web portal --accent-grad)
pub const ACCENT_LEFT: Color32 = Color32::from_rgb(0x7F, 0xB3, 0xFF);
pub const ACCENT_RIGHT: Color32 = Color32::from_rgb(0x81, 0x78, 0xEF);

// Semantic Status Colors
pub const STATUS_OK: Color32 = Color32::from_rgb(0x4D, 0xC0, 0x7D);
pub const STATUS_ERR: Color32 = Color32::from_rgb(0xE8, 0x6B, 0x6B);

// Geometry Constants (matches web portal --r-shell / --r-group / --r-btn / --r-ctrl)
pub const WIN_RADIUS: f32 = 10.0;
pub const GROUP_RADIUS: f32 = 8.0;
pub const BTN_RADIUS: f32 = 8.0;
pub const CTRL_RADIUS: f32 = 7.0;
pub const BANNER_H: f32 = 44.0;

// Exact 5-point banner stars from ClickGuiScreen.java: {normX, normY, radius, rotRad, alpha}
const BANNER_STARS: [[f32; 5]; 8] = [
    [0.25, 0.34, 4.6, 0.20, 0.42],
    [0.33, 0.72, 3.6, -0.35, 0.32],
    [0.42, 0.28, 5.4, 0.45, 0.50],
    [0.51, 0.70, 4.0, -0.15, 0.36],
    [0.60, 0.34, 5.0, 0.30, 0.46],
    [0.68, 0.74, 3.8, -0.40, 0.34],
    [0.75, 0.32, 4.8, 0.18, 0.46],
    [0.81, 0.68, 3.5, -0.25, 0.32],
];

// ---------------------------------------------------------------------------
// Fonts (Windows Segoe UI Regular / Semibold / Bold matching Astral web portal)
// ---------------------------------------------------------------------------
fn load_windows_font(filename: &str) -> Option<FontData> {
    let windir = std::env::var_os("WINDIR").unwrap_or_else(|| "C:\\Windows".into());
    let path = std::path::PathBuf::from(windir).join("Fonts").join(filename);
    std::fs::read(path).ok().map(FontData::from_owned)
}

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    let regular_data = load_windows_font("segoeui.ttf").unwrap_or_else(|| {
        FontData::from_static(include_bytes!("../assets/fonts/SF-UI-Display-Regular.ttf"))
    });
    let bold_data = load_windows_font("segoeuib.ttf").unwrap_or_else(|| {
        FontData::from_static(include_bytes!("../assets/fonts/SF-UI-Display-Bold.ttf"))
    });
    let semibold_data = load_windows_font("seguisb.ttf").unwrap_or_else(|| bold_data.clone());

    fonts
        .font_data
        .insert("ui_regular".to_owned(), Arc::new(regular_data));
    fonts
        .font_data
        .insert("ui_semibold".to_owned(), Arc::new(semibold_data));
    fonts
        .font_data
        .insert("ui_bold".to_owned(), Arc::new(bold_data));

    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "ui_regular".to_owned());

    fonts.families.insert(
        FontFamily::Name("semibold".into()),
        vec!["ui_semibold".to_owned(), "ui_regular".to_owned()],
    );

    fonts.families.insert(
        FontFamily::Name("bold".into()),
        vec!["ui_bold".to_owned(), "ui_regular".to_owned()],
    );

    ctx.set_fonts(fonts);
}

pub fn font_regular(size: f32) -> FontId {
    FontId::new(size, FontFamily::Proportional)
}

pub fn font_semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}

pub fn font_bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}

#[inline]
pub fn snap_pos(p: Pos2) -> Pos2 {
    Pos2::new(p.x.round(), p.y.round())
}

// ---------------------------------------------------------------------------
// Animations & Easing (exact match with Astral Ease.java & Easing.java)
// ---------------------------------------------------------------------------
pub fn in_out_cubic(t: f32) -> f32 {
    let x = t.clamp(0.0, 1.0);
    if x < 0.5 {
        4.0 * x * x * x
    } else {
        1.0 - (-2.0 * x + 2.0).powi(3) / 2.0
    }
}

pub fn approach(current: f32, target: f32, speed: f32, dt: f32) -> f32 {
    let factor = 1.0 - (-speed * dt.clamp(0.0, 0.05)).exp();
    let next = current + (target - current) * factor;
    if (target - next).abs() < 0.0005 {
        target
    } else {
        next
    }
}

pub fn lerp_color(a: Color32, b: Color32, t: f32) -> Color32 {
    let t = t.clamp(0.0, 1.0);
    let inv = 1.0 - t;
    Color32::from_rgba_unmultiplied(
        (a.r() as f32 * inv + b.r() as f32 * t).round() as u8,
        (a.g() as f32 * inv + b.g() as f32 * t).round() as u8,
        (a.b() as f32 * inv + b.b() as f32 * t).round() as u8,
        (a.a() as f32 * inv + b.a() as f32 * t).round() as u8,
    )
}

pub fn with_alpha(c: Color32, alpha_mul: f32) -> Color32 {
    let a = ((c.a() as f32) * alpha_mul.clamp(0.0, 1.0)).round() as u8;
    Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a)
}

// ---------------------------------------------------------------------------
// Zero-dependency RFC3339 UTC parser -> live "29d 23h 59m 59s" formatter
// ---------------------------------------------------------------------------
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as u64;
    let doy = (153 * m_adj + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

pub fn parse_rfc3339_unix_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 19 {
        return None;
    }
    let y: i64 = s.get(0..4)?.parse().ok()?;
    let mo: u32 = s.get(5..7)?.parse().ok()?;
    let d: u32 = s.get(8..10)?.parse().ok()?;
    let h: i64 = s.get(11..13)?.parse().ok()?;
    let mi: i64 = s.get(14..16)?.parse().ok()?;
    let se: i64 = s.get(17..19)?.parse().ok()?;

    let mut tz_offset_secs: i64 = 0;
    let rest = s.get(19..).unwrap_or("");
    if let Some(pos) = rest.find(['+', '-']) {
        let sign = if &rest[pos..pos + 1] == "-" { -1 } else { 1 };
        let tz = &rest[pos + 1..];
        let tz_h: i64 = tz.get(0..2).and_then(|v| v.parse().ok()).unwrap_or(0);
        let tz_m: i64 = tz
            .get(3..5)
            .or_else(|| tz.get(2..4))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        tz_offset_secs = sign * (tz_h * 3600 + tz_m * 60);
    }

    let days = days_from_civil(y, mo, d);
    Some(days * 86_400 + h * 3600 + mi * 60 + se - tz_offset_secs)
}

pub fn format_license_time_left(expires_at: Option<&str>, licensed: bool) -> (String, Color32, bool) {
    if !licensed {
        return ("No active license".to_string(), STATUS_ERR, false);
    }
    let Some(exp_str) = expires_at.filter(|s| !s.trim().is_empty()) else {
        return ("LIFETIME".to_string(), STATUS_OK, false);
    };
    let Some(exp_unix) = parse_rfc3339_unix_secs(exp_str) else {
        return ("Active".to_string(), STATUS_OK, false);
    };
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let rem = exp_unix - now_unix;
    if rem <= 0 {
        return ("Expired".to_string(), STATUS_ERR, false);
    }
    let days = rem / 86_400;
    let hours = (rem % 86_400) / 3600;
    let mins = (rem % 3600) / 60;
    let secs = rem % 60;
    let text = if days > 0 {
        format!("{days}d {hours:02}h {mins:02}m {secs:02}s")
    } else {
        format!("{hours:02}h {mins:02}m {secs:02}s")
    };
    let col = if days < 3 { ACCENT_RIGHT } else { TEXT_ON };
    (text, col, true)
}

// ---------------------------------------------------------------------------
// GPU Vertex-Colored Rounded Horizontal Gradient Mesh (with 1px AA Feather)
// ---------------------------------------------------------------------------
fn outward_normals(pts: &[Pos2]) -> Vec<Vec2> {
    let n = pts.len();
    let mut normals = Vec::with_capacity(n);
    for i in 0..n {
        let prev = pts[(i + n - 1) % n];
        let curr = pts[i];
        let next = pts[(i + 1) % n];
        let e0 = (curr - prev).normalized();
        let e1 = (next - curr).normalized();
        // Clockwise perimeter in screen coords (Y down): outward normal is (e.y, -e.x)
        let n0 = Vec2::new(e0.y, -e0.x);
        let n1 = Vec2::new(e1.y, -e1.x);
        let sum = n0 + n1;
        let len = sum.length();
        if len > 1e-4 {
            let avg = sum / len;
            // Miter length clamped so 90-deg corners stay crisp
            let dot = avg.dot(n0).max(0.7);
            normals.push(avg * (1.0 / dot).min(1.42));
        } else {
            normals.push(n1);
        }
    }
    normals
}

pub fn paint_h_gradient_rect(
    painter: &Painter,
    rect: Rect,
    radii: CornerRadius,
    left: Color32,
    right: Color32,
    alpha: f32,
) {
    if rect.width() <= 0.5 || rect.height() <= 0.5 || alpha <= 0.001 {
        return;
    }
    let left = with_alpha(left, alpha);
    let right = with_alpha(right, alpha);

    let max_r = (rect.width().min(rect.height()) * 0.5).max(0.0);
    let nw = (radii.nw as f32).min(max_r);
    let ne = (radii.ne as f32).min(max_r);
    let se = (radii.se as f32).min(max_r);
    let sw = (radii.sw as f32).min(max_r);

    let mut perimeter: Vec<Pos2> = Vec::with_capacity(72);
    let segs = 16usize;

    let push_pt = |pts: &mut Vec<Pos2>, p: Pos2| {
        if let Some(&last) = pts.last() {
            if (p - last).length_sq() < 1e-4 {
                return;
            }
        }
        pts.push(p);
    };

    let push_arc = |pts: &mut Vec<Pos2>, center: Pos2, r: f32, start_a: f32, end_a: f32| {
        if r <= 0.25 {
            push_pt(pts, center);
            return;
        }
        for i in 0..=segs {
            let t = i as f32 / segs as f32;
            let a = start_a + (end_a - start_a) * t;
            push_pt(pts, Pos2::new(center.x + r * a.cos(), center.y + r * a.sin()));
        }
    };

    push_arc(
        &mut perimeter,
        Pos2::new(rect.left() + nw, rect.top() + nw),
        nw,
        PI,
        1.5 * PI,
    );
    push_arc(
        &mut perimeter,
        Pos2::new(rect.right() - ne, rect.top() + ne),
        ne,
        1.5 * PI,
        TAU,
    );
    push_arc(
        &mut perimeter,
        Pos2::new(rect.right() - se, rect.bottom() - se),
        se,
        0.0,
        0.5 * PI,
    );
    push_arc(
        &mut perimeter,
        Pos2::new(rect.left() + sw, rect.bottom() - sw),
        sw,
        0.5 * PI,
        PI,
    );
    if perimeter.len() > 2 && (perimeter[0] - *perimeter.last().unwrap()).length_sq() < 1e-4 {
        perimeter.pop();
    }
    if perimeter.len() < 3 {
        return;
    }

    let normals = outward_normals(&perimeter);
    let feather = 1.0 / painter.ctx().pixels_per_point().max(1.0);

    let mut mesh = Mesh::default();
    let center = rect.center();
    let w = rect.width().max(1.0);
    let color_at = |x: f32| {
        let u = ((x - rect.left()) / w).clamp(0.0, 1.0);
        lerp_color(left, right, u)
    };

    // Vertex 0: center
    mesh.colored_vertex(center, color_at(center.x));

    // Vertices 1..=n: solid inner perimeter (slightly inset by 0.25px for crisp edge)
    let n = perimeter.len();
    for i in 0..n {
        let p = perimeter[i] - normals[i] * (0.25 * feather);
        mesh.colored_vertex(p, color_at(p.x));
    }
    // Vertices (n+1)..=(2n): transparent outer AA feather perimeter
    for i in 0..n {
        let p = perimeter[i] + normals[i] * (0.75 * feather);
        let c = color_at(p.x);
        mesh.colored_vertex(p, Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), 0));
    }

    let n_u32 = n as u32;
    for i in 0..n_u32 {
        let next = if i + 1 < n_u32 { i + 1 } else { 0 };
        let inner_a = 1 + i;
        let inner_b = 1 + next;
        let outer_a = 1 + n_u32 + i;
        let outer_b = 1 + n_u32 + next;
        mesh.add_triangle(0, inner_a, inner_b);
        mesh.add_triangle(inner_a, outer_a, outer_b);
        mesh.add_triangle(inner_a, outer_b, inner_b);
    }

    painter.add(Shape::mesh(mesh));
}

// ---------------------------------------------------------------------------
// Iconic Astral Banner Stars (5-point AA polygons)
// ---------------------------------------------------------------------------
pub fn paint_banner_stars(painter: &Painter, banner: Rect, alpha: f32) {
    if alpha <= 0.001 {
        return;
    }
    for star in &BANNER_STARS {
        let sx = banner.left() + banner.width() * star[0];
        let sy = banner.top() + banner.height() * star[1];
        let bg = lerp_color(ACCENT_LEFT, ACCENT_RIGHT, star[0]);
        let col = with_alpha(lerp_color(bg, Color32::WHITE, star[4]), alpha);
        paint_five_point_star(painter, Pos2::new(sx, sy), star[2], star[3], col);
    }
}

fn paint_five_point_star(painter: &Painter, center: Pos2, outer_r: f32, rot: f32, color: Color32) {
    let inner_r = outer_r * 0.44;
    let mut pts = Vec::with_capacity(10);
    for i in 0..10 {
        let r = if i % 2 == 0 { outer_r } else { inner_r };
        let angle = rot - PI * 0.5 + (i as f32) * (PI / 5.0);
        pts.push(Pos2::new(
            center.x + r * angle.cos(),
            center.y + r * angle.sin(),
        ));
    }

    let normals = outward_normals(&pts);
    let feather = 0.85 / painter.ctx().pixels_per_point().max(1.0);
    let transparent = Color32::from_rgba_unmultiplied(color.r(), color.g(), color.b(), 0);

    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, color);
    for p in &pts {
        mesh.colored_vertex(*p, color);
    }
    for i in 0..10 {
        mesh.colored_vertex(pts[i] + normals[i] * feather, transparent);
    }
    for i in 0..10u32 {
        let next = (i + 1) % 10;
        let inner_a = 1 + i;
        let inner_b = 1 + next;
        let outer_a = 11 + i;
        let outer_b = 11 + next;
        mesh.add_triangle(0, inner_a, inner_b);
        mesh.add_triangle(inner_a, outer_a, outer_b);
        mesh.add_triangle(inner_a, outer_b, inner_b);
    }
    painter.add(Shape::mesh(mesh));
}

// ---------------------------------------------------------------------------
// Astral Flow Mark — Exact Analytical SDF Texture (1:1 with astral-flow.svg)
// ---------------------------------------------------------------------------
fn sample_cubic_svg(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    p3: (f32, f32),
    steps: usize,
    out: &mut Vec<(f32, f32)>,
) {
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let x = u * u * u * p0.0
            + 3.0 * u * u * t * p1.0
            + 3.0 * u * t * t * p2.0
            + t * t * t * p3.0;
        let y = u * u * u * p0.1
            + 3.0 * u * u * t * p1.1
            + 3.0 * u * t * t * p2.1
            + t * t * t * p3.1;
        out.push((x, y));
    }
}

fn sample_quad_svg(
    p0: (f32, f32),
    p1: (f32, f32),
    p2: (f32, f32),
    steps: usize,
    out: &mut Vec<(f32, f32)>,
) {
    for i in 1..=steps {
        let t = i as f32 / steps as f32;
        let u = 1.0 - t;
        let x = u * u * p0.0 + 2.0 * u * t * p1.0 + t * t * p2.0;
        let y = u * u * p0.1 + 2.0 * u * t * p1.1 + t * t * p2.1;
        out.push((x, y));
    }
}

#[inline]
fn dist_to_segment_sq(px: f32, py: f32, a: (f32, f32), b: (f32, f32)) -> f32 {
    let abx = b.0 - a.0;
    let aby = b.1 - a.1;
    let apx = px - a.0;
    let apy = py - a.1;
    let ab_len_sq = abx * abx + aby * aby;
    let t = if ab_len_sq > 1e-6 {
        ((apx * abx + apy * aby) / ab_len_sq).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let dx = apx - abx * t;
    let dy = apy - aby * t;
    dx * dx + dy * dy
}

fn build_flow_logo_texture(ctx: &egui::Context, tex_px: usize) -> egui::TextureHandle {
    let mut s1 = Vec::with_capacity(60);
    s1.push((27.0, 89.0));
    sample_cubic_svg((27.0, 89.0), (35.0, 67.0), (47.0, 40.0), (57.0, 27.0), 24, &mut s1);
    sample_cubic_svg((57.0, 27.0), (60.5, 22.5), (65.5, 23.0), (68.5, 28.5), 16, &mut s1);
    sample_cubic_svg((68.5, 28.5), (72.0, 35.0), (75.0, 43.0), (78.0, 51.0), 16, &mut s1);

    let mut s2 = Vec::with_capacity(26);
    s2.push((60.0, 76.0));
    sample_quad_svg((60.0, 76.0), (77.0, 69.0), (92.0, 89.0), 24, &mut s2);

    // Exact SVG stroke-width="15" in 120x120 viewBox -> radius = 7.5
    let half_w = 7.5_f32;
    let svg_per_px = 120.0 / tex_px as f32;
    // Subpixel AA width for smooth 4x4 stratified supersampling (16 samples/pixel)
    let sub_aa = svg_per_px * 0.35;
    const SUB_OFFSETS: [f32; 4] = [0.125, 0.375, 0.625, 0.875];

    let mut pixels = vec![Color32::TRANSPARENT; tex_px * tex_px];
    for y in 0..tex_px {
        for x in 0..tex_px {
            let mut cov_sum = 0.0_f32;
            for &oy in &SUB_OFFSETS {
                let sy = (y as f32 + oy) * svg_per_px;
                for &ox in &SUB_OFFSETS {
                    let sx = (x as f32 + ox) * svg_per_px;
                    let mut min_d2 = f32::MAX;
                    for seg in s1.windows(2) {
                        let d2 = dist_to_segment_sq(sx, sy, seg[0], seg[1]);
                        if d2 < min_d2 {
                            min_d2 = d2;
                        }
                    }
                    for seg in s2.windows(2) {
                        let d2 = dist_to_segment_sq(sx, sy, seg[0], seg[1]);
                        if d2 < min_d2 {
                            min_d2 = d2;
                        }
                    }
                    let d = min_d2.sqrt();
                    let edge = ((half_w + sub_aa - d) / (2.0 * sub_aa)).clamp(0.0, 1.0);
                    cov_sum += edge * edge * (3.0 - 2.0 * edge);
                }
            }
            let cov = cov_sum * (1.0 / 16.0);
            if cov > 0.002 {
                let a = (cov * 255.0).round() as u8;
                // Premultiplied sRGB alpha matching egui's font atlas & GL_ONE, GL_ONE_MINUS_SRC_ALPHA
                // (avoids Color32::from_rgba_unmultiplied's gamma lift that clips AA edges to solid white)
                pixels[y * tex_px + x] = Color32::from_rgba_premultiplied(a, a, a, a);
            }
        }
    }

    let image = egui::ColorImage {
        size: [tex_px, tex_px],
        pixels,
    };
    ctx.load_texture(
        format!("astral_flow_sdf_1x1_{tex_px}"),
        image,
        egui::TextureOptions::LINEAR,
    )
}

pub fn paint_flow_logo(painter: &Painter, top_left: Pos2, size: f32, color: Color32) {
    if color.a() == 0 || size <= 1.0 {
        return;
    }
    let ctx = painter.ctx();
    let ppp = ctx.pixels_per_point().max(1.0);
    // Exact 1:1 physical-pixel texture with 4x4 SSAA (no mipmap-less bilinear downsampling!)
    let tex_px = (size * ppp).round().clamp(16.0, 256.0) as usize;
    let cache_id = egui::Id::new(("astral_flow_sdf_tex_1x1", tex_px));
    let tex: egui::TextureHandle =
        if let Some(existing) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(cache_id)) {
            existing
        } else {
            let built = build_flow_logo_texture(ctx, tex_px);
            ctx.data_mut(|d| d.insert_temp(cache_id, built.clone()));
            built
        };

    // Snap top-left and size to exact physical pixels so texels map 1:1 to screen pixels
    let snapped_tl = Pos2::new(
        (top_left.x * ppp).round() / ppp,
        (top_left.y * ppp).round() / ppp,
    );
    let exact_size = tex_px as f32 / ppp;

    painter.image(
        tex.id(),
        Rect::from_min_size(snapped_tl, Vec2::splat(exact_size)),
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        color,
    );
}

// ---------------------------------------------------------------------------
// Application Window / Taskbar Icon (Rounded Gradient Tile + Astral Flow Mark)
// ---------------------------------------------------------------------------
pub fn build_app_icon() -> egui::IconData {
    let size: usize = 128;
    let s = size as f32;
    let mut s1 = Vec::with_capacity(60);
    s1.push((27.0, 89.0));
    sample_cubic_svg((27.0, 89.0), (35.0, 67.0), (47.0, 40.0), (57.0, 27.0), 24, &mut s1);
    sample_cubic_svg((57.0, 27.0), (60.5, 22.5), (65.5, 23.0), (68.5, 28.5), 16, &mut s1);
    sample_cubic_svg((68.5, 28.5), (72.0, 35.0), (75.0, 43.0), (78.0, 51.0), 16, &mut s1);

    let mut s2 = Vec::with_capacity(26);
    s2.push((60.0, 76.0));
    sample_quad_svg((60.0, 76.0), (77.0, 69.0), (92.0, 89.0), 24, &mut s2);

    // Matches the 58px tile with 13px corner radius and 40px centered Flow emblem
    let pad = s * 0.04;
    let half_box = s * 0.5 - pad;
    let corner_r = (half_box * 2.0) * (13.0 / 58.0);
    let inner_box = half_box - corner_r;
    let emblem_scale = (half_box * 2.0) * (40.0 / 58.0);
    let emblem_min = (s - emblem_scale) * 0.5;
    let svg_per_px = 120.0 / emblem_scale;
    let half_w = 7.5_f32;
    let sub_aa = svg_per_px * 0.35;
    const SUB_OFFSETS: [f32; 4] = [0.125, 0.375, 0.625, 0.875];

    let mut rgba = vec![0u8; size * size * 4];
    for y in 0..size {
        for x in 0..size {
            let mut bg_cov_sum = 0.0_f32;
            let mut fg_cov_sum = 0.0_f32;
            for &oy in &SUB_OFFSETS {
                let py = y as f32 + oy;
                for &ox in &SUB_OFFSETS {
                    let px = x as f32 + ox;
                    // Rounded square SDF
                    let qx = (px - s * 0.5).abs() - inner_box;
                    let qy = (py - s * 0.5).abs() - inner_box;
                    let dist_sq =
                        (qx.max(0.0).hypot(qy.max(0.0))) + qx.max(qy).min(0.0) - corner_r;
                    let bg_edge = ((0.5 - dist_sq) / 1.0).clamp(0.0, 1.0);
                    bg_cov_sum += bg_edge * bg_edge * (3.0 - 2.0 * bg_edge);

                    // Astral Flow SDF inside centered emblem region
                    let sx = (px - emblem_min) * svg_per_px;
                    let sy = (py - emblem_min) * svg_per_px;
                    if sx > -15.0 && sx < 135.0 && sy > -15.0 && sy < 135.0 {
                        let mut min_d2 = f32::MAX;
                        for seg in s1.windows(2) {
                            let d2 = dist_to_segment_sq(sx, sy, seg[0], seg[1]);
                            if d2 < min_d2 {
                                min_d2 = d2;
                            }
                        }
                        for seg in s2.windows(2) {
                            let d2 = dist_to_segment_sq(sx, sy, seg[0], seg[1]);
                            if d2 < min_d2 {
                                min_d2 = d2;
                            }
                        }
                        let d = min_d2.sqrt();
                        let edge = ((half_w + sub_aa - d) / (2.0 * sub_aa)).clamp(0.0, 1.0);
                        fg_cov_sum += edge * edge * (3.0 - 2.0 * edge);
                    }
                }
            }
            let bg_a = bg_cov_sum * (1.0 / 16.0);
            if bg_a > 0.002 {
                let u = ((x as f32 + 0.5 - pad) / (half_box * 2.0)).clamp(0.0, 1.0);
                let bg = lerp_color(ACCENT_LEFT, ACCENT_RIGHT, u);
                let fg_a = (fg_cov_sum * (1.0 / 16.0)).clamp(0.0, 1.0);
                let r = (bg.r() as f32 * (1.0 - fg_a) + 255.0 * fg_a).round() as u8;
                let g = (bg.g() as f32 * (1.0 - fg_a) + 255.0 * fg_a).round() as u8;
                let b = (bg.b() as f32 * (1.0 - fg_a) + 255.0 * fg_a).round() as u8;
                let a = (bg_a * 255.0).round() as u8;
                let idx = (y * size + x) * 4;
                rgba[idx] = r;
                rgba[idx + 1] = g;
                rgba[idx + 2] = b;
                rgba[idx + 3] = a;
            }
        }
    }

    egui::IconData {
        rgba,
        width: size as u32,
        height: size as u32,
    }
}

// ---------------------------------------------------------------------------
// Official Minecraft Grass Block Icon (embedded 64x64 RGBA asset)
// ---------------------------------------------------------------------------
pub fn paint_minecraft_icon(painter: &Painter, top_left: Pos2, size: f32, alpha: f32) {
    if alpha <= 0.002 || size <= 1.0 {
        return;
    }
    let ctx = painter.ctx();
    let cache_id = egui::Id::new("astral_minecraft_icon_64");
    let tex: egui::TextureHandle =
        if let Some(existing) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(cache_id)) {
            existing
        } else {
            const RAW: &[u8] = include_bytes!("../assets/icons/minecraft_64x64.rgba");
            let mut pixels = Vec::with_capacity(64 * 64);
            for chunk in RAW.chunks_exact(4) {
                let a = chunk[3];
                let r = ((chunk[0] as u16 * a as u16 + 127) / 255) as u8;
                let g = ((chunk[1] as u16 * a as u16 + 127) / 255) as u8;
                let b = ((chunk[2] as u16 * a as u16 + 127) / 255) as u8;
                pixels.push(Color32::from_rgba_premultiplied(r, g, b, a));
            }
            let image = egui::ColorImage {
                size: [64, 64],
                pixels,
            };
            let built = ctx.load_texture(
                "astral_minecraft_icon_64",
                image,
                egui::TextureOptions::LINEAR,
            );
            ctx.data_mut(|d| d.insert_temp(cache_id, built.clone()));
            built
        };

    let ppp = ctx.pixels_per_point().max(1.0);
    let snapped_tl = Pos2::new(
        (top_left.x * ppp).round() / ppp,
        (top_left.y * ppp).round() / ppp,
    );
    let a = (alpha.clamp(0.0, 1.0) * 255.0).round() as u8;
    let tint = Color32::from_rgba_premultiplied(a, a, a, a);

    painter.image(
        tex.id(),
        Rect::from_min_size(snapped_tl, Vec2::splat(size)),
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        tint,
    );
}

// ---------------------------------------------------------------------------
// Crisp Minimalist Vector Icons (integer-friendly, generously spaced)
// ---------------------------------------------------------------------------
pub fn paint_icon_sliders(painter: &Painter, center: Pos2, scale: f32, color: Color32) {
    let c = snap_pos(center);
    let s = Stroke::new(1.35 * scale, color);
    let hw = 5.5 * scale;
    let dy = 4.0 * scale;

    // Two clean horizontal slider bars (much cleaner & sharper than 3 crowded lines)
    painter.line_segment(
        [Pos2::new(c.x - hw, c.y - dy * 0.55), Pos2::new(c.x + hw, c.y - dy * 0.55)],
        s,
    );
    painter.circle_filled(
        Pos2::new(c.x + hw * 0.35, c.y - dy * 0.55),
        2.0 * scale,
        color,
    );

    painter.line_segment(
        [Pos2::new(c.x - hw, c.y + dy * 0.55), Pos2::new(c.x + hw, c.y + dy * 0.55)],
        s,
    );
    painter.circle_filled(
        Pos2::new(c.x - hw * 0.35, c.y + dy * 0.55),
        2.0 * scale,
        color,
    );
}

pub fn paint_icon_minimize(painter: &Painter, center: Pos2, scale: f32, color: Color32) {
    let c = snap_pos(center);
    let hw = (4.8 * scale).round();
    let y = c.y + 1.0;
    painter.line_segment(
        [Pos2::new(c.x - hw, y), Pos2::new(c.x + hw, y)],
        Stroke::new(1.5 * scale, color),
    );
}

pub fn paint_icon_close(painter: &Painter, center: Pos2, scale: f32, color: Color32) {
    let c = snap_pos(center);
    let d = 4.2 * scale;
    let s = Stroke::new(1.5 * scale, color);
    painter.line_segment(
        [Pos2::new(c.x - d, c.y - d), Pos2::new(c.x + d, c.y + d)],
        s,
    );
    painter.line_segment(
        [Pos2::new(c.x + d, c.y - d), Pos2::new(c.x - d, c.y + d)],
        s,
    );
}

pub fn paint_icon_eye(
    painter: &Painter,
    center: Pos2,
    open_t: f32,
    hover_t: f32,
    bg_col: Color32,
    color: Color32,
) {
    let c = snap_pos(center);
    let open = in_out_cubic(open_t);
    let scale = 1.0 + 0.07 * hover_t.clamp(0.0, 1.0);
    let s = Stroke::new(1.3 * scale, color);

    // Balanced Lucide-style cubic Bezier eye contour (~1.42:1 aspect ratio, no vertical squish)
    let hw = 6.2 * scale;
    let ctrl_x = hw * 0.44;
    let ctrl_y = 5.75 * scale; // peak height at t=0.5 is 0.75 * ctrl_y ≈ 4.31px
    let segs = 14usize;
    let mut contour = Vec::with_capacity(segs * 2);

    let eval_cubic = |p0: Vec2, p1: Vec2, p2: Vec2, p3: Vec2, t: f32| -> Pos2 {
        let u = 1.0 - t;
        let v = p0 * (u * u * u)
            + p1 * (3.0 * u * u * t)
            + p2 * (3.0 * u * t * t)
            + p3 * (t * t * t);
        c + v
    };

    // Top eyelid: left -> right
    for i in 0..segs {
        let t = i as f32 / segs as f32;
        contour.push(eval_cubic(
            Vec2::new(-hw, 0.0),
            Vec2::new(-ctrl_x, -ctrl_y),
            Vec2::new(ctrl_x, -ctrl_y),
            Vec2::new(hw, 0.0),
            t,
        ));
    }
    // Bottom eyelid: right -> left
    for i in 0..segs {
        let t = i as f32 / segs as f32;
        contour.push(eval_cubic(
            Vec2::new(hw, 0.0),
            Vec2::new(ctrl_x, ctrl_y),
            Vec2::new(-ctrl_x, ctrl_y),
            Vec2::new(-hw, 0.0),
            t,
        ));
    }
    painter.add(Shape::closed_line(contour, s));

    // Crisp hollow iris ring (standard modern eye icon)
    let iris_r = (1.75 + 0.25 * open) * scale;
    painter.circle_stroke(c, iris_r, Stroke::new(1.3 * scale, color));

    // Smooth diagonal slash (top-left -> bottom-right) with background knockout when hidden
    let slash_t = 1.0 - open;
    if slash_t > 0.01 {
        let p_start = Pos2::new(c.x - 5.1 * scale, c.y - 4.7 * scale);
        let p_end_full = Pos2::new(c.x + 5.1 * scale, c.y + 4.7 * scale);
        let p_end = Pos2::new(
            p_start.x + (p_end_full.x - p_start.x) * slash_t,
            p_start.y + (p_end_full.y - p_start.y) * slash_t,
        );
        painter.line_segment(
            [p_start, p_end],
            Stroke::new(3.0 * scale, with_alpha(bg_col, slash_t)),
        );
        painter.line_segment(
            [p_start, p_end],
            Stroke::new(1.35 * scale, with_alpha(color, slash_t)),
        );
    }
}

#[inline]
fn sd_triangle(p: (f32, f32), p0: (f32, f32), p1: (f32, f32), p2: (f32, f32)) -> f32 {
    let e0 = (p1.0 - p0.0, p1.1 - p0.1);
    let e1 = (p2.0 - p1.0, p2.1 - p1.1);
    let e2 = (p0.0 - p2.0, p0.1 - p2.1);

    let v0 = (p.0 - p0.0, p.1 - p0.1);
    let v1 = (p.0 - p1.0, p.1 - p1.1);
    let v2 = (p.0 - p2.0, p.1 - p2.1);

    let t0 = ((v0.0 * e0.0 + v0.1 * e0.1) / (e0.0 * e0.0 + e0.1 * e0.1)).clamp(0.0, 1.0);
    let t1 = ((v1.0 * e1.0 + v1.1 * e1.1) / (e1.0 * e1.0 + e1.1 * e1.1)).clamp(0.0, 1.0);
    let t2 = ((v2.0 * e2.0 + v2.1 * e2.1) / (e2.0 * e2.0 + e2.1 * e2.1)).clamp(0.0, 1.0);

    let pq0 = (v0.0 - e0.0 * t0, v0.1 - e0.1 * t0);
    let pq1 = (v1.0 - e1.0 * t1, v1.1 - e1.1 * t1);
    let pq2 = (v2.0 - e2.0 * t2, v2.1 - e2.1 * t2);

    let s = (e0.0 * e2.1 - e0.1 * e2.0).signum();
    let d0 = (pq0.0 * pq0.0 + pq0.1 * pq0.1, s * (v0.0 * e0.1 - v0.1 * e0.0));
    let d1 = (pq1.0 * pq1.0 + pq1.1 * pq1.1, s * (v1.0 * e1.1 - v1.1 * e1.0));
    let d2 = (pq2.0 * pq2.0 + pq2.1 * pq2.1, s * (v2.0 * e2.1 - v2.1 * e2.0));

    let min_dist_sq = d0.0.min(d1.0).min(d2.0);
    let min_inside = d0.1.min(d1.1).min(d2.1);
    -min_dist_sq.sqrt() * min_inside.signum()
}

fn build_play_icon_texture(ctx: &egui::Context, tex_px: usize) -> egui::TextureHandle {
    // Normalized [-1, 1] space: slightly inset equilateral triangle rounded by corner_r
    let corner_r = 0.20_f32;
    let p0 = (-0.42_f32, -0.58_f32);
    let p1 = (0.58_f32, 0.0_f32);
    let p2 = (-0.42_f32, 0.58_f32);

    let inv_size = 2.0 / tex_px as f32;
    let sub_aa = inv_size * 0.40;
    const SUB_OFFSETS: [f32; 4] = [0.125, 0.375, 0.625, 0.875];

    let mut pixels = vec![Color32::TRANSPARENT; tex_px * tex_px];
    for y in 0..tex_px {
        for x in 0..tex_px {
            let mut cov_sum = 0.0_f32;
            for &oy in &SUB_OFFSETS {
                let ny = (y as f32 + oy) * inv_size - 1.0;
                for &ox in &SUB_OFFSETS {
                    let nx = (x as f32 + ox) * inv_size - 1.0;
                    let sd = sd_triangle((nx, ny), p0, p1, p2) - corner_r;
                    let edge = ((sub_aa - sd) / (2.0 * sub_aa)).clamp(0.0, 1.0);
                    cov_sum += edge * edge * (3.0 - 2.0 * edge);
                }
            }
            let cov = cov_sum * (1.0 / 16.0);
            if cov > 0.002 {
                let a = (cov * 255.0).round() as u8;
                pixels[y * tex_px + x] = Color32::from_rgba_premultiplied(a, a, a, a);
            }
        }
    }

    let image = egui::ColorImage {
        size: [tex_px, tex_px],
        pixels,
    };
    ctx.load_texture(
        format!("astral_play_sdf_1x1_{tex_px}"),
        image,
        egui::TextureOptions::LINEAR,
    )
}

pub fn paint_icon_play(painter: &Painter, center: Pos2, size: f32, color: Color32) {
    if color.a() == 0 || size <= 1.0 {
        return;
    }
    let ctx = painter.ctx();
    let ppp = ctx.pixels_per_point().max(1.0);
    let tex_px = (size * 1.45 * ppp).round().clamp(12.0, 128.0) as usize;
    let cache_id = egui::Id::new(("astral_play_sdf_tex_1x1", tex_px));
    let tex: egui::TextureHandle =
        if let Some(existing) = ctx.data(|d| d.get_temp::<egui::TextureHandle>(cache_id)) {
            existing
        } else {
            let built = build_play_icon_texture(ctx, tex_px);
            ctx.data_mut(|d| d.insert_temp(cache_id, built.clone()));
            built
        };

    let exact_size = tex_px as f32 / ppp;
    let tl = Pos2::new(
        ((center.x - exact_size * 0.5) * ppp).round() / ppp,
        ((center.y - exact_size * 0.5) * ppp).round() / ppp,
    );
    painter.image(
        tex.id(),
        Rect::from_min_size(tl, Vec2::splat(exact_size)),
        Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)),
        color,
    );
}
