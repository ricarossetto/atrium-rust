//! Codificação SVG e decodificação pure-Rust de QR Code (host e `wasm32`).
//!
//! - Geração SVG via `qrcodegen` (zero dependências, MIT, `#![forbid(unsafe_code)]`),
//!   100% compatível com CSP estrita (`default-src 'self'`, sem `<script>`, sem
//!   `javascript:`, sem URL externa e sem `style` inline).
//! - Decodificação de pixels RGBA/luma via `rqrr` (`default-features = false`,
//!   sem crate `image` e sem dependências C), funcionando em qualquer navegador
//!   mesmo quando `window.BarcodeDetector` não existe.
//!
//! Segurança: payloads QR nunca aparecem em mensagens de erro nem em `Debug`,
//! e todos os buffers intermediários de imagem são zerados após o uso.

use qrcodegen::{QrCode, QrCodeEcc};
use rqrr::PreparedImage;

/// Dimensão máxima aceita (largura ou altura) para evitar alocação excessiva.
pub const MAX_QR_IMAGE_DIM: u32 = 4096;

/// Limite máximo total de pixels (`4096 * 4096`).
pub const MAX_QR_IMAGE_PIXELS: usize = 4096 * 4096;

/// Tamanho máximo de payload aceito para renderização SVG inline.
pub const MAX_QR_SVG_PAYLOAD_BYTES: usize = 2048;

/// Quiet zone padrão (em módulos) ao redor do QR Code SVG gerado.
const SVG_QUIET_ZONE_MODULES: i32 = 4;

/// Lado máximo usado na passada reduzida de decodificação para imagens grandes.
const DECODE_DOWNSCALE_MAX_SIDE: usize = 1000;

/// Limiar abaixo do qual uma imagem pequena é ampliada por vizinho mais próximo.
const DECODE_UPSCALE_THRESHOLD: usize = 220;

/// Sobrescreve um buffer de bytes em memória (sem `unsafe`).
fn scrub_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(&*buf);
}

/// Sobrescreve o conteúdo de uma `String` em memória (sem `unsafe`).
fn scrub_string(value: &mut String) {
    let mut bytes = std::mem::take(value).into_bytes();
    scrub_bytes(&mut bytes);
}

/// Gera um `<svg>` leve (único `<path>`) para o payload informado.
///
/// Rejeita payload vazio, com caracteres de controle ou acima de
/// [`MAX_QR_SVG_PAYLOAD_BYTES`], sem jamais ecoar o payload em erro.
pub fn render_qr_svg(payload: &str) -> Result<String, &'static str> {
    if payload.trim().is_empty() {
        return Err("Conteúdo vazio para geração do QR Code.");
    }
    if payload.len() > MAX_QR_SVG_PAYLOAD_BYTES {
        return Err("Conteúdo excede o tamanho máximo para geração do QR Code.");
    }
    if payload.chars().any(char::is_control) {
        return Err("Conteúdo inválido para geração do QR Code.");
    }
    let qr = QrCode::encode_text(payload, QrCodeEcc::Medium)
        .map_err(|_| "Não foi possível gerar o QR Code para este desafio.")?;
    Ok(qr_code_to_svg(&qr))
}

fn qr_code_to_svg(qr: &QrCode) -> String {
    let size = qr.size();
    let border = SVG_QUIET_ZONE_MODULES;
    let view_size = size.saturating_add(border.saturating_mul(2));
    let mut path = String::with_capacity(size.max(0) as usize * 16);
    for y in 0..size {
        let mut x = 0;
        while x < size {
            if !qr.get_module(x, y) {
                x += 1;
                continue;
            }
            let start = x;
            while x < size && qr.get_module(x, y) {
                x += 1;
            }
            let run_len = x - start;
            let px = start + border;
            let py = y + border;
            path.push('M');
            push_i32(&mut path, px);
            path.push(',');
            push_i32(&mut path, py);
            path.push('h');
            push_i32(&mut path, run_len);
            path.push_str("v1h-");
            push_i32(&mut path, run_len);
            path.push('z');
        }
    }
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {view_size} {view_size}\" \
         width=\"220\" height=\"220\" role=\"img\" \
         aria-label=\"QR Code para configurar autenticador 2FA\" \
         class=\"qr-svg\" shape-rendering=\"crispEdges\">\
         <rect width=\"{view_size}\" height=\"{view_size}\" fill=\"#fff\"/>\
         <path d=\"{path}\" fill=\"#111\"/></svg>"
    )
}

fn push_i32(out: &mut String, value: i32) {
    use std::fmt::Write;
    let _ = write!(out, "{value}");
}

/// Decodifica um QR Code a partir de pixels RGBA (`width * height * 4` bytes).
///
/// Compõe transparência sobre fundo branco, tenta passada direta, margem branca
/// (quiet zone), ajuste de escala para imagens muito grandes/pequenas e inversão
/// para QR em modo escuro. Limpa todos os buffers internos antes de retornar.
pub fn decode_qr_from_rgba(rgba: &[u8], width: u32, height: u32) -> Result<String, String> {
    let (w, h, pixels) = validate_dimensions(width, height)?;
    let expected_len = pixels
        .checked_mul(4)
        .ok_or_else(|| "Dimensões de imagem inválidas para leitura de QR.".to_string())?;
    if rgba.len() != expected_len {
        return Err("Buffer de imagem inconsistente para leitura de QR.".to_string());
    }

    let mut luma = rgba_to_luma_white_bg(rgba, pixels);
    let result = decode_luma_variants(&mut luma, w, h);
    scrub_bytes(&mut luma);
    result
}

/// Variante que também sobrescreve o buffer RGBA recebido com zeros após o uso.
pub fn decode_qr_from_rgba_scrubbing(
    rgba: &mut [u8],
    width: u32,
    height: u32,
) -> Result<String, String> {
    let result = decode_qr_from_rgba(rgba, width, height);
    scrub_bytes(rgba);
    result
}

/// Decodifica um QR Code a partir de pixels em escala de cinza (`width * height`).
pub fn decode_qr_from_luma(luma: &[u8], width: u32, height: u32) -> Result<String, String> {
    let (w, h, pixels) = validate_dimensions(width, height)?;
    if luma.len() != pixels {
        return Err("Buffer de luminância inconsistente para leitura de QR.".to_string());
    }

    let mut buf = luma.to_vec();
    let result = decode_luma_variants(&mut buf, w, h);
    scrub_bytes(&mut buf);
    result
}

fn validate_dimensions(width: u32, height: u32) -> Result<(usize, usize, usize), String> {
    if width == 0 || height == 0 || width > MAX_QR_IMAGE_DIM || height > MAX_QR_IMAGE_DIM {
        return Err("Dimensões de imagem inválidas para leitura de QR.".to_string());
    }
    let w = width as usize;
    let h = height as usize;
    let pixels = w
        .checked_mul(h)
        .filter(|&count| count <= MAX_QR_IMAGE_PIXELS)
        .ok_or_else(|| {
            "Dimensões de imagem excedem o limite seguro para leitura de QR.".to_string()
        })?;
    Ok((w, h, pixels))
}

/// Converte RGBA em luma (`0..=255`) compondo pixels transparentes sobre branco.
fn rgba_to_luma_white_bg(rgba: &[u8], pixels: usize) -> Vec<u8> {
    let mut luma = Vec::with_capacity(pixels);
    for chunk in rgba.as_chunks::<4>().0 {
        let r = u32::from(chunk[0]);
        let g = u32::from(chunk[1]);
        let b = u32::from(chunk[2]);
        let a = u32::from(chunk[3]);
        let raw_luma = (299 * r + 587 * g + 114 * b + 500) / 1000;
        let composited = if a == 255 {
            raw_luma
        } else {
            (raw_luma * a + 255 * (255 - a) + 127) / 255
        };
        luma.push(composited.min(255) as u8);
    }
    luma
}

fn decode_luma_variants(luma: &mut [u8], width: usize, height: usize) -> Result<String, String> {
    let max_side = width.max(height);

    // 1. Imagens muito grandes: tenta primeiro uma redução para economizar memória e CPU.
    if max_side > 1200 {
        if let Some((mut scaled, sw, sh)) =
            downscale_luma_box(luma, width, height, DECODE_DOWNSCALE_MAX_SIDE)
        {
            let found = try_standard_and_padded_and_inverted(&mut scaled, sw, sh);
            scrub_bytes(&mut scaled);
            if found.is_some() {
                return found.ok_or_else(not_found_error);
            }
        }
        // Fallback em resolução nativa para QRs muito densos (ex.: migração multi-conta).
        if max_side <= 2048 {
            if let Some(found) = try_standard_and_padded_and_inverted(luma, width, height) {
                return Ok(found);
            }
        }
        return Err(not_found_error());
    }

    // 2. Passada direta, com quiet zone branca e invertida (modo escuro).
    if let Some(found) = try_standard_and_padded_and_inverted(luma, width, height) {
        return Ok(found);
    }

    // 3. Imagens pequenas (ex.: 1..4 px/módulo): tenta ampliação por vizinho mais próximo.
    if max_side < DECODE_UPSCALE_THRESHOLD {
        let scale = (320 / max_side.max(1)).clamp(2, 8);
        if let Some((mut scaled, sw, sh)) = upscale_luma_nearest(luma, width, height, scale) {
            let found = try_standard_and_padded_and_inverted(&mut scaled, sw, sh);
            scrub_bytes(&mut scaled);
            if let Some(text) = found {
                return Ok(text);
            }
        }
    }

    Err(not_found_error())
}

fn try_standard_and_padded_and_inverted(
    luma: &mut [u8],
    width: usize,
    height: usize,
) -> Option<String> {
    if let Some(found) = try_decode_luma(luma, width, height) {
        return Some(found);
    }

    let pad = (width.min(height) / 16).clamp(16, 48);
    if let Some((mut padded, pw, ph)) = pad_luma_white(luma, width, height, pad) {
        let found = try_decode_luma(&padded, pw, ph);
        scrub_bytes(&mut padded);
        if found.is_some() {
            return found;
        }
    }

    // Inverte para tratar QR em modo escuro (módulos claros em fundo escuro).
    for px in luma.iter_mut() {
        *px = 255u8.saturating_sub(*px);
    }
    let inv_direct = try_decode_luma(luma, width, height);
    if inv_direct.is_some() {
        // Restaura antes de retornar (o chamador também zerará o buffer).
        for px in luma.iter_mut() {
            *px = 255u8.saturating_sub(*px);
        }
        return inv_direct;
    }

    let inv_padded = if let Some((mut padded, pw, ph)) = pad_luma_white(luma, width, height, pad) {
        let found = try_decode_luma(&padded, pw, ph);
        scrub_bytes(&mut padded);
        found
    } else {
        None
    };
    for px in luma.iter_mut() {
        *px = 255u8.saturating_sub(*px);
    }
    inv_padded
}

fn try_decode_luma(luma: &[u8], width: usize, height: usize) -> Option<String> {
    if width == 0 || height == 0 || width.checked_mul(height)? != luma.len() {
        return None;
    }
    let mut img = PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        luma.get(y.saturating_mul(width).saturating_add(x))
            .copied()
            .unwrap_or(255)
    });
    let grids = img.detect_grids();
    let mut fallback: Option<String> = None;
    for grid in grids {
        if let Ok((_meta, mut content)) = grid.decode() {
            let trimmed = content.trim();
            if trimmed.is_empty() {
                scrub_string(&mut content);
                continue;
            }
            if starts_with_otpauth(trimmed) {
                if let Some(mut prev) = fallback.take() {
                    scrub_string(&mut prev);
                }
                return Some(content);
            }
            if fallback.is_none() {
                fallback = Some(content);
            } else {
                scrub_string(&mut content);
            }
        }
    }
    fallback
}

fn starts_with_otpauth(text: &str) -> bool {
    let prefix = text.as_bytes();
    const OTP_MIG: &[u8] = b"otpauth-migration://";
    const OTP_STD: &[u8] = b"otpauth://";
    (prefix.len() >= OTP_MIG.len() && prefix[..OTP_MIG.len()].eq_ignore_ascii_case(OTP_MIG))
        || (prefix.len() >= OTP_STD.len() && prefix[..OTP_STD.len()].eq_ignore_ascii_case(OTP_STD))
}

fn pad_luma_white(
    src: &[u8],
    width: usize,
    height: usize,
    pad: usize,
) -> Option<(Vec<u8>, usize, usize)> {
    let pw = width.checked_add(pad.checked_mul(2)?)?;
    let ph = height.checked_add(pad.checked_mul(2)?)?;
    let total = pw.checked_mul(ph)?;
    if total > MAX_QR_IMAGE_PIXELS.saturating_add(1_048_576) {
        return None;
    }
    let mut out = vec![255u8; total];
    for y in 0..height {
        let src_start = y.checked_mul(width)?;
        let src_end = src_start.checked_add(width)?;
        let dst_start = y.checked_add(pad)?.checked_mul(pw)?.checked_add(pad)?;
        let dst_end = dst_start.checked_add(width)?;
        let src_row = src.get(src_start..src_end)?;
        let dst_row = out.get_mut(dst_start..dst_end)?;
        dst_row.copy_from_slice(src_row);
    }
    Some((out, pw, ph))
}

fn downscale_luma_box(
    src: &[u8],
    width: usize,
    height: usize,
    max_side: usize,
) -> Option<(Vec<u8>, usize, usize)> {
    let src_max = width.max(height);
    if src_max <= max_side || max_side == 0 {
        return None;
    }
    let (dst_w, dst_h) = if width >= height {
        let h = ((height as u64).saturating_mul(max_side as u64) / width as u64).max(1) as usize;
        (max_side, h)
    } else {
        let w = ((width as u64).saturating_mul(max_side as u64) / height as u64).max(1) as usize;
        (w, max_side)
    };
    let mut out = Vec::with_capacity(dst_w.checked_mul(dst_h)?);
    for dy in 0..dst_h {
        let sy0 = (dy as u64).saturating_mul(height as u64) / dst_h as u64;
        let sy1 = (((dy + 1) as u64).saturating_mul(height as u64) / dst_h as u64)
            .max(sy0 + 1)
            .min(height as u64);
        for dx in 0..dst_w {
            let sx0 = (dx as u64).saturating_mul(width as u64) / dst_w as u64;
            let sx1 = (((dx + 1) as u64).saturating_mul(width as u64) / dst_w as u64)
                .max(sx0 + 1)
                .min(width as u64);
            let mut sum = 0u64;
            let mut count = 0u64;
            for sy in sy0..sy1 {
                let row_base = (sy as usize).saturating_mul(width);
                for sx in sx0..sx1 {
                    if let Some(&val) = src.get(row_base.saturating_add(sx as usize)) {
                        sum += u64::from(val);
                        count += 1;
                    }
                }
            }
            let avg = (sum + count / 2).checked_div(count).unwrap_or(255);
            out.push(avg.min(255) as u8);
        }
    }
    Some((out, dst_w, dst_h))
}

fn upscale_luma_nearest(
    src: &[u8],
    width: usize,
    height: usize,
    scale: usize,
) -> Option<(Vec<u8>, usize, usize)> {
    if scale <= 1 {
        return None;
    }
    let dst_w = width.checked_mul(scale)?;
    let dst_h = height.checked_mul(scale)?;
    let total = dst_w.checked_mul(dst_h)?;
    let mut out = Vec::with_capacity(total);
    for sy in 0..height {
        let row_base = sy.checked_mul(width)?;
        for _ in 0..scale {
            for sx in 0..width {
                let val = src.get(row_base.checked_add(sx)?).copied().unwrap_or(255);
                for _ in 0..scale {
                    out.push(val);
                }
            }
        }
    }
    Some((out, dst_w, dst_h))
}

fn not_found_error() -> String {
    "Nenhum QR code legível foi encontrado na imagem. Use um recorte nítido ou cole a URI \
     otpauth:// / segredo base32 manualmente."
        .to_string()
}

/// Helper puro (útil em testes e integrações) que renderiza um payload em
/// buffer RGBA com escala inteira, margem e cores customizáveis.
#[doc(hidden)]
pub fn render_qr_rgba_for_test(
    payload: &str,
    module_px: usize,
    quiet_modules: usize,
    dark_rgba: [u8; 4],
    light_rgba: [u8; 4],
) -> Result<(Vec<u8>, u32, u32), &'static str> {
    if module_px == 0 || module_px > 64 {
        return Err("Escala inválida.");
    }
    let qr = QrCode::encode_text(payload, QrCodeEcc::Medium)
        .map_err(|_| "Não foi possível gerar o QR Code.")?;
    let size = qr.size().max(0) as usize;
    let total_modules = size.saturating_add(quiet_modules.saturating_mul(2));
    let dim = total_modules.saturating_mul(module_px);
    if dim == 0 || dim > MAX_QR_IMAGE_DIM as usize {
        return Err("Dimensão excede o limite.");
    }
    let mut rgba = Vec::with_capacity(dim * dim * 4);
    for y in 0..dim {
        let my = y / module_px;
        let qy = my as isize - quiet_modules as isize;
        for x in 0..dim {
            let mx = x / module_px;
            let qx = mx as isize - quiet_modules as isize;
            let is_dark = qx >= 0
                && qy >= 0
                && qx < size as isize
                && qy < size as isize
                && qr.get_module(qx as i32, qy as i32);
            let px = if is_dark { dark_rgba } else { light_rgba };
            rgba.extend_from_slice(&px);
        }
    }
    Ok((rgba, dim as u32, dim as u32))
}
