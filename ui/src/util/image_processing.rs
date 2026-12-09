//! Client-side image preparation: strip metadata, downscale, or keep as is.

use base64::Engine;
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{HtmlCanvasElement, HtmlImageElement};

pub const DEFAULT_MAX_SIDE: u32 = 2048;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageMode {
    /// Keep the format and the pixels, drop EXIF/XMP/text chunks.
    StripMetadata,
    /// Re-encode to WebP, longest side 2048 px.
    Webp2048,
    /// Re-encode to WebP, longest side 1280 px.
    Webp1280,
    /// Upload the file untouched, metadata included.
    KeepOriginal,
}

impl ImageMode {
    pub fn label(&self) -> &'static str {
        match self {
            ImageMode::StripMetadata => "Original, metadata removed",
            ImageMode::Webp2048 => "Resize to 2048 px (WebP)",
            ImageMode::Webp1280 => "Resize to 1280 px (WebP)",
            ImageMode::KeepOriginal => "Keep the original (metadata included)",
        }
    }
}

#[derive(Clone, Debug)]
pub struct PreparedImage {
    pub bytes: Vec<u8>,
    pub mime: String,
    pub width: u32,
    pub height: u32,
    pub animated: bool,
}

/// Prepare one file for upload according to the chosen mode.
pub async fn prepare_image(file: &web_sys::File, mode: ImageMode) -> Result<PreparedImage, String> {
    let declared = file.type_();
    let lower_name = file.name().to_lowercase();
    let is_svg = declared == "image/svg+xml" || lower_name.ends_with(".svg");
    if is_svg {
        return Err(
            "SVG files are excluded for security. Export the image as PNG or WebP first."
                .to_string(),
        );
    }
    let is_heic = declared == "image/heic"
        || declared == "image/heif"
        || lower_name.ends_with(".heic")
        || lower_name.ends_with(".heif");
    let is_avif = declared == "image/avif" || lower_name.ends_with(".avif");
    let is_jxl = declared == "image/jxl" || lower_name.ends_with(".jxl");
    let is_bmp_or_ico = declared == "image/bmp"
        || declared == "image/x-ms-bmp"
        || declared == "image/x-icon"
        || declared == "image/vnd.microsoft.icon"
        || lower_name.ends_with(".bmp")
        || lower_name.ends_with(".ico");
    let bytes = read_file_bytes(file).await?;
    let jxl_magic = bytes.starts_with(&[0xFF, 0x0A])
        || bytes.starts_with(&[
            0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20, 0x0D, 0x0A, 0x87, 0x0A,
        ]);
    let bmp_or_ico_magic = bytes.starts_with(b"BM") || bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]);
    if is_avif {
        // The browser decodes AVIF; convert it to WebP so the contract stores
        // an allowed type.
        return reencode_webp(file, DEFAULT_MAX_SIDE).await.map_err(|_| {
            "This browser cannot decode AVIF. Export the image as WebP or JPEG."
                .to_string()
        });
    }
    if is_jxl || jxl_magic {
        return reencode_webp(file, DEFAULT_MAX_SIDE).await.map_err(|_| {
            "This browser cannot decode JPEG XL (JXL). Export the image as WebP or JPEG."
                .to_string()
        });
    }
    if is_bmp_or_ico || bmp_or_ico_magic {
        return reencode_webp(file, DEFAULT_MAX_SIDE).await.map_err(|_| {
            "Could not decode this BMP/ICO image. Export it as PNG or WebP first.".to_string()
        });
    }
    if is_heic {
        // HEIC only works where the platform gives the browser a codec.
        return reencode_webp(file, DEFAULT_MAX_SIDE).await.map_err(|_| {
            "HEIC/HEIF is not supported here. Export the photo as JPEG or WebP first."
                .to_string()
        });
    }
    let animated_gif = declared == "image/gif" || bytes.starts_with(b"GIF");
    let animated = animated_gif || is_apng(&bytes) || is_animated_webp(&bytes);

    if animated || mode == ImageMode::KeepOriginal || mode == ImageMode::StripMetadata {
        let guessed = guess_mime(&bytes);
        let safe_mime = crate::util::images::safe_raster_mime(&declared)
            .or_else(|| crate::util::images::safe_raster_mime(guessed))
            .ok_or_else(|| "Unsupported image type. Use PNG, JPEG, WebP, or GIF.".to_string())?;
        let (width, height) = image_dimensions(file).await?;
        let bytes = if mode != ImageMode::KeepOriginal {
            crate::util::image_meta::strip_metadata(&bytes).unwrap_or(bytes)
        } else {
            bytes
        };
        return Ok(PreparedImage {
            bytes,
            mime: safe_mime.to_string(),
            width,
            height,
            animated,
        });
    }

    let max_side = match mode {
        ImageMode::Webp2048 => DEFAULT_MAX_SIDE,
        ImageMode::Webp1280 => 1280,
        _ => DEFAULT_MAX_SIDE,
    };
    reencode_webp(file, max_side).await
}

/// Small WebP preview for topic lists, longest side 320 px.
pub async fn thumbnail(bytes: &[u8], mime: &str) -> Option<PreparedImage> {
    let safe_mime = crate::util::images::safe_raster_mime(mime)?;
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&array.buffer());
    let options = web_sys::BlobPropertyBag::new();
    options.set_type(safe_mime);
    let blob =
        web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &options).ok()?;
    reencode_webp(&blob, 320).await.ok()
}

/// Center-crop and downscale any image into a square 128×128 (or 96×96 fallback)
/// static WebP/JPEG avatar guaranteed to stay within `MAX_AVATAR_BYTES` (32 KiB)
/// with all EXIF/XMP metadata stripped.
pub async fn prepare_avatar(file: &web_sys::File) -> Result<PreparedImage, String> {
    let url = web_sys::Url::create_object_url_with_blob(file)
        .map_err(|e| format!("blob url: {e:?}"))?;
    let result = prepare_avatar_from_url(&url).await;
    let _ = web_sys::Url::revoke_object_url(&url);
    result
}

async fn prepare_avatar_from_url(url: &str) -> Result<PreparedImage, String> {
    let image = HtmlImageElement::new().map_err(|e| format!("image: {e:?}"))?;
    image.set_src(url);
    JsFuture::from(image.decode())
        .await
        .map_err(|_| "Could not decode this image file. Use PNG, JPEG, or WebP.".to_string())?;

    let (natural_width, natural_height) = (image.natural_width(), image.natural_height());
    if natural_width == 0 || natural_height == 0 {
        return Err("The image has no readable dimensions".to_string());
    }
    let crop_side = natural_width.min(natural_height) as f64;
    let sx = ((natural_width as f64) - crop_side) / 2.0;
    let sy = ((natural_height as f64) - crop_side) / 2.0;

    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| "No document available".to_string())?;

    let max_bytes = fora_core::board_state::profiles::MAX_AVATAR_BYTES as usize;
    let attempts: &[(u32, &str, f64)] = &[
        (128, "image/webp", 0.82),
        (128, "image/webp", 0.65),
        (128, "image/jpeg", 0.78),
        (96, "image/webp", 0.68),
        (96, "image/jpeg", 0.70),
    ];

    let mut last_size = 0usize;
    for &(side, mime_req, quality) in attempts {
        let canvas: HtmlCanvasElement = document
            .create_element("canvas")
            .map_err(|e| format!("canvas: {e:?}"))?
            .dyn_into()
            .map_err(|_| "canvas element".to_string())?;
        canvas.set_width(side);
        canvas.set_height(side);
        let context: web_sys::CanvasRenderingContext2d = canvas
            .get_context("2d")
            .map_err(|e| format!("context: {e:?}"))?
            .ok_or_else(|| "canvas context unavailable".to_string())?
            .dyn_into()
            .map_err(|_| "2d context".to_string())?;
        context
            .draw_image_with_html_image_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
                &image,
                sx,
                sy,
                crop_side,
                crop_side,
                0.0,
                0.0,
                side as f64,
                side as f64,
            )
            .map_err(|e| format!("draw: {e:?}"))?;

        let data_url = canvas
            .to_data_url_with_type_and_encoder_options(
                mime_req,
                &wasm_bindgen::JsValue::from_f64(quality),
            )
            .map_err(|e| format!("encode: {e:?}"))?;
        let (bytes, mime) = decode_canvas_data_url(&data_url)?;
        last_size = bytes.len();
        if bytes.len() <= max_bytes {
            return Ok(PreparedImage {
                bytes,
                mime,
                width: side,
                height: side,
                animated: false,
            });
        }
    }

    Err(format!(
        "Avatar is still too large after resizing ({last_size} bytes > {max_bytes} byte limit)."
    ))
}

/// Edits offered on an attachment before it is sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transform {
    RotateRight,
    RotateLeft,
    CropSquare,
    CropWide,
    CropClassic,
    /// Free crop, percentages of the source image.
    CropRect {
        x: u16,
        y: u16,
        width: u16,
        height: u16,
    },
}

impl Transform {
    fn target_ratio(self) -> Option<f64> {
        match self {
            Transform::CropSquare => Some(1.0),
            Transform::CropWide => Some(16.0 / 9.0),
            Transform::CropClassic => Some(4.0 / 3.0),
            _ => None,
        }
    }
}

/// Rotate or square-crop an image, re-encoding it as WebP.
pub async fn transform(
    bytes: &[u8],
    mime: &str,
    edit: Transform,
) -> Result<PreparedImage, String> {
    let safe_mime = crate::util::images::safe_raster_mime(mime)
        .ok_or_else(|| "Unsupported image type.".to_string())?;
    let array = js_sys::Uint8Array::from(bytes);
    let parts = js_sys::Array::new();
    parts.push(&array.buffer());
    let options = web_sys::BlobPropertyBag::new();
    options.set_type(safe_mime);
    let blob =
        web_sys::Blob::new_with_buffer_source_sequence_and_options(&parts, &options)
            .map_err(|e| format!("blob: {e:?}"))?;
    let url = web_sys::Url::create_object_url_with_blob(&blob)
        .map_err(|e| format!("blob url: {e:?}"))?;
    let result = transform_from_url(&url, edit).await;
    let _ = web_sys::Url::revoke_object_url(&url);
    result
}

/// Parse a `data:<mime>;base64,<payload>` URL returned by `HTMLCanvasElement::toDataURL`,
/// preserving the actual encoded raster MIME type (browsers without WebP encode support
/// fall back to `image/png`) and validating it against `safe_raster_mime`.
fn decode_canvas_data_url(data_url: &str) -> Result<(Vec<u8>, String), String> {
    let (header, encoded) = data_url
        .split_once(',')
        .ok_or_else(|| "encode: unexpected data url".to_string())?;
    let raw_mime = header
        .strip_prefix("data:")
        .and_then(|rest| rest.split(';').next())
        .ok_or_else(|| "encode: missing MIME type in data url".to_string())?;
    let safe_mime = crate::util::images::safe_raster_mime(raw_mime)
        .ok_or_else(|| format!("encode: disallowed MIME type {raw_mime}"))?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| format!("encode: {e}"))?;
    if bytes.is_empty() {
        return Err("The encoded image is empty".to_string());
    }
    Ok((bytes, safe_mime.to_string()))
}

async fn transform_from_url(url: &str, edit: Transform) -> Result<PreparedImage, String> {
    let image = HtmlImageElement::new().map_err(|e| format!("image: {e:?}"))?;
    image.set_src(url);
    JsFuture::from(image.decode())
        .await
        .map_err(|e| format!("decode: {e:?}"))?;

    let (source_width, source_height) = (image.natural_width(), image.natural_height());
    if source_width == 0 || source_height == 0 {
        return Err("The image has no readable dimensions".to_string());
    }
    let (width, height, crop_x, crop_y) = match edit {
        Transform::RotateRight | Transform::RotateLeft => {
            (source_height, source_width, 0.0, 0.0)
        }
        Transform::CropRect {
            x,
            y,
            width,
            height,
        } => {
            let cw = ((source_width as f64) * width as f64 / 100.0)
                .round()
                .clamp(1.0, source_width as f64) as u32;
            let ch = ((source_height as f64) * height as f64 / 100.0)
                .round()
                .clamp(1.0, source_height as f64) as u32;
            let sx = ((source_width as f64) * x as f64 / 100.0)
                .round()
                .clamp(0.0, (source_width - cw) as f64);
            let sy = ((source_height as f64) * y as f64 / 100.0)
                .round()
                .clamp(0.0, (source_height - ch) as f64);
            (cw, ch, sx, sy)
        }
        _ => {
            if let Some(ratio) = edit.target_ratio() {
                let source_ratio = source_width as f64 / source_height as f64;
                if source_ratio > ratio {
                    (
                        ((source_height as f64) * ratio).round() as u32,
                        source_height,
                        0.0,
                        0.0,
                    )
                } else {
                    (
                        source_width,
                        ((source_width as f64) / ratio).round() as u32,
                        0.0,
                        0.0,
                    )
                }
            } else {
                (source_width, source_height, 0.0, 0.0)
            }
        }
    };

    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| "No document available".to_string())?;
    let canvas: HtmlCanvasElement = document
        .create_element("canvas")
        .map_err(|e| format!("canvas: {e:?}"))?
        .dyn_into()
        .map_err(|_| "canvas element".to_string())?;
    canvas.set_width(width);
    canvas.set_height(height);
    let context: web_sys::CanvasRenderingContext2d = canvas
        .get_context("2d")
        .map_err(|e| format!("context: {e:?}"))?
        .ok_or_else(|| "canvas context unavailable".to_string())?
        .dyn_into()
        .map_err(|_| "2d context".to_string())?;

    match edit {
        Transform::RotateRight => {
            context.translate(width as f64, 0.0).map_err(|e| format!("{e:?}"))?;
            context
                .rotate(std::f64::consts::FRAC_PI_2)
                .map_err(|e| format!("{e:?}"))?;
            context
                .draw_image_with_html_image_element(&image, 0.0, 0.0)
                .map_err(|e| format!("{e:?}"))?;
        }
        Transform::RotateLeft => {
            context.translate(0.0, height as f64).map_err(|e| format!("{e:?}"))?;
            context
                .rotate(-std::f64::consts::FRAC_PI_2)
                .map_err(|e| format!("{e:?}"))?;
            context
                .draw_image_with_html_image_element(&image, 0.0, 0.0)
                .map_err(|e| format!("{e:?}"))?;
        }
        Transform::CropSquare
        | Transform::CropWide
        | Transform::CropClassic
        | Transform::CropRect { .. } => {
            let (sx, sy) = if matches!(edit, Transform::CropRect { .. }) {
                (crop_x, crop_y)
            } else {
                (
                    (source_width as f64 - width as f64) / 2.0,
                    (source_height as f64 - height as f64) / 2.0,
                )
            };
            context
                .draw_image_with_html_image_element_and_sw_and_sh_and_dx_and_dy_and_dw_and_dh(
                    &image,
                    sx,
                    sy,
                    width as f64,
                    height as f64,
                    0.0,
                    0.0,
                    width as f64,
                    height as f64,
                )
                .map_err(|e| format!("{e:?}"))?;
        }
    }

    let data_url: String = canvas
        .to_data_url_with_type("image/webp")
        .map_err(|e| format!("encode: {e:?}"))?;
    let (bytes, mime) = decode_canvas_data_url(&data_url)?;
    Ok(PreparedImage {
        bytes,
        mime,
        width,
        height,
        animated: false,
    })
}

async fn reencode_webp(file: &web_sys::Blob, max_side: u32) -> Result<PreparedImage, String> {
    let url = web_sys::Url::create_object_url_with_blob(file)
        .map_err(|e| format!("blob url: {e:?}"))?;
    let result = reencode_from_url(&url, max_side).await;
    let _ = web_sys::Url::revoke_object_url(&url);
    result
}

async fn reencode_from_url(url: &str, max_side: u32) -> Result<PreparedImage, String> {
    let image = HtmlImageElement::new().map_err(|e| format!("image: {e:?}"))?;
    image.set_src(url);
    JsFuture::from(image.decode())
        .await
        .map_err(|e| format!("decode: {e:?}"))?;

    let (natural_width, natural_height) = (image.natural_width(), image.natural_height());
    if natural_width == 0 || natural_height == 0 {
        return Err("The image has no readable dimensions".to_string());
    }
    let (width, height) = if natural_width.max(natural_height) > max_side {
        let scale = max_side as f64 / natural_width.max(natural_height) as f64;
        (
            ((natural_width as f64 * scale).round() as u32).max(1),
            ((natural_height as f64 * scale).round() as u32).max(1),
        )
    } else {
        (natural_width, natural_height)
    };

    let document = web_sys::window()
        .and_then(|window| window.document())
        .ok_or_else(|| "No document available".to_string())?;
    let canvas: HtmlCanvasElement = document
        .create_element("canvas")
        .map_err(|e| format!("canvas: {e:?}"))?
        .dyn_into()
        .map_err(|_| "canvas element".to_string())?;
    canvas.set_width(width);
    canvas.set_height(height);
    let context: web_sys::CanvasRenderingContext2d = canvas
        .get_context("2d")
        .map_err(|e| format!("context: {e:?}"))?
        .ok_or_else(|| "canvas context unavailable".to_string())?
        .dyn_into()
        .map_err(|_| "2d context".to_string())?;
    context
        .draw_image_with_html_image_element_and_dw_and_dh(
            &image,
            0.0,
            0.0,
            width as f64,
            height as f64,
        )
        .map_err(|e| format!("draw: {e:?}"))?;

    let data_url: String = canvas
        .to_data_url_with_type("image/webp")
        .map_err(|e| format!("encode: {e:?}"))?;
    let (bytes, mime) = decode_canvas_data_url(&data_url)?;

    Ok(PreparedImage {
        bytes,
        mime,
        width,
        height,
        animated: false,
    })
}

/// Read the bytes of a file without decoding it.
pub async fn read_file_bytes(file: &web_sys::File) -> Result<Vec<u8>, String> {
    let buffer = JsFuture::from(file.array_buffer())
        .await
        .map_err(|e| format!("read: {e:?}"))?;
    let array = js_sys::Uint8Array::new(&buffer);
    let mut bytes = vec![0u8; array.length() as usize];
    array.copy_to(&mut bytes);
    Ok(bytes)
}

/// Dimensions of an image file, read by decoding it once.
pub async fn image_dimensions(file: &web_sys::File) -> Result<(u32, u32), String> {
    let url = web_sys::Url::create_object_url_with_blob(file)
        .map_err(|e| format!("blob url: {e:?}"))?;
    let result = async {
        let image = HtmlImageElement::new().map_err(|e| format!("image: {e:?}"))?;
        image.set_src(&url);
        JsFuture::from(image.decode())
            .await
            .map_err(|e| format!("decode: {e:?}"))?;
        Ok((image.natural_width(), image.natural_height()))
    }
    .await;
    let _ = web_sys::Url::revoke_object_url(&url);
    result
}

/// Detect APNG by walking real PNG chunks after the 8-byte signature and
/// checking for an 8-byte `acTL` chunk appearing strictly before `IDAT`.
fn is_apng(bytes: &[u8]) -> bool {
    const PNG_SIG: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    if !bytes.starts_with(&PNG_SIG) {
        return false;
    }
    let mut i = PNG_SIG.len();
    while i.checked_add(12).is_some_and(|end| end <= bytes.len()) {
        let len = u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]) as usize;
        let kind = &bytes[i + 4..i + 8];
        let Some(next) = i.checked_add(12).and_then(|v| v.checked_add(len)) else {
            return false;
        };
        if next > bytes.len() {
            return false;
        }
        if kind == b"acTL" && len == 8 {
            return true;
        }
        if kind == b"IDAT" || kind == b"IEND" {
            return false;
        }
        i = next;
    }
    false
}

/// WebP animation: an ANIM chunk, or the animation flag in a VP8X header.
fn is_animated_webp(bytes: &[u8]) -> bool {
    if bytes.len() < 12 || &bytes[0..4] != b"RIFF" || &bytes[8..12] != b"WEBP" {
        return false;
    }
    let mut i: usize = 12;
    while i.checked_add(8).is_some_and(|end| end <= bytes.len()) {
        let kind = &bytes[i..i + 4];
        if kind == b"ANIM" {
            return true;
        }
        if kind == b"VP8X" && i + 8 < bytes.len() {
            return bytes[i + 8] & 0x02 != 0;
        }
        let size = u32::from_le_bytes([bytes[i + 4], bytes[i + 5], bytes[i + 6], bytes[i + 7]])
            as usize;
        let Some(next) = i
            .checked_add(8)
            .and_then(|v| v.checked_add(size))
            .and_then(|v| v.checked_add(size & 1))
        else {
            return false;
        };
        if next > bytes.len() {
            return false;
        }
        i = next;
    }
    false
}

fn guess_mime(bytes: &[u8]) -> &'static str {
    if bytes.starts_with(&[0xFF, 0xD8]) {
        "image/jpeg"
    } else if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
        "image/png"
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        "image/webp"
    } else if bytes.starts_with(b"GIF") {
        "image/gif"
    } else {
        "application/octet-stream"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(12 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(kind);
        out.extend_from_slice(data);
        out.extend_from_slice(&[0u8; 4]); // placeholder CRC
        out
    }

    #[test]
    fn is_apng_checks_real_png_chunks_before_idat() {
        let sig = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

        // Static PNG whose compressed IDAT payload happens to contain "acTL".
        let mut static_png = sig.to_vec();
        static_png.extend_from_slice(&png_chunk(b"IHDR", &[0u8; 13]));
        static_png.extend_from_slice(&png_chunk(b"IDAT", b"xxxxacTLyyyy"));
        static_png.extend_from_slice(&png_chunk(b"IEND", &[]));
        assert!(!is_apng(&static_png));

        // Real APNG with 8-byte acTL chunk before IDAT.
        let mut apng = sig.to_vec();
        apng.extend_from_slice(&png_chunk(b"IHDR", &[0u8; 13]));
        apng.extend_from_slice(&png_chunk(b"acTL", &[0, 0, 0, 2, 0, 0, 0, 0]));
        apng.extend_from_slice(&png_chunk(b"IDAT", b"pixels"));
        apng.extend_from_slice(&png_chunk(b"IEND", &[]));
        assert!(is_apng(&apng));
    }

    #[test]
    fn decode_canvas_data_url_extracts_actual_mime_and_rejects_svg() {
        let (bytes, mime) = decode_canvas_data_url("data:image/png;base64,AQID").expect("png");
        assert_eq!(bytes, vec![1, 2, 3]);
        assert_eq!(mime, "image/png");

        let (_, mime_webp) = decode_canvas_data_url("data:image/webp;base64,AQID").expect("webp");
        assert_eq!(mime_webp, "image/webp");

        assert!(decode_canvas_data_url("data:image/svg+xml;base64,PHN2Zz4=").is_err());
    }

    #[test]
    fn is_animated_webp_handles_overflowing_chunk_size_without_panic() {
        // Crafted 20-byte WebP with chunk size 0xFFFF_FFE4 (would wrap i + 8 to 0 on wasm32).
        let crafted = b"RIFF\x0c\x00\x00\x00WEBPXXXX\xe4\xff\xff\xff";
        assert!(!is_animated_webp(crafted));
        let max_chunk = b"RIFF\x0c\x00\x00\x00WEBPXXXX\xff\xff\xff\xff";
        assert!(!is_animated_webp(max_chunk));
    }
}
