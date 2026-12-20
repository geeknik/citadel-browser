use iced::{Application, Settings};
use std::sync::Arc;
use tokio::runtime::Runtime;

mod app;
mod engine;
mod renderer;
mod resource_loader;
mod ui;

use app::CitadelBrowser;

fn main() -> iced::Result {
    #[cfg(target_os = "linux")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--decode-image")) {
        std::process::exit(if decode_image().is_some() { 0 } else { 1 });
    }

    // Initialize logging
    env_logger::init();

    log::info!(
        "Starting Citadel Browser v{} - Privacy-First Web Browser",
        env!("CARGO_PKG_VERSION")
    );
    log::warn!("⚠️  ALPHA SOFTWARE - USE AT YOUR OWN RISK ⚠️");
    log::warn!("This is experimental software not intended for production use");
    log::info!("Homepage: https://citadelbrowser.com");
    log::info!("Author: Deep Fork Cyber - https://deepforkcyber.com");

    // Create the Tokio runtime for async operations
    let rt = Arc::new(Runtime::new().expect("Failed to create Tokio runtime"));

    // Configure the application window
    let settings = Settings::with_flags(rt);

    CitadelBrowser::run(settings)
}

/// Single-use worker. The parent additionally caps address space and CPU before
/// any decoder runs, including format initialization and metadata parsing.
#[cfg(target_os = "linux")]
fn decode_image() -> Option<()> {
    use iced::advanced::graphics::image::image_rs::{self, io, ImageFormat};
    use std::io::{Cursor, Read, Write};
    let max = citadel_networking::http::MAX_IMAGE_BYTES;
    let mut input = Vec::new();
    std::io::stdin()
        .take(max + 1)
        .read_to_end(&mut input)
        .ok()?;
    if input.len() as u64 > max {
        return None;
    }
    let format = image_rs::guess_format(&input).ok()?;
    if !matches!(
        format,
        ImageFormat::Png | ImageFormat::Jpeg | ImageFormat::WebP
    ) {
        return None;
    }
    let mut reader = io::Reader::with_format(Cursor::new(input), format);
    let mut limits = io::Limits::default();
    limits.max_image_width = Some(app::IMAGE_EDGE);
    limits.max_image_height = Some(app::IMAGE_EDGE);
    limits.max_alloc = Some(32 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().ok()?;
    let (w, h) = (image.width(), image.height());
    app::pixel_bytes(w, h)?;
    let mut out = std::io::stdout().lock();
    out.write_all(&w.to_le_bytes()).ok()?;
    out.write_all(&h.to_le_bytes()).ok()?;
    out.write_all(image.into_rgba8().as_raw()).ok()?;
    out.flush().ok()
}
