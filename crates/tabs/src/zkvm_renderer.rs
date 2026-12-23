//! ZKVM-isolated renderer for secure tab content processing.
//!
//! This module runs *inside* the ZKVM isolation boundary. Untrusted page bytes
//! enter only through the encrypted [`Channel`]; the renderer parses, sanitizes,
//! and lays them out here, and emits a serializable display list back across the
//! boundary. The host never touches the raw markup — it only paints the sanitized
//! display list. That is the "zero-knowledge tab" property in practice.

use crate::{TabError, TabResult};
use citadel_parser::css::{ColorValue, LengthValue};
use citadel_parser::{
    dom::NodeData, dom::NodeHandle, html::parse_for_display, parse_css,
    security::SecurityContext as ParserSecurityContext, CitadelStylesheet,
};
use citadel_zkvm::{Channel, ChannelMessage};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::sync::RwLock;

/// A request to render a page, sent from the host into the isolation boundary.
///
/// Only the raw, untrusted bytes and a viewport width cross the boundary — the
/// host has not parsed anything yet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderRequest {
    /// The page URL (used for context / link resolution only).
    pub url: String,
    /// The raw, untrusted HTML bytes to parse inside the boundary.
    pub html: String,
    /// Viewport width in logical pixels used for block-flow layout.
    pub viewport_width: f32,
    /// Opt-in: run the page's inline scripts through the JS privacy cage. OFF by
    /// default — JavaScript is always explicit opt-in. `#[serde(default)]` keeps
    /// older serialized requests (without the field) deserializable.
    #[serde(default)]
    pub enable_scripts: bool,
}

/// Kind of a rendered primitive, used by the host painter to pick styling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DisplayKind {
    /// A heading run (h1–h6).
    Heading,
    /// A block of body text.
    Paragraph,
    /// A hyperlink run.
    Link,
    /// Any other visible text block.
    Generic,
}

/// Only supported form controls leave isolation. Values here are HTML defaults.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FormControl {
    pub form: usize,
    pub name: String,
    pub value: String,
    pub required: bool,
    pub kind: ControlKind,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum ControlKind {
    Text,
    Checkbox { checked: bool },
    Password,
    Submit { action: String, post: bool },
}

pub const MAX_CONTROLS: usize = 128;
pub const MAX_VALUE_BYTES: usize = 2048;

/// One enclosing box, recorded on the first visible run, innermost first.
/// The exclusive end keeps display indices for image slots and controls stable.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockBox {
    pub end: usize,
    pub background: Option<[u8; 3]>,
    pub border_color: Option<[u8; 3]>,
    pub border_width: f32,
    pub bottom_rule: Option<(f32, [u8; 3])>,
    pub padding: f32,
    pub indent: f32,
}

impl BlockBox {
    pub fn inset(&self) -> f32 {
        self.padding + self.border_width
    }
}

/// A single positioned, styled primitive produced by isolated layout.
///
/// This is the *only* representation of page content that leaves the boundary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisplayItem {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub boxes: Vec<BlockBox>,
    /// Semantic kind for host styling.
    pub kind: DisplayKind,
    /// Sanitized text, with whitespace preserved in preformatted blocks.
    pub text: String,
    /// None starts a block. A continuation has either a collapsed space (true)
    /// or no gap (false) before it. The gap is outside the link hit area.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_space: Option<bool>,
    /// Sanitized link target, if this item is a link.
    pub href: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<Box<FormControl>>,
    /// X position in logical pixels.
    pub x: f32,
    /// Y position in logical pixels.
    pub y: f32,
    /// Laid-out width in logical pixels.
    pub width: f32,
    /// Laid-out height in logical pixels.
    pub height: f32,
    /// Font size in logical pixels.
    pub font_size: f32,
    /// Whether the run should render bold.
    pub bold: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub italic: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub monospace: bool,
    /// RGB colour for the run.
    pub color: [u8; 3],
    /// Block background colour (RGB), if the element sets one.
    pub background: Option<[u8; 3]>,
    /// Block border colour (RGB), if the element sets a visible border.
    pub border_color: Option<[u8; 3]>,
    /// Block border width in logical pixels (0 = no border).
    pub border_width: f32,
    /// Inner padding in logical pixels (inside the background/border).
    pub padding: f32,
    /// Outer top margin in logical pixels (transparent gap above the box).
    pub margin_top: f32,
    /// Outer bottom margin in logical pixels (transparent gap below the box).
    pub margin_bottom: f32,
}

/// Security metadata describing what the isolation boundary blocked.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityMetadata {
    /// Whether content was sanitized (always true on the success path).
    pub sanitized: bool,
    /// Number of dangerous / non-visual nodes pruned during traversal.
    pub blocked_elements: usize,
    /// Names of the security policies applied at the boundary.
    pub applied_policies: Vec<String>,
    /// Inline scripts that ran in the JS privacy cage (0 unless opted in).
    #[serde(default)]
    pub scripts_executed: usize,
    /// Inline scripts that threw inside the cage (caught at the boundary).
    #[serde(default)]
    pub scripts_errored: usize,
    /// External `<script src=...>` not executed (subresource fetch is future work).
    #[serde(default)]
    pub external_scripts_skipped: usize,
}

/// Nonvisual POST data in document order, separate from paintable items.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HiddenField {
    pub form: usize,
    pub before: usize,
    pub name: String,
    pub value: String,
}

impl std::fmt::Debug for HiddenField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HiddenField(redacted)")
    }
}

pub const MAX_IMAGES: usize = 4;

/// Sources are consumed by the host. Pixels never cross the DOM channel.
#[derive(Clone, Serialize, Deserialize)]
pub struct ImageSlot {
    pub index: usize,
    pub src: String,
    #[serde(skip)]
    pub rgba: Option<(u32, u32, Arc<[u8]>)>,
}

impl std::fmt::Debug for ImageSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImageSlot")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// Fully rendered, sanitized content ready for the host to paint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RenderedContent {
    /// Source URL the content was rendered from.
    pub url: String,
    /// Document title extracted inside the boundary.
    pub title: String,
    /// The flat, positioned display list (the render output).
    pub display_list: Vec<DisplayItem>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub images: Vec<ImageSlot>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hidden_fields: Vec<HiddenField>,
    /// Total canvas width in logical pixels (the viewport).
    pub width: f32,
    /// Total content height in logical pixels (for scrolling).
    pub height: f32,
    /// Page background colour resolved from the body's CSS (RGB).
    pub background: [u8; 3],
    /// Width of the centered content column in logical pixels (from body CSS).
    pub content_width: f32,
    /// What the boundary sanitized.
    pub security_metadata: SecurityMetadata,
}

/// CSS resolution context threaded through the DOM walk inside the boundary.
struct StyleCtx<'a> {
    sheet: &'a CitadelStylesheet,
    form: Option<(usize, &'a str, bool)>,
    controls: &'a std::cell::Cell<usize>,
    images: Option<&'a std::cell::RefCell<Vec<ImageSlot>>>,
    hidden: &'a std::cell::RefCell<Vec<HiddenField>>,
    invalid_form: &'a std::cell::Cell<bool>,
    /// Viewport width / height in px, for resolving vw/vh/percent lengths.
    vw: f32,
    vh: f32,
}

/// Tags that are never visible and must be pruned at the boundary.
/// Pruning `script`/`style`/etc. at the DOM level is the structural form of
/// the engine's "fail closed" sanitization — far stronger than string replace.
const SKIP_TAGS: &[&str] = &[
    "script", "style", "head", "meta", "link", "title", "noscript", "template", "base", "svg",
    "math", "object", "embed", "applet", "iframe",
];

/// Inline tags whose text is merged into the surrounding block run.
const INLINE_TAGS: &[&str] = &[
    "span", "b", "strong", "i", "em", "code", "small", "label", "abbr", "u", "mark", "sub", "sup",
    "q", "cite", "time", "bdi", "bdo", "wbr", "font", "tt", "kbd", "samp", "var", "ins", "del",
    "s",
];

/// ZKVM renderer that processes content in complete isolation.
pub struct ZkVmRenderer {
    /// Channel for receiving rendering requests and returning results.
    channel: Arc<RwLock<Channel>>,
    /// Current rendering state.
    state: Arc<RwLock<RendererState>>,
}

/// Internal renderer state.
#[derive(Debug)]
struct RendererState {
    /// Whether the renderer is active.
    active: bool,
    /// Current tab ID being processed.
    current_tab_id: Option<uuid::Uuid>,
}

impl ZkVmRenderer {
    /// Create a new ZKVM renderer with an isolated communication channel.
    pub fn new(channel: Channel) -> Self {
        Self {
            channel: Arc::new(RwLock::new(channel)),
            state: Arc::new(RwLock::new(RendererState {
                active: true,
                current_tab_id: None,
            })),
        }
    }

    /// Set the current tab being processed.
    pub async fn set_current_tab(&self, tab_id: Option<uuid::Uuid>) -> TabResult<()> {
        let mut state = self.state.write().await;
        state.current_tab_id = tab_id;
        if let Some(id) = tab_id {
            log::debug!("🔒 ZKVM renderer now processing tab: {}", id);
        } else {
            log::debug!("🔒 ZKVM renderer cleared current tab");
        }
        Ok(())
    }

    /// Get the current tab being processed.
    pub async fn get_current_tab(&self) -> Option<uuid::Uuid> {
        let state = self.state.read().await;
        state.current_tab_id
    }

    /// Start the isolated renderer loop.
    pub async fn run(&self) -> TabResult<()> {
        log::info!("🔒 ZKVM renderer starting in isolated environment");

        loop {
            let mut channel = self.channel.write().await;
            match channel.receive().await {
                Ok(message) => {
                    drop(channel);
                    if let Err(e) = self.handle_message(message).await {
                        log::error!("🚨 ZKVM message handling error: {}", e);
                    }
                }
                Err(e) => {
                    // Expected when the host drops its end after a one-shot render.
                    log::debug!("🔒 ZKVM channel closed ({}); renderer exiting cleanly", e);
                    break;
                }
            }

            let active = self.state.read().await.active;
            if !active {
                break;
            }
        }

        log::info!("🔒 ZKVM renderer stopping - isolation boundary maintained");
        Ok(())
    }

    async fn request_styles(&self, links: &[String]) -> Option<Vec<Option<String>>> {
        let mut channel = self.channel.write().await;
        channel
            .send(ChannelMessage::Control {
                command: "stylesheet_requests".into(),
                params: serde_json::to_string(links).ok()?,
            })
            .await
            .ok()?;
        let ChannelMessage::Control { command, params } =
            tokio::time::timeout(std::time::Duration::from_secs(5), channel.receive())
                .await
                .ok()?
                .ok()?
        else {
            return None;
        };
        if command != "stylesheet_data" || params.len() > 6 * MAX_SHEETS * MAX_SHEET_BYTES + 32 {
            return None;
        }
        let sheets: Vec<Option<String>> = serde_json::from_str(&params).ok()?;
        (sheets.len() == links.len() && sheets.iter().flatten().all(|s| s.len() <= MAX_SHEET_BYTES))
            .then_some(sheets)
    }

    /// Handle incoming messages in the isolated environment.
    async fn handle_message(&self, message: ChannelMessage) -> TabResult<()> {
        match message {
            ChannelMessage::Control { command, params } => match command.as_str() {
                "render_page" | "render_with_styles" => {
                    let request: RenderRequest = serde_json::from_str(&params).map_err(|e| {
                        TabError::InvalidOperation(format!(
                            "ZKVM render request parse failed: {}",
                            e
                        ))
                    })?;
                    log::info!("Rendering {} bytes in isolation", request.html.len());
                    let (dom, styles) = prepare_page(&request);
                    let external = if command == "render_with_styles" && !styles.links.is_empty() {
                        self.request_styles(&styles.links).await.unwrap_or_default()
                    } else {
                        Vec::new()
                    };
                    let rendered = render_prepared(&request, dom, styles, external);
                    log::info!(
                        "✅ ZKVM: produced {} display items, {} elements blocked",
                        rendered.display_list.len(),
                        rendered.security_metadata.blocked_elements
                    );
                    let response = ChannelMessage::Control {
                        command: "rendered_content".to_string(),
                        params: serde_json::to_string(&rendered).map_err(|e| {
                            TabError::InvalidOperation(format!("ZKVM serialize failed: {}", e))
                        })?,
                    };
                    let channel = self.channel.write().await;
                    channel.send(response).await.map_err(|e| {
                        TabError::InvalidOperation(format!("ZKVM boundary send failed: {}", e))
                    })?;
                }
                "shutdown" => {
                    log::info!("🔒 ZKVM: shutdown");
                    self.state.write().await.active = false;
                }
                other => log::warn!("🚨 ZKVM: unknown command: {}", other),
            },
            ChannelMessage::ResourceRequest { url, .. } => {
                log::debug!("🌐 ZKVM: resource request for {} (forwarded to host)", url);
            }
            _ => log::warn!("🚨 ZKVM: unexpected message type"),
        }
        Ok(())
    }
}

/// Parse, sanitize, and lay out untrusted HTML entirely within the boundary.
///
/// The display list is a deterministic function of the bytes (same HTML in, same
/// display list out) — page JS cannot touch it (no DOM bindings yet). When the
/// request opts in, the page's scripts additionally run through the privacy cage
/// here inside the boundary; only execution *counts* (not script content) leave.
pub fn render_in_isolation(request: &RenderRequest) -> RenderedContent {
    let (dom, styles) = prepare_page(request);
    render_prepared(request, dom, styles, Vec::new())
}

type ParsedDom = Result<citadel_parser::Dom, citadel_parser::ParserError>;

fn prepare_page(request: &RenderRequest) -> (ParsedDom, PageStyles) {
    let dom = parse_for_display(
        &request.html,
        Arc::new(ParserSecurityContext::for_web_page()),
    );
    let mut styles = PageStyles::default();
    if let Ok(dom) = &dom {
        styles.collect(&dom.root());
        // Fail closed until base URL and CSP policy evaluation are supported.
        if styles.restricted {
            styles.links.clear();
        }
    }
    (dom, styles)
}

fn render_prepared(
    request: &RenderRequest,
    dom: ParsedDom,
    styles: PageStyles,
    external: Vec<Option<String>>,
) -> RenderedContent {
    let vw = request.viewport_width.max(120.0);
    let vh = vw * 0.75; // No explicit viewport height crosses the boundary; approximate.
    let mut blocked: usize = 0;

    let dom = match dom {
        Ok(dom) => dom,
        Err(e) => {
            log::error!("🚨 ZKVM: HTML parse failed (failing closed): {}", e);
            return RenderedContent {
                url: request.url.clone(),
                title: String::new(),
                display_list: Vec::new(),
                images: Vec::new(),
                hidden_fields: Vec::new(),
                width: vw,
                height: 0.0,
                background: [255, 255, 255],
                content_width: vw,
                security_metadata: SecurityMetadata {
                    sanitized: true,
                    blocked_elements: blocked,
                    applied_policies: applied_policies(),
                    scripts_executed: 0,
                    scripts_errored: 0,
                    external_scripts_skipped: 0,
                },
            };
        }
    };

    let images = std::cell::RefCell::new(Vec::new());
    let restricted = styles.restricted;
    let sheet = styles.cascade(external);
    let hidden = std::cell::RefCell::new(Vec::new());
    let ctx = StyleCtx {
        sheet: &sheet,
        form: None,
        controls: &std::cell::Cell::new(0),
        images: (!restricted).then_some(&images),
        hidden: &hidden,
        invalid_form: &std::cell::Cell::new(false),
        vw,
        vh,
    };

    // Page background + centered content width come from the body's computed style.
    let body = sheet.compute_styles("body", &[], None);
    let background = body
        .background_color
        .as_ref()
        .and_then(color_to_rgb)
        .unwrap_or([255, 255, 255]);
    let content_width = resolve_content_width(&body, vw, vh);

    let mut items = Vec::new();
    collect_blocks(&dom.root(), &mut items, &mut blocked, false, None, &ctx);
    let (_w, height) = layout_blocks(&mut items, content_width);

    // Run the page's own JS — only when explicitly opted in — through the privacy
    // cage, here inside the isolation boundary. No DOM bindings yet, so scripts
    // cannot alter the display list above; this proves the cage applies to a real
    // page load and is the seam the DOM bindings will hook onto. Counts only (no
    // script content) cross the boundary.
    let (scripts_executed, scripts_errored, external_scripts_skipped) = if request.enable_scripts {
        run_page_scripts_in_cage(&request.url, &dom)
    } else {
        (0, 0, 0)
    };
    if request.enable_scripts {
        log::info!(
            "🔒 ZKVM: page JS in cage — {} ran, {} errored, {} external skipped",
            scripts_executed,
            scripts_errored,
            external_scripts_skipped
        );
    }

    RenderedContent {
        url: request.url.clone(),
        title: dom.get_title(),
        display_list: items,
        images: images.into_inner(),
        hidden_fields: hidden.into_inner(),
        width: vw,
        height,
        background,
        content_width,
        security_metadata: SecurityMetadata {
            sanitized: true,
            blocked_elements: blocked,
            applied_policies: applied_policies(),
            scripts_executed,
            scripts_errored,
            external_scripts_skipped,
        },
    }
}

/// Extract the page's inline scripts and run them through the JS privacy cage.
///
/// Returns `(executed, errored, external_skipped)`. The engine is per-origin (so
/// fingerprint noise/storage are first-party-isolated) and scripts-enabled (the
/// caller already checked the opt-in). Any failure to build the engine fails
/// closed: the scripts are reported as errored, never run unguarded.
fn run_page_scripts_in_cage(url: &str, dom: &citadel_parser::Dom) -> (usize, usize, usize) {
    let mut scripts = Vec::new();
    let mut external_skipped = 0usize;
    extract_scripts(&dom.root(), &mut scripts, &mut external_skipped);
    if scripts.is_empty() {
        return (0, 0, external_skipped);
    }

    let mut sc = ParserSecurityContext::new(15);
    sc.enable_scripts();
    let engine = match citadel_parser::js::CitadelJSEngine::for_origin(Arc::new(sc), url) {
        Ok(engine) => engine,
        Err(e) => {
            log::error!("🚨 ZKVM: JS engine init failed (failing closed): {}", e);
            return (0, scripts.len(), external_skipped);
        }
    };
    // Mirror DOM: a bounded JSON snapshot of the parsed document so scripts can
    // query/read/mutate it inside the cage instead of throwing on first access.
    let document_json = serialize_dom(url, dom);
    match engine.run_page_scripts_with_document(&document_json, &scripts) {
        Ok(outcome) => (outcome.executed, outcome.errored, external_skipped),
        Err(e) => {
            log::error!("🚨 ZKVM: page script execution failed: {}", e);
            (0, scripts.len(), external_skipped)
        }
    }
}

/// Max nodes / depth / text length the DOM snapshot serializes, so a hostile page
/// cannot make the JSON snapshot (or the resulting JS DOM) unboundedly large.
const DOM_SNAPSHOT_MAX_NODES: usize = 8000;
const DOM_SNAPSHOT_MAX_DEPTH: usize = 64;
const DOM_SNAPSHOT_TEXT_CAP: usize = 16384;

/// Serialize the parsed DOM to a bounded JSON snapshot for the JS mirror DOM:
/// `{ "url", "tag":"#document", "children":[ {tag,attrs,children} | {text} ] }`.
fn serialize_dom(url: &str, dom: &citadel_parser::Dom) -> String {
    use serde_json::Value;
    let mut budget = DOM_SNAPSHOT_MAX_NODES;
    let value = serialize_node(&dom.root(), DOM_SNAPSHOT_MAX_DEPTH, &mut budget);
    let mut obj = match value {
        Some(Value::Object(m)) => m,
        _ => {
            let mut m = serde_json::Map::new();
            m.insert("tag".to_string(), Value::String("#document".to_string()));
            m.insert("children".to_string(), Value::Array(Vec::new()));
            m
        }
    };
    obj.insert("url".to_string(), Value::String(url.to_string()));
    serde_json::to_string(&Value::Object(obj))
        .unwrap_or_else(|_| "{\"tag\":\"#document\",\"children\":[]}".to_string())
}

/// Recursively serialize one node (depth/budget bounded). Elements become
/// `{tag, attrs, children}`, text nodes `{text}`; comments/others are dropped.
fn serialize_node(
    handle: &NodeHandle,
    depth: usize,
    budget: &mut usize,
) -> Option<serde_json::Value> {
    use serde_json::Value;
    if *budget == 0 || depth == 0 {
        return None;
    }
    let node = handle.read().ok()?;
    *budget = budget.saturating_sub(1);
    match &node.data {
        NodeData::Document | NodeData::Element(_) => {
            let mut kids = Vec::new();
            for child in node.children() {
                if *budget == 0 {
                    break;
                }
                if let Some(v) = serialize_node(child, depth.saturating_sub(1), budget) {
                    kids.push(v);
                }
            }
            let mut m = serde_json::Map::new();
            if let NodeData::Element(el) = &node.data {
                m.insert(
                    "tag".to_string(),
                    Value::String(el.local_name().to_ascii_lowercase()),
                );
                let mut attrs = serde_json::Map::new();
                for a in &el.attributes {
                    attrs.insert(a.name.local.to_string(), Value::String(a.value.clone()));
                }
                m.insert("attrs".to_string(), Value::Object(attrs));
            } else {
                m.insert("tag".to_string(), Value::String("#document".to_string()));
            }
            m.insert("children".to_string(), Value::Array(kids));
            Some(Value::Object(m))
        }
        NodeData::Text(t) => {
            let s: String = t.chars().take(DOM_SNAPSHOT_TEXT_CAP).collect();
            let mut m = serde_json::Map::new();
            m.insert("text".to_string(), Value::String(s));
            Some(Value::Object(m))
        }
        _ => None,
    }
}

/// Collect inline `<script>` bodies for cage execution.
///
/// The boundary sanitizer strips *all* attributes from `<script>` (it is not an
/// allowed element), so `type`/`src` are not readable here. We therefore run any
/// script that has an inline body, and treat an empty-body script as an external
/// (`src=...`) or empty one that we do not fetch — counted in `external_skipped`,
/// never run. Known limitation: a data block (e.g. `type="application/ld+json"`)
/// has a body and so will run and harmlessly error inside the cage; honoring
/// script `type`/`src` would require preserving those attributes (future work).
fn extract_scripts(handle: &NodeHandle, out: &mut Vec<String>, external_skipped: &mut usize) {
    let Ok(node) = handle.read() else { return };
    match &node.data {
        NodeData::Element(el) => {
            if el.local_name().eq_ignore_ascii_case("script") {
                let mut text = String::new();
                collect_raw_text(&node.children, &mut text);
                if text.trim().is_empty() {
                    *external_skipped = external_skipped.saturating_add(1);
                } else {
                    out.push(text);
                }
                return; // never descend into a <script> subtree
            }
            for child in node.children() {
                extract_scripts(child, out, external_skipped);
            }
        }
        NodeData::Document => {
            for child in node.children() {
                extract_scripts(child, out, external_skipped);
            }
        }
        _ => {}
    }
}

/// The fixed list of security policies applied at the boundary.
fn applied_policies() -> Vec<String> {
    vec![
        "zkvm_isolation".to_string(),
        "dom_level_sanitization".to_string(),
        "script_style_pruning".to_string(),
        "dangerous_scheme_blocking".to_string(),
        "css_cascade_in_boundary".to_string(),
    ]
}

/// Resolve the centered content-column width from the body's width/max-width.
/// Falls back to the full viewport minus margins when the page sets no width.
fn resolve_content_width(body: &citadel_parser::ComputedStyle, vw: f32, vh: f32) -> f32 {
    let from_width = body.width.as_ref().and_then(|l| length_to_px(l, vw, vh));
    let from_max = body
        .max_width
        .as_ref()
        .and_then(|l| length_to_px(l, vw, vh));
    let candidate = match (from_width, from_max) {
        (Some(w), Some(m)) => w.min(m),
        (Some(w), None) => w,
        (None, Some(m)) => m.min(vw),
        (None, None) => vw - 48.0,
    };
    candidate.clamp(200.0, vw)
}

pub const MAX_SHEETS: usize = 4;
const MAX_SHEET_BYTES: usize = 256 * 1024;

#[derive(Default)]
struct PageStyles {
    links: Vec<String>,
    // Each None consumes one external response, including failed fetches.
    sources: Vec<Option<String>>,
    inline_bytes: usize,
    restricted: bool,
}

impl PageStyles {
    fn collect(&mut self, handle: &NodeHandle) {
        let Ok(node) = handle.read() else {
            self.restricted = true;
            return;
        };
        if let NodeData::Element(el) = &node.data {
            let tag = el.local_name();
            if matches!(
                tag,
                "template" | "script" | "svg" | "math" | "noscript" | "iframe"
            ) {
                return;
            }
            if (tag == "meta"
                && el
                    .get_attribute("http-equiv")
                    .is_some_and(|v| v.trim().eq_ignore_ascii_case("content-security-policy")))
                || (tag == "base" && el.has_attribute("href"))
            {
                self.restricted = true;
            }
            if matches!(tag, "style" | "link") {
                if el.has_attribute("disabled")
                    || el.get_attribute("media").is_some_and(|m| {
                        !["", "screen", "all"]
                            .iter()
                            .any(|v| m.trim().eq_ignore_ascii_case(v))
                    })
                    || el.get_attribute("type").is_some_and(|t| {
                        !t.trim().is_empty() && !t.trim().eq_ignore_ascii_case("text/css")
                    })
                {
                    return;
                }
                if tag == "style" {
                    let mut css = String::new();
                    collect_raw_text(&node.children, &mut css);
                    self.inline_bytes += css.len();
                    if self.inline_bytes <= 1024 * 1024 && self.sources.len() < 256 {
                        self.sources.push(Some(css));
                    }
                } else if self.links.len() < MAX_SHEETS
                    && el
                        .get_attribute("rel")
                        .is_some_and(|r| r.trim().eq_ignore_ascii_case("stylesheet"))
                    && !el.has_attribute("integrity")
                    && !el.has_attribute("crossorigin")
                    && !el.has_attribute("title")
                {
                    if let Some(href) = el.get_attribute("href").filter(|s| {
                        !s.trim().is_empty()
                            && s.len() <= MAX_LINK_BYTES
                            && !s.chars().any(char::is_control)
                    }) {
                        self.links.push(href);
                        self.sources.push(None);
                    }
                }
                return;
            }
        }
        for child in node.children() {
            self.collect(child);
        }
    }

    fn cascade(self, external: Vec<Option<String>>) -> CitadelStylesheet {
        let security_context = Arc::new(ParserSecurityContext::new(15));
        let mut rules = Vec::new();
        let mut remaining = 1024;
        let mut fetched = external.into_iter();
        for source in self.sources {
            let linked = source.is_none();
            let Some(css) = source.or_else(|| fetched.next().flatten()) else {
                continue;
            };
            // Parse independently so a rejected sheet cannot swallow adjacent rules.
            if let Ok(sheet) =
                parse_css(css.trim_start_matches('\u{feff}'), security_context.clone())
            {
                if linked {
                    if sheet.rules.len() > remaining {
                        continue;
                    }
                    remaining -= sheet.rules.len();
                }
                rules.extend(sheet.rules);
            }
        }
        CitadelStylesheet {
            rules,
            security_context,
        }
    }
}

/// Concatenate direct text children (used for `<style>` contents).
fn collect_raw_text(children: &[NodeHandle], out: &mut String) {
    for child in children {
        if let Ok(c) = child.read() {
            if let NodeData::Text(t) = &c.data {
                out.push_str(t);
            }
        }
    }
}

/// Convert a CSS colour value to RGB.
fn color_to_rgb(color: &ColorValue) -> Option<[u8; 3]> {
    match color {
        ColorValue::Rgb(r, g, b) => Some([*r, *g, *b]),
        ColorValue::Hex(hex) => parse_hex(hex),
        ColorValue::Named(name) => named_color(name),
    }
}

/// Parse a `#rgb` or `#rrggbb` hex colour.
fn parse_hex(hex: &str) -> Option<[u8; 3]> {
    let hex = hex.trim().trim_start_matches('#');
    match hex.len() {
        6 => {
            let r = u8::from_str_radix(hex.get(0..2)?, 16).ok()?;
            let g = u8::from_str_radix(hex.get(2..4)?, 16).ok()?;
            let b = u8::from_str_radix(hex.get(4..6)?, 16).ok()?;
            Some([r, g, b])
        }
        3 => {
            let r = u8::from_str_radix(hex.get(0..1)?, 16)
                .ok()?
                .saturating_mul(17);
            let g = u8::from_str_radix(hex.get(1..2)?, 16)
                .ok()?
                .saturating_mul(17);
            let b = u8::from_str_radix(hex.get(2..3)?, 16)
                .ok()?
                .saturating_mul(17);
            Some([r, g, b])
        }
        _ => None,
    }
}

/// Resolve a handful of common CSS named colours.
fn named_color(name: &str) -> Option<[u8; 3]> {
    Some(match name.trim().to_ascii_lowercase().as_str() {
        "black" => [0, 0, 0],
        "white" => [255, 255, 255],
        "red" => [255, 0, 0],
        "green" => [0, 128, 0],
        "blue" => [0, 0, 255],
        "gray" | "grey" => [128, 128, 128],
        "silver" => [192, 192, 192],
        "navy" => [0, 0, 128],
        "transparent" => return None,
        _ => return None,
    })
}

/// Resolve a CSS length to pixels, given the viewport for relative units.
fn length_to_px(length: &LengthValue, vw: f32, vh: f32) -> Option<f32> {
    Some(match length {
        LengthValue::Px(px) => *px,
        LengthValue::Em(em) | LengthValue::Rem(em) => em * 16.0,
        LengthValue::Percent(p) => (p / 100.0) * vw,
        LengthValue::Vw(v) => (v / 100.0) * vw,
        LengthValue::Vh(v) => (v / 100.0) * vh,
        LengthValue::Vmin(v) => (v / 100.0) * vw.min(vh),
        LengthValue::Vmax(v) => (v / 100.0) * vw.max(vh),
        LengthValue::Zero => 0.0,
        LengthValue::Auto | LengthValue::Ch(_) | LengthValue::Ex(_) => return None,
    })
}

/// Resolve the visual + box style for a block element: CSS cascade overrides
/// tag defaults.
fn resolve_block_style(
    ctx: &StyleCtx,
    tag: &str,
    classes: &[String],
    id: Option<&str>,
    inherited_bold: bool,
) -> BlockStyle {
    let mut s = default_block_style(tag, inherited_bold);
    let c = ctx.sheet.compute_styles(tag, classes, id);
    let px = |l: &LengthValue| length_to_px(l, ctx.vw, ctx.vh);

    if let Some(fs) = c.font_size.as_ref().and_then(&px).filter(|v| *v > 0.0) {
        s.font_size = fs;
    }
    match c.font_weight.as_deref() {
        Some("bold" | "bolder" | "600" | "700" | "800" | "900") => s.bold = true,
        Some("normal" | "lighter" | "100" | "200" | "300" | "400") => s.bold = false,
        _ => {}
    }
    if let Some(col) = c.color.as_ref().and_then(color_to_rgb) {
        s.color = col;
    }
    s.bottom_rule = c
        .border_bottom
        .as_ref()
        .and_then(|(width, color)| Some((width.min(64.0), color_to_rgb(color)?)));
    s.background = c.background_color.as_ref().and_then(color_to_rgb);
    s.border_color = c.border_color.as_ref().and_then(color_to_rgb);
    if let Some(bw) = c.border_width.as_ref().and_then(&px) {
        s.border_width = bw.clamp(0.0, 64.0);
    }
    if let Some(p) = c.padding_top.as_ref().and_then(&px) {
        s.padding = p.clamp(0.0, 256.0);
    }
    if let Some(left) = c.padding_left.as_ref().and_then(&px) {
        s.indent = (left - s.padding).clamp(0.0, 256.0);
    }
    if let Some(left) = c.margin_left.as_ref().and_then(&px) {
        s.indent += left.clamp(0.0, 256.0);
    }
    if let Some(m) = c.margin_top.as_ref().and_then(&px) {
        s.margin_top = m.max(0.0);
    }
    if let Some(m) = c.margin_bottom.as_ref().and_then(px) {
        s.margin_bottom = m.max(0.0);
    }
    s
}

/// Collapse all runs of ASCII/Unicode whitespace to single spaces and trim.
fn collapse_ws(input: &str) -> String {
    input.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn suppressed(node: &citadel_parser::Node, ctx: &StyleCtx) -> bool {
    let Some(el) = node.as_element() else {
        return false;
    };
    el.has_attribute("hidden")
        || ctx.sheet.is_display_none(
            el.local_name(),
            &node.classes().unwrap_or_default(),
            node.element_id().as_deref(),
            el.get_attribute("style").as_deref(),
        )
}

/// Recursively concatenate visible descendant text, pruning non-visual subtrees.
fn collect_text(handle: &NodeHandle, out: &mut String, ctx: &StyleCtx) {
    let Ok(node) = handle.read() else {
        return;
    };
    match &node.data {
        NodeData::Text(t) => out.push_str(t),
        NodeData::Element(el) => {
            let tag = el.local_name().to_ascii_lowercase();
            if SKIP_TAGS.contains(&tag.as_str()) || suppressed(&node, ctx) {
                return;
            }
            for child in node.children() {
                collect_text(child, out, ctx);
            }
        }
        NodeData::Document => {
            for child in node.children() {
                collect_text(child, out, ctx);
            }
        }
        _ => {}
    }
}

/// Upper bound for a link reference and its resolved navigation URL.
pub const MAX_LINK_BYTES: usize = 8192;

/// Strip unsafe references before the display list crosses the boundary.
fn sanitize_href(raw: Option<String>, blocked: &mut usize) -> Option<String> {
    let href = raw?;
    if href.len() > MAX_LINK_BYTES || href.chars().any(char::is_control) {
        *blocked = blocked.saturating_add(1);
        return None;
    }
    let trimmed = href.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    const DANGEROUS: &[&str] = &["javascript:", "data:", "vbscript:", "file:"];
    if DANGEROUS.iter().any(|p| lower.starts_with(p)) {
        *blocked = blocked.saturating_add(1);
        return None;
    }
    Some(trimmed.to_string())
}

/// Resolved visual + box style for a block element.
#[derive(Debug, Clone, Copy)]
struct BlockStyle {
    indent: f32,
    bottom_rule: Option<(f32, [u8; 3])>,
    font_size: f32,
    italic: bool,
    monospace: bool,
    preformatted: bool,
    bold: bool,
    color: [u8; 3],
    kind: DisplayKind,
    background: Option<[u8; 3]>,
    border_color: Option<[u8; 3]>,
    border_width: f32,
    padding: f32,
    margin_top: f32,
    margin_bottom: f32,
}

/// Default block style from the tag alone (browser-like font sizes + margins),
/// before CSS is applied. `margin` is used for both top and bottom.
fn default_block_style(tag: &str, inherited_bold: bool) -> BlockStyle {
    let (font_size, bold, color, kind, margin) = match tag {
        "h1" => (32.0, true, [17, 17, 17], DisplayKind::Heading, 21.0),
        "h2" => (26.0, true, [17, 17, 17], DisplayKind::Heading, 19.0),
        "h3" => (22.0, true, [17, 17, 17], DisplayKind::Heading, 17.0),
        "h4" | "h5" | "h6" => (18.0, true, [17, 17, 17], DisplayKind::Heading, 15.0),
        "pre" | "code" => (
            14.0,
            inherited_bold,
            [34, 34, 34],
            DisplayKind::Paragraph,
            12.0,
        ),
        "li" => (
            16.0,
            inherited_bold,
            [34, 34, 34],
            DisplayKind::Paragraph,
            4.0,
        ),
        _ => (
            16.0,
            inherited_bold,
            [34, 34, 34],
            DisplayKind::Paragraph,
            12.0,
        ),
    };
    BlockStyle {
        indent: if matches!(tag, "ul" | "ol" | "blockquote") {
            40.0
        } else {
            0.0
        },
        bottom_rule: None,
        font_size,
        italic: false,
        monospace: tag == "pre",
        preformatted: tag == "pre",
        bold,
        color,
        kind,
        background: None,
        border_color: None,
        border_width: 0.0,
        padding: 0.0,
        margin_top: margin,
        margin_bottom: margin,
    }
}

/// Flush accumulated inline text as one block-level display item with a resolved
/// (CSS-cascaded) style.
fn flush_inline(inline: &mut String, out: &mut Vec<DisplayItem>, style: &BlockStyle) {
    let text = if style.preformatted {
        std::mem::take(inline)
    } else {
        let text = collapse_ws(inline);
        inline.clear();
        text
    };
    if text.is_empty() {
        return;
    }
    out.push(DisplayItem {
        boxes: Vec::new(),
        kind: style.kind,
        text,
        href: None,
        inline_space: None,
        control: None,
        x: 0.0,
        y: 0.0,
        width: 0.0,
        height: 0.0,
        font_size: style.font_size,
        bold: style.bold,
        italic: style.italic,
        monospace: style.monospace,
        color: style.color,
        background: style.background,
        border_color: style.border_color,
        border_width: style.border_width,
        padding: style.padding,
        margin_top: style.margin_top,
        margin_bottom: style.margin_bottom,
    });
}

/// One accumulator per enclosing block, shared through inline wrappers.
#[derive(Default)]
struct InlineFlow {
    text: String,
    trailing_space: Option<bool>,
    ordered_count: Option<usize>,
}

impl InlineFlow {
    fn flush(&mut self, out: &mut Vec<DisplayItem>, style: &BlockStyle) {
        if self.text.is_empty() {
            return;
        }
        let gap = self.trailing_space.map(|space| {
            !style.preformatted && (space || self.text.starts_with(char::is_whitespace))
        });
        let trailing = self.text.ends_with(char::is_whitespace);
        let index = out.len();
        flush_inline(&mut self.text, out, style);
        if let Some(run) = out.get_mut(index) {
            run.inline_space = gap;
            self.trailing_space = Some(trailing);
        } else if self.trailing_space.is_some() {
            self.trailing_space = Some(true);
        }
    }
}

fn collect_hidden(el: &citadel_parser::dom::Element, ctx: &StyleCtx, before: usize) {
    let Some((form, _, true)) = ctx.form else {
        return;
    };
    if el.has_attribute("disabled") || el.has_attribute("form") {
        return;
    }
    let name = el.get_attribute("name").unwrap_or_default();
    if name.is_empty() {
        return;
    }
    let value = el.get_attribute("value").unwrap_or_default();
    if ctx.controls.get() >= MAX_CONTROLS
        || name.len() > 256
        || value.len() > MAX_VALUE_BYTES
        || name.chars().chain(value.chars()).any(char::is_control)
    {
        // Never submit a partial POST when a token cannot be represented.
        ctx.invalid_form.set(true);
        return;
    }
    ctx.controls.set(ctx.controls.get() + 1);
    ctx.hidden.borrow_mut().push(HiddenField {
        form,
        before,
        name,
        value,
    });
}

/// A visually suppressed subtree can still carry explicit POST fields.
/// Preserve their order and validation without emitting widgets or image slots.
fn collect_suppressed_fields(node: &citadel_parser::Node, ctx: &StyleCtx, before: usize) {
    if !matches!(ctx.form, Some((_, _, true))) {
        return;
    }
    let Some(el) = node.as_element() else {
        return;
    };
    let tag = el.local_name();
    if SKIP_TAGS.contains(&tag)
        || tag == "form"
        || (tag == "fieldset" && el.has_attribute("disabled"))
    {
        return;
    }
    if tag == "input"
        && el
            .get_attribute("type")
            .is_some_and(|ty| ty.eq_ignore_ascii_case("hidden"))
    {
        collect_hidden(el, ctx, before);
        return;
    }
    for child in node.children() {
        let Ok(child) = child.read() else {
            ctx.invalid_form.set(true);
            return;
        };
        collect_suppressed_fields(&child, ctx, before);
    }
}

fn control_for(el: &citadel_parser::dom::Element, ctx: &StyleCtx) -> Option<FormControl> {
    let (form, action, post) = ctx.form?;
    if ctx.controls.get() >= MAX_CONTROLS
        || [
            "disabled",
            "readonly",
            "form",
            "formaction",
            "formmethod",
            "formtarget",
            "formenctype",
            "hidden",
        ]
        .iter()
        .any(|attr| el.has_attribute(attr))
    {
        return None;
    }
    let button = el.local_name().eq_ignore_ascii_case("button");
    let ty = el
        .get_attribute("type")
        .unwrap_or_else(|| if button { "submit" } else { "text" }.into());
    let kind = match ty.to_ascii_lowercase().as_str() {
        "text" | "search" if !button => ControlKind::Text,
        "password" if !button && post => ControlKind::Password,
        "checkbox" if !button => ControlKind::Checkbox {
            checked: el.has_attribute("checked"),
        },
        "submit" => ControlKind::Submit {
            action: action.to_owned(),
            post,
        },
        _ => return None,
    };
    let name = el.get_attribute("name").unwrap_or_default();
    let value = el.get_attribute("value").unwrap_or_else(|| {
        if matches!(kind, ControlKind::Checkbox { .. }) {
            "on".into()
        } else {
            String::new()
        }
    });
    if name.len() > 256
        || value.len() > MAX_VALUE_BYTES
        || name.chars().chain(value.chars()).any(char::is_control)
    {
        return None;
    }
    ctx.controls.set(ctx.controls.get() + 1);
    Some(FormControl {
        form,
        name,
        value,
        required: el.has_attribute("required"),
        kind,
    })
}

/// Walk the DOM, emitting block-level display items in document order.
///
/// Non-visual / dangerous subtrees are pruned (counted in `blocked`). Inline text
/// is merged into its parent block; `<a>` elements become their own link runs.
fn collect_blocks(
    handle: &NodeHandle,
    out: &mut Vec<DisplayItem>,
    blocked: &mut usize,
    inherited_bold: bool,
    ordinal: Option<usize>,
    ctx: &StyleCtx,
) {
    let Ok(node) = handle.read() else {
        *blocked = blocked.saturating_add(1);
        return;
    };

    match &node.data {
        NodeData::Document => {
            let style = default_block_style("p", inherited_bold);
            let mut inline = InlineFlow::default();
            for child in node.children() {
                collect_child(child, &mut inline, out, blocked, &style, ctx);
            }
            inline.flush(out, &style);
        }
        NodeData::Text(t) => {
            let text = collapse_ws(t);
            if !text.is_empty() {
                let style = resolve_block_style(ctx, "p", &[], None, inherited_bold);
                flush_inline(&mut text.clone(), out, &style);
            }
        }
        NodeData::Element(el) => {
            let tag = el.local_name().to_ascii_lowercase();
            if SKIP_TAGS.contains(&tag.as_str()) {
                *blocked = blocked.saturating_add(1);
                return;
            }

            if tag == "img" {
                let mut alt: String = el
                    .get_attribute("alt")
                    .unwrap_or_default()
                    .chars()
                    .take(256)
                    .collect();
                if let Some(images) = ctx.images {
                    let mut slots = images.borrow_mut();
                    if slots.len() < MAX_IMAGES {
                        if let Some(src) = el
                            .get_attribute("src")
                            .filter(|s| !s.trim().is_empty() && s.len() <= MAX_LINK_BYTES)
                        {
                            slots.push(ImageSlot {
                                index: out.len(),
                                src,
                                rgba: None,
                            });
                            if alt.trim().is_empty() {
                                alt = "[Image]".into();
                            }
                        }
                    }
                }
                let style = resolve_block_style(ctx, "p", &[], None, inherited_bold);
                flush_inline(&mut alt, out, &style);
                return;
            }

            if tag == "input"
                && el
                    .get_attribute("type")
                    .is_some_and(|t| t.eq_ignore_ascii_case("hidden"))
            {
                collect_hidden(el, ctx, out.len());
                return;
            }
            if tag == "input" || tag == "button" {
                let Some(control) = control_for(el, ctx) else {
                    return;
                };
                let mut label = el.get_attribute("placeholder").unwrap_or_default();
                if label.len() > 256 {
                    label.clear();
                }
                if matches!(control.kind, ControlKind::Submit { .. }) {
                    label = control.value.clone();
                    if tag == "button" {
                        label.clear();
                        for child in node.children() {
                            collect_text(child, &mut label, ctx);
                        }
                        label = label.chars().take(256).collect();
                    }
                    if label.trim().is_empty() {
                        label = "Submit".into();
                    }
                }
                if label.trim().is_empty() {
                    label = control.name.clone();
                }
                if label.trim().is_empty() {
                    label = "Input".into();
                }
                let style = resolve_block_style(ctx, "p", &[], None, false);
                flush_inline(&mut label, out, &style);
                if let Some(item) = out.last_mut() {
                    item.control = Some(Box::new(control));
                }
                return;
            }

            // Scope controls to their enclosing form. Never downgrade a POST.
            let action;
            let scoped;
            let start = out.len();
            let invalid_form = std::cell::Cell::new(false);
            let ctx = if tag == "form" || (tag == "fieldset" && el.has_attribute("disabled")) {
                action = el.get_attribute("action").unwrap_or_default();
                let method = el.get_attribute("method").unwrap_or_else(|| "get".into());
                let post = method.eq_ignore_ascii_case("post");
                let enabled = tag == "form"
                    && ctx.form.is_none()
                    && (method.eq_ignore_ascii_case("get") || post)
                    && el
                        .get_attribute("target")
                        .is_none_or(|t| t.is_empty() || t.eq_ignore_ascii_case("_self"))
                    && (!post
                        || el.get_attribute("enctype").is_none_or(|e| {
                            e.eq_ignore_ascii_case("application/x-www-form-urlencoded")
                        }))
                    && (action.is_empty()
                        || sanitize_href(Some(action.clone()), blocked).is_some());
                scoped = StyleCtx {
                    // A hidden-only form consumes no visual items, but still needs a unique ID.
                    form: enabled.then_some((ctx.controls.get(), action.as_str(), post)),
                    invalid_form: &invalid_form,
                    ..*ctx
                };
                &scoped
            } else {
                ctx
            };

            // Cascade this element's style once and reuse it for its inline runs.
            let classes = node.classes().unwrap_or_default();
            let id = node.element_id();
            let style = resolve_block_style(ctx, &tag, &classes, id.as_deref(), inherited_bold);
            let mut inline = InlineFlow {
                ordered_count: (tag == "ol").then_some(0),
                ..InlineFlow::default()
            };
            if tag == "li" {
                inline.text = ordinal.map_or_else(|| "• ".to_owned(), |n| format!("{n}. "));
            }

            for child in node.children() {
                collect_child(child, &mut inline, out, blocked, &style, ctx);
            }
            inline.flush(out, &style);
            // One wrapper per element, even when all text belongs to children.
            let end = out.len();
            if end > start
                && (style.background.is_some()
                    || style.border_width > 0.0
                    || style.padding > 0.0
                    || style.indent > 0.0
                    || style.bottom_rule.is_some())
            {
                out[start].boxes.push(BlockBox {
                    end,
                    background: style.background,
                    border_color: style.border_color,
                    border_width: style.border_width,
                    bottom_rule: style.bottom_rule,
                    padding: style.padding,
                    indent: style.indent,
                });
            }
            if invalid_form.get() {
                *blocked = blocked.saturating_add(1);
                out.truncate(start);
                if let Some((form, _, _)) = ctx.form {
                    ctx.hidden.borrow_mut().retain(|field| field.form != form);
                }
            }
        }
        _ => {}
    }
}

/// Keep the enclosing block's style through inline wrappers, but let nested
/// anchors produce their own sanitized runs instead of flattening them to text.
fn collect_child(
    child: &NodeHandle,
    inline: &mut InlineFlow,
    out: &mut Vec<DisplayItem>,
    blocked: &mut usize,
    style: &BlockStyle,
    ctx: &StyleCtx,
) {
    let Ok(node) = child.read() else {
        *blocked = blocked.saturating_add(1);
        return;
    };
    match &node.data {
        NodeData::Text(t) => inline.text.push_str(t),
        NodeData::Element(el) => {
            let tag = el.local_name().to_ascii_lowercase();
            if SKIP_TAGS.contains(&tag.as_str()) {
                *blocked = blocked.saturating_add(1);
            } else if suppressed(&node, ctx) {
                // Check before flushing so hidden siblings cannot split a sentence.
                collect_suppressed_fields(&node, ctx, out.len());
            } else if tag == "a" {
                let href = sanitize_href(el.get_attribute("href"), blocked);
                let mut label = String::new();
                for nested in node.children() {
                    collect_text(nested, &mut label, ctx);
                }
                if label.trim().is_empty() {
                    inline.text.push_str(&label);
                    return;
                }
                inline.flush(out, style);
                let classes = node.classes().unwrap_or_default();
                let computed =
                    ctx.sheet
                        .compute_styles("a", &classes, node.element_id().as_deref());
                let mut link = *style;
                link.kind = DisplayKind::Link;
                link.color = computed
                    .color
                    .as_ref()
                    .and_then(color_to_rgb)
                    .unwrap_or([20, 80, 200]);
                link.font_size = computed
                    .font_size
                    .as_ref()
                    .and_then(|l| length_to_px(l, ctx.vw, ctx.vh))
                    .filter(|s| *s > 0.0)
                    .unwrap_or(style.font_size);
                inline.text = label;
                let index = out.len();
                inline.flush(out, &link);
                out[index].href = href;
            } else if INLINE_TAGS.contains(&tag.as_str()) {
                let mut nested_style = *style;
                nested_style.bold |= matches!(tag.as_str(), "strong" | "b");
                nested_style.italic |= matches!(tag.as_str(), "em" | "i");
                nested_style.monospace |= matches!(tag.as_str(), "code" | "tt" | "kbd" | "samp");
                let changed = nested_style.bold != style.bold
                    || nested_style.italic != style.italic
                    || nested_style.monospace != style.monospace;
                if changed {
                    inline.flush(out, style);
                }
                for nested in node.children() {
                    collect_child(nested, inline, out, blocked, &nested_style, ctx);
                }
                if changed {
                    inline.flush(out, &nested_style);
                }
            } else {
                inline.flush(out, style);
                inline.trailing_space = None;
                drop(node);
                let ordinal = if tag == "li" {
                    inline.ordered_count.as_mut().map(|count| {
                        *count += 1;
                        *count
                    })
                } else {
                    None
                };
                collect_blocks(child, out, blocked, style.bold, ordinal, ctx);
            }
        }
        _ => {}
    }
}

/// Assign positions/sizes to each item via simple vertical block flow.
///
/// Returns `(content_width, total_height)`.
fn layout_blocks(items: &mut [DisplayItem], content_width: f32) -> (f32, f32) {
    let cw = content_width.max(120.0);
    let frame: f32 = 16.0;
    let mut y = frame;

    // Estimate each paragraph once. The host uses actual font metrics to wrap.
    let mut active: Vec<BlockBox> = Vec::new();
    let mut end = 0;
    for block in items.chunk_by_mut(|_, next| next.inline_space.is_some()) {
        let first = &block[0];
        end += block.len();
        for b in first.boxes.iter().rev() {
            y += b.inset();
            active.push(*b);
        }
        let inset: f32 = active.iter().map(BlockBox::inset).sum();
        let left = inset + active.iter().map(|b| b.indent).sum::<f32>();
        let text_width = (cw - left - inset).max(1.0);
        y += first.margin_top;
        let bottom = first.margin_bottom;
        let mut x = 0.0;
        let mut line_height: f32 = 0.0;
        for item in block {
            let avg_char = (item.font_size * 0.52).max(1.0);
            let gap = if item.inline_space == Some(true) {
                avg_char
            } else {
                0.0
            };
            let mut width = 0.0_f32;
            let mut lines = 0.0;
            for line in item.text.split('\n') {
                let span = line.chars().count().max(1) as f32 * avg_char;
                width = width.max(span);
                lines += (span / text_width).ceil().max(1.0);
            }
            if x + gap + width > text_width {
                y += line_height;
                x = 0.0;
                line_height = 0.0;
            } else {
                x += gap;
            }
            item.x = left + x;
            item.y = y;
            item.width = width.min(text_width);
            item.height = lines * item.font_size * 1.4 + item.font_size * 0.4;
            line_height = line_height.max(item.height);
            x += width;
        }
        y += line_height + bottom;
        while let Some(b) = active.last().filter(|b| b.end == end) {
            y += b.inset() + b.bottom_rule.map_or(0.0, |(width, _)| width);
            active.pop();
        }
    }

    (cw, y + frame)
}

/// Create and run a ZKVM renderer task with full isolation.
pub async fn spawn_zkvm_renderer(channel: Channel) -> TabResult<()> {
    let renderer = ZkVmRenderer::new(channel);
    renderer.run().await
}

#[cfg(test)]
mod stylesheet_tests {
    use super::*;

    fn page(html: &str) -> RenderRequest {
        RenderRequest {
            url: "https://example.org/page".into(),
            html: html.into(),
            viewport_width: 800.,
            enable_scripts: false,
        }
    }

    #[test]
    fn page_depth_limit_preserves_text_and_rejects_partial_pages() {
        // Implied html and body add two levels. The heading adds one more.
        let nested = |count| {
            page(&format!(
                r#"<link rel="stylesheet" href="page.css"><p>Prefix</p>{}<h1>Article</h1>"#,
                "<div>".repeat(count)
            ))
        };
        let rendered = render_in_isolation(&nested(37));
        assert!(rendered
            .display_list
            .iter()
            .any(|item| item.text == "Article"));

        let over = nested(38);
        let (dom, styles) = prepare_page(&over);
        assert!(matches!(
            dom,
            Err(citadel_parser::ParserError::NestingTooDeep(40))
        ));
        assert!(styles.links.is_empty());
        assert!(render_in_isolation(&over).display_list.is_empty());
    }

    #[test]
    fn bounded_images_preserve_alt_and_respect_policy() {
        let img = r#"<img src="/photo.png" alt="Photo">"#;
        let result = render_in_isolation(&page(&format!("<p>Before</p>{}", img.repeat(6))));
        assert_eq!(result.images.len(), MAX_IMAGES);
        assert_eq!(result.images[0].src, "/photo.png");
        assert_eq!(result.display_list[result.images[0].index].text, "Photo");
        for restriction in [
            r#"<base href="/">"#,
            r#"<meta http-equiv="Content-Security-Policy">"#,
        ] {
            let result = render_in_isolation(&page(&format!("{restriction}{img}")));
            assert!(result.images.is_empty());
            assert_eq!(result.display_list[0].text, "Photo");
        }
    }

    #[test]
    fn discovery_respects_policy_and_sheet_limits() {
        let link = r#"<link rel="stylesheet" href="a.css">"#;
        for restriction in [
            r#"<base href="/assets/">"#,
            r#"<meta http-equiv="Content-Security-Policy" content="style-src 'none'">"#,
        ] {
            assert!(prepare_page(&page(&format!("{link}{restriction}")))
                .1
                .links
                .is_empty());
        }
        let ignored = r#"<link rel="alternate stylesheet" href="a">
            <link rel="stylesheet" disabled href="b">
            <link rel="stylesheet" integrity="unsupported" href="c">
            <link rel="stylesheet" media="print" href="d">
            <link rel="stylesheet" crossorigin href="e">
            <link rel="preload" href="f">"#;
        assert!(prepare_page(&page(ignored)).1.links.is_empty());
        assert_eq!(
            prepare_page(&page(&link.repeat(9))).1.links.len(),
            MAX_SHEETS
        );
    }

    #[tokio::test]
    async fn encrypted_stylesheet_exchange_preserves_source_order_and_fallback() {
        let request = page(
            r#"<style>body { background-color: #abcdef; }</style>
            <link rel="Stylesheet" media="screen" href="first.css">
            <link rel="stylesheet" href="missing.css">
            <link rel="stylesheet" href="rejected.css">
            <style>p { color: #112233; }</style><p>Example</p>"#,
        );
        assert_eq!(render_in_isolation(&request).background, [171, 205, 239]);
        let (mut host, vm) = Channel::new().unwrap();
        let task = tokio::spawn(spawn_zkvm_renderer(vm));
        host.send(ChannelMessage::Control {
            command: "render_with_styles".into(),
            params: serde_json::to_string(&request).unwrap(),
        })
        .await
        .unwrap();
        let ChannelMessage::Control { command, params } = host.receive().await.unwrap() else {
            panic!()
        };
        assert_eq!(command, "stylesheet_requests");
        assert_eq!(
            serde_json::from_str::<Vec<String>>(&params).unwrap(),
            ["first.css", "missing.css", "rejected.css"]
        );
        let sheets = [
            Some("body { background-color: #334455; } p { color: #ff0000; font-size: 21px; }"),
            None,
            Some("@import 'bad'; body { background-color: #111111; }"),
        ];
        host.send(ChannelMessage::Control {
            command: "stylesheet_data".into(),
            params: serde_json::to_string(&sheets).unwrap(),
        })
        .await
        .unwrap();
        let ChannelMessage::Control { command, params } = host.receive().await.unwrap() else {
            panic!()
        };
        assert_eq!(command, "rendered_content");
        let rendered: RenderedContent = serde_json::from_str(&params).unwrap();
        assert_eq!(rendered.background, [51, 68, 85]);
        assert_eq!(rendered.display_list[0].color, [17, 34, 51]);
        assert_eq!(rendered.display_list[0].font_size, 21.);
        drop(host);
        task.await.unwrap().unwrap();
    }
}
