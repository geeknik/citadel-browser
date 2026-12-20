//! Enhanced Citadel Browser application with comprehensive error handling and user feedback
//!
//! This module implements the main browser application with security-first design,
//! ZKVM tab isolation, and privacy-preserving features.

use iced::keyboard::Key;
use iced::{Application, Command, Element, Subscription, Theme};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::runtime::Runtime;
use url::Url;

use crate::engine::BrowserEngine;
use crate::renderer::{CitadelRenderer, FormMessage, FormSubmission};
use crate::ui::{CitadelUI, UIMessage};
// WORKAROUND: Use explicit paths to break circular import
// Import performance types directly to avoid circular dependency with lib.rs re-exports
use citadel_networking::{DnsMode, NetworkConfig, PrivacyLevel};
use citadel_parser::{CitadelStylesheet, Dom};
use citadel_security::{
    PrivacyEvent, PrivacyEventReceiver, PrivacyEventSender, PrivacyStats, SecurityContext,
};
use citadel_tabs::{PageContent, SendSafeTabManager as TabManager, TabType};

#[cfg(target_os = "linux")]
pub(crate) const IMAGE_EDGE: u32 = 1024;

#[cfg(target_os = "linux")]
pub(crate) fn pixel_bytes(w: u32, h: u32) -> Option<usize> {
    if !(1..=IMAGE_EDGE).contains(&w) || !(1..=IMAGE_EDGE).contains(&h) {
        return None;
    }
    Some((w * h * 4) as usize)
}

#[cfg(target_os = "linux")]
async fn isolated_image(document: &Url, src: &str) -> Option<(u32, u32, Arc<[u8]>)> {
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Bound simultaneous network and decoder work across all tabs.
    static WORKERS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(2);
    let _permit = WORKERS.acquire().await.ok()?;
    let body = citadel_networking::http::fetch_image(document, src).await?;
    let mut child = tokio::process::Command::new("/usr/bin/bwrap")
        .env_clear()
        .args([
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--cap-drop",
            "ALL",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/usr/bin/prlimit",
            "/limit",
            "--ro-bind",
        ])
        .arg(std::env::current_exe().ok()?)
        .args([
            "/decoder",
            "/limit",
            "--as=268435456",
            "--cpu=2",
            "--core=0",
            "/decoder",
            "--decode-image",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(&body).await.ok()?;
    // Treat worker output as untrusted. Never collect unbounded stdout.
    let mut out = child.stdout.take()?;
    let w = out.read_u32_le().await.ok()?;
    let h = out.read_u32_le().await.ok()?;
    let len = pixel_bytes(w, h)?;
    let mut pixels = vec![0; len];
    out.read_exact(&mut pixels).await.ok()?;
    if out.read(&mut [0]).await.ok()? != 0 || !child.wait().await.ok()?.success() {
        return None;
    }
    Some((w, h, pixels.into()))
}

#[cfg(target_os = "linux")]
async fn load_images(content: &mut citadel_tabs::RenderedContent) {
    use citadel_tabs::zkvm_renderer::MAX_IMAGES;
    let Ok(document) = Url::parse(&content.url) else {
        return;
    };
    if content.images.len() > MAX_IMAGES {
        return;
    }
    let mut pending = tokio::task::JoinSet::new();
    for (i, slot) in content.images.iter().enumerate() {
        if slot.index >= content.display_list.len()
            || content.images[..i].iter().any(|prev| prev.src == slot.src)
        {
            continue;
        }
        let (document, src) = (document.clone(), slot.src.clone());
        pending.spawn(async move { (i, isolated_image(&document, &src).await) });
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(4);
    while let Ok(Some(result)) = tokio::time::timeout_at(deadline, pending.join_next()).await {
        if let Ok((i, Some(image))) = result {
            let src = content.images[i].src.clone();
            for slot in &mut content.images {
                if slot.src == src {
                    slot.rgba = Some(image.clone());
                }
            }
        }
    }
}

/// Main Citadel Browser application
pub struct CitadelBrowser {
    /// Async runtime for network operations
    #[allow(dead_code)] // Will be used when implementing async operations
    runtime: Arc<Runtime>,
    /// Browser engine for page loading and rendering
    engine: Option<BrowserEngine>,
    /// UI state and components
    ui: CitadelUI,
    /// HTML/CSS renderer
    renderer: CitadelRenderer,
    /// Tab management with ZKVM isolation
    tab_manager: Arc<TabManager>,
    /// One acknowledged snapshot for the toolbar, page, tab strip and window title.
    tabs: Vec<citadel_tabs::TabState>,
    /// Only the latest navigation in a live tab may publish a result.
    navigations: HashMap<uuid::Uuid, uuid::Uuid>,
    sessions: HashMap<uuid::Uuid, crate::engine::session::TabSession>,
    /// Network configuration for privacy
    network_config: NetworkConfig,
    /// Security context for all operations
    #[allow(dead_code)] // Will be used when implementing security policy enforcement
    security_context: Arc<SecurityContext>,
    /// Error states for better user feedback
    error_states: HashMap<uuid::Uuid, String>,
    /// Loading states for tab operations
    loading_states: HashMap<uuid::Uuid, LoadingState>,
    /// Store DOM and stylesheet per tab for renderer state
    tab_render_data: HashMap<uuid::Uuid, (Arc<Dom>, Arc<CitadelStylesheet>)>,
    /// Inactive tabs keep their edits separate from serialized display data.
    background_edits: HashMap<uuid::Uuid, crate::renderer::forms::Edits>,
    /// Per-tab sanitized render output from the ZKVM boundary.
    tab_rendered: HashMap<uuid::Uuid, citadel_tabs::RenderedContent>,
    /// Per-tab back/forward navigation history.
    tab_history: HashMap<uuid::Uuid, TabHistory>,
    /// One-shot flag: the next Navigate came from back/forward, so don't record it.
    history_suppress: bool,
    /// Viewport information and state
    viewport_info: ViewportInfo,
    /// Performance monitoring system (TODO: Fix circular import)
    // performance_monitor: Arc<PerformanceMonitor>,
    /// Memory cleanup timer
    last_memory_cleanup: std::time::Instant,
    /// Scroll state per tab
    tab_scroll_states: HashMap<uuid::Uuid, ScrollState>,
    /// Zoom level per tab
    tab_zoom_levels: HashMap<uuid::Uuid, ZoomLevel>,
    /// Aggregated privacy statistics for the scoreboard
    privacy_stats: PrivacyStats,
    /// Receiver for privacy events from the engine
    privacy_receiver: Option<PrivacyEventReceiver>,
    /// Sender for privacy events (passed to subsystems)
    privacy_sender: PrivacyEventSender,
    /// Whether the privacy panel is expanded to show recent events
    privacy_panel_expanded: bool,
}

/// Per-tab back/forward navigation history (a linear stack with a cursor).
#[derive(Debug, Clone, Default)]
pub struct TabHistory {
    /// Visited URLs in order.
    entries: Vec<String>,
    /// Index of the currently displayed entry.
    current: usize,
}

impl TabHistory {
    /// Record a fresh navigation: drop any forward entries, then push (deduping
    /// an immediate repeat of the current URL).
    fn record(&mut self, url: String) {
        if self.entries.get(self.current) == Some(&url) {
            return;
        }
        let keep = self.current.saturating_add(1).min(self.entries.len());
        self.entries.truncate(keep);
        self.entries.push(url);
        self.current = self.entries.len().saturating_sub(1);
    }

    fn resolve_current(&mut self, final_url: &str) {
        if let Some(entry) = self.entries.get_mut(self.current) {
            final_url.clone_into(entry);
        }
    }

    fn can_back(&self) -> bool {
        self.current > 0 && !self.entries.is_empty()
    }

    fn can_forward(&self) -> bool {
        self.current.saturating_add(1) < self.entries.len()
    }

    /// Step back and return the now-current URL.
    fn go_back(&mut self) -> Option<String> {
        if !self.can_back() {
            return None;
        }
        self.current = self.current.saturating_sub(1);
        self.entries.get(self.current).cloned()
    }

    /// Step forward and return the now-current URL.
    fn go_forward(&mut self) -> Option<String> {
        if !self.can_forward() {
            return None;
        }
        self.current = self.current.saturating_add(1);
        self.entries.get(self.current).cloned()
    }
}

/// Detailed loading states for better user feedback
#[derive(Debug, Clone, PartialEq)]
pub enum LoadingState {
    /// Tab is idle
    Idle,
    /// Resolving DNS for the domain
    ResolvingDns { domain: String },
    /// Establishing connection
    Connecting { url: String },
    /// Loading page content
    #[allow(dead_code)] // Will be used when implementing progress tracking
    LoadingContent { progress: f32 },
    /// Parsing HTML content
    #[allow(dead_code)] // Will be used when implementing detailed loading states
    ParsingContent,
    /// Applying security policies
    #[allow(dead_code)] // Will be used when implementing security policy stages
    ApplyingSecurity,
    /// Finalizing page render
    #[allow(dead_code)] // Will be used when implementing render finalization
    Finalizing,
}

/// Zoom level for browser content
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ZoomLevel {
    Percent50,
    Percent75,
    Percent100,
    Percent125,
    Percent150,
    Percent200,
}

impl ZoomLevel {
    pub fn as_factor(&self) -> f32 {
        match self {
            ZoomLevel::Percent50 => 0.5,
            ZoomLevel::Percent75 => 0.75,
            ZoomLevel::Percent100 => 1.0,
            ZoomLevel::Percent125 => 1.25,
            ZoomLevel::Percent150 => 1.5,
            ZoomLevel::Percent200 => 2.0,
        }
    }

    pub fn next(&self) -> Option<ZoomLevel> {
        match self {
            ZoomLevel::Percent50 => Some(ZoomLevel::Percent75),
            ZoomLevel::Percent75 => Some(ZoomLevel::Percent100),
            ZoomLevel::Percent100 => Some(ZoomLevel::Percent125),
            ZoomLevel::Percent125 => Some(ZoomLevel::Percent150),
            ZoomLevel::Percent150 => Some(ZoomLevel::Percent200),
            ZoomLevel::Percent200 => None,
        }
    }

    pub fn previous(&self) -> Option<ZoomLevel> {
        match self {
            ZoomLevel::Percent50 => None,
            ZoomLevel::Percent75 => Some(ZoomLevel::Percent50),
            ZoomLevel::Percent100 => Some(ZoomLevel::Percent75),
            ZoomLevel::Percent125 => Some(ZoomLevel::Percent100),
            ZoomLevel::Percent150 => Some(ZoomLevel::Percent125),
            ZoomLevel::Percent200 => Some(ZoomLevel::Percent150),
        }
    }

    pub fn as_percentage(&self) -> u16 {
        match self {
            ZoomLevel::Percent50 => 50,
            ZoomLevel::Percent75 => 75,
            ZoomLevel::Percent100 => 100,
            ZoomLevel::Percent125 => 125,
            ZoomLevel::Percent150 => 150,
            ZoomLevel::Percent200 => 200,
        }
    }
}

/// Viewport information for scrolling and responsive design
#[derive(Debug, Clone)]
pub struct ViewportInfo {
    pub width: f32,
    pub height: f32,
    #[allow(dead_code)] // Will be used when implementing high-DPI support
    pub device_pixel_ratio: f32,
    pub zoom_level: ZoomLevel,
}

impl Default for ViewportInfo {
    fn default() -> Self {
        Self {
            width: 800.0,
            height: 600.0,
            device_pixel_ratio: 1.0,
            zoom_level: ZoomLevel::Percent100,
        }
    }
}

/// Scroll position and state
#[derive(Debug, Clone, Default)]
pub struct ScrollState {
    pub x: f32,
    pub y: f32,
    pub max_x: f32,
    pub max_y: f32,
    pub viewport_width: f32,
    pub viewport_height: f32,
}

impl ScrollState {
    #[allow(dead_code)] // Will be used when implementing scroll controls
    pub fn can_scroll_up(&self) -> bool {
        self.y > 0.0
    }

    #[allow(dead_code)] // Will be used when implementing scroll controls
    pub fn can_scroll_down(&self) -> bool {
        self.y < self.max_y
    }

    #[allow(dead_code)] // Will be used when implementing scroll controls
    pub fn can_scroll_left(&self) -> bool {
        self.x > 0.0
    }

    #[allow(dead_code)] // Will be used when implementing scroll controls
    pub fn can_scroll_right(&self) -> bool {
        self.x < self.max_x
    }

    pub fn scroll_by(&mut self, dx: f32, dy: f32) {
        self.x = (self.x + dx).clamp(0.0, self.max_x);
        self.y = (self.y + dy).clamp(0.0, self.max_y);
    }

    pub fn scroll_to(&mut self, x: f32, y: f32) {
        self.x = x.clamp(0.0, self.max_x);
        self.y = y.clamp(0.0, self.max_y);
    }

    pub fn page_up(&mut self) {
        let page_height = self.viewport_height * 0.9; // 90% of viewport
        self.scroll_by(0.0, -page_height);
    }

    pub fn page_down(&mut self) {
        let page_height = self.viewport_height * 0.9; // 90% of viewport
        self.scroll_by(0.0, page_height);
    }

    pub fn home(&mut self) {
        self.scroll_to(0.0, 0.0);
    }

    pub fn end(&mut self) {
        self.scroll_to(0.0, self.max_y);
    }
}

/// Messages that can be sent to the browser application
#[derive(Debug, Clone)]
pub enum Message {
    /// UI-related messages
    UI(UIMessage),
    /// Navigate to a URL with enhanced error handling
    Navigate(String),
    /// A click identifies a visible item, never an arbitrary address-bar input.
    FollowLink {
        page: uuid::Uuid,
        index: usize,
    },
    /// Page loading completed with detailed result
    PageLoaded(uuid::Uuid, uuid::Uuid, Result<ParsedPageData, LoadingError>),
    /// Create a new tab with specific configuration
    NewTab {
        tab_type: TabType,
        initial_url: Option<String>,
    },
    /// Close a tab with cleanup
    CloseTab(uuid::Uuid),
    /// Switch to a tab
    SwitchTab(uuid::Uuid),
    /// Update privacy settings
    UpdatePrivacy(PrivacyLevel),
    /// Engine initialization completed
    EngineInitialized(BrowserEngine),
    /// Initialization error with detailed context
    InitializationError(String),
    /// The actor has processed a tab or content change.
    TabsChanged(bool),
    /// Clear error state for a tab
    ClearError(uuid::Uuid),
    /// Refresh current tab
    RefreshTab,
    /// Navigate back in the active tab's history
    GoBack,
    /// Navigate forward in the active tab's history
    GoForward,
    /// Stop loading current tab
    StopLoading(uuid::Uuid),
    /// A tab's ZKVM boundary returned a sanitized display list (or None on failure).
    ZkVmRendered(
        uuid::Uuid,
        uuid::Uuid,
        Option<citadel_tabs::RenderedContent>,
    ),
    /// Tab opened, need to setup channel
    TabOpened {
        tab_id: uuid::Uuid,
        initial_url: Option<String>,
    },
    Control(crate::renderer::forms::ControlEvent),
    /// Form interaction messages
    FormInteraction(FormMessage),
    /// Form submission request
    FormSubmit(FormSubmission),
    /// Viewport and scrolling messages
    ZoomIn,
    ZoomOut,
    ZoomReset,
    ZoomToLevel(ZoomLevel),
    ScrollUp,
    ScrollDown,
    ScrollLeft,
    ScrollRight,
    PageUp,
    PageDown,
    Home,
    End,
    ScrollTo {
        x: f32,
        y: f32,
    },
    ViewportResized {
        width: f32,
        height: f32,
    },
    MouseWheel {
        delta_x: f32,
        delta_y: f32,
    },
    /// A privacy event was received from the engine
    PrivacyTick(PrivacyEvent),
    /// Drain pending privacy events from the channel
    DrainPrivacyEvents,
    /// Toggle the privacy panel expanded/collapsed state
    TogglePrivacyPanel,
}

/// Detailed loading error information
#[derive(Debug, Clone)]
pub struct LoadingError {
    #[allow(dead_code)] // Will be used when implementing error categorization
    pub error_type: ErrorType,
    pub message: String,
    pub url: String,
    #[allow(dead_code)] // Will be used when implementing error timestamps
    pub timestamp: std::time::SystemTime,
    #[allow(dead_code)] // Will be used when implementing retry functionality
    pub retry_possible: bool,
}

/// Types of loading errors for better categorization
#[derive(Debug, Clone, PartialEq)]
pub enum ErrorType {
    /// Network-related errors (DNS, connection, timeout)
    Network,
    /// Security policy violations
    Security,
    /// Invalid or malformed content
    Content,
    /// Resource exhaustion or limits exceeded
    #[allow(dead_code)] // Will be used when implementing resource limit errors
    Resource,
    /// Internal browser errors
    #[allow(dead_code)] // Will be used when implementing internal error handling
    Internal,
}

/// Structured page data from the engine
#[derive(Clone)]
pub struct ParsedPageData {
    pub title: String,
    pub content: String,
    pub element_count: usize,
    pub size_bytes: usize,
    pub url: String,
    #[allow(dead_code)] // Will be used when implementing performance metrics
    pub load_time_ms: u64,
    #[allow(dead_code)] // Will be used when implementing security warning display
    pub security_warnings: Vec<String>,
    pub dom: Option<std::sync::Arc<citadel_parser::Dom>>,
    pub stylesheet: Option<std::sync::Arc<citadel_parser::CitadelStylesheet>>,
    /// The raw, untrusted HTML bytes — handed to the tab's ZKVM boundary for
    /// isolated parsing/layout. The host never parses these for display.
    pub raw_html: String,
    pub allow_external_css: bool,
}

// Raw HTML may contain hidden CSRF tokens and other private data.
impl std::fmt::Debug for ParsedPageData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ParsedPageData")
            .field("size_bytes", &self.size_bytes)
            .finish_non_exhaustive()
    }
}

impl Application for CitadelBrowser {
    type Executor = iced::executor::Default;
    type Message = Message;
    type Theme = Theme;
    type Flags = Arc<Runtime>;

    fn new(runtime: Arc<Runtime>) -> (Self, Command<Message>) {
        log::info!("🚀 Initializing Citadel Browser application with enhanced security");

        // Initialize security context with maximum privacy by default
        let security_context = Arc::new(SecurityContext::new(10));

        // Initialize network configuration with privacy-first settings
        let network_config = NetworkConfig {
            privacy_level: PrivacyLevel::High,
            dns_mode: DnsMode::LocalCache,
            enforce_https: true,
            randomize_user_agent: true,
            strip_tracking_params: true,
            tracker_blocking: citadel_networking::BlocklistConfig::default(),
        };

        // Initialize tab manager with ZKVM isolation
        let tab_manager = Arc::new(TabManager::new());

        // Initialize UI with enhanced features
        let ui = CitadelUI::new();

        // Initialize HTML/CSS renderer
        let renderer = CitadelRenderer::new();

        // Create privacy event channel for the scoreboard
        let (privacy_sender, privacy_receiver) = citadel_security::create_privacy_channel();

        let browser = Self {
            runtime: runtime.clone(),
            engine: None,
            ui,
            renderer,
            tab_manager,
            tabs: Vec::new(),
            navigations: HashMap::new(),
            sessions: HashMap::new(),
            network_config: network_config.clone(),
            security_context: security_context.clone(),
            error_states: HashMap::new(),
            loading_states: HashMap::new(),
            tab_render_data: HashMap::new(),
            background_edits: HashMap::new(),
            tab_rendered: HashMap::new(),
            tab_history: HashMap::new(),
            history_suppress: false,
            viewport_info: ViewportInfo::default(),
            tab_scroll_states: HashMap::new(),
            tab_zoom_levels: HashMap::new(),
            privacy_stats: PrivacyStats::default(),
            privacy_receiver: Some(privacy_receiver),
            privacy_sender,
            privacy_panel_expanded: false,
            // performance_monitor,
            last_memory_cleanup: std::time::Instant::now(),
        };

        // Initialize browser engine asynchronously with detailed error handling
        let init_command = Command::perform(
            BrowserEngine::new(runtime, network_config, security_context),
            |result| match result {
                Ok(engine) => {
                    log::info!("✅ Browser engine initialized successfully");
                    Message::EngineInitialized(engine)
                }
                Err(e) => {
                    log::error!("❌ Engine initialization failed: {}", e);
                    Message::InitializationError(format!("Failed to initialize engine: {}", e))
                }
            },
        );

        (browser, init_command)
    }

    fn title(&self) -> String {
        let version = env!("CARGO_PKG_VERSION");
        let base_title = format!("Citadel Browser v{} (Alpha) - Privacy First", version);

        // Get active tab from tab states
        let tab_states = &self.tabs;
        if let Some(active_tab) = tab_states.iter().find(|tab| tab.is_active) {
            // Show loading state in title if applicable
            if let Some(loading_state) = self.loading_states.get(&active_tab.id) {
                match loading_state {
                    LoadingState::Idle => {}
                    LoadingState::ResolvingDns { domain } => {
                        return format!("🔍 Resolving {} - {}", domain, base_title);
                    }
                    LoadingState::Connecting { .. } => {
                        return format!("🔗 Connecting... - {}", base_title);
                    }
                    LoadingState::LoadingContent { progress } => {
                        return format!("📥 Loading {:.0}% - {}", progress * 100.0, base_title);
                    }
                    LoadingState::ParsingContent => {
                        return format!("🔧 Processing... - {}", base_title);
                    }
                    LoadingState::ApplyingSecurity => {
                        return format!("🛡️ Securing... - {}", base_title);
                    }
                    LoadingState::Finalizing => {
                        return format!("✨ Finalizing... - {}", base_title);
                    }
                }
            }

            // Show error state in title if applicable
            if self.error_states.contains_key(&active_tab.id) {
                return format!("❌ Error - {}", base_title);
            }

            // Show normal tab title
            if active_tab.title.is_empty() {
                base_title
            } else {
                format!("{} - {}", active_tab.title, base_title)
            }
        } else {
            base_title
        }
    }

    fn update(&mut self, message: Message) -> Command<Message> {
        // Periodic memory cleanup and performance monitoring
        self.periodic_memory_cleanup();

        match message {
            Message::UI(ui_message) => {
                match &ui_message {
                    UIMessage::AddressBarSubmitted => {
                        let url = self.ui.address_bar_value().to_string();
                        if !url.is_empty() {
                            return self.update(Message::Navigate(url));
                        }
                    }
                    _ => {}
                }
                self.ui.update(ui_message)
            }

            Message::FollowLink { page, index } => {
                let Some(target) = self.renderer.link_target(page, index) else {
                    return Command::none();
                };
                self.update(Message::Navigate(target.to_owned()))
            }

            Message::Navigate(_) | Message::Control(_) => {
                // Keep POST bodies local to this one load, outside cloneable messages.
                let (url_str, post) = match message {
                    Message::Navigate(url) => (url, None),
                    Message::Control(event) => {
                        let Some(submission) = self.renderer.update_control(event) else {
                            return Command::none();
                        };
                        if self.get_active_tab_id().is_none() {
                            return Command::none();
                        }
                        (submission.url.into(), submission.post)
                    }
                    _ => return Command::none(),
                };
                // Check if engine is initialized
                if self.engine.is_none() {
                    log::warn!("⚠️ Engine not yet initialized, cannot navigate");
                    return Command::none();
                }

                // Enhanced URL validation and normalization
                let normalized_url = self.normalize_url(&url_str);
                match Url::parse(&normalized_url) {
                    Ok(url) => {
                        // Get or create active tab
                        let tab_states = &self.tabs;
                        if tab_states.is_empty() {
                            // Create a new tab first
                            return self.update(Message::NewTab {
                                tab_type: TabType::Ephemeral,
                                initial_url: Some(url_str),
                            });
                        }

                        if let Some(active_tab) = tab_states.iter().find(|tab| tab.is_active) {
                            let tab_id = active_tab.id;

                            // Record in history unless this navigation came from
                            // back/forward (which only moves the cursor).
                            if self.history_suppress {
                                self.history_suppress = false;
                            } else {
                                self.tab_history
                                    .entry(tab_id)
                                    .or_default()
                                    .record(normalized_url.clone());
                            }

                            let navigation = uuid::Uuid::new_v4();
                            self.navigations.insert(tab_id, navigation);
                            self.tab_rendered.remove(&tab_id);
                            self.tab_render_data.remove(&tab_id);
                            self.renderer.clear_zkvm_content();

                            // Reflect the resolved URL in the address bar.
                            self.ui.set_address_bar_value(normalized_url.clone());

                            // Clear any existing error state
                            self.error_states.remove(&tab_id);

                            // Set initial loading state
                            self.loading_states.insert(
                                tab_id,
                                LoadingState::ResolvingDns {
                                    domain: url.host_str().unwrap_or("unknown").to_string(),
                                },
                            );

                            // Update tab content to loading state
                            let tab_manager = self.tab_manager.clone();
                            let loading_content = PageContent::Loading {
                                url: normalized_url.clone(),
                            };

                            // Start the page loading process
                            let Some(mut engine) = self.engine.clone() else {
                                log::error!("Browser engine not available for page loading");
                                return Command::none();
                            };
                            if self.network_config.privacy_level != PrivacyLevel::Maximum {
                                engine.cookies = self
                                    .sessions
                                    .entry(tab_id)
                                    .or_default()
                                    .begin(navigation, &url);
                            }
                            return Command::batch([
                                Command::perform(
                                    tab_manager.queue_content(tab_id, loading_content),
                                    |result| Message::TabsChanged(result.is_ok()),
                                ),
                                // Start loading the page
                                Command::perform(
                                    async move {
                                        match post {
                                            Some(post) => {
                                                engine
                                                    .post_form_page(
                                                        &post.document,
                                                        &url,
                                                        &post.body,
                                                    )
                                                    .await
                                            }
                                            None => {
                                                engine.load_page_with_progress(url, tab_id).await
                                            }
                                        }
                                    },
                                    move |result| Message::PageLoaded(tab_id, navigation, result),
                                ),
                            ]);
                        }

                        Command::none()
                    }
                    Err(e) => {
                        log::warn!("Invalid navigation URL");

                        // Show user-friendly error
                        if let Some(active_tab) = self.tabs.iter().find(|tab| tab.is_active) {
                            let error = LoadingError {
                                error_type: ErrorType::Content,
                                message: format!("Invalid URL: {}", e),
                                url: url_str,
                                timestamp: std::time::SystemTime::now(),
                                retry_possible: true,
                            };
                            self.error_states
                                .insert(active_tab.id, error.message.clone());
                        }

                        Command::none()
                    }
                }
            }

            Message::PageLoaded(tab_id, navigation, result) => {
                if self.navigations.get(&tab_id) != Some(&navigation) {
                    return Command::none();
                }
                self.loading_states.remove(&tab_id);
                // Redirects and HTTPS upgrades can change the requested address.
                if self.get_active_tab_id() == Some(tab_id)
                    && self
                        .tab_history
                        .get(&tab_id)
                        .and_then(|h| h.entries.get(h.current))
                        .is_some_and(|requested| requested == self.ui.address_bar_value())
                {
                    let url = match &result {
                        Ok(page) => &page.url,
                        Err(error) => &error.url,
                    };
                    self.ui.set_address_bar_value(url.clone());
                }

                match result {
                    Ok(page_data) => {
                        // Back/forward must revisit the final page, never the POST endpoint.
                        if let Some(history) = self.tab_history.get_mut(&tab_id) {
                            history.resolve_current(&page_data.url);
                        }
                        log::info!(
                            "Page loaded: {} elements, {} bytes",
                            page_data.element_count,
                            page_data.size_bytes
                        );

                        // Clear any error state
                        self.error_states.remove(&tab_id);

                        // Keep DOM/stylesheet for diagnostics only. The host does NOT
                        // render them — the raw bytes are handed to the tab's ZKVM
                        // boundary, which returns a sanitized display list to paint.
                        if let (Some(dom), Some(stylesheet)) =
                            (&page_data.dom, &page_data.stylesheet)
                        {
                            self.tab_render_data
                                .insert(tab_id, (dom.clone(), stylesheet.clone()));
                        }

                        // Initialize scroll state for this tab
                        self.initialize_tab_scroll_state(tab_id);

                        // Update tab with loaded content (title/metadata).
                        let tab_manager = self.tab_manager.clone();
                        let content = PageContent::Loaded {
                            url: page_data.url.clone(),
                            title: page_data.title.clone(),
                            content: page_data.content.clone(),
                            element_count: page_data.element_count,
                            size_bytes: page_data.size_bytes,
                        };

                        let raw_html = page_data.raw_html.clone();
                        let render_url = page_data.url.clone();
                        let viewport_width = self.viewport_info.width.max(320.0);

                        log::info!(
                            "🔒 Handing {} bytes to the ZKVM boundary for tab {}",
                            raw_html.len(),
                            tab_id
                        );

                        Command::batch([
                            Command::perform(
                                tab_manager.queue_content(tab_id, content),
                                |result| Message::TabsChanged(result.is_ok()),
                            ),
                            // Render the page INSIDE the tab's zero-knowledge boundary.
                            Command::perform(
                                Self::render_document(
                                    tab_id,
                                    render_url,
                                    raw_html,
                                    viewport_width,
                                    page_data.allow_external_css
                                        && self.network_config.privacy_level
                                            != PrivacyLevel::Maximum,
                                ),
                                move |(tid, rendered)| {
                                    Message::ZkVmRendered(tid, navigation, rendered)
                                },
                            ),
                        ])
                    }
                    Err(error) => {
                        self.navigations.remove(&tab_id);

                        // Store error state for user feedback
                        self.error_states.insert(tab_id, error.message.clone());

                        // Update tab with error content
                        let tab_manager = self.tab_manager.clone();
                        let error_content = PageContent::Error {
                            url: error.url.clone(),
                            error: error.message.clone(),
                        };

                        Command::perform(
                            tab_manager.queue_content(tab_id, error_content),
                            |result| Message::TabsChanged(result.is_ok()),
                        )
                    }
                }
            }

            Message::NewTab {
                tab_type,
                initial_url,
            } => {
                log::info!("📑 Creating new tab: {:?}", tab_type);

                let url = initial_url.clone().unwrap_or_else(|| "about:blank".into());
                Command::perform(
                    self.tab_manager.queue_foreground_tab(url, tab_type),
                    move |result| match result {
                        Ok(tab_id) => Message::TabOpened {
                            tab_id,
                            initial_url,
                        },
                        Err(e) => {
                            log::error!("❌ Failed to create tab: {}", e);
                            Message::InitializationError(format!("Failed to create tab: {}", e))
                        }
                    },
                )
            }

            Message::CloseTab(tab_id) => {
                Command::perform(self.tab_manager.queue_close(tab_id), |result| {
                    Message::TabsChanged(result.is_ok())
                })
            }

            Message::SwitchTab(tab_id) => {
                Command::perform(self.tab_manager.queue_switch(tab_id), |result| {
                    Message::TabsChanged(result.is_ok())
                })
            }

            Message::UpdatePrivacy(level) => {
                log::info!("🔒 Updating privacy level to: {:?}", level);
                self.network_config.privacy_level = level;
                if level == PrivacyLevel::Maximum {
                    self.sessions.clear();
                }

                // TODO: Update engine configuration and reload if necessary
                Command::none()
            }

            Message::EngineInitialized(engine) => {
                log::info!("🎉 Engine initialized successfully");
                self.engine = Some(engine);
                Command::none()
            }

            Message::InitializationError(error) => {
                log::error!("💥 Initialization error: {}", error);
                // TODO: Show error in UI
                Command::none()
            }

            Message::TabsChanged(success) => {
                if !success {
                    log::warn!("Tab operation failed");
                }
                self.sync_tabs();
                Command::none()
            }

            Message::ClearError(tab_id) => {
                log::info!("🧹 Clearing error for tab: {}", tab_id);
                self.error_states.remove(&tab_id);
                Command::none()
            }

            Message::RefreshTab => {
                log::info!("🔄 Refreshing current tab");

                if let Some(active_tab) = self.tabs.iter().find(|tab| tab.is_active) {
                    // Get current URL from tab content
                    match &active_tab.content {
                        PageContent::Loaded { url, .. }
                        | PageContent::Loading { url }
                        | PageContent::Error { url, .. } => {
                            return self.update(Message::Navigate(url.clone()));
                        }
                        PageContent::Empty => {
                            // Nothing to refresh
                            return Command::none();
                        }
                    }
                }

                Command::none()
            }

            Message::GoBack => {
                let Some(tab_id) = self.get_active_tab_id() else {
                    return Command::none();
                };
                if let Some(url) = self
                    .tab_history
                    .get_mut(&tab_id)
                    .and_then(TabHistory::go_back)
                {
                    self.history_suppress = true;
                    return self.update(Message::Navigate(url));
                }
                Command::none()
            }

            Message::GoForward => {
                let Some(tab_id) = self.get_active_tab_id() else {
                    return Command::none();
                };
                if let Some(url) = self
                    .tab_history
                    .get_mut(&tab_id)
                    .and_then(TabHistory::go_forward)
                {
                    self.history_suppress = true;
                    return self.update(Message::Navigate(url));
                }
                Command::none()
            }

            Message::StopLoading(tab_id) => {
                log::info!("⏹️ Stopping loading for tab: {}", tab_id);

                if let Some(session) = self.sessions.get(&tab_id) {
                    session.stop();
                }
                self.loading_states.remove(&tab_id);

                self.navigations.remove(&tab_id);
                Command::none()
            }

            Message::ZkVmRendered(tab_id, navigation, rendered) => {
                if self.navigations.get(&tab_id) != Some(&navigation) {
                    return Command::none();
                }
                self.navigations.remove(&tab_id);
                match rendered {
                    Some(content) => {
                        log::info!(
                            "🎨 ZKVM render for tab {}: {} display items, {}px tall ({} elements blocked)",
                            tab_id,
                            content.display_list.len(),
                            content.height as u32,
                            content.security_metadata.blocked_elements,
                        );
                        // Keep each tab's output so switching tabs restores it.
                        self.tab_rendered.insert(tab_id, content.clone());
                        // Only paint it if this tab is the one on screen — a slow
                        // background tab must not clobber the active tab's display.
                        if self.get_active_tab_id() == Some(tab_id) {
                            self.renderer.set_zkvm_content(content);
                            self.update_scroll_state_for_content(tab_id);
                        }
                        self.error_states.remove(&tab_id);
                    }
                    None => {
                        log::error!("❌ ZKVM render failed for tab {}", tab_id);
                        self.error_states.insert(
                            tab_id,
                            "Failed to render page inside the zero-knowledge boundary".to_string(),
                        );
                    }
                }
                self.loading_states.insert(tab_id, LoadingState::Idle);
                Command::none()
            }

            Message::TabOpened {
                tab_id,
                initial_url,
            } => {
                self.sync_tabs();
                // Never redirect a different tab if this acknowledgement arrived late.
                if self.get_active_tab_id() != Some(tab_id)
                    || self.tab_history.contains_key(&tab_id)
                {
                    return Command::none();
                }
                if let Some(url) = initial_url {
                    self.update(Message::Navigate(url))
                } else {
                    Command::none()
                }
            }

            Message::FormInteraction(form_message) => {
                // Handle form interaction in the renderer
                self.renderer.handle_form_message(form_message.clone());

                // Check if this triggers a form submission
                if let Some(submission) = self.renderer.get_form_state().pending_submission.clone()
                {
                    return self.update(Message::FormSubmit(submission));
                }

                Command::none()
            }

            Message::FormSubmit(submission) => {
                // Validate form submission security
                if !self.validate_form_security(&submission) {
                    log::warn!("🛡️ Form submission blocked for security reasons");
                    return Command::none();
                }

                // Process form submission through the engine
                if let Some(engine) = &self.engine {
                    let engine_clone = engine.clone();
                    return Command::perform(
                        async move { engine_clone.submit_form(submission).await },
                        |result| match result {
                            Ok(response_url) => {
                                log::info!(
                                    "✅ Form submitted successfully, navigating to response"
                                );
                                Message::Navigate(response_url)
                            }
                            Err(e) => {
                                log::error!("❌ Form submission failed: {}", e);
                                Message::InitializationError(format!(
                                    "Form submission failed: {}",
                                    e
                                ))
                            }
                        },
                    );
                } else {
                    log::error!("❌ Cannot submit form: Engine not initialized");
                    return Command::none();
                }
            }

            // Viewport and scrolling message handlers
            Message::ZoomIn => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let current_zoom = self
                        .tab_zoom_levels
                        .get(&active_tab)
                        .copied()
                        .unwrap_or(ZoomLevel::Percent100);
                    if let Some(new_zoom) = current_zoom.next() {
                        self.tab_zoom_levels.insert(active_tab, new_zoom);
                        self.renderer.set_zoom_level(new_zoom.as_factor());
                        log::info!("🔍 Zoomed in to {}%", new_zoom.as_percentage());

                        // Update viewport and recompute layout if needed
                        self.update_viewport_for_zoom(new_zoom);
                    }
                }
                Command::none()
            }

            Message::ZoomOut => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let current_zoom = self
                        .tab_zoom_levels
                        .get(&active_tab)
                        .copied()
                        .unwrap_or(ZoomLevel::Percent100);
                    if let Some(new_zoom) = current_zoom.previous() {
                        self.tab_zoom_levels.insert(active_tab, new_zoom);
                        self.renderer.set_zoom_level(new_zoom.as_factor());
                        log::info!("🔍 Zoomed out to {}%", new_zoom.as_percentage());

                        // Update viewport and recompute layout if needed
                        self.update_viewport_for_zoom(new_zoom);
                    }
                }
                Command::none()
            }

            Message::ZoomReset => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    self.tab_zoom_levels
                        .insert(active_tab, ZoomLevel::Percent100);
                    self.renderer.set_zoom_level(1.0);
                    log::info!("🔍 Reset zoom to 100%");

                    // Update viewport and recompute layout
                    self.update_viewport_for_zoom(ZoomLevel::Percent100);
                }
                Command::none()
            }

            Message::ZoomToLevel(zoom_level) => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    self.tab_zoom_levels.insert(active_tab, zoom_level);
                    self.renderer.set_zoom_level(zoom_level.as_factor());
                    log::info!("🔍 Set zoom to {}%", zoom_level.as_percentage());

                    // Update viewport and recompute layout
                    self.update_viewport_for_zoom(zoom_level);
                }
                Command::none()
            }

            Message::ScrollUp => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.scroll_by(0.0, -50.0); // Scroll up by 50px
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!("⬆️ Scrolled up to ({}, {})", scroll_state.x, scroll_state.y);
                }
                Command::none()
            }

            Message::ScrollDown => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.scroll_by(0.0, 50.0); // Scroll down by 50px
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!(
                        "⬇️ Scrolled down to ({}, {})",
                        scroll_state.x,
                        scroll_state.y
                    );
                }
                Command::none()
            }

            Message::ScrollLeft => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.scroll_by(-50.0, 0.0); // Scroll left by 50px
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!(
                        "⬅️ Scrolled left to ({}, {})",
                        scroll_state.x,
                        scroll_state.y
                    );
                }
                Command::none()
            }

            Message::ScrollRight => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.scroll_by(50.0, 0.0); // Scroll right by 50px
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!(
                        "➡️ Scrolled right to ({}, {})",
                        scroll_state.x,
                        scroll_state.y
                    );
                }
                Command::none()
            }

            Message::PageUp => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.page_up();
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!("📄⬆️ Page up to ({}, {})", scroll_state.x, scroll_state.y);
                }
                Command::none()
            }

            Message::PageDown => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.page_down();
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!("📄⬇️ Page down to ({}, {})", scroll_state.x, scroll_state.y);
                }
                Command::none()
            }

            Message::Home => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.home();
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!("🏠 Scrolled to home (0, 0)");
                }
                Command::none()
            }

            Message::End => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.end();
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!(
                        "🔚 Scrolled to end ({}, {})",
                        scroll_state.x,
                        scroll_state.y
                    );
                }
                Command::none()
            }

            Message::ScrollTo { x, y } => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();
                    scroll_state.scroll_to(x, y);
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);
                    log::debug!("📍 Scrolled to ({}, {})", scroll_state.x, scroll_state.y);
                }
                Command::none()
            }

            Message::ViewportResized { width, height } => {
                log::info!("📐 Viewport resized to {}x{}", width, height);
                self.viewport_info.width = width;
                self.viewport_info.height = height;

                // Update renderer viewport
                self.renderer.update_viewport_size(width, height);

                // Update scroll states for all tabs
                let content_size = self.renderer.get_content_size();
                for scroll_state in self.tab_scroll_states.values_mut() {
                    scroll_state.viewport_width = width;
                    scroll_state.viewport_height = height;

                    // Recompute scroll bounds with new viewport
                    scroll_state.max_x =
                        (content_size.width - scroll_state.viewport_width).max(0.0);
                    scroll_state.max_y =
                        (content_size.height - scroll_state.viewport_height).max(0.0);
                }

                Command::none()
            }

            Message::MouseWheel { delta_x, delta_y } => {
                if let Some(active_tab) = self.get_active_tab_id() {
                    let scroll_state = self.tab_scroll_states.entry(active_tab).or_default();

                    // Apply mouse wheel sensitivity
                    let sensitivity = 3.0;
                    scroll_state.scroll_by(delta_x * sensitivity, delta_y * sensitivity);
                    self.renderer
                        .set_scroll_position(scroll_state.x, scroll_state.y);

                    log::debug!(
                        "🖱️ Mouse wheel scroll: delta=({}, {}), pos=({}, {})",
                        delta_x,
                        delta_y,
                        scroll_state.x,
                        scroll_state.y
                    );
                }
                Command::none()
            }

            Message::PrivacyTick(event) => {
                self.privacy_stats.record(event);
                Command::none()
            }

            Message::DrainPrivacyEvents => {
                // Non-blocking drain: pull all pending events from the channel
                if let Some(ref mut receiver) = self.privacy_receiver {
                    // Drain up to 64 events per tick to bound work per frame
                    for _ in 0..64 {
                        match receiver.try_recv() {
                            Ok(event) => self.privacy_stats.record(event),
                            Err(_) => break,
                        }
                    }
                }
                Command::none()
            }

            Message::TogglePrivacyPanel => {
                self.privacy_panel_expanded = !self.privacy_panel_expanded;
                Command::none()
            }
        }
    }

    fn view(&self) -> Element<'_, Message> {
        self.ui.view_snapshot(
            &self.tabs,
            &self.network_config,
            &self.renderer,
            &self.viewport_info,
            self.get_active_scroll_state(),
            &self.privacy_stats,
            self.privacy_panel_expanded,
        )
    }

    fn subscription(&self) -> Subscription<Message> {
        // Use a time subscription to periodically drain the privacy event channel.
        // Iced 0.12 supports iced::time::every for periodic ticks.
        iced::time::every(std::time::Duration::from_millis(250))
            .map(|_| Message::DrainPrivacyEvents)
    }

    fn theme(&self) -> Theme {
        Theme::Dark // Privacy-focused dark theme by default
    }
}

impl CitadelBrowser {
    #[cfg(test)]
    async fn render_via_zkvm(
        tab_id: uuid::Uuid,
        url: String,
        raw_html: String,
        viewport_width: f32,
    ) -> (uuid::Uuid, Option<citadel_tabs::RenderedContent>) {
        Self::render_document(tab_id, url, raw_html, viewport_width, false).await
    }

    // A single bounded batch. Preserve link order even when downloads finish out of order.
    async fn fetch_styles(document: &str, params: &str) -> Option<String> {
        use citadel_tabs::zkvm_renderer::{MAX_LINK_BYTES, MAX_SHEETS};
        if params.len() > MAX_SHEETS * (6 * MAX_LINK_BYTES + 4) + 2 {
            return None;
        }
        let links: Vec<String> = serde_json::from_str(params).ok()?;
        if links.is_empty() || links.len() > MAX_SHEETS {
            return None;
        }
        let document = Url::parse(document).ok()?;
        let mut pending = tokio::task::JoinSet::new();
        let mut sheets = vec![None; links.len()];
        for (i, href) in links.iter().enumerate() {
            if links[..i].contains(href) {
                continue;
            }
            let document = document.clone();
            let href = href.clone();
            pending.spawn(async move {
                (
                    i,
                    citadel_networking::http::fetch_stylesheet(&document, &href).await,
                )
            });
        }
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
        while let Ok(Some(result)) = tokio::time::timeout_at(deadline, pending.join_next()).await {
            if let Ok((i, css)) = result {
                for (j, link) in links.iter().enumerate() {
                    if link == &links[i] {
                        sheets[j] = css.clone();
                    }
                }
            }
        }
        // Dropping the JoinSet cancels outstanding downloads.
        serde_json::to_string(&sheets).ok()
    }

    /// The renderer discovers links and parses CSS. The host controls network access.
    async fn render_document(
        tab_id: uuid::Uuid,
        url: String,
        raw_html: String,
        viewport_width: f32,
        allow_resources: bool,
    ) -> (uuid::Uuid, Option<citadel_tabs::RenderedContent>) {
        use citadel_zkvm::{Channel, ChannelMessage};

        let (mut host_side, vm_side) = match Channel::new() {
            Ok(pair) => pair,
            Err(e) => {
                log::error!("🚨 ZKVM channel creation failed for tab {}: {}", tab_id, e);
                return (tab_id, None);
            }
        };

        // The isolated renderer owns the VM end; it shares nothing else with the host.
        tokio::spawn(async move {
            if let Err(e) = citadel_tabs::zkvm_renderer::spawn_zkvm_renderer(vm_side).await {
                log::error!("🚨 ZKVM renderer task error: {}", e);
            }
        });

        let request = citadel_tabs::RenderRequest {
            url,
            html: raw_html,
            viewport_width,
            // JS stays opt-in; the live render path runs static HTML for now.
            enable_scripts: false,
        };
        let params = match serde_json::to_string(&request) {
            Ok(p) => p,
            Err(e) => {
                log::error!("🚨 ZKVM request serialize failed: {}", e);
                return (tab_id, None);
            }
        };

        if let Err(e) = host_side
            .send(ChannelMessage::Control {
                command: if allow_resources {
                    "render_with_styles"
                } else {
                    "render_page"
                }
                .into(),
                params,
            })
            .await
        {
            log::error!("🚨 ZKVM boundary send failed for tab {}: {}", tab_id, e);
            return (tab_id, None);
        }

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut reply = tokio::time::timeout_at(deadline, host_side.receive()).await;
        if let Ok(Ok(ChannelMessage::Control { command, params })) = &reply {
            if allow_resources && command == "stylesheet_requests" {
                let Some(data) = Self::fetch_styles(&request.url, params).await else {
                    return (tab_id, None);
                };
                if host_side
                    .send(ChannelMessage::Control {
                        command: "stylesheet_data".into(),
                        params: data,
                    })
                    .await
                    .is_err()
                {
                    return (tab_id, None);
                }
                reply = tokio::time::timeout_at(deadline, host_side.receive()).await;
            }
        }
        match reply {
            Ok(Ok(ChannelMessage::Control { command, params }))
                if command == "rendered_content" =>
            {
                match serde_json::from_str::<citadel_tabs::RenderedContent>(&params) {
                    Ok(mut content)
                        if content.url == request.url && content.security_metadata.sanitized =>
                    {
                        #[cfg(target_os = "linux")]
                        if allow_resources {
                            load_images(&mut content).await;
                        }
                        content.images.retain_mut(|slot| {
                            slot.src = String::new();
                            slot.rgba.is_some()
                        });
                        (tab_id, Some(content))
                    }
                    Ok(_) => {
                        log::error!("Rejected inconsistent render response");
                        (tab_id, None)
                    }
                    Err(e) => {
                        log::error!("🚨 ZKVM rendered_content parse failed: {}", e);
                        (tab_id, None)
                    }
                }
            }
            Ok(Ok(_)) => {
                log::error!("🚨 ZKVM returned unexpected message");
                (tab_id, None)
            }
            Ok(Err(e)) => {
                log::error!("🚨 ZKVM boundary receive error for tab {}: {}", tab_id, e);
                (tab_id, None)
            }
            Err(_) => {
                log::error!("🚨 ZKVM render timed out for tab {}", tab_id);
                (tab_id, None)
            }
        }
    }

    /// Validate form submission security
    fn validate_form_security(&self, submission: &FormSubmission) -> bool {
        // Block submissions to non-HTTPS URLs (except localhost for development)
        if !submission.action.starts_with("https://")
            && !submission.action.starts_with("http://localhost")
            && !submission.action.starts_with("http://127.0.0.1")
            && submission.action != "#"
        {
            return false;
        }

        // Validate HTTP method
        if !matches!(submission.method.as_str(), "GET" | "POST") {
            log::warn!(
                "🛡️ Blocking form submission with unsupported method: {}",
                submission.method
            );
            return false;
        }

        // Check for potentially sensitive data in form fields
        for (field_name, field_value) in &submission.data {
            if field_name.to_lowercase().contains("password")
                && !submission.action.starts_with("https://")
            {
                log::warn!("🛡️ Blocking password submission over insecure connection");
                return false;
            }

            // Prevent extremely large form data (potential DoS)
            if field_value.len() > 1_000_000 {
                // 1MB limit per field
                log::warn!(
                    "🛡️ Blocking form submission with oversized field: {} ({} bytes)",
                    field_name,
                    field_value.len()
                );
                return false;
            }
        }

        log::info!("✅ Form submission security validation passed");
        true
    }

    /// Get a clone of the privacy event sender for passing to subsystems.
    #[allow(dead_code)] // Will be used when wiring engine to privacy channel
    pub fn privacy_sender(&self) -> PrivacyEventSender {
        self.privacy_sender.clone()
    }

    fn sync_tabs(&mut self) {
        let previous = self.get_active_tab_id();
        self.tabs = self.tab_manager.get_tab_states();
        self.cleanup_old_tab_data();

        let active = self.get_active_tab_id();
        if previous == active {
            return;
        }
        if let Some(id) = previous.filter(|id| self.tab_rendered.contains_key(id)) {
            self.background_edits
                .insert(id, self.renderer.edits.take_for_background());
        }
        self.renderer.clear_zkvm_content();
        let Some(tab) = self.tabs.iter().find(|tab| tab.is_active) else {
            self.ui.set_address_bar_value(String::new());
            return;
        };
        self.ui.set_address_bar_value(tab.url.clone());
        let id = tab.id;
        if let Some(content) = self.tab_rendered.get(&id) {
            self.renderer.set_zkvm_content(content.clone());
            self.renderer.edits = self.background_edits.remove(&id).unwrap_or_default();
            self.update_scroll_state_for_content(id);
        }
    }

    /// Get the active tab ID
    fn get_active_tab_id(&self) -> Option<uuid::Uuid> {
        self.tabs.iter().find(|tab| tab.is_active).map(|tab| tab.id)
    }

    /// Get the active tab's scroll state
    fn get_active_scroll_state(&self) -> Option<&ScrollState> {
        self.get_active_tab_id()
            .and_then(|tab_id| self.tab_scroll_states.get(&tab_id))
    }

    /// Update viewport for zoom changes
    fn update_viewport_for_zoom(&mut self, zoom_level: ZoomLevel) {
        self.viewport_info.zoom_level = zoom_level;

        // Calculate effective viewport size with zoom
        let effective_width = self.viewport_info.width / zoom_level.as_factor();
        let effective_height = self.viewport_info.height / zoom_level.as_factor();

        // Update renderer with new effective viewport
        self.renderer
            .update_viewport_size(effective_width, effective_height);

        // Update scroll bounds for active tab
        if let Some(active_tab) = self.get_active_tab_id() {
            if let Some(scroll_state) = self.tab_scroll_states.get_mut(&active_tab) {
                scroll_state.viewport_width = effective_width;
                scroll_state.viewport_height = effective_height;

                // Get content bounds from renderer
                let content_size = self.renderer.get_content_size();
                scroll_state.max_x = (content_size.width - scroll_state.viewport_width).max(0.0);
                scroll_state.max_y = (content_size.height - scroll_state.viewport_height).max(0.0);

                // Ensure scroll position is still valid after zoom
                scroll_state.scroll_to(scroll_state.x, scroll_state.y);
            }
        }
    }

    /// Initialize scroll state for a new tab
    fn initialize_tab_scroll_state(&mut self, tab_id: uuid::Uuid) {
        let mut scroll_state = ScrollState::default();
        scroll_state.viewport_width = self.viewport_info.width;
        scroll_state.viewport_height = self.viewport_info.height;

        // Get content bounds from renderer
        let content_size = self.renderer.get_content_size();
        scroll_state.max_x = (content_size.width - scroll_state.viewport_width).max(0.0);
        scroll_state.max_y = (content_size.height - scroll_state.viewport_height).max(0.0);

        self.tab_scroll_states.insert(tab_id, scroll_state);
        self.tab_zoom_levels.insert(tab_id, ZoomLevel::Percent100);
    }

    /// Update scroll state when content changes
    fn update_scroll_state_for_content(&mut self, tab_id: uuid::Uuid) {
        if let Some(scroll_state) = self.tab_scroll_states.get_mut(&tab_id) {
            // Get content bounds from renderer
            let content_size = self.renderer.get_content_size();
            scroll_state.max_x = (content_size.width - scroll_state.viewport_width).max(0.0);
            scroll_state.max_y = (content_size.height - scroll_state.viewport_height).max(0.0);

            // Ensure current scroll position is still valid
            scroll_state.scroll_to(scroll_state.x, scroll_state.y);
        }
    }

    /// Handle keyboard shortcuts for scrolling and zoom
    #[allow(dead_code)] // Will be used when implementing keyboard navigation
    pub fn handle_keyboard_event(
        &mut self,
        key: &iced::keyboard::Key,
        modifiers: iced::keyboard::Modifiers,
    ) -> Command<Message> {
        match (key.as_ref(), modifiers.control()) {
            // Zoom shortcuts
            (Key::Character("=") | Key::Character("+"), true) => {
                Command::perform(async {}, |_| Message::ZoomIn)
            }
            (Key::Character("-"), true) => Command::perform(async {}, |_| Message::ZoomOut),
            (Key::Character("0"), true) => Command::perform(async {}, |_| Message::ZoomReset),

            // Scroll shortcuts
            (Key::Named(iced::keyboard::key::Named::ArrowUp), false) => {
                Command::perform(async {}, |_| Message::ScrollUp)
            }
            (Key::Named(iced::keyboard::key::Named::ArrowDown), false) => {
                Command::perform(async {}, |_| Message::ScrollDown)
            }
            (Key::Named(iced::keyboard::key::Named::ArrowLeft), false) => {
                Command::perform(async {}, |_| Message::ScrollLeft)
            }
            (Key::Named(iced::keyboard::key::Named::ArrowRight), false) => {
                Command::perform(async {}, |_| Message::ScrollRight)
            }
            (Key::Named(iced::keyboard::key::Named::PageUp), false) => {
                Command::perform(async {}, |_| Message::PageUp)
            }
            (Key::Named(iced::keyboard::key::Named::PageDown), false) => {
                Command::perform(async {}, |_| Message::PageDown)
            }
            (Key::Named(iced::keyboard::key::Named::Home), false) => {
                Command::perform(async {}, |_| Message::Home)
            }
            (Key::Named(iced::keyboard::key::Named::End), false) => {
                Command::perform(async {}, |_| Message::End)
            }

            _ => Command::none(),
        }
    }

    /// Normalize and validate URLs with security considerations
    fn normalize_url(&self, url_str: &str) -> String {
        let trimmed = url_str.trim();

        if trimmed.is_empty() {
            return "about:blank".to_string();
        }

        // If it's already a full URL, let it be.
        if trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("about:")
            || trimmed.starts_with("file://")
        {
            return trimmed.to_string();
        }

        // Check if it's a local file path.
        if let Ok(path) = std::fs::canonicalize(trimmed) {
            if let Ok(url) = Url::from_file_path(path) {
                return url.to_string();
            }
        }

        // If not a file, treat as a search query or domain.
        if !trimmed.contains('.') && !trimmed.contains('/') {
            return format!("https://duckduckgo.com/?q={}", urlencoding::encode(trimmed));
        }

        // Default to https for things that look like domains.
        format!("https://{}", trimmed)
    }

    /// Perform periodic memory cleanup and performance monitoring
    fn periodic_memory_cleanup(&mut self) {
        let now = std::time::Instant::now();

        // Perform cleanup every 30 seconds
        if now.duration_since(self.last_memory_cleanup) >= std::time::Duration::from_secs(30) {
            self.last_memory_cleanup = now;

            // TODO: Fix circular import and re-enable performance monitoring
            // Check memory pressure and trigger cleanup if needed
            // let memory_pressure = self.performance_monitor.get_memory_pressure();

            // For now, just do basic cleanup
            self.cleanup_expired_data();

            // Also cleanup renderer caches
            self.renderer.force_cleanup("medium");

            // TODO: Re-enable memory metrics
            // self.update_memory_metrics();
        }
    }

    /// Clean up old tab render data
    fn cleanup_old_tab_data(&mut self) {
        let active_tabs: std::collections::HashSet<uuid::Uuid> =
            self.tabs.iter().map(|tab| tab.id).collect();

        self.navigations.retain(|id, _| active_tabs.contains(id));
        self.sessions.retain(|id, _| active_tabs.contains(id));
        self.background_edits
            .retain(|id, _| active_tabs.contains(id));
        self.tab_rendered.retain(|id, _| active_tabs.contains(id));
        self.tab_history.retain(|id, _| active_tabs.contains(id));
        // Remove render data for closed tabs
        self.tab_render_data
            .retain(|tab_id, _| active_tabs.contains(tab_id));
        self.tab_scroll_states
            .retain(|tab_id, _| active_tabs.contains(tab_id));
        self.tab_zoom_levels
            .retain(|tab_id, _| active_tabs.contains(tab_id));
        self.error_states
            .retain(|tab_id, _| active_tabs.contains(tab_id));
        self.loading_states
            .retain(|tab_id, _| active_tabs.contains(tab_id));

        log::debug!("Cleaned up render data for closed tabs");
    }

    /// Emergency memory cleanup for critical memory pressure
    #[allow(dead_code)] // Will be used when implementing memory pressure handling
    #[allow(dead_code)] // Will be used when implementing memory pressure handling
    fn emergency_memory_cleanup(&mut self) {
        log::warn!("Performing emergency memory cleanup");

        // Clear all caches and non-essential data
        self.tab_render_data.clear();
        self.error_states.clear();

        // Keep only active tab scroll state and zoom level
        if let Some(active_tab) = self.get_active_tab_id() {
            let active_scroll = self.tab_scroll_states.remove(&active_tab);
            let active_zoom = self.tab_zoom_levels.remove(&active_tab);

            self.tab_scroll_states.clear();
            self.tab_zoom_levels.clear();

            if let Some(scroll) = active_scroll {
                self.tab_scroll_states.insert(active_tab, scroll);
            }
            if let Some(zoom) = active_zoom {
                self.tab_zoom_levels.insert(active_tab, zoom);
            }
        } else {
            self.tab_scroll_states.clear();
            self.tab_zoom_levels.clear();
        }

        log::warn!("Emergency memory cleanup completed");
    }

    /// Clean up expired data during normal operation
    fn cleanup_expired_data(&mut self) {
        // This is called during normal operation to clean up expired data
        // Implementation would check timestamps and remove old data

        // For now, just ensure we don't have too many error states
        if self.error_states.len() > 50 {
            let active_tabs: std::collections::HashSet<uuid::Uuid> =
                self.tabs.iter().map(|tab| tab.id).collect();

            self.error_states
                .retain(|tab_id, _| active_tabs.contains(tab_id));
        }

        // Clean up old loading states - remove Idle states that are old
        // (We don't need to track timestamps for this simple case)
        // Just keep a reasonable number of idle states
        let idle_count = self
            .loading_states
            .values()
            .filter(|state| matches!(state, LoadingState::Idle))
            .count();
        if idle_count > 10 {
            // Remove some idle states, keeping active ones
            let mut removed_count = 0;
            self.loading_states.retain(|_, loading_state| {
                if matches!(loading_state, LoadingState::Idle) && removed_count < idle_count - 5 {
                    removed_count += 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Update memory usage metrics
    #[allow(dead_code)] // Will be used when implementing memory monitoring
    fn update_memory_metrics(&mut self) {
        // Estimate memory usage of various components
        let tab_data_memory = self.tab_render_data.len() * 1024 * 1024; // Estimate 1MB per tab
        let scroll_state_memory = self.tab_scroll_states.len() * std::mem::size_of::<ScrollState>();
        let error_state_memory = self.error_states.len() * 1024; // Estimate 1KB per error
        let loading_state_memory = self.loading_states.len() * std::mem::size_of::<LoadingState>();

        let _total_app_memory =
            tab_data_memory + scroll_state_memory + error_state_memory + loading_state_memory;

        // TODO: Re-enable performance monitoring
        // self.performance_monitor.update_memory_usage("app", total_app_memory);
    }

    /// Get performance statistics for debugging (TODO: Fix circular import)
    #[allow(dead_code)] // Will be used when implementing performance monitoring
    pub fn get_performance_stats(&self) -> String {
        // TODO: Re-enable performance monitoring once circular import is fixed
        format!(
            "Performance Stats (Basic):\n\
            Tab Data: {} entries\n\
            Scroll States: {} entries\n\
            Error States: {} entries\n\
            Loading States: {} entries\n",
            self.tab_render_data.len(),
            self.tab_scroll_states.len(),
            self.error_states.len(),
            self.loading_states.len()
        )
    }
}

/// Extract title from HTML content (utility function)
#[allow(dead_code)] // Will be used when implementing HTML title extraction
fn extract_title(html: &str) -> Option<String> {
    if let Some(start) = html.find("<title>") {
        if let Some(end) = html[start + 7..].find("</title>") {
            let title = &html[start + 7..start + 7 + end];
            return Some(title.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
#[path = "tab_tests.rs"]
mod tab_tests;

#[cfg(test)]
mod tests {
    use super::{CitadelBrowser, TabHistory};

    #[cfg(target_os = "linux")]
    #[test]
    fn worker_dimensions_are_bounded_before_allocation() {
        assert_eq!(super::pixel_bytes(1024, 1024), Some(4194304));
        for (w, h) in [(0, 1), (1, 0), (1025, 1), (1, 1025), (u32::MAX, u32::MAX)] {
            assert_eq!(super::pixel_bytes(w, h), None);
        }
    }

    #[tokio::test]
    async fn blocked_styles_do_not_prevent_inline_rendering() {
        let url = "https://example.org/page";
        assert!(
            CitadelBrowser::fetch_styles(url, r#"["a","b","c","d","e"]"#)
                .await
                .is_none()
        );
        let html = r#"<link rel="stylesheet" href="https://elsewhere.example/a.css">
            <style>body { background-color: #112233; }</style><p>OK</p>"#;
        for enabled in [true, false] {
            let (_, result) = CitadelBrowser::render_document(
                uuid::Uuid::new_v4(),
                url.into(),
                html.into(),
                640.,
                enabled,
            )
            .await;
            assert_eq!(result.unwrap().background, [17, 34, 51]);
        }
    }

    #[test]
    fn redirected_form_history_uses_the_landing_page() {
        let mut history = TabHistory::default();
        history.record("https://example.org/login".into());
        history.record("https://example.org/submit".into());
        history.resolve_current("https://example.org/account");
        assert_eq!(
            history.go_back().as_deref(),
            Some("https://example.org/login")
        );
        assert_eq!(
            history.go_forward().as_deref(),
            Some("https://example.org/account")
        );
    }

    #[test]
    fn history_back_forward_truncate_and_dedup() {
        let mut h = TabHistory::default();
        assert!(!h.can_back() && !h.can_forward());

        h.record("a".into());
        h.record("b".into());
        h.record("c".into());
        assert!(h.can_back() && !h.can_forward());

        assert_eq!(h.go_back(), Some("b".to_string()));
        assert_eq!(h.go_back(), Some("a".to_string()));
        assert!(!h.can_back() && h.can_forward());
        assert_eq!(h.go_back(), None, "already at the oldest entry");

        assert_eq!(h.go_forward(), Some("b".to_string()));

        // A fresh navigation from 'b' drops the forward entry ('c').
        h.record("d".into());
        assert!(!h.can_forward(), "forward history truncated on new nav");
        assert_eq!(h.go_back(), Some("b".to_string()));
        assert_eq!(h.go_forward(), Some("d".to_string()));

        // Re-recording the current URL is a no-op (e.g. refresh).
        let len_before = h.entries.len();
        h.record("d".into());
        assert_eq!(h.entries.len(), len_before);
        assert_eq!(h.go_forward(), None);
    }
}
