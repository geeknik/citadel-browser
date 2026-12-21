//! Send-safe wrapper for ZKVM TabManager
//!
//! This module provides a Send-safe interface to the ZKVM TabManager
//! by using message passing and async operations.

use crate::{PageContent, Tab, TabError, TabResult, TabState, TabType};
use citadel_zkvm::{Channel as ZkVmChannel, ChannelMessage};
use parking_lot::RwLock;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

/// Commands that can be sent to the tab manager
pub enum TabManagerCommand {
    OpenTab {
        url: String,
        tab_type: TabType,
        foreground: bool,
        response: oneshot::Sender<TabResult<Uuid>>,
    },
    CloseTab {
        tab_id: Uuid,
        response: oneshot::Sender<TabResult<()>>,
    },
    SwitchTab {
        tab_id: Uuid,
        response: oneshot::Sender<TabResult<()>>,
    },
    #[allow(dead_code)] // Will be used when implementing tab state synchronization
    GetTabStates {
        response: oneshot::Sender<Vec<TabState>>,
    },
    ConvertToContainer {
        tab_id: Uuid,
        response: oneshot::Sender<TabResult<()>>,
    },
    UpdatePageContent {
        tab_id: Uuid,
        content: PageContent,
        response: oneshot::Sender<TabResult<()>>,
    },
    SendMessageToTab {
        tab_id: Uuid,
        message: ChannelMessage,
        response: oneshot::Sender<TabResult<()>>,
    },
}

/// Send-safe wrapper for TabManager
#[derive(Clone)]
pub struct SendSafeTabManager {
    command_sender: mpsc::UnboundedSender<TabManagerCommand>,
    tab_states: Arc<RwLock<Vec<TabState>>>,
}

impl SendSafeTabManager {
    /// Create a new Send-safe tab manager
    pub fn new() -> Self {
        let (command_sender, command_receiver) = mpsc::unbounded_channel();
        let tab_states = Arc::new(RwLock::new(Vec::new()));

        // Spawn the background task that handles tab management
        let manager_states = tab_states.clone();
        tokio::spawn(async move {
            Self::handle_commands(command_receiver, manager_states).await;
        });

        Self {
            command_sender,
            tab_states,
        }
    }

    /// Handle commands in the background
    async fn handle_commands(
        mut receiver: mpsc::UnboundedReceiver<TabManagerCommand>,
        states: Arc<RwLock<Vec<TabState>>>,
    ) {
        // Store actual Tab instances with ZKVM
        let mut tabs: HashMap<Uuid, Tab> = HashMap::new();
        // Store ZKVM channels for each tab
        let mut tab_channels: HashMap<Uuid, ZkVmChannel> = HashMap::new();
        while let Some(command) = receiver.recv().await {
            match command {
                TabManagerCommand::OpenTab {
                    url,
                    tab_type,
                    foreground,
                    response,
                } => {
                    // Create a real ZKVM tab
                    match Tab::new(url.clone(), tab_type).await {
                        Ok((tab, renderer_channel)) => {
                            let tab_id = tab.state.read().await.id;
                            let tab_state = tab.state.read().await.clone();

                            // Store the ZKVM channel for renderer communication
                            tab_channels.insert(tab_id, renderer_channel);

                            // Store the tab instance
                            tabs.insert(tab_id, tab);

                            let mut states_guard = states.write();

                            let mut state = tab_state;
                            state.is_active = foreground || states_guard.is_empty();
                            if foreground {
                                if state.url == "about:blank" {
                                    state.content = PageContent::Empty;
                                }
                                for other in states_guard.iter_mut() {
                                    other.is_active = false;
                                }
                            }
                            states_guard.push(state);

                            log::info!("Created ZKVM tab {}", tab_id);
                            let _ = response.send(Ok(tab_id));
                        }
                        Err(e) => {
                            log::error!("Failed to create ZKVM tab: {}", e);
                            let _ = response.send(Err(e));
                        }
                    }
                }
                TabManagerCommand::CloseTab { tab_id, response } => {
                    // Close the ZKVM tab first
                    if let Some(tab) = tabs.remove(&tab_id) {
                        // Close the tab (this will terminate the ZKVM)
                        if let Err(e) = tab.close().await {
                            log::error!("Failed to close ZKVM for tab {}: {}", tab_id, e);
                        }

                        // Remove the channel
                        tab_channels.remove(&tab_id);
                    }

                    let mut states_guard = states.write();

                    if let Some(index) = states_guard.iter().position(|t| t.id == tab_id) {
                        let was_active = states_guard[index].is_active;
                        states_guard.remove(index);

                        // If we closed the active tab, make the first remaining tab active
                        if was_active && !states_guard.is_empty() {
                            states_guard[0].is_active = true;
                        }

                        log::info!("Closed ZKVM tab {}", tab_id);
                        let _ = response.send(Ok(()));
                    } else {
                        let _ = response.send(Err(TabError::NotFound(tab_id)));
                    }
                }
                TabManagerCommand::SwitchTab { tab_id, response } => {
                    let mut states_guard = states.write();

                    // Check if tab exists
                    if !states_guard.iter().any(|t| t.id == tab_id) {
                        let _ = response.send(Err(TabError::NotFound(tab_id)));
                        continue;
                    }

                    // Update active states
                    for state in states_guard.iter_mut() {
                        state.is_active = state.id == tab_id;
                    }

                    let _ = response.send(Ok(()));
                }
                TabManagerCommand::GetTabStates { response } => {
                    let states_guard = states.read();
                    let _ = response.send(states_guard.clone());
                }
                TabManagerCommand::ConvertToContainer { tab_id, response } => {
                    let mut states_guard = states.write();

                    if let Some(state) = states_guard.iter_mut().find(|t| t.id == tab_id) {
                        match state.tab_type {
                            TabType::Ephemeral => {
                                state.tab_type = TabType::Container {
                                    container_id: Uuid::new_v4(),
                                };
                                let _ = response.send(Ok(()));
                            }
                            TabType::Container { .. } => {
                                let _ = response.send(Err(TabError::InvalidOperation(
                                    "Tab is already a container".into(),
                                )));
                            }
                        }
                    } else {
                        let _ = response.send(Err(TabError::NotFound(tab_id)));
                    }
                }
                TabManagerCommand::UpdatePageContent {
                    tab_id,
                    content,
                    response,
                } => {
                    // Send content update through ZKVM channel
                    if let Some(channel) = tab_channels.get_mut(&tab_id) {
                        // Send rendering data through secure channel
                        let message = ChannelMessage::Control {
                            command: "update_content".to_string(),
                            params: serde_json::to_string(&content)
                                .unwrap_or_else(|_| "{}".to_string()),
                        };

                        if let Err(e) = channel.send(message).await {
                            log::error!("Failed to send content to ZKVM tab {}: {}", tab_id, e);
                        }
                    }

                    let mut states_guard = states.write();

                    if let Some(state) = states_guard.iter_mut().find(|t| t.id == tab_id) {
                        match &content {
                            PageContent::Loaded { url, title, .. } => {
                                state.url.clone_from(url);
                                state.title.clone_from(title);
                            }
                            PageContent::Loading { url } | PageContent::Error { url, .. } => {
                                state.url.clone_from(url);
                                state.title.clear();
                            }
                            PageContent::Empty => {
                                state.url = "about:blank".into();
                                state.title.clear();
                            }
                        }
                        state.content = content;

                        log::debug!("Updated content for ZKVM tab {}", tab_id);
                        let _ = response.send(Ok(()));
                    } else {
                        let _ = response.send(Err(TabError::NotFound(tab_id)));
                    }
                }
                TabManagerCommand::SendMessageToTab {
                    tab_id,
                    message,
                    response,
                } => {
                    // Send message through ZKVM channel
                    if let Some(channel) = tab_channels.get_mut(&tab_id) {
                        if let Err(e) = channel.send(message).await {
                            log::error!("Failed to send message to tab {}: {}", tab_id, e);
                            let _ = response.send(Err(TabError::InvalidOperation(
                                "Failed to send message".into(),
                            )));
                        } else {
                            let _ = response.send(Ok(()));
                        }
                    } else {
                        let _ = response.send(Err(TabError::NotFound(tab_id)));
                    }
                }
            }
        }
    }

    // Enqueue before handing the future to an executor. UI events must reach
    // the actor in input order even if their futures are polled out of order.
    fn enqueue<T>(
        &self,
        command: impl FnOnce(oneshot::Sender<TabResult<T>>) -> TabManagerCommand,
    ) -> impl std::future::Future<Output = TabResult<T>> + 'static
    where
        T: Send + 'static,
    {
        let (sender, receiver) = oneshot::channel();
        let sent = self.command_sender.send(command(sender)).is_ok();
        async move {
            if !sent {
                return Err(TabError::InvalidOperation(
                    "TabManager channel closed".into(),
                ));
            }
            receiver
                .await
                .map_err(|_| TabError::InvalidOperation("Response channel closed".into()))?
        }
    }

    /// Open a new tab without stealing focus from an existing tab.
    pub async fn open_tab(&self, url: String, tab_type: TabType) -> TabResult<Uuid> {
        self.enqueue(move |response| TabManagerCommand::OpenTab {
            url,
            tab_type,
            foreground: false,
            response,
        })
        .await
    }

    /// Queue creation and selection as a single desktop action.
    pub fn queue_foreground_tab(
        &self,
        url: String,
        tab_type: TabType,
    ) -> impl std::future::Future<Output = TabResult<Uuid>> + 'static {
        self.enqueue(move |response| TabManagerCommand::OpenTab {
            url,
            tab_type,
            foreground: true,
            response,
        })
    }

    pub fn queue_close(
        &self,
        tab_id: Uuid,
    ) -> impl std::future::Future<Output = TabResult<()>> + 'static {
        self.enqueue(move |response| TabManagerCommand::CloseTab { tab_id, response })
    }

    pub async fn close_tab(&self, tab_id: Uuid) -> TabResult<()> {
        self.queue_close(tab_id).await
    }

    pub fn queue_switch(
        &self,
        tab_id: Uuid,
    ) -> impl std::future::Future<Output = TabResult<()>> + 'static {
        self.enqueue(move |response| TabManagerCommand::SwitchTab { tab_id, response })
    }

    pub async fn switch_tab(&self, tab_id: Uuid) -> TabResult<()> {
        self.queue_switch(tab_id).await
    }

    /// No lock spans an await. Contention must never look like an empty browser.
    pub fn get_tab_states(&self) -> Vec<TabState> {
        self.tab_states.read().clone()
    }

    /// Convert a tab to a container
    pub async fn convert_to_container(&self, tab_id: Uuid) -> TabResult<()> {
        let (response_sender, response_receiver) = oneshot::channel();

        let command = TabManagerCommand::ConvertToContainer {
            tab_id,
            response: response_sender,
        };

        self.command_sender
            .send(command)
            .map_err(|_| TabError::InvalidOperation("TabManager channel closed".into()))?;

        response_receiver
            .await
            .map_err(|_| TabError::InvalidOperation("Response channel closed".into()))?
    }

    pub fn queue_content(
        &self,
        tab_id: Uuid,
        content: PageContent,
    ) -> impl std::future::Future<Output = TabResult<()>> + 'static {
        self.enqueue(move |response| TabManagerCommand::UpdatePageContent {
            tab_id,
            content,
            response,
        })
    }

    pub async fn update_page_content(&self, tab_id: Uuid, content: PageContent) -> TabResult<()> {
        self.queue_content(tab_id, content).await
    }

    /// Send a message to a specific tab's ZKVM channel
    pub async fn send_message_to_tab(
        &self,
        tab_id: Uuid,
        message: ChannelMessage,
    ) -> TabResult<()> {
        let (response_sender, response_receiver) = oneshot::channel();

        let command = TabManagerCommand::SendMessageToTab {
            tab_id,
            message,
            response: response_sender,
        };

        self.command_sender
            .send(command)
            .map_err(|_| TabError::InvalidOperation("TabManager channel closed".into()))?;

        response_receiver
            .await
            .map_err(|_| TabError::InvalidOperation("Response channel closed".into()))?
    }
}

// Implement Send and Sync for the wrapper
unsafe impl Send for SendSafeTabManager {}
unsafe impl Sync for SendSafeTabManager {}
