//! Desktop tab transitions with the real actor and controlled completion order.
use super::*;
use citadel_tabs::{render_in_isolation, RenderRequest, RenderedContent};
use uuid::Uuid;

fn render(url: &str, width: f32) -> RenderedContent {
    render_in_isolation(&RenderRequest {
        url: url.into(),
        html: "<p>Test page</p>".into(),
        viewport_width: width,
        enable_scripts: false,
    })
}

async fn open(app: &mut CitadelBrowser) -> Uuid {
    let tab_id = app
        .tab_manager
        .queue_foreground_tab("about:blank".into(), TabType::Ephemeral)
        .await
        .unwrap();
    let _ = app.update(Message::TabOpened {
        tab_id,
        initial_url: None,
    });
    assert_eq!(app.get_active_tab_id(), Some(tab_id));
    assert_eq!(app.ui.address_bar_value(), "about:blank");
    assert!(app
        .tabs
        .iter()
        .any(|tab| tab.id == tab_id && matches!(tab.content, PageContent::Empty)));
    assert!(app.renderer.zkvm_background().is_none());
    tab_id
}

#[test]
fn closing_active_tab_restores_url_and_display_then_clears_last_tab() {
    let runtime = Arc::new(Runtime::new().unwrap());
    runtime.block_on(async {
        let (mut app, _) = CitadelBrowser::new(runtime.clone());
        let first = open(&mut app).await;
        let url = "https://first.example/";
        app.tab_manager
            .update_page_content(
                first,
                PageContent::Loaded {
                    url: url.into(),
                    title: "First".into(),
                    content: String::new(),
                    element_count: 1,
                    size_bytes: 0,
                },
            )
            .await
            .unwrap();
        let request = Uuid::new_v4();
        app.navigations.insert(first, request);
        let _ = app.update(Message::ZkVmRendered(
            first,
            request,
            Some(render(url, 640.0)),
        ));
        let second = open(&mut app).await;
        let pending = Uuid::new_v4();
        app.navigations.insert(second, pending);
        app.tab_manager.close_tab(second).await.unwrap();
        let _ = app.update(Message::TabsChanged(true));
        assert_eq!(app.get_active_tab_id(), Some(first));
        assert_eq!(app.ui.address_bar_value(), url);
        assert!(app.title().starts_with("First"));
        assert!(app.renderer.zkvm_background().is_some());
        assert_eq!(app.renderer.get_content_size().width, 640.0);

        let _ = app.update(Message::ZkVmRendered(
            second,
            pending,
            Some(render("https://closed.example/", 900.0)),
        ));
        assert!(!app.tab_rendered.contains_key(&second));
        assert!(!app.loading_states.contains_key(&second));
        app.tab_manager.close_tab(first).await.unwrap();
        let _ = app.update(Message::TabsChanged(true));
        assert_eq!(app.get_active_tab_id(), None);
        assert_eq!(app.ui.address_bar_value(), "");
        assert!(app.renderer.zkvm_background().is_none());
        assert!(app.tab_rendered.is_empty());
    });
}

#[test]
fn stale_loads_and_background_renders_cannot_replace_active_page() {
    let runtime = Arc::new(Runtime::new().unwrap());
    runtime.block_on(async {
        let (mut app, _) = CitadelBrowser::new(runtime.clone());
        let first = open(&mut app).await;
        let second = open(&mut app).await;
        let manager = app.tab_manager.clone();
        let switch = manager.queue_switch(first);
        let back = manager.queue_switch(second);
        back.await.unwrap();
        switch.await.unwrap();
        app.sync_tabs();
        assert_eq!(app.get_active_tab_id(), Some(second));

        let current = Uuid::new_v4();
        let stale = Uuid::new_v4();
        app.navigations.insert(second, current);
        let _ = app.update(Message::PageLoaded(
            second,
            stale,
            Err(LoadingError {
                error_type: ErrorType::Network,
                message: "old".into(),
                url: "https://old.example/".into(),
                timestamp: std::time::SystemTime::now(),
                retry_possible: false,
            }),
        ));
        let _ = app.update(Message::ZkVmRendered(
            second,
            stale,
            Some(render("https://old.example/", 500.0)),
        ));
        assert!(app.error_states.is_empty());
        assert!(app.tab_rendered.is_empty());
        assert_eq!(app.ui.address_bar_value(), "about:blank");
        let _ = app.update(Message::ZkVmRendered(
            second,
            current,
            Some(render("about:blank", 800.0)),
        ));
        let other = Uuid::new_v4();
        app.navigations.insert(first, other);
        let _ = app.update(Message::ZkVmRendered(
            first,
            other,
            Some(render("about:blank", 600.0)),
        ));
        assert_eq!(app.renderer.get_content_size().width, 800.0);
        manager.switch_tab(first).await.unwrap();
        app.sync_tabs();
        assert_eq!(app.renderer.get_content_size().width, 600.0);
    });
}

#[test]
fn relative_link_uses_document_base_and_active_tab_history() {
    let runtime = Arc::new(Runtime::new().unwrap());
    runtime.block_on(async {
        let (mut app, _) = CitadelBrowser::new(runtime.clone());
        let id = open(&mut app).await;
        app.engine = Some(
            BrowserEngine::new(
                runtime.clone(),
                app.network_config.clone(),
                app.security_context.clone(),
            )
            .await
            .unwrap(),
        );
        let source = "https://example.org/docs/one/";
        let target = "https://example.org/docs/two";
        app.tab_history.entry(id).or_default().record(source.into());
        let (_, rendered) = CitadelBrowser::render_via_zkvm(
            id,
            source.into(),
            r#"<p><a href="../two">Next</a></p>"#.into(),
            640.0,
        )
        .await;
        app.renderer.set_zkvm_content(rendered.unwrap());
        app.ui
            .set_address_bar_value("https://draft.example/".into());

        // Drive the real click and history handlers without polling network commands.
        let click = app.renderer.link_message(0).unwrap();
        let _ = app.update(click.clone());
        assert_eq!(app.ui.address_bar_value(), target);
        let _ = app.update(Message::GoBack);
        assert_eq!(app.ui.address_bar_value(), source);
        let _ = app.update(click);
        assert_eq!(app.ui.address_bar_value(), source);
        let _ = app.update(Message::GoForward);
        assert_eq!(app.ui.address_bar_value(), target);
        assert_eq!(app.tab_history[&id].entries, [source, target]);
    });
}

#[test]
fn switching_tabs_discards_password_and_invalidates_pending_events() {
    let runtime = Arc::new(Runtime::new().unwrap());
    runtime.block_on(async {
        let (mut app, _) = CitadelBrowser::new(runtime.clone());
        let id = open(&mut app).await;
        app.engine = Some(BrowserEngine::new(
            runtime.clone(), app.network_config.clone(), app.security_context.clone()
        ).await.unwrap());
        let source = "https://example.org/start";
        let target = "https://example.org/save";
        app.tab_history.entry(id).or_default().record(source.into());
        let (_, rendered) = CitadelBrowser::render_via_zkvm(
            id, source.into(),
            r#"<form method="post" action="/save"><input name="user" required><input type="password" name="p" required><button>Go</button></form>"#.into(),
            640.0
        ).await;
        let navigation = Uuid::new_v4();
        app.navigations.insert(id, navigation);
        let _ = app.update(Message::ZkVmRendered(id, navigation, rendered));
        let _ = app.update(app.renderer.test_control(0, Some("one")));
        let stale = app.renderer.test_control(1, Some("synthetic"));
        let _ = app.update(stale.clone());
        let click = app.renderer.test_control(2, None);
        let second = open(&mut app).await;
        app.tab_manager.close_tab(second).await.unwrap();
        let _ = app.update(Message::TabsChanged(true));
        assert_eq!(app.get_active_tab_id(), Some(id));
        let _ = app.update(stale);
        let _ = app.update(app.renderer.test_control(2, None));
        assert_eq!(app.tab_history[&id].entries, [source]);
        let _ = app.update(app.renderer.test_control(1, Some("fresh")));
        let _ = app.update(click);
        assert_eq!(app.tab_history[&id].entries, [source]);
        // Drop the network command. Only the action may reach history or the address bar.
        let _ = app.update(app.renderer.test_control(2, None));
        assert_eq!(app.tab_history[&id].entries, [source, target]);
        assert_eq!(app.ui.address_bar_value(), target);
    });
}

#[test]
fn session_lifetime_follows_tab_closure_and_maximum_privacy() {
    use citadel_networking::http::CookieSession;

    let runtime = Arc::new(Runtime::new().unwrap());
    runtime.block_on(async {
        let (mut app, _) = CitadelBrowser::new(runtime.clone());
        app.engine = Some(
            BrowserEngine::new(
                runtime.clone(),
                app.network_config.clone(),
                app.security_context.clone(),
            )
            .await
            .unwrap(),
        );
        let url = Url::parse("https://example.org/").unwrap();
        let first = open(&mut app).await;
        let _ = app.update(Message::Navigate(url.to_string()));
        let a = app.sessions[&first].begin(app.navigations[&first], &url);
        a.receive(&url, &[("Set-Cookie".into(), "theme=light; Secure".into())]);
        let second = open(&mut app).await;
        let _ = app.update(Message::Navigate(url.to_string()));
        let b = app.sessions[&second].begin(app.navigations[&second], &url);
        assert!(b.header(&url).is_none());
        b.receive(&url, &[("Set-Cookie".into(), "theme=dark; Secure".into())]);
        assert_eq!(b.header(&url).as_deref(), Some("theme=dark"));
        app.tab_manager.close_tab(second).await.unwrap();
        let _ = app.update(Message::TabsChanged(true));
        assert!(b.header(&url).is_none());
        assert_eq!(a.header(&url).as_deref(), Some("theme=light"));
        let _ = app.update(Message::UpdatePrivacy(PrivacyLevel::Maximum));
        assert!(a.header(&url).is_none());
        let _ = app.update(Message::Navigate(url.to_string()));
        assert!(app.sessions.is_empty());
    });
}
