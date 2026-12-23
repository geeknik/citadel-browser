# 𝗖𝗜𝗧𝗔𝗗𝗘𝗟 𝗕𝗥𝗢𝗪𝗦𝗘𝗥

## Privacy is not a feature. It's the entire fucking point.

Citadel is an experimental web browser written in Rust. We are building a browser that limits tracking and gives people control over what websites can access.

## ⚠️ ALPHA SOFTWARE DISCLAIMER ⚠️

**Published prerelease [0.3.0-alpha.1](https://github.com/geeknik/citadel-browser/releases/tag/v0.3.0-alpha.1)** · [Changelog](CHANGELOG.md) · [GitHub releases](https://github.com/geeknik/citadel-browser/releases)

🚨 **THIS IS ALPHA SOFTWARE - USE AT YOUR OWN RISK** 🚨

- **NOT FOR PRODUCTION USE**: This software is experimental and under active development
- **EXPECT BUGS**: Features may not work as expected, crash, or behave unpredictably
- **DATA LOSS POSSIBLE**: Do not rely on this software for critical browsing or data storage
- **SECURITY VULNERABILITIES**: Alpha software may contain security flaws - do not use for sensitive activities
- **NO WARRANTY**: This software is provided "as is" without any warranty of any kind
- **BREAKING CHANGES**: APIs, features, and functionality may change dramatically between releases
- **NOT RESPONSIBLE**: We are not responsible if this software causes any issues, including but not limited to:
  - System crashes or instability
  - Data corruption or loss
  - Security breaches
  - Being eaten by a Gru
  - Spontaneous combustion of your computer
  - Temporal paradoxes
  - Existential crises
  - Or any other unforeseen consequences

**By using this software, you acknowledge that you understand these risks and use it entirely at your own discretion.**

![Citadel Browser on Fedora Linux showing the welcome screen, navigation toolbar and Privacy Shield](docs/citadel-linux.png)

## Project Status

The `linux` branch is the active desktop development branch. The [0.3.0-alpha.1 source snapshot](https://github.com/geeknik/citadel-browser/tree/9bbe4e6) supports HTTPS navigation, links, basic forms, and a subset of CSS and images. Use the [Fedora rendering audit](docs/RENDERING_AUDIT.md) to see what the browser actually displayed.

### Unreleased changes on `linux`

- Citadel skips elements marked `hidden` or matched by supported `display: none` rules. Explicit hidden POST fields still participate in supported forms.
- Paragraphs that mix plain text, styled text and links wrap at word boundaries. Hover over a validated HTTPS link to preview its destination.
- The renderer supports basic bold, italic and monospace text, numbered lists, bullets and preformatted line breaks. Try the [Reading flow fixture](tests/rendering_flow.html).
- Nested blocks retain their backgrounds and padding. Lists and block quotes are indented. The [original rendering fixture](test_rendering.html) shows a solid, pixel-width border below the heading.

### What to expect in the published 0.3.0-alpha.1 build

- **Reading pages.** The parser accepts up to 40 nested HTML elements, including implied wrappers. Hidden content can still appear. Links can interrupt sentences, and navigation menus can push the article off screen.
- **Forms.** Citadel supports selected GET and POST controls. HTTPS POST stays on the same origin. Cookies are temporary and scoped to a tab and origin. Use synthetic data while testing.
- **JavaScript.** The desktop navigation path disables page scripts. The Boa engine and experimental DOM bindings can be exercised separately. [Acid3](http://acid3.acidtests.org/) remains **unscored**. The live HTTPS request failed certificate validation during the audit, and a local copy stopped at the scripting requirement.

### Privacy and isolation

The host fetches pages with Citadel's rustls-based HTTPS client. The renderer task builds a display list and communicates with the host through an encrypted per-tab channel. Both run in the same process. The host handles page bytes, network requests and supported form data. See the [tab threat model](docs/ZKVM_THREAT_MODEL.md) for the boundary and its limits.

## Getting Started

### Platform Support

Linux and macOS share the Rust workspace and desktop application. Android
and an installer that detects the host OS are planned.

- **Linux** development currently targets Fedora 45. Startup and page navigation have been exercised on X11 under Xvfb. Native Wayland needs separate validation.
- **macOS** remains a desktop target in the same repository.

### Prerequisites

- Rust and Cargo (latest stable)
- macOS 11.0+ (Big Sur or newer) with Xcode Command Line Tools
- On Linux:
  - pkg-config
  - Fontconfig dev packages (for the iced GUI)
  - A C toolchain and CMake for native dependencies

### Building from Source

```bash
git clone --branch linux https://github.com/geeknik/citadel-browser.git
cd citadel-browser
cargo run --locked -p citadel-browser --bin citadel-browser
```

### Running Tests

```bash
cargo test --locked --workspace --exclude citadel-fuzz --all-features
cargo test --locked -p citadel-fuzz --lib
```

On Linux, run `scripts/linux-smoke.sh` with Xvfb, xvfb-run, xauth,
ImageMagick's `import`, and GNU `timeout` installed. It builds the desktop
binary, waits for the UI to receive the engine initialization event, and
checks for a nonblank virtual display. It does not save a screenshot.

### Checking rendering

Open [Reading flow](tests/rendering_flow.html) and [the original rendering fixture](test_rendering.html) by absolute file URL to compare builds offline. The following command contacts public sites to measure parsing and layout. Inspect the actual browser window to assess visual fidelity.

```bash
cargo run --locked -p citadel-parser --example rendering_audit
```

## Project Structure

| Workspace area | Responsibility |
| --- | --- |
| [browser](crates/browser) | Desktop UI, navigation, resource loading and painting |
| [networking](crates/networking) | DNS, HTTPS and request handling |
| [parser](crates/parser) | HTML, CSS, layout and JavaScript integration |
| [tabs](crates/tabs) and [zkvm](crates/zkvm) | Tab state, rendering and encrypted channels |
| [security](crates/security) and [antifingerprint](crates/antifingerprint) | Security policies and fingerprinting defenses |
| [fuzz](fuzz) | Fuzz targets exercised by the [fuzzing workflow](.github/workflows/fuzzing.yml) |

## Roadmap

**Next candidate, 0.3.0-alpha.2.** The [Fedora recheck](docs/RENDERING_AUDIT.md) covers both local fixtures. The next prerelease is pending cross-platform testing on Linux and macOS and a dependency review.

Later milestones focus on CSS layout, desktop usability and opt-in scripting with live DOM updates. We plan to measure compatibility with Web Platform Tests and Acid3 while keeping HTTPS validation and script isolation intact. Linux and macOS packaging, performance testing and an independent security review precede a stable desktop release. Android follows the desktop work.

## 𝗝𝗼𝗶𝗻 𝘁𝗵𝗲 𝗣𝗿𝗶𝘃𝗮𝗰𝘆 𝗥𝗲𝘃𝗼𝗹𝘂𝘁𝗶𝗼𝗻

Citadel is currently in early alpha. Help us build a more private, more secure web experience for everyone.

### Contributing

For rendering issues, include a minimal HTML example, the commit you tested, your platform, and what you expected to see. Remove private data from screenshots and examples. Report security concerns privately using the [security policy](SECURITY.md).

## License

This project is licensed under the [MIT License](LICENSE)

## Acknowledgments

Inspired by those who believe in digital autonomy and the right to privacy in an increasingly surveilled digital landscape.

See [DESIGN.md](DESIGN.md) for comprehensive information about project architecture and philosophy.
