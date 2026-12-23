# Changelog

## Unreleased

The following changes are on the `linux` branch after the [0.3.0-alpha.1 prerelease](https://github.com/geeknik/citadel-browser/releases/tag/v0.3.0-alpha.1).

- Suppress HTML `hidden` and supported CSS `display: none` subtrees, including hidden link text and images. Preserve explicit hidden POST fields in document order.
- Keep links inline with surrounding text and punctuation. Preview validated HTTPS destinations on hover instead of appending URLs to page text.
- Support basic bold, italic and monospace runs, ordered and unordered list markers, and line breaks and indentation in `<pre>` blocks.
- Preserve backgrounds and padding across nested blocks, indent lists and block quotes, and support `border` and `border-bottom` in the form `2px solid #007acc`.
- Wrap paragraphs that mix text styles and links at word boundaries.

## 0.3.0-alpha.1

This source prerelease focuses on Linux browsing. Build from the `v0.3.0-alpha.1` tag with stable Rust and Cargo. The desktop app remains experimental. Avoid sensitive browsing and real credentials.

### What changed

- Follow validated links and use a limited set of form controls. Same-origin HTTPS POST supports hidden fields and masked password entry. Cookies are temporary and scoped to the tab and origin.
- Load bounded same-origin stylesheets and images. Linux uses a separate image decoder process.
- Parse pages up to 40 HTML element levels deep. Deeper documents are rejected before a partial display list can reach the desktop.
- Correct CSS length handling, invalidate stale layouts and keep page text and CSS values out of parser diagnostics.

### Known limitations

- Hidden content can appear on screen. Links can break sentences into multiple lines. Lists, emphasis, code whitespace and container styling are incomplete.
- Desktop navigation disables page scripts. Acid3 remains unscored.
- The renderer task shares a process with the host. This alpha does not provide OS-level tab isolation.

### Verification

The [Ubuntu desktop workflow](https://github.com/geeknik/citadel-browser/actions/runs/50960500853) passed for [the source snapshot](https://github.com/geeknik/citadel-browser/commit/9bbe4e6f20cc556dea921d4e5d3a10b5d04fd727). The [Fedora 45 rendering audit](https://github.com/geeknik/citadel-browser/blob/9bbe4e6/docs/RENDERING_AUDIT.md) records the visual baseline and reproduction steps.
