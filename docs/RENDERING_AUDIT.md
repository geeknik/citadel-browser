# Fedora rendering audit

On 21 December 2026, Citadel `6660159` loaded five of six live pages.
The most disruptive differences were visible in two local files as well.
They provide repeatable checks without depending on changing web content.

## Reproduce the comparison

Build with `cargo build --locked --workspace --exclude citadel-fuzz --all-features --bin citadel-browser`.
Open [Reading flow](../tests/rendering_flow.html) and the
[original rendering fixture](../test_rendering.html) by absolute file URL.
Compare each page with JavaScript off in a fresh Chromium profile at 100% zoom.

The baseline used Fedora 45, Citadel in a 1280 × 900 Xvfb window and headless
Chromium 158 at 1024 × 774. Citadel's privacy panel left 1024 pixels of page
width. Align the top of the page below Citadel's information bar, whose position
varies with tab title wrapping. Compare the first 640 pixels of page height.

## Local recheck on 22 December 2026

Compared Citadel `e72f2fd` on Fedora 45 with Chromium 158 using both local
fixtures. The live observations below remain the 21 December sample.

- **Reading flow.** Both hidden paragraphs disappeared. The first sentence fit
  on one line, including the period. A 240 px body width wrapped it onto two
  lines. Bold, italic and monospace text, numbered stops and the three-line
  route map with indented East were visible.
- **Link interaction.** The local fragment URLs are inert under the desktop
  HTTPS policy. In a separate copy with two distinct HTTPS targets, hovering
  each label showed its destination and clicking each selected the corresponding
  URL. Neither URL took up space in the sentence.
- **Original fixture.** Bullets, emphasis and code indentation were visible.
  The yellow background around the nested list and the blue heading border
  were absent. List indentation, link underlines and page margins still
  differed from Chromium.

## Nested layout recheck on 22 December 2026

On Fedora 45, Citadel `c8b5e92` painted the original fixture’s blue heading
rule and a single yellow background enclosing the feature heading and list.
The background ended before Browser Information. Lists and the block quotation
were indented. Page margins and link underlines still differed from Chromium.

A separate 240 px body with a padded, bordered paragraph wrapped ordinary
words around two links. The final link and period moved together to the next
line. The following paragraph remained outside the box.

In fresh live captures, Hacker News showed six story titles in the first
640 pixels, with ranks still on separate lines. CNN Lite showed indented
headlines, but one long link wrapped below its bullet. Multiword links still
occupy rectangular widgets. A follow-up should let a link use the remaining
line width without expanding its click target into adjacent text.

## Regression targets at baseline `6660159`

1. **Hidden content.** Both hidden paragraphs appear in Reading flow. Neither
   should be painted. The ordinary attribute filter drops `hidden` on paragraphs,
   and the isolated renderer does not use computed `display` to prune subtrees.
   Check [the HTML sink](../crates/parser/src/html/tree_sink.rs) and
   [the isolated renderer](../crates/tabs/src/zkvm_renderer.rs). Preserve form
   submission semantics when suppressing visual output.
2. **Inline links.** The first sentence takes five lines, including a line for the
   period. It should fit on one line here with two independently actionable links.
   In the isolated renderer, `collect_child` flushes text around anchors and
   `push_link` emits a separate item. The [desktop painter](../crates/browser/src/renderer.rs)
   stacks items and appends destination URLs. Keep destinations available for
   inspection without inserting them into the prose.
3. **Typography and structure.** Preserve bold, italic and monospace runs,
   list numbering and the three lines of the route map. Inline text currently
   shares its block style and `collapse_ws` removes preformatted whitespace.
   The original fixture also loses the yellow container and list bullets.

## Live observations at baseline `6660159`

| Page | First 1024 × 640 pixels |
| --- | --- |
| [Hacker News](https://news.ycombinator.com/) | Citadel showed one story title and Chromium showed 18. Menu entries and separators consumed separate rows in Citadel. |
| [CNN Lite](https://lite.cnn.com/) | Appended URLs wrapped across lines. Bullets and underlines were missing. |
| [MDN HTML](https://developer.mozilla.org/en-US/docs/Web/HTML) | Navigation filled the Citadel capture. Chromium reached the article introduction. |
| [Wikipedia Rust](https://en.wikipedia.org/wiki/Rust_(programming_language)) | Citadel showed menus and account controls. Chromium reached the article title and opening text. |
| [Example Domain](https://example.com/) | The paragraph was legible in both. Placement and background differed. |
| [Fedora](https://fedoraproject.org/) | Citadel received HTTP 403. Chromium loaded the page. Excluded from layout comparisons. |

The live requests were independent. Servers can vary responses and assets.
These observations describe one sample. Use the local files to verify fixes.
