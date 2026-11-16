// Berite: two accessibility fixes the theme doesn't make itself (axe scrollable-region-focusable, landmark-unique).
// 1. Code blocks and wide tables that scroll sideways get tabindex=0, so keyboard users can scroll them.
// 2. The theme wraps each code block's copy button in an unnamed <nav>; that is not a landmark, so it gets role=none.
// The theme builds code blocks after load, so this re-runs whenever the page changes.
let queued = false
function fix() {
  queued = false
  for (const el of document.querySelectorAll(".md-typeset pre > code, .md-typeset__scrollwrap")) {
    const scrolls = el.scrollWidth > el.clientWidth
    if (scrolls && el.getAttribute("tabindex") !== "0") el.setAttribute("tabindex", "0")
    if (!scrolls && el.hasAttribute("tabindex")) el.removeAttribute("tabindex")
  }
  for (const nav of document.querySelectorAll("nav.md-code__nav:not([role])")) nav.setAttribute("role", "none")
}
function later() {
  if (!queued) { queued = true; setTimeout(fix, 50) } // not requestAnimationFrame: it never fires in a background tab
}
new MutationObserver(later).observe(document.body, { childList: true, subtree: true })
addEventListener("resize", later)
later()
