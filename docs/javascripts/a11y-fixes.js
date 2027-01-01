// Berite: accessibility fixes the theme doesn't make itself (1-2: axe scrollable-region-focusable, landmark-unique).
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
document.fonts.addEventListener("loadingdone", later) // the code font arrives after the page and is wider than the fallback
later()

// 3. On narrow screens the "On this page" button is a <label> for a hidden checkbox, which a keyboard can't reach.
//    Make it a button; Escape closes the panel and focus returns to its button.
function panelButton(label, panel) {
  const box = document.getElementById(label.htmlFor)
  const nav = panel?.querySelector("nav[aria-label]")
  if (!box || !nav) return
  label.tabIndex = 0
  label.setAttribute("role", "button")
  label.setAttribute("aria-label", nav.getAttribute("aria-label"))
  const sync = () => label.setAttribute("aria-expanded", box.checked)
  sync()
  label.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" && e.key !== " ") return
    e.preventDefault()
    e.stopPropagation() // the theme clicks a focused label on Enter too, which would toggle it twice
    label.click()
  })
  box.addEventListener("change", () => {
    sync()
    if (!box.checked && panel.contains(document.activeElement)) label.focus()
  })
  addEventListener("keydown", (e) => {
    if (e.key === "Escape" && box.checked) { box.click(); label.focus() }
  })
  // Tabbing out of an open panel closes it, so focus never lands on the page beneath it
  panel.addEventListener("focusout", (e) => {
    if (box.checked && e.relatedTarget && e.relatedTarget !== label && !panel.contains(e.relatedTarget)) box.click()
  })
}
const toc = document.querySelector(".md-sidebar-button[for='__toc']")
if (toc) panelButton(toc, toc.closest(".md-sidebar--secondary"))

// The theme's own menu button opens the nav drawer over itself. From the keyboard, focus moves to the drawer's first
// link, and tabbing out of the open drawer closes it, so focus never lands on the page beneath it.
const menu = document.querySelector("[data-md-component='drawer']")
const drawer = document.getElementById("__drawer")
const nav = document.querySelector(".md-sidebar--primary")
if (menu && drawer && nav) {
  menu.addEventListener("click", (e) => { if (e.detail === 0 && drawer.checked) nav.querySelector("a[href]").focus() })
  nav.addEventListener("focusout", (e) => {
    if (drawer.checked && e.relatedTarget && e.relatedTarget !== menu && !nav.contains(e.relatedTarget)) drawer.click()
  })
}

// 4. The theme names each palette radio after the other scheme (its tooltip text). Name it for the scheme it selects,
//    which is the tooltip of the button that points at it.
for (const radio of document.querySelectorAll("[name='__palette']")) {
  const title = document.querySelector(`[data-md-component='palette'] label[for='${radio.id}']`)?.title
  if (title) radio.setAttribute("aria-label", title)
}
