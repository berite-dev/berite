// Zensical's inline head script (partials/javascripts/base.html, MIT), unchanged except that the site root comes from
// this file's own URL (<site>/javascripts/md-base.js), because a static file can't be templated. Loaded in <head>.
__md_scope = new URL("..", document.currentScript.src),
__md_hash = e => [...e].reduce((e, t) => (e << 5) - e + t.charCodeAt(0), 0),
__md_get = (e, t = localStorage, _ = __md_scope) => JSON.parse(t.getItem(_.pathname + "." + e)),
__md_set = (e, t, _ = localStorage, a = __md_scope) => { try { _.setItem(a.pathname + "." + e, JSON.stringify(t)) } catch (e) {} },
document.documentElement.setAttribute("data-platform", navigator.platform);

// Berite: the search dialog appends its CSS as a <style> element to a shadow root, which CSP default-src 'self'
// blocks. Give the shadow root the same CSS as a constructed stylesheet instead (CSSOM, which CSP allows).
// Also: result breadcrumbs are foreground at 45 %, 3.3:1 in light mode; use the dialog's --alpha-light (WCAG AA).
{
  const append = Node.prototype.appendChild
  ShadowRoot.prototype.appendChild = function (node) {
    if (!(node instanceof HTMLStyleElement)) return append.call(this, node)
    const sheet = new CSSStyleSheet()
    sheet.replaceSync(node.textContent.replace("color:rgb(var(--color-foreground)/.45)", "color:rgb(var(--color-foreground)/var(--alpha-light))"))
    this.adoptedStyleSheets = [...this.adoptedStyleSheets, sheet]
    return node
  }
}
