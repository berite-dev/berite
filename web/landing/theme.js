// Berite landing page: the header's theme switch, system → light → dark, like the app's (web/app/src/theme.js).
// Kept in localStorage "berite.theme", the key the app at /app/ reads on the same origin.
// Loaded in <head> without defer, so a stored theme is set before the first paint. Without JS: no button, the system theme.
(function () {
  var KEY = "berite.theme", THEMES = ["system", "light", "dark"], LABEL = { system: "System", light: "Light", dark: "Dark" };
  var root = document.documentElement;
  root.classList.add("js");

  function saved() {
    var t;
    try { t = localStorage.getItem(KEY); } catch (e) {} // storage blocked: the system theme
    return THEMES.indexOf(t) > -1 ? t : "system";
  }
  function next(t) { return THEMES[(THEMES.indexOf(t) + 1) % THEMES.length]; }

  // the app's applyTheme, plus the header logo's <picture> source and the button's name
  function apply(t) {
    if (t === "system") delete root.dataset.theme;
    else root.dataset.theme = t;
    document.querySelector('meta[name="color-scheme"]').content = t === "system" ? "dark light" : t;
    // forced: only that theme's meta and logo apply; system: each keeps its media query
    document.querySelectorAll('meta[name="theme-color"], picture source').forEach(function (m) {
      if (!m.dataset.media) m.dataset.media = m.media;
      m.media = t === "system" ? m.dataset.media : m.dataset.media.indexOf(t) > -1 ? "all" : "not all";
    });
    var b = document.querySelector(".top .theme");
    if (!b) return;
    b.title = "Theme: " + LABEL[t] + ". Switch to " + next(t) + " theme";
    b.setAttribute("aria-label", b.title);
  }

  var theme = saved();
  apply(theme);
  // the header comes after this script: catch its logo and button as the parser adds them, still before the first paint
  var mo = new MutationObserver(function () {
    var b = document.querySelector(".top .theme");
    if (!b) return;
    mo.disconnect();
    apply(theme);
    b.addEventListener("click", function () {
      theme = next(theme);
      try { localStorage.setItem(KEY, theme); } catch (e) {} // not kept, still applied to this page
      apply(theme);
    });
  });
  mo.observe(root, { childList: true, subtree: true });
  // a page restored from the back-forward cache: show the theme picked on a later page
  addEventListener("pageshow", function (e) { if (e.persisted && saved() !== theme) apply(theme = saved()); });
})();
