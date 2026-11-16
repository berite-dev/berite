// Berite landing v4: progressive enhancement only. Every page reads and works without this file.
// 1. the hero's severity ledger filters the demo findings (the app's own control);
// 2. section parts rise in once as they come on screen;
// 3. the quick-start terminal replays line by line.
// 2 and 3 do nothing under prefers-reduced-motion; CSS keeps everything visible unless html.js is set.
(function () {
  var root = document.documentElement;
  root.classList.add("js");
  var still = matchMedia("(prefers-reduced-motion: reduce)").matches;

  // 1. severity filter: one severity at a time; pressing it again shows all
  var ledger = document.querySelector(".frag-findings .ledger");
  if (ledger) {
    var rows = document.querySelectorAll(".frag-findings tbody tr");
    var sub = document.querySelector(".frag-findings .title-row .sub");
    var all = sub ? sub.textContent : "";
    ledger.querySelectorAll("button").forEach(function (b) {
      if (b.querySelector(".zero")) b.disabled = true; // nothing to show at this severity
      b.addEventListener("click", function () {
        var on = b.getAttribute("aria-pressed") !== "true";
        ledger.querySelectorAll("button").forEach(function (o) { o.setAttribute("aria-pressed", String(o === b && on)); });
        var sev = b.querySelector(".label").textContent.toLowerCase();
        var n = 0;
        rows.forEach(function (r) {
          var hit = !on || r.querySelector(".sev-" + sev);
          r.hidden = !hit;
          if (hit) n++;
        });
        if (sub) sub.textContent = on ? n + " " + sev + " of " + all.charAt(0).toLowerCase() + all.slice(1) : all;
      });
    });
  }

  if (still || !("IntersectionObserver" in window)) return;

  // 2. entrances: heading, then text, then the fragment, 80 ms apart
  var parts = "h2, h3, .clause.c1, .merged-say p, .statement, .promise, .quick-say p, .frag:not(.frag-findings):not(.frag-scan), .how-show, .track, .items li, .features-head p, .which, .editions tbody tr, .fine";
  var io = new IntersectionObserver(function (entries) {
    entries.forEach(function (e) {
      if (!e.isIntersecting) return;
      e.target.classList.add("in");
      io.unobserve(e.target);
    });
  }, { rootMargin: "0px 0px -12% 0px" });
  document.querySelectorAll("main > section:not(.hero)").forEach(function (sec) {
    sec.querySelectorAll(parts).forEach(function (el, i) { el.classList.add("r", "d" + Math.min(i, 6)); });
    io.observe(sec);
  });

  // 3. terminal replay. Re-wraps our own static markup (no user input); no span crosses a newline.
  var term = document.querySelector(".frag-term");
  var code = term && term.querySelector(".term code");
  if (!code) return;
  code.innerHTML = code.innerHTML.split("\n").map(function (l) {
    return '<span class="ln' + (l.indexOf('class="p"') > -1 ? " cmd" : "") + '">' + l + "</span>";
  }).join("\n");
  var lines = code.querySelectorAll(".ln");
  term.classList.add("play"); // opacity only, so screen readers still get every line
  new IntersectionObserver(function (entries, obs) {
    if (!entries[0].isIntersecting) return;
    obs.disconnect();
    var i = 0;
    (function next() {
      if (i >= lines.length) return;
      var l = lines[i++];
      l.classList.add("on");
      setTimeout(next, l.classList.contains("cmd") ? 260 : 30); // pause after a command, stream the output
    })();
  }, { threshold: 0.2 }).observe(term);
})();
