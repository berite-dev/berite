// Zensical's inline content script (partials/javascripts/content.html, MIT), unchanged: opens the tab a link points to.
var target=document.getElementById(location.hash.slice(1));target&&target.name&&(target.checked=target.name.startsWith("__tabbed_"))
