# Berite rules for Vue

Opengrep rules that Berite runs on Vue single-file components (`.vue`): the `<template>`, `<script>` and
`<script setup>` blocks, in JavaScript or TypeScript, for Vue 2 and Vue 3 (Options API, Composition API, Vue Router,
Nuxt's `navigateTo`, VueUse's `useLocalStorage` and `useEventListener`).

Rule ids start with `berite.vue.`, for example `berite.vue.v-html-untrusted-data`.

## Run the tests

```sh
sh rules/test.sh vue
```

Each rule `<name>.yaml` has a test file next to it: `<name>.vue`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

The rules are written by `gen.py` from shared pieces (the sources, the sanitizers, the one step of data flow). Edit
`gen.py`, run `python3 rules/vue/gen.py`, then the tests.

## How the rules read a component

Opengrep has no Vue parser: it lists `vue` as a language, but a `languages: [vue]` rule fails on every `.vue` file.
So every rule here is a text rule (`languages: [regex]`, limited to `*.vue`) that reads one attribute or one statement
at a time. Lines that start a comment (`//`, `*`, `/*`, `<!--`) are skipped. Berite also copies each component's
script blocks out before a scan, so the JavaScript and TypeScript rules in `rules/js` check them too; the templates
are read only by the rules here.

One bug is one finding: where a JavaScript rule checks the same code, this pack leaves it out. `eval`, `new Function`
and string timers in a script block are `berite.js.eval-dynamic`'s, and the URL, the route or a message written as
HTML there is `berite.js.dom-xss-sink`'s (it follows the data with taint, also through several names).

## Two kinds of rules

- A data rule follows data an attacker can choose (the URL, the route, a window message) to a dangerous place. It sees
  the source in the same attribute or statement, or one step away: a name declared from a source on one line
  (`const next = route.query.next`, `msg: this.$route.query.q` in `data()`) and used later in the file, or in the
  template.
- A pattern rule flags risky code even when no such data is in sight.

### Data rules: untrusted data reaches a dangerous place

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| v-html-untrusted-data | the URL, the route or a message rendered with `v-html`, an `innerHTML` binding or `srcdoc` | Medium | Medium |
| inner-html-untrusted-data | a response body (`res.text()`, `response.data`) written with `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write` or an `innerHTML` render property | Medium | Medium |
| url-from-untrusted-data | a link, form or frame URL, a `location` change, `window.open` or `navigateTo(..., { external: true })` that starts with the URL, the route or a message | Medium | Medium |

### Pattern rules: risky code

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| javascript-url | a `javascript:` URL built with a value that is not a constant | Medium | Medium |
| dynamic-template | a component `template:` string built with a value, compiled in the browser | Medium | Medium |
| hardcoded-secret | a password, secret or access token written in the component | Medium | Medium |
| secret-in-web-storage | a password, secret, private key or card number kept in `localStorage` or `sessionStorage` | Medium | Medium |
| message-listener-unchecked | a window `message` listener in a script block that never checks `event.origin` or `event.source` | Medium | Medium |
| token-in-web-storage | an access token, JWT or session id kept in `localStorage` or `sessionStorage` | Low | Medium |
| postmessage-any-origin | `postMessage` with the target origin `"*"` | Low | Medium |
| target-blank-noopener | a link to another site with `target="_blank"` and no `rel="noopener"` or `noreferrer` | Low | Medium |
| v-html-dynamic | `v-html`, an `innerHTML` binding or `srcdoc` with any value that is not a constant or sanitized | Low | Low |
| inner-html-dynamic | `innerHTML`, `outerHTML`, `insertAdjacentHTML` or `document.write` with any value that is not a constant or sanitized | Low | Low |

## Where the untrusted data comes from

The data rules share one list of sources:

- Vue Router: `query`, `params` and `hash` of `$route`, `this.$route`, `route` (from `useRoute()`), `useRoute()` and
  `router.currentRoute`;
- the address bar: `location.hash` and `location.search` (also through `URLSearchParams`), VueUse's
  `useUrlSearchParams()`, and `window.name`;
- the data of a message event: `e.data`, `event.data`, `msg.data` and the like;
- for the HTML rules only: the whole URL (`location.href`, `document.URL`, `$route.fullPath`), `document.referrer` and a
  response body read in the same statement (`res.text()`, `response.data`). inner-html-untrusted-data reads only
  the response body: the rest is `berite.js.dom-xss-sink`'s.

A value passed through a sanitizer or encoder (`DOMPurify.sanitize`, a name with `sanitize`, `purify`, `escape`,
`safe` or `trusted` in it, `encodeURIComponent`) is left alone, and so is a name whose check (`isValid(x)`,
`isSameOrigin(x)`) comes between its declaration and its use. A value that is the result of another call
(`api.get(route.params.id)`) is not followed.

## Known limits

- Text, not syntax: data is followed one step only, by name, inside one file. A name reused for other data in
  another function can be mistaken for the source; a second use of the same name after the first reported one is
  not reported until the first is fixed.
- `router.push` with route data is not flagged: Vue Router 4 resolves a string as a path of this app
  (`https://other.example` becomes `/https://other.example`) and puts the page's own origin in front before it changes
  the address, so it can't leave the site.
- A bound URL from any other data (`:href="item.url"`, a user's website) is not flagged; only data from the URL, the
  route or a message is. Vue does not check URL schemes, so check such URLs before you bind them.
- v-html-dynamic and inner-html-dynamic flag every non-constant value, also HTML your own code builds or a
  Markdown renderer that escapes HTML; they are Low and count as a reminder. A name whose declaration runs a
  sanitizer is left out.
- hardcoded-secret goes by the name (`password`, `secret`, `clientSecret`, `access_token`) and needs a value of 8 or
  more characters with digits, symbols or mixed case. API keys in known formats are left to the secret scan; public
  browser keys (`apiKey`) are not flagged.
- message-listener-unchecked only reads handlers written in the component (inline, or a function or method of the same
  file); a handler imported from another file may check the sender there.
- The two packs are separate rule sets, so a bug both flag on one line would be two findings. The overlap left is
  inner-html-dynamic (Low) next to `berite.js.dom-xss-sink` when the data reaches the sink through more than one name.
- A script block in another language (`lang="coffee"`) is not copied out (a code coverage gap), so `eval` and URL
  data written as HTML in it are not checked. Message data written as HTML is followed only in a listener written
  inline; message-listener-unchecked still flags a listener that never checks the sender.
- `eval(...)` in a template expression is not flagged: Vue looks the name up on the component, not the window.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Vue, Vue Router and MDN documentation of the APIs involved and
the CWE texts: never copy from semgrep-rules, opengrep-rules or the Semgrep Registry.
