# Accessibility

Berite aims to meet WCAG 2.2 Level AA in the app, on the website (berite.dev) and in the docs (docs.berite.dev).

## How we check

- Every pull request that changes the app, the website or the docs runs automated accessibility tests (axe, WCAG 2.2 AA rules) in the light and dark themes, plus a reflow test at 320 px wide. The result is posted on the pull request, and the check must pass before the pull request can be merged. A failure that looks flaky gets one re-run and a note in the pull request.
- By hand: with the keyboard only, at 200% zoom, and with the GNOME Orca screen reader.
- Last full check by hand: 16 November 2026.

## Supported environments

- Automated tests run in Chromium, Firefox and WebKit, the engine behind Safari.
- Screen reader tests use Orca on Linux.
- The light and dark themes follow your system setting. In the app you can also pick one with the Theme button.

## Known limitations

- We have tested with Orca on Linux only, not yet with NVDA, JAWS, VoiceOver or TalkBack.
- The automated tests use WebKit on Linux, not Safari itself on a Mac or an iPhone.
- Each heading in the docs ends with a "¶" link to that section.

## Report a barrier

Open an issue, or email hello@berite.dev. Tell us the page, what you were trying to do, and the browser and assistive technology you use.

The full statement is at https://berite.dev/accessibility. If you contribute a UI change, [docs/contribute/accessibility.md](docs/contribute/accessibility.md) explains the check on your pull request and what to test by hand.
