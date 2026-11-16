---
revision_date: 2026-11-16
---

# AI policy

This policy covers the use of AI tools (GitHub Copilot, Claude, ChatGPT and similar) when you contribute to Berite. It applies to code, tests, docs, issues and review discussion. AI is welcome here, and we use it ourselves. The goal is clear expectations, not to discourage AI use.

## Using AI tools

You can use AI tools anywhere in your contribution: code, tests, docs or design. There's no limit on the kind or size of the work, as long as you meet these conditions:

- You review, understand and test the output before you submit it.
- You can explain and justify any change during review.
- You take full ownership of it, the same as if you had written it by hand, design decisions included.
- It meets the project's quality and licensing standards.
- You communicate in your own words, in reviews, issues and discussion. Using AI to help you express or translate your own thinking is fine; having it speak for you is not.

Berite is a security tool, so one more rule: never paste secrets, tokens, private code or scan results from someone else's systems into an AI tool to write an issue or a fix.

## Disclosure in pull requests

Tick the AI-assistance box in the pull request template if AI generated code or content in your change. Smaller help, like autocomplete or asking AI to explain code, doesn't need to be disclosed.

This tells reviewers to watch for the ways AI-generated code tends to go wrong, such as wrong logic, made-up APIs or missed edge cases, and it keeps a clear record of how the change was made.

## Licensing

Berite is licensed under the GNU AGPL v3.0 only, and every contribution is accepted under that licence. AI tools can reproduce code from their training data, so by opening a pull request you confirm that you have the right to submit its content under that licence. If you're unsure where something came from, don't submit it. The Linux Foundation's [Guidance Regarding Use of Generative AI Tools](https://www.linuxfoundation.org/legal/generative-ai) has more detail.
