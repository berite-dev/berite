// Commit messages: `type(scope): one sentence`, max 72 characters, no body.
// The only extra allowed is a `BREAKING CHANGE:` footer. Checked on every PR title and PR commit.
export default {
  extends: ['@commitlint/config-conventional'],
  rules: {
    'type-enum': [2, 'always', ['feat', 'fix', 'docs', 'chore', 'refactor', 'test', 'ci', 'build', 'perf', 'revert']],
    'header-max-length': [2, 'always', 72],
    'subject-full-stop': [2, 'never', '.'],
    'body-empty': [2, 'always'],
  },
};
