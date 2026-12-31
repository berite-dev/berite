# Security policy

## Report a vulnerability

Please don't report a vulnerability in a public issue, pull request or discussion.

Email security@berite.dev, or use GitHub's private form at https://github.com/berite-dev/berite/security/advisories/new. Either way, include:

- what you found and where: the version or commit, and the file, endpoint or screen;
- the steps to reproduce it, or a proof of concept;
- what an attacker could do with it, as you see it.

Please don't send real secrets, tokens or scan results from systems that aren't yours.

## What happens next

Berite is a small project, so these times are best effort:

1. We reply within 7 days to confirm we got your report.
2. We check it and tell you whether we can reproduce it, and how serious we think it is.
3. We fix it in a release and agree with you on when to publish the details. Please give us up to 90 days before you publish.
4. The release notes credit you, unless you'd rather not be named.

## Supported versions

Before version 1.0, only the newest 0.x release gets security fixes.

| Version | Supported |
|---|---|
| newest 0.x release | yes |
| earlier 0.x releases | no |

## Scope

In scope: the code in this repository, which includes the API, the worker, docker-guard, the web app, the rule packs, the compose files and the images built from them.

Berite has accounts with four roles, and tokens that can do at most what their account can. What a role is allowed to do is not a vulnerability. A bug that lets someone get past that is in scope, for example:

- using Berite without signing in, or with a token it should refuse;
- doing more than your role or a read-only token allows;
- making a scanner reach the network, the host or files outside the scan root, when its sandbox should stop it;
- making a scanned repository, image, SBOM, VEX file or web target run code, change data or crash the service;
- crashing or exhausting the API or the worker with requests, also when signed in.

A vulnerability in one of the bundled scanners themselves belongs to that scanner's project. Report it there, and tell us too if Berite's sandbox doesn't contain it.

For how Berite isolates scanners, how to harden an install and how to check that an image comes from us, see [the security model](docs/run/security.md).
