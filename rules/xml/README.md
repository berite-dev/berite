# Berite rules for XML

Opengrep rules that Berite runs on XML files (`.xml`, `.xsl`, `.xslt`):

- Android manifests (`AndroidManifest.xml`) and network security configs;
- Maven builds and settings (`pom.xml`, `settings.xml`);
- any XML file that declares an external entity.

ASP.NET `web.config` settings (custom errors off, debug compilation) are in the C# pack
(`berite.csharp.web-config-insecure`), so this pack does not repeat them.

Rule ids start with `berite.xml.`, for example `berite.xml.android-debuggable`.

## Run the tests

```sh
sh rules/test.sh xml
```

Each rule `<name>.yaml` has a test file next to it: `<name>.xml`. A line marked `ruleid:` must be flagged, and a line
marked `ok:` must not.

## Two kinds of rules

All rules here are pattern rules: they read one element at a time as text and flag a risky setting. There are no
taint rules (configuration has no data flow). A rule finds its file by content (the `<application>` element, a
`<repository>` with a URL), not by file name.

### Pattern rules: risky settings

| Rule | Finds | Severity | Confidence |
|---|---|---|---|
| android-debuggable | `android:debuggable="true"` on the manifest's `<application>` | Medium | High |
| android-cleartext-traffic | `android:usesCleartextTraffic="true"`, or `cleartextTrafficPermitted="true"` in a network security config's `base-config` | Medium | High |
| android-exported-component | an exported service, receiver or provider without a permission | Medium | Medium |
| android-allow-backup | `android:allowBackup="true"` with no backup rules | Low | Medium |
| maven-http-repository | a Maven repository, plugin repository or mirror with a plain `http://` URL | Medium | High |
| external-entity | an external entity (`<!ENTITY ... SYSTEM` or `PUBLIC`) declared in an XML file | Medium | Medium |

## Where the data comes from

Not applicable: the rules flag settings, not data. Loopback addresses (`localhost`, `127.x.x.x`, `[::1]`) are never
flagged as plain HTTP.

## Known limits

- Files under `debug/` (an Android debug source set) and `build/` (generated manifests) are left out of the Android
  rules; a release manifest placed there is missed.
- android-exported-component: activities are left out (a launcher or deep-link activity must be exported). A service
  or receiver whose intent filters list only platform actions (`android.*`, such as media buttons or boot) is left
  out, because it must be exported to get them; a permission check done in code is not seen.
- android-allow-backup: an app that names backup rules (`fullBackupContent`, `dataExtractionRules`) is left out, even
  if the rules back up everything.
- android-cleartext-traffic: a `domain-config` that allows plain HTTP for named hosts is not flagged.
- maven-http-repository: Maven 3.8.1 and later block plain HTTP repositories by default; the finding still matters
  for older Maven and for other tools that read the same file.
- external-entity: test fixtures and documentation sources (`test/`, `tests/`, `testdata/`, `fixtures/`, `doc/`,
  `docs/`) are left out. An external DTD named only in `<!DOCTYPE ... SYSTEM "...">` is not flagged; whether the
  parser fetches it depends on its settings, which the code rules check.
- Text, not syntax: an attribute value written with entities, or an element in a comment, is read as written.

## Licence

AGPL-3.0, see LICENSE. Written from scratch from the Android developer documentation, the Maven documentation, the XML
specification and the CWE texts: never copy from semgrep-rules, opengrep-rules or the Semgrep Registry.
