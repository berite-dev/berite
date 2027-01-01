# Changelog

## [0.18.0](https://github.com/berite-dev/berite/compare/v0.17.0...v0.18.0) (2027-01-01)


### Features

* **api:** add a metrics endpoint for Prometheus ([#264](https://github.com/berite-dev/berite/issues/264)) ([fa56a49](https://github.com/berite-dev/berite/commit/fa56a49a88cb979b2ab2964519b2bfe0c38597a9))
* **app:** open on a dashboard that says what needs you ([#268](https://github.com/berite-dev/berite/issues/268)) ([a267882](https://github.com/berite-dev/berite/commit/a267882d3160086f9dfe29f4182027bc6f856f91))
* **auth:** accounts, roles, API tokens and a log ([#275](https://github.com/berite-dev/berite/issues/275)) ([015afd0](https://github.com/berite-dev/berite/commit/015afd0c050ae110dc5772bb760f20757a3e0e3d))
* **release:** sign every published container image ([#263](https://github.com/berite-dev/berite/issues/263)) ([14da362](https://github.com/berite-dev/berite/commit/14da362e2b84a8aa36248cc2dfe570b05c00bd9c))
* **scan:** let each scan reach only its own server ([#276](https://github.com/berite-dev/berite/issues/276)) ([9532487](https://github.com/berite-dev/berite/commit/9532487b988b9529627888d1c7c6b087419253b1))
* **scan:** scan container images from a Harbor registry ([#261](https://github.com/berite-dev/berite/issues/261)) ([f5d8bf1](https://github.com/berite-dev/berite/commit/f5d8bf1b4c9f8e5818305ddb94f2be1064ff35c4))
* **scan:** scan images from AWS ECR ([#273](https://github.com/berite-dev/berite/issues/273)) ([427cb52](https://github.com/berite-dev/berite/commit/427cb5245a7c75b664bffdbb6b7cba5e832a87af))
* **scan:** scan images from Gitea and Forgejo registries ([#270](https://github.com/berite-dev/berite/issues/270)) ([0aa8248](https://github.com/berite-dev/berite/commit/0aa8248c2c549a72ef1a65c3b6b32569741f717a))


### Bug Fixes

* **app:** keep scan type names whole with wide text spacing ([#277](https://github.com/berite-dev/berite/issues/277)) ([e3f09f7](https://github.com/berite-dev/berite/commit/e3f09f705160b20b2642fe4253bd53bee8b5cd65))
* **app:** say where to look when a queued scan doesn't start ([#269](https://github.com/berite-dev/berite/issues/269)) ([3cfa14c](https://github.com/berite-dev/berite/commit/3cfa14c4361ec2be48a17bcb41803f4ce5179024))
* **deps:** update nuclei-templates to v10.5.5 ([#265](https://github.com/berite-dev/berite/issues/265)) ([cf38db7](https://github.com/berite-dev/berite/commit/cf38db7a64e1b1276050dddc6d8af1eb36bd0af3))
* **deps:** update pgx, HAProxy, vue-router, Nuclei and Trivy builds ([#267](https://github.com/berite-dev/berite/issues/267)) ([66f39b6](https://github.com/berite-dev/berite/commit/66f39b6f7c650f0bb368b65dba8795a4cd6be5ec))
* **docs:** let the keyboard scroll every wide code block ([#278](https://github.com/berite-dev/berite/issues/278)) ([dc9c581](https://github.com/berite-dev/berite/commit/dc9c5816e07f74731a000c218c1e28d43415a002))
* **helm:** leave room for the extra pods of an upgrade ([#271](https://github.com/berite-dev/berite/issues/271)) ([942b199](https://github.com/berite-dev/berite/commit/942b19910f91da96a58922cb883260096e930425))
* **scan:** keep the message about a wrong AWS login whole ([#274](https://github.com/berite-dev/berite/issues/274)) ([3882e51](https://github.com/berite-dev/berite/commit/3882e51bc9c15a6c4cd32241dc9ea77f01eb2858))


### Documentation

* bring AGENTS.md up to date with the layout and the checks ([#272](https://github.com/berite-dev/berite/issues/272)) ([1bfeb19](https://github.com/berite-dev/berite/commit/1bfeb19067d2ed78bbfa5d2d8382244a35f2e3a5))

## [0.17.0](https://github.com/berite-dev/berite/compare/v0.16.1...v0.17.0) (2026-12-29)


### Features

* **app:** add a left menu and an integrations page ([#258](https://github.com/berite-dev/berite/issues/258)) ([c8f999c](https://github.com/berite-dev/berite/commit/c8f999c28f004d23e9e4506d1627f98ce7af1140))
* **scan:** add CSV for SBOM import and export, and findings export ([#257](https://github.com/berite-dev/berite/issues/257)) ([cf06f37](https://github.com/berite-dev/berite/commit/cf06f37f66b494c67bc82987361f6895c07500ef))


### Bug Fixes

* **helm:** mount only the scan results in the api pod ([#255](https://github.com/berite-dev/berite/issues/255)) ([6c7a678](https://github.com/berite-dev/berite/commit/6c7a67860e752a7ee07d1a1b809af6b429b70dae))
* **proxy:** give the outbound proxies 128 MB for large downloads ([#259](https://github.com/berite-dev/berite/issues/259)) ([14b6b40](https://github.com/berite-dev/berite/commit/14b6b40191c18da4814330267753900bd49fa4c8))
* **scan:** delete leftover git login files when the worker starts ([#260](https://github.com/berite-dev/berite/issues/260)) ([0c7bb6e](https://github.com/berite-dev/berite/commit/0c7bb6e4d1d84598cfb46869a0b73005fb43d90d))

## [0.16.1](https://github.com/berite-dev/berite/compare/v0.16.0...v0.16.1) (2026-12-27)


### Bug Fixes

* **api:** give SBOM and SARIF downloads up to 10 minutes ([#248](https://github.com/berite-dev/berite/issues/248)) ([9996e29](https://github.com/berite-dev/berite/commit/9996e2990bc53c050ed9d7faffdf1ba6bc748985))
* **api:** queue up to 20 pull request scans per repository ([#246](https://github.com/berite-dev/berite/issues/246)) ([d41a12f](https://github.com/berite-dev/berite/commit/d41a12f32bd171d2fe7db1843ccfc971bfea73dc))
* **api:** refuse unknown fields and parameters by name ([#249](https://github.com/berite-dev/berite/issues/249)) ([2e8e3c5](https://github.com/berite-dev/berite/commit/2e8e3c544f12b9d233a05ebe60cc62e31468f525))
* **guard:** stop asking Docker once the caller has given up ([#245](https://github.com/berite-dev/berite/issues/245)) ([965f9a2](https://github.com/berite-dev/berite/commit/965f9a24ed8da4827bc4f02e15593378858bf723))
* **scan:** accept a finished Nuclei run that passes 100 percent ([#240](https://github.com/berite-dev/berite/issues/240)) ([a1f26af](https://github.com/berite-dev/berite/commit/a1f26afc6548b7289f8e1cc1f8aeab3f492420e3))
* **scan:** keep dependency titles under 120 characters ([#247](https://github.com/berite-dev/berite/issues/247)) ([36f2f07](https://github.com/berite-dev/berite/commit/36f2f076d178c73c50be7f0eaf03ff560e7aa5c1))
* **scan:** keep web app results when one Artemis check crashes ([#241](https://github.com/berite-dev/berite/issues/241)) ([4f4aaa9](https://github.com/berite-dev/berite/commit/4f4aaa978b4ca2cc750f4bbf14a985215c3765ef))
* **scan:** remove leftover scanner containers before each scan ([#244](https://github.com/berite-dev/berite/issues/244)) ([00aae6a](https://github.com/berite-dev/berite/commit/00aae6af570d4750c39112539e01de69bc5cf2e6))
* **scan:** report one hole that reads any file as one finding ([#252](https://github.com/berite-dev/berite/issues/252)) ([aa1f12a](https://github.com/berite-dev/berite/commit/aa1f12ad44d2a0c80fd30cfd925d9187163d45fa))
* **vex:** never ignore a package whose advisory says CWE-506 ([#242](https://github.com/berite-dev/berite/issues/242)) ([e3f9e72](https://github.com/berite-dev/berite/commit/e3f9e72b3f8e5166cae31fd29152a110082ff8f1))


### Documentation

* **helm:** delete leftover scanner pods before the data ([#243](https://github.com/berite-dev/berite/issues/243)) ([71dde2d](https://github.com/berite-dev/berite/commit/71dde2dde382b8aac5b98471e145062a32e0fc13))

## [0.16.0](https://github.com/berite-dev/berite/compare/v0.15.1...v0.16.0) (2026-12-26)


### Features

* **scan:** add opt-in Nuclei attack checks to web app scans ([#238](https://github.com/berite-dev/berite/issues/238)) ([f3b4fad](https://github.com/berite-dev/berite/commit/f3b4fad46c2e682f880c5f2c74ae2e7aebee9757))

## [0.15.1](https://github.com/berite-dev/berite/compare/v0.15.0...v0.15.1) (2026-12-26)


### Bug Fixes

* **compose:** let dbupdate use the downloaded grype image ([#236](https://github.com/berite-dev/berite/issues/236)) ([0b10c13](https://github.com/berite-dev/berite/commit/0b10c1387ef392a9757e55c3f5dde1666ff02bd8))

## [0.15.0](https://github.com/berite-dev/berite/compare/v0.14.0...v0.15.0) (2026-12-26)


### Features

* **app:** show one row per problem on the findings page ([#234](https://github.com/berite-dev/berite/issues/234)) ([35bb557](https://github.com/berite-dev/berite/commit/35bb557a08477d3d118d64c6715a113965212d4d))

## [0.14.0](https://github.com/berite-dev/berite/compare/v0.13.1...v0.14.0) (2026-12-26)


### Features

* **api:** list findings by problem and ignore several at once ([#231](https://github.com/berite-dev/berite/issues/231)) ([3048f72](https://github.com/berite-dev/berite/commit/3048f727d46791e26a884a855cc67df7f1f428f4))


### Bug Fixes

* **scan:** keep findings open when a package loses its version ([#229](https://github.com/berite-dev/berite/issues/229)) ([bb0ce2a](https://github.com/berite-dev/berite/commit/bb0ce2ac8ef21c4be20bb88742595e75f20264d0))
* **scan:** keep go code and license findings open when not checked ([#232](https://github.com/berite-dev/berite/issues/232)) ([053b584](https://github.com/berite-dev/berite/commit/053b58426703ab18a8e9a93382b292bb422149eb))
* **scan:** limit the length of texts a scan saves ([#233](https://github.com/berite-dev/berite/issues/233)) ([5a09e92](https://github.com/berite-dev/berite/commit/5a09e92ff8eaf2d2eb3333e40302ca7f881026ab))

## [0.13.1](https://github.com/berite-dev/berite/compare/v0.13.0...v0.13.1) (2026-12-25)


### Bug Fixes

* **scan:** don't fail a pull request for folded opengrep gaps ([#227](https://github.com/berite-dev/berite/issues/227)) ([c6faa43](https://github.com/berite-dev/berite/commit/c6faa435c8dce8d0673ef2bfbffd53ee74a9f468))


### Documentation

* **coverage:** add the gap cases the page did not explain ([#228](https://github.com/berite-dev/berite/issues/228)) ([805e4ea](https://github.com/berite-dev/berite/commit/805e4ea158098e6365515a77a0ac1a58b5a1a25f))
* **coverage:** give each kind of gap its own short table ([#225](https://github.com/berite-dev/berite/issues/225)) ([186b61f](https://github.com/berite-dev/berite/commit/186b61f592264f685d781f265c4538c70525919a))

## [0.13.0](https://github.com/berite-dev/berite/compare/v0.12.1...v0.13.0) (2026-12-25)


### Features

* **images:** publish ARM64 images and let Compose download them ([#222](https://github.com/berite-dev/berite/issues/222)) ([024b39b](https://github.com/berite-dev/berite/commit/024b39b83152df3a48f3c9f13b8edce38b642360))


### Bug Fixes

* **scan:** keep findings open that a scan did not check again ([#223](https://github.com/berite-dev/berite/issues/223)) ([235c778](https://github.com/berite-dev/berite/commit/235c778a291d5f19773d1c3dc1f2813f5f8847a2))

## [0.12.1](https://github.com/berite-dev/berite/compare/v0.12.0...v0.12.1) (2026-12-25)


### Bug Fixes

* **scan:** mark pull requests pending and retry refused sandboxes ([#220](https://github.com/berite-dev/berite/issues/220)) ([081e30c](https://github.com/berite-dev/berite/commit/081e30ca5dc9fe7d71992b2d1a1215ad8f681777))

## [0.12.0](https://github.com/berite-dev/berite/compare/v0.11.6...v0.12.0) (2026-12-24)


### Features

* **scan:** check kubernetes clusters with kubescape ([#218](https://github.com/berite-dev/berite/issues/218)) ([5da51a4](https://github.com/berite-dev/berite/commit/5da51a4b760af8aae58ab2b92bd1aef337a8c95c))

## [0.11.6](https://github.com/berite-dev/berite/compare/v0.11.5...v0.11.6) (2026-12-22)


### Bug Fixes

* **app:** recover from a failed findings load, keep queued scans fresh ([#215](https://github.com/berite-dev/berite/issues/215)) ([138cc2f](https://github.com/berite-dev/berite/commit/138cc2f765d3df34cf2e36bdc7cf2ac299677ae3))
* **scan:** catch broken terraform, https outages and big grype runs ([#217](https://github.com/berite-dev/berite/issues/217)) ([df77be1](https://github.com/berite-dev/berite/commit/df77be171b168f41c8ec57da7db18bd723a7008b))
* **scan:** keep a web app's findings open when it is down ([#213](https://github.com/berite-dev/berite/issues/213)) ([2fb82a8](https://github.com/berite-dev/berite/commit/2fb82a86300bb6a53cb89246a6d5343b255fe32c))
* **scan:** keep findings open when a scanner could not check them ([#212](https://github.com/berite-dev/berite/issues/212)) ([d37e005](https://github.com/berite-dev/berite/commit/d37e0052ca280bdba7f44ba6f969290cb8a4ce74))
* **worker:** deliver every pull request result, delete old ones ([#214](https://github.com/berite-dev/berite/issues/214)) ([94dca85](https://github.com/berite-dev/berite/commit/94dca858056149209ebf2ee24519c4c48e3bf204))

## [0.11.5](https://github.com/berite-dev/berite/compare/v0.11.4...v0.11.5) (2026-12-21)


### Bug Fixes

* **helm:** retry an image push the registry refuses ([#210](https://github.com/berite-dev/berite/issues/210)) ([9662633](https://github.com/berite-dev/berite/commit/96626335b6b5f5da29596448cab39a8642f3d5d9))

## [0.11.4](https://github.com/berite-dev/berite/compare/v0.11.3...v0.11.4) (2026-12-21)


### Documentation

* describe the resizable finding details and retake findings shots ([#208](https://github.com/berite-dev/berite/issues/208)) ([29168e0](https://github.com/berite-dev/berite/commit/29168e055f144f6ab5c782b302b5b2e6b5c97a06))

## [0.11.3](https://github.com/berite-dev/berite/compare/v0.11.2...v0.11.3) (2026-12-21)


### Bug Fixes

* **app:** resize and expand the finding details, add an all card ([#207](https://github.com/berite-dev/berite/issues/207)) ([9908f82](https://github.com/berite-dev/berite/commit/9908f82482c238448e56c12ed7131a0e33b71b82))
* **landing:** add a theme switch and an all card to the hero ([#206](https://github.com/berite-dev/berite/issues/206)) ([93adedb](https://github.com/berite-dev/berite/commit/93adedb346e4d23f9a3d9e31ca454f11d1248f4a))


### Documentation

* note the wider secrets scan in the 0.11.2 changelog ([#204](https://github.com/berite-dev/berite/issues/204)) ([7cb69a7](https://github.com/berite-dev/berite/commit/7cb69a7117fe3bd113607302ba43dc34f66de742))

## [0.11.2](https://github.com/berite-dev/berite/compare/v0.11.1...v0.11.2) (2026-12-20)

> [!NOTE]
> Secrets scanning now reads every file, whatever its name or folder (`node_modules/`, `vendor/`, lockfiles, `*.dist-info/`). Repositories that commit their dependencies get more secret findings on their next scan, often test keys inside libraries. `.beriteignore` never hides secrets; see [Secrets](https://docs.berite.dev/use/checks/#secrets). New size limits turn oversized scanner output into coverage gaps; see [Coverage gaps](https://docs.berite.dev/use/coverage-gaps/).


### Bug Fixes

* **app:** show bad purl escapes as stored and label assets once ([#195](https://github.com/berite-dev/berite/issues/195)) ([cd68d4d](https://github.com/berite-dev/berite/commit/cd68d4dfc00e11cf9be4ae00ec67a92ef9bba756))
* **scan:** bound last folder reads, redact more rules, cancel closed prs ([#201](https://github.com/berite-dev/berite/issues/201)) ([2f0af43](https://github.com/berite-dev/berite/commit/2f0af436e8ee885036a894d9d274263501b2af4f))
* **scan:** cap untrusted scanner and integration output in memory ([#197](https://github.com/berite-dev/berite/issues/197)) ([ac65de6](https://github.com/berite-dev/berite/commit/ac65de66ee5b399bc3fd097ed0f4c3f471461b52))
* **scan:** close scanner blind spots and hide more secret values ([#199](https://github.com/berite-dev/berite/issues/199)) ([67a5ed3](https://github.com/berite-dev/berite/commit/67a5ed381a2a08cc902d53d0cc53ff491d22af8a))
* **scan:** open scanned files safely and bound re-reads and tree copies ([#198](https://github.com/berite-dev/berite/issues/198)) ([778cf91](https://github.com/berite-dev/berite/commit/778cf91a5b28ceb1a360da8cc530594a85db6ae3))
* **scan:** retry pr feedback and guard ended scans, chat and clone dir ([#200](https://github.com/berite-dev/berite/issues/200)) ([652a475](https://github.com/berite-dev/berite/commit/652a475f3ee5e01edf1d17d982a491600cfc770b))


### Documentation

* describe new scan caps, secrets scope and fingerprint hiding ([#202](https://github.com/berite-dev/berite/issues/202)) ([808a9f5](https://github.com/berite-dev/berite/commit/808a9f53bd492333cc0f4c6ed941c195c26472d9))

## [0.11.1](https://github.com/berite-dev/berite/compare/v0.11.0...v0.11.1) (2026-12-19)


### Bug Fixes

* **db:** report the last error when the wait deadline hits mid-check ([#193](https://github.com/berite-dev/berite/issues/193)) ([894a820](https://github.com/berite-dev/berite/commit/894a820d1b8305cc094c937e4211d130551a281f))

## [0.11.0](https://github.com/berite-dev/berite/compare/v0.10.1...v0.11.0) (2026-12-19)


### Features

* **chat:** add Matrix alerts and commands through a sync loop ([#192](https://github.com/berite-dev/berite/issues/192)) ([515500f](https://github.com/berite-dev/berite/commit/515500fa3dec90080e83017b0ab8cfb68360ee96))
* **chat:** alerts and commands with Mattermost or Zulip ([#187](https://github.com/berite-dev/berite/issues/187)) ([4d6ba3a](https://github.com/berite-dev/berite/commit/4d6ba3ab671e1c2b8afb8877264ebe7859a12713))
* **taiga:** send a finding to Taiga as an issue ([#191](https://github.com/berite-dev/berite/issues/191)) ([91c9665](https://github.com/berite-dev/berite/commit/91c966506f4c3c89ee2afc49c98921ef8fe94d54))


### Documentation

* add comparison pages for six other AppSec tools ([#188](https://github.com/berite-dev/berite/issues/188)) ([982b418](https://github.com/berite-dev/berite/commit/982b418fd88e47e7dfd2b1f153f329a8ba218757))
* split install into Compose and Helm, regroup Use Berite ([#186](https://github.com/berite-dev/berite/issues/186)) ([6c11a34](https://github.com/berite-dev/berite/commit/6c11a348cd528ae123636d10ed069f6dbec417a5))

## [0.10.1](https://github.com/berite-dev/berite/compare/v0.10.0...v0.10.1) (2026-12-19)


### Bug Fixes

* **helm:** keep the chart's appVersion in step with each release ([#184](https://github.com/berite-dev/berite/issues/184)) ([cb59ce0](https://github.com/berite-dev/berite/commit/cb59ce08323a3be4f0eb3db372c16fe43fb9efb2))

## [0.10.0](https://github.com/berite-dev/berite/compare/v0.9.0...v0.10.0) (2026-12-19)


### Features

* **helm:** run Berite on Kubernetes with a Helm chart ([#181](https://github.com/berite-dev/berite/issues/181)) ([2ae3d35](https://github.com/berite-dev/berite/commit/2ae3d35925da0b2e6857ce610d9db16eb5c29155))
* **helm:** serve the app only, without the landing page and docs ([#182](https://github.com/berite-dev/berite/issues/182)) ([b62bb98](https://github.com/berite-dev/berite/commit/b62bb98459ce750324075313ff6dd7bc5c0eca15))

## [0.9.0](https://github.com/berite-dev/berite/compare/v0.8.0...v0.9.0) (2026-12-19)


### Features

* **openproject:** send a finding to OpenProject as a work package ([#178](https://github.com/berite-dev/berite/issues/178)) ([c382cef](https://github.com/berite-dev/berite/commit/c382cef8fd349fef46692b7e6911c3b376c177ed))
* **scan:** run Betterleaks next to Gitleaks, one finding per secret ([#180](https://github.com/berite-dev/berite/issues/180)) ([333f9b7](https://github.com/berite-dev/berite/commit/333f9b71d1de77b484d36f7cd06b2e1d230833b1))


### Bug Fixes

* **deps:** bump bases to Alpine 3.25.1, git 2.56.1, Node and CI actions ([#175](https://github.com/berite-dev/berite/issues/175)) ([9560030](https://github.com/berite-dev/berite/commit/95600304850397f6cce4b4a9b73600d1fd4b2dbb))
* **deps:** bump Opengrep 2.2.0, Grype, Syft, Grant, OSV-Scanner, Prowler ([#179](https://github.com/berite-dev/berite/issues/179)) ([060f1b1](https://github.com/berite-dev/berite/commit/060f1b122bec12eb679796376e59700082569dc6))

## [0.8.0](https://github.com/berite-dev/berite/compare/v0.7.1...v0.8.0) (2026-12-18)


### Features

* support ARM64 (aarch64) hosts ([#170](https://github.com/berite-dev/berite/issues/170)) ([f0c86f1](https://github.com/berite-dev/berite/commit/f0c86f1a5e807c95f107c21290b233c919b9627e))


### Bug Fixes

* **deps:** bump Vue, Vite, ESLint, Playwright and Zensical ([#173](https://github.com/berite-dev/berite/issues/173)) ([904ad14](https://github.com/berite-dev/berite/commit/904ad14532f6799c2a30166c821de47c30ffa20a))

## [0.7.1](https://github.com/berite-dev/berite/compare/v0.7.0...v0.7.1) (2026-12-14)


### Bug Fixes

* **ai:** block stored snippets when the asset has any secret ([#164](https://github.com/berite-dev/berite/issues/164)) ([36dc3d9](https://github.com/berite-dev/berite/commit/36dc3d9ae5e1bc8f9276d2ce6a90b7e648c2bf7b))
* **app:** keep a started scan started when the list refresh fails ([#168](https://github.com/berite-dev/berite/issues/168)) ([b9e50a2](https://github.com/berite-dev/berite/commit/b9e50a2530770febbc5fda11c961e61635d60e22))
* **compose:** keep database passwords off psql's command line ([#162](https://github.com/berite-dev/berite/issues/162)) ([359aba3](https://github.com/berite-dev/berite/commit/359aba3d297e462cc153cef8807a469ac3c9024f))
* **sbom:** write CycloneDX licences as names, not SPDX ids ([#165](https://github.com/berite-dev/berite/issues/165)) ([0feb34d](https://github.com/berite-dev/berite/commit/0feb34d587a4ff0203c1f49eb74bcff4f90acf2b))
* **scan:** keep PR comments right after merge, restart and AI sweep ([#167](https://github.com/berite-dev/berite/issues/167)) ([b50cb1a](https://github.com/berite-dev/berite/commit/b50cb1ac2c07dcc8947d9a0791462b5f2ddd4558))

## [0.7.0](https://github.com/berite-dev/berite/compare/v0.6.3...v0.7.0) (2026-12-13)


### Features

* **ai:** add AI triage hints to pull and merge request comments ([#160](https://github.com/berite-dev/berite/issues/160)) ([72c34f4](https://github.com/berite-dev/berite/commit/72c34f40d5be12eb917ec571128839e73f4fb6ec))

## [0.6.3](https://github.com/berite-dev/berite/compare/v0.6.2...v0.6.3) (2026-12-13)


### Bug Fixes

* **app:** poll only new and live scans, page the Scans list ([#148](https://github.com/berite-dev/berite/issues/148)) ([b20ff91](https://github.com/berite-dev/berite/commit/b20ff91bf441a7e993c8cc26461f0a269744d2cd))
* **dast:** match IPv6 targets in the DAST network check ([#153](https://github.com/berite-dev/berite/issues/153)) ([96f4046](https://github.com/berite-dev/berite/commit/96f404641e2ca7d63c54ffd3280253e9257a85e8))
* **docker:** remove the container of a scan canceled during create ([#154](https://github.com/berite-dev/berite/issues/154)) ([b3d62be](https://github.com/berite-dev/berite/commit/b3d62be1fce059a139df0a275e28937144260c40))
* **guard:** give dbupdate its own docker-guard socket ([#151](https://github.com/berite-dev/berite/issues/151)) ([7992baa](https://github.com/berite-dev/berite/commit/7992baa975ea504bfae58557edd0a4e8405d2ab5))
* **queue:** fail a panicking job instead of crashing the worker ([#159](https://github.com/berite-dev/berite/issues/159)) ([63b4c93](https://github.com/berite-dev/berite/commit/63b4c93fc6749ae854adc1356c5160b92d4da177))
* **rules:** stop three C rules flagging read counts, masks and checks ([#150](https://github.com/berite-dev/berite/issues/150)) ([51d92d9](https://github.com/berite-dev/berite/commit/51d92d9a9ffed78635e0950aa8436a9ade9f507e))
* **sbom:** write CycloneDX licences the 1.6 schema accepts ([#146](https://github.com/berite-dev/berite/issues/146)) ([ea645b3](https://github.com/berite-dev/berite/commit/ea645b3ad0f700abe1e8ccd63cc7cf23ecb5916a))
* **scan:** don't retry or rescan a git layout Berite can't read ([#158](https://github.com/berite-dev/berite/issues/158)) ([00af2da](https://github.com/berite-dev/berite/commit/00af2daee580a7b4885af766ce69b6b3e2e69e3c))
* **scan:** never keep half of a failed save, never cancel a saving scan ([#157](https://github.com/berite-dev/berite/issues/157)) ([9cebbbe](https://github.com/berite-dev/berite/commit/9cebbbe2e1435d8a686589bb28e6a34ed7634214))
* **scan:** never run a scan again once it is done or failed ([#149](https://github.com/berite-dev/berite/issues/149)) ([445fe1a](https://github.com/berite-dev/berite/commit/445fe1a6aef219dd035b5e0c7ce317bd3fa50957))
* **scan:** show the next rescan time the rescan job really uses ([#152](https://github.com/berite-dev/berite/issues/152)) ([2456ac8](https://github.com/berite-dev/berite/commit/2456ac8f567aaad41da709ca21aa91f5c156abb5))

## [0.6.2](https://github.com/berite-dev/berite/compare/v0.6.1...v0.6.2) (2026-12-13)


### Bug Fixes

* **scan:** stop ignored findings of closed PRs piling up ([#132](https://github.com/berite-dev/berite/issues/132)) ([6f7a956](https://github.com/berite-dev/berite/commit/6f7a95601747401f6c6d9f18ff8d57c4aa89731a))

## [0.6.1](https://github.com/berite-dev/berite/compare/v0.6.0...v0.6.1) (2026-12-13)


### Bug Fixes

* **scan:** a VEX statement for one version no longer hides the others ([#142](https://github.com/berite-dev/berite/issues/142)) ([41b1136](https://github.com/berite-dev/berite/commit/41b1136a3191bc62d08fea66d6d7a655207e5ff6))

## [0.6.0](https://github.com/berite-dev/berite/compare/v0.5.15...v0.6.0) (2026-12-13)


### Features

* **ai:** add AI assist for findings with any OpenAI-compatible model ([#140](https://github.com/berite-dev/berite/issues/140)) ([82dfa3e](https://github.com/berite-dev/berite/commit/82dfa3e07f179db88e4fc367cea7ba83ba458d61))

## [0.5.15](https://github.com/berite-dev/berite/compare/v0.5.14...v0.5.15) (2026-12-13)


### Bug Fixes

* **sarif:** percent-encode file paths in the SARIF export ([#138](https://github.com/berite-dev/berite/issues/138)) ([eee1d10](https://github.com/berite-dev/berite/commit/eee1d104be9bc080052a627903d38ea937db2326))

## [0.5.14](https://github.com/berite-dev/berite/compare/v0.5.13...v0.5.14) (2026-12-13)


### Bug Fixes

* **scan:** fail folder scans over BERITE_REPO_MAX_FILES tracked files ([#137](https://github.com/berite-dev/berite/issues/137)) ([243659c](https://github.com/berite-dev/berite/commit/243659c2d8e7bccbc9a10cb78aef66004cd6b72f))

## [0.5.13](https://github.com/berite-dev/berite/compare/v0.5.12...v0.5.13) (2026-12-13)


### Bug Fixes

* **scan:** run scanners with gid 65534 when the folder's group is 0 ([#134](https://github.com/berite-dev/berite/issues/134)) ([7de1798](https://github.com/berite-dev/berite/commit/7de1798e1c68d2e79378e4b566a9fdc54fdcfeb8))

## [0.5.12](https://github.com/berite-dev/berite/compare/v0.5.11...v0.5.12) (2026-12-13)


### Bug Fixes

* **scan:** stop a non-object dependency list crashing the worker ([#130](https://github.com/berite-dev/berite/issues/130)) ([50fb94f](https://github.com/berite-dev/berite/commit/50fb94f2b8e1bef3404fc7a2be7f878b1b50f1db))

## [0.5.11](https://github.com/berite-dev/berite/compare/v0.5.10...v0.5.11) (2026-12-13)


### Bug Fixes

* **rules:** stop request getters counting as their own sql sink ([#128](https://github.com/berite-dev/berite/issues/128)) ([20dd826](https://github.com/berite-dev/berite/commit/20dd82687408062821efe3e2680837a61f64983c))

## [0.5.10](https://github.com/berite-dev/berite/compare/v0.5.9...v0.5.10) (2026-12-13)


### Bug Fixes

* **rules:** stop pattern rules doubling their taint rule's finding ([#126](https://github.com/berite-dev/berite/issues/126)) ([75d0e2a](https://github.com/berite-dev/berite/commit/75d0e2abd46429ecc353cc59433396e2f6699f43))

## [0.5.9](https://github.com/berite-dev/berite/compare/v0.5.8...v0.5.9) (2026-12-13)


### Bug Fixes

* **deploy:** stop when PostgreSQL 18 data was not moved to 19 ([#124](https://github.com/berite-dev/berite/issues/124)) ([c9de5d5](https://github.com/berite-dev/berite/commit/c9de5d5afebed096b2451009ebeaf66a3813ca78))

## [0.5.8](https://github.com/berite-dev/berite/compare/v0.5.7...v0.5.8) (2026-12-13)


### Bug Fixes

* **scan:** keep iOS headers and Pods from flooding the gap list ([#121](https://github.com/berite-dev/berite/issues/121)) ([435aa5c](https://github.com/berite-dev/berite/commit/435aa5c189f2fea701b11b2dbb20b95cdd3d68c3))

## [0.5.7](https://github.com/berite-dev/berite/compare/v0.5.6...v0.5.7) (2026-12-13)


### Bug Fixes

* **api:** refuse a short commit sha instead of failing the scan ([#120](https://github.com/berite-dev/berite/issues/120)) ([f526325](https://github.com/berite-dev/berite/commit/f52632556d40ca2c7f275e29d82aa56bca13d285))

## [0.5.6](https://github.com/berite-dev/berite/compare/v0.5.5...v0.5.6) (2026-12-13)


### Bug Fixes

* **deploy:** let up --wait pass with the artemis profile ([#118](https://github.com/berite-dev/berite/issues/118)) ([7962be8](https://github.com/berite-dev/berite/commit/7962be81ff07757feec6afa8e50017bb08762368))

## [0.5.5](https://github.com/berite-dev/berite/compare/v0.5.4...v0.5.5) (2026-12-11)

> [!WARNING]
> **PostgreSQL 19: one manual step before you upgrade.** This release moves Berite's database from PostgreSQL 18 to PostgreSQL 19, and PostgreSQL 19 can't read 18's data files. On an existing install, dump the database before you get the new version and load it after: follow [Upgrade to PostgreSQL 19](https://docs.berite.dev/run/upgrading/#upgrade-to-postgresql-19). If you upgrade the usual way instead, nothing is lost, but Berite starts on a new, empty database; [Berite shows no scans after an upgrade](https://docs.berite.dev/run/troubleshooting/#berite-shows-no-scans-after-an-upgrade) takes you back. New installs need nothing.

### Bug Fixes

* **deps:** bump PostgreSQL to 19 ([#115](https://github.com/berite-dev/berite/issues/115)) ([c964580](https://github.com/berite-dev/berite/commit/c964580f9d8827a63ae8289d2fc5e9adf0fde4fc))

## [0.5.4](https://github.com/berite-dev/berite/compare/v0.5.3...v0.5.4) (2026-12-11)


### Bug Fixes

* **deps:** bump Prowler, Trivy, Grype, ZAP, katana and govulncheck ([#113](https://github.com/berite-dev/berite/issues/113)) ([74bacb9](https://github.com/berite-dev/berite/commit/74bacb9efc61cdce613042fc91fbfaadc2dc392f))

## [0.5.3](https://github.com/berite-dev/berite/compare/v0.5.2...v0.5.3) (2026-12-11)


### Bug Fixes

* **deps:** bump Go, Python, Node and the Alpine and Debian bases ([#110](https://github.com/berite-dev/berite/issues/110)) ([4794a7b](https://github.com/berite-dev/berite/commit/4794a7b4a583bfcf101942f6acb7a33be8b5e3e0))

## [0.5.2](https://github.com/berite-dev/berite/compare/v0.5.1...v0.5.2) (2026-12-11)


### Bug Fixes

* **docs:** show one logo in the mobile menu ([#108](https://github.com/berite-dev/berite/issues/108)) ([176e595](https://github.com/berite-dev/berite/commit/176e5954ffdc13fb42021b9aea61e51e59c634a6))

## [0.5.1](https://github.com/berite-dev/berite/compare/v0.5.0...v0.5.1) (2026-12-11)


### Bug Fixes

* **deps:** bump Vue, Vite, Playwright and Zensical ([#106](https://github.com/berite-dev/berite/issues/106)) ([b753979](https://github.com/berite-dev/berite/commit/b7539797b9ec3b2aa83c82dde974fd0967279808))

## [0.5.0](https://github.com/berite-dev/berite/compare/v0.4.0...v0.5.0) (2026-12-11)


### Features

* **scan:** add Opengrep rules for 30+ languages ([#104](https://github.com/berite-dev/berite/issues/104)) ([a9dcfbd](https://github.com/berite-dev/berite/commit/a9dcfbdd083d5aa0003e30014c259e5ef0a6c88c))

## [0.4.0](https://github.com/berite-dev/berite/compare/v0.3.0...v0.4.0) (2026-12-10)


### Features

* **scan:** accept Forgejo through the Gitea settings ([#94](https://github.com/berite-dev/berite/issues/94)) ([e5ddfd9](https://github.com/berite-dev/berite/commit/e5ddfd9ba431e553ca600154e56e36d9534f399e))

## [0.3.0](https://github.com/berite-dev/berite/compare/v0.2.2...v0.3.0) (2026-12-09)


### Features

* **scan:** add Gitea repositories, webhooks and pull request feedback ([#89](https://github.com/berite-dev/berite/issues/89)) ([0fdd47d](https://github.com/berite-dev/berite/commit/0fdd47db505ad008525ab8c4369951c33119b6d9))


### Bug Fixes

* **scan:** say a scan timed out when a scanner's output is cut off ([#87](https://github.com/berite-dev/berite/issues/87)) ([35ea45b](https://github.com/berite-dev/berite/commit/35ea45bd16e853400789302a0a4aaa0474781aa7))

## [0.2.2](https://github.com/berite-dev/berite/compare/v0.2.1...v0.2.2) (2026-12-09)


### Bug Fixes

* **scan:** stricter CA and OCI log checks, gap-aware pass count ([#81](https://github.com/berite-dev/berite/issues/81)) ([ae246fa](https://github.com/berite-dev/berite/commit/ae246faeb38f3dc243ff80f2df5832f9b4ba4181))

## [0.2.1](https://github.com/berite-dev/berite/compare/v0.2.0...v0.2.1) (2026-12-09)


### Bug Fixes

* **compose:** stop on a missing credential file, never make a directory ([#77](https://github.com/berite-dev/berite/issues/77)) ([e05c85e](https://github.com/berite-dev/berite/commit/e05c85e192b1524047b82c1550668f6bf609ed05))

## [0.2.0](https://github.com/berite-dev/berite/compare/v0.1.4...v0.2.0) (2026-12-09)


### Features

* **scan:** scan Oracle Cloud (OCI) accounts ([#73](https://github.com/berite-dev/berite/issues/73)) ([e7f33a7](https://github.com/berite-dev/berite/commit/e7f33a72385722c2f5d91d9ddd1d9e8b3395925b))

## [0.1.4](https://github.com/berite-dev/berite/compare/v0.1.3...v0.1.4) (2026-12-08)


### Bug Fixes

* **scan:** fix VEX race, big SBOMs, worker lease, VEX version, indexes ([#71](https://github.com/berite-dev/berite/issues/71)) ([38fbfcb](https://github.com/berite-dev/berite/commit/38fbfcb0d7f1ac81b6632f32995e9119cdb4cba5))

## [0.1.3](https://github.com/berite-dev/berite/compare/v0.1.2...v0.1.3) (2026-12-08)


### Bug Fixes

* **scan:** fix cloud account scope, stale PR scans, 429 clones and rekey ([#69](https://github.com/berite-dev/berite/issues/69)) ([9741b8b](https://github.com/berite-dev/berite/commit/9741b8b245013bdc212953465dcaf88e37101fa1))

## [0.1.2](https://github.com/berite-dev/berite/compare/v0.1.1...v0.1.2) (2026-12-08)


### Bug Fixes

* **sites:** serve the landing's .txt files as UTF-8 ([#63](https://github.com/berite-dev/berite/issues/63)) ([40d0572](https://github.com/berite-dev/berite/commit/40d0572884b648e66a117df7ea3284e04424af90))

## [0.1.1](https://github.com/berite-dev/berite/compare/v0.1.0...v0.1.1) (2026-12-08)


### Bug Fixes

* **docs:** serve the heading and code font on docs.berite.dev ([#49](https://github.com/berite-dev/berite/issues/49)) ([57143f3](https://github.com/berite-dev/berite/commit/57143f37d2829441c81bbe97c39a2d134c0c42ff))
