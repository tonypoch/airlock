# Changelog

## [0.1.1](https://github.com/tonypoch/airlock/compare/v0.1.0...v0.1.1) (2026-12-14)


### Features

* activate OMP Prescan and document its scope ([425f192](https://github.com/tonypoch/airlock/commit/425f192a10b810e6b4a1cf8753892902f8cd20b7))
* add multi-agent host support (Claude Code, Codex, OpenCode, Antigravity, Hermes) and security hardening ([6512fe2](https://github.com/tonypoch/airlock/commit/6512fe25f1c30db6417c05af30a00282da5c9ca7))
* add verified staged OCI registry ([eb60265](https://github.com/tonypoch/airlock/commit/eb60265f0f20336f61bf542684a637d62e30a754))
* admit pinned Git snapshots ([b8a94ed](https://github.com/tonypoch/airlock/commit/b8a94ed2f4b4aaca3c3b4171d5ac1fb928f70b9f))
* enforce fail-closed artifact admission ([f264e7f](https://github.com/tonypoch/airlock/commit/f264e7f814fdece9bb2703541009d624884b15f2))
* package as Airlock plugin for OMP and Pi with VirusTotal sealed-secret support ([61ac94a](https://github.com/tonypoch/airlock/commit/61ac94a1479f14ec31d1da819b1ac83e2a275fe4))
* publish scanned OCI manifests by digest ([42d68b3](https://github.com/tonypoch/airlock/commit/42d68b3fd18b7adaad9da5eab2e2f0db92b20bcc))
* route recognized OMP downloads to admission ([794d96d](https://github.com/tonypoch/airlock/commit/794d96dc9ec110db3860881a2baa8937aedd6593))
* verify binary provenance and hash reputation ([50007d5](https://github.com/tonypoch/airlock/commit/50007d57fe274ffdad17dd64daf37ea40edc326e))


### Bug Fixes

* anchor binary publication and preserve hard blocks ([4973987](https://github.com/tonypoch/airlock/commit/49739874f95d7f115bd36a4d091686d21506bee9))
* close binary quarantine review gaps ([bc5e346](https://github.com/tonypoch/airlock/commit/bc5e346b938ad7c5436eaa09ee6701ed19c9322d))
* constrain metadata-only download exemptions ([d96ec65](https://github.com/tonypoch/airlock/commit/d96ec65056d31939f639a7da76e2c95cf826a1dc))
* derive OCI lock root from account database ([573c52f](https://github.com/tonypoch/airlock/commit/573c52ff301c7036a50fe0b9ad85d704f0687e91))
* harden download interception boundaries ([b74e594](https://github.com/tonypoch/airlock/commit/b74e594907fc751126639c9087b0260e9fbfb52f))
* harden OCI inspection and publication cleanup ([fb57080](https://github.com/tonypoch/airlock/commit/fb570803d8096948dbfd8255286e24b13b65b842))
* harden OCI publication and trust isolation ([da90522](https://github.com/tonypoch/airlock/commit/da905223a05d61113b7c7692e805a1be2f3a814c))
* identify binary approvals by content hash ([8e33555](https://github.com/tonypoch/airlock/commit/8e33555adf7d30c4aebf554971657bacebcf05f7))
* **oci:** keep publication lock stable across daemon restarts ([09e30ec](https://github.com/tonypoch/airlock/commit/09e30ec0ecafaf5419075dea0d4859e5a411fe8e))
* pin OCI trust and daemon state ([74dde58](https://github.com/tonypoch/airlock/commit/74dde5850f304f06b21504747bf64090e7b45d54))
* place OCI locks under trusted user state ([01d1c70](https://github.com/tonypoch/airlock/commit/01d1c7064107ae7cd8cc6a00663013b36c6ccb47))
* preserve artifact destination in admission ([70b48af](https://github.com/tonypoch/airlock/commit/70b48af4bc87c60174694269fe48bb63585f9341))
* preserve hard blocks after inspection timeout ([4473249](https://github.com/tonypoch/airlock/commit/44732491f2322f57b44064ba20f1901c9426b0a0))
* preserve OCI trust and canonical publication locks ([348a1e3](https://github.com/tonypoch/airlock/commit/348a1e346ead8e5e3312c0c7a6c13f538c876ad0))
* require local artifact confirmation ([40954af](https://github.com/tonypoch/airlock/commit/40954af0fd66686e447d2867e07444607ab03321))
* serialize and bound artifact confirmation ([1ba1632](https://github.com/tonypoch/airlock/commit/1ba16327f65a035a5c7a9aa6f509f1a620a559f6))
* settle admission phases before cleanup ([d612e83](https://github.com/tonypoch/airlock/commit/d612e83871f1b45ab490c183d6c8f081fba5e868))
* tighten download command classification ([4f24748](https://github.com/tonypoch/airlock/commit/4f247486d4c4aa34a52a03e74c1ff7e77e320f82))
* validate filesystem root for OCI locks ([6a9073e](https://github.com/tonypoch/airlock/commit/6a9073ee5aedc538557d982b50e42596ea0af569))
* verify Git snapshot root mode ([f749ce4](https://github.com/tonypoch/airlock/commit/f749ce4ccae836035442a569062397ed3f15c6dc))
* verify physical Git snapshots ([7558aff](https://github.com/tonypoch/airlock/commit/7558affabf0c04c8c749828a4c01d4fcb7b81f47))
