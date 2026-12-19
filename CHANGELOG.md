# Changelog

## [0.1.2](https://github.com/tonypoch/airlock/compare/v0.1.1...v0.1.2) (2026-12-19)


### Bug Fixes

* accept unquoted YAML version in CI manifest check ([d157e2d](https://github.com/tonypoch/airlock/commit/d157e2d7ecf6304c78d899aaae130ada9fcc58c5))

## [0.1.1](https://github.com/tonypoch/airlock/compare/v0.1.0...v0.1.1) (2026-12-19)


### Features

* activate OMP Prescan and document its scope ([ae8c2d5](https://github.com/tonypoch/airlock/commit/ae8c2d5846478bb8fc498e78af09ed0124a7ea75))
* add multi-agent host support (Claude Code, Codex, OpenCode, Antigravity, Hermes) and security hardening ([16b88e9](https://github.com/tonypoch/airlock/commit/16b88e99ff136028f529f92dde3291fda5224b6b))
* add verified staged OCI registry ([e22d808](https://github.com/tonypoch/airlock/commit/e22d8085706dc57d94dd03bb19d53d4011be7b0d))
* admit pinned Git snapshots ([10c3bc7](https://github.com/tonypoch/airlock/commit/10c3bc712c345f610000954c0e1eebf615273e65))
* enforce fail-closed artifact admission ([616c503](https://github.com/tonypoch/airlock/commit/616c503bab3d0e561a9f60421ba15f114521788f))
* package as Airlock plugin for OMP and Pi with VirusTotal sealed-secret support ([6994624](https://github.com/tonypoch/airlock/commit/699462449cdb7a681e5a2d999f6175fa478beaad))
* publish scanned OCI manifests by digest ([19f7f44](https://github.com/tonypoch/airlock/commit/19f7f441677dd0b9c7e8a3d187620aca16868455))
* route recognized OMP downloads to admission ([1524e2f](https://github.com/tonypoch/airlock/commit/1524e2f0d0ebdfe72fbee0aadad4cfb8e987e4cb))
* verify binary provenance and hash reputation ([6da2d07](https://github.com/tonypoch/airlock/commit/6da2d07d690e78906fa472d11e8aca62bf85a333))


### Bug Fixes

* anchor binary publication and preserve hard blocks ([a294c64](https://github.com/tonypoch/airlock/commit/a294c64e97885b3169a9286b145a23674671645b))
* close binary quarantine review gaps ([f500ef8](https://github.com/tonypoch/airlock/commit/f500ef8b5c4e5cdc0db06350322e08346fe4db78))
* constrain metadata-only download exemptions ([622744b](https://github.com/tonypoch/airlock/commit/622744b5217aeca2509aa683e70024f02231d627))
* derive OCI lock root from account database ([265b517](https://github.com/tonypoch/airlock/commit/265b517ea7c53238de86889a4d5b9ea0fdb0405f))
* harden download interception boundaries ([79186a8](https://github.com/tonypoch/airlock/commit/79186a8e0612cca618acd9ab3306a90c2b9f865f))
* harden OCI inspection and publication cleanup ([21bd3fe](https://github.com/tonypoch/airlock/commit/21bd3fefb45924d7c025fe9e074f40036ca75164))
* harden OCI publication and trust isolation ([2f65110](https://github.com/tonypoch/airlock/commit/2f65110a69247132fdd25c7278bb51006f8b33d4))
* identify binary approvals by content hash ([3eb75b9](https://github.com/tonypoch/airlock/commit/3eb75b9b3339a58e28d172a50856aaa43ce7f735))
* **oci:** keep publication lock stable across daemon restarts ([295d616](https://github.com/tonypoch/airlock/commit/295d61686141066c7172893114164cb3fb01b252))
* pin OCI trust and daemon state ([696bde0](https://github.com/tonypoch/airlock/commit/696bde05c0e538622a1affeb18e278a57c324301))
* place OCI locks under trusted user state ([ea9b2d3](https://github.com/tonypoch/airlock/commit/ea9b2d3e7166fe1b59d48d8f896d5651e5e1b487))
* preserve artifact destination in admission ([b1b6560](https://github.com/tonypoch/airlock/commit/b1b65606efa0f0d571646b6baec5dc7047653c3d))
* preserve hard blocks after inspection timeout ([0bfa53a](https://github.com/tonypoch/airlock/commit/0bfa53a82427799a1e4c8a4eb9490b2780e1e741))
* preserve OCI trust and canonical publication locks ([37afdc9](https://github.com/tonypoch/airlock/commit/37afdc92ca795212b5d8776972ef3755e72be881))
* require local artifact confirmation ([2dd07cb](https://github.com/tonypoch/airlock/commit/2dd07cbe1a793ae5d1bade33678a5d8d6a52327e))
* serialize and bound artifact confirmation ([0ef9e5c](https://github.com/tonypoch/airlock/commit/0ef9e5cf76444445da31155f5128443377b45745))
* settle admission phases before cleanup ([fb07f5f](https://github.com/tonypoch/airlock/commit/fb07f5f594b6b4d6a99d67bb214a7a90b5fa2471))
* tighten download command classification ([f4d55d0](https://github.com/tonypoch/airlock/commit/f4d55d0b4c97466d198db63f580acaf6f3e33060))
* validate filesystem root for OCI locks ([c69cb0a](https://github.com/tonypoch/airlock/commit/c69cb0a4d6b4edcb2cdb5c4a6c2dc70de5792986))
* verify Git snapshot root mode ([82ca334](https://github.com/tonypoch/airlock/commit/82ca334902ea321d77821fabfbb888ab25b38dd3))
* verify physical Git snapshots ([9d9ee69](https://github.com/tonypoch/airlock/commit/9d9ee69fb89c51adb7933817106d2c7ed67f8cc8))
