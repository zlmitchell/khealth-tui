# [1.5.0](https://github.com/zlmitchell/khealth-tui/compare/v1.4.2...v1.5.0) (2026-12-10)


### Bug Fixes

* mask registry logins in containerd's hosts.toml ([a736fe1](https://github.com/zlmitchell/khealth-tui/commit/a736fe1b5e76aadba6727b855febe640e2cc835b))


### Features

* certificate expiry on every node, with or without SSH ([aeceaf4](https://github.com/zlmitchell/khealth-tui/commit/aeceaf40eb547ad59db7ed9ee9cebc1050cca9f3))
* flag clients presenting a near-expiry client certificate ([259ca0a](https://github.com/zlmitchell/khealth-tui/commit/259ca0a47a097f3ad30f2fa4ca1892d065026a46))

## [1.4.2](https://github.com/zlmitchell/khealth-tui/compare/v1.4.1...v1.4.2) (2026-11-02)


### Bug Fixes

* false Ubuntu 24.04 STIG FAILs found hardening a 3-node kubeadm cluster ([2fd3c8e](https://github.com/zlmitchell/khealth-tui/commit/2fd3c8e2a325c3db833d7ccd663342e4ab93452c))

## [1.4.1](https://github.com/zlmitchell/khealth-tui/compare/v1.4.0...v1.4.1) (2026-10-31)


### Bug Fixes

* **deps:** excelize past GO-2026-6688/6684 and Go 1.26.10 for govulncheck ([6ccf01d](https://github.com/zlmitchell/khealth-tui/commit/6ccf01dc7c62e720b7ed985e0cf39a9a011c76a3))
* false STIG/CIS FAILs found hardening a 3-node RKE2 cluster ([bcd8b92](https://github.com/zlmitchell/khealth-tui/commit/bcd8b92465c27d45164abc698e700d9e65406f04))

# [1.4.0](https://github.com/zlmitchell/khealth-tui/compare/v1.3.5...v1.4.0) (2026-10-12)


### Features

* Check correctness review and ~30 new health checks, each tested live ([#8](https://github.com/zlmitchell/khealth-tui/issues/8)) ([3773479](https://github.com/zlmitchell/khealth-tui/commit/37734790b43a45ff2c013b86928181c27ca2bcf6))

## [1.3.5](https://github.com/zlmitchell/khealth-tui/compare/v1.3.4...v1.3.5) (2026-10-07)


### Bug Fixes

* data race in the silent-host SSH test ([af0ce90](https://github.com/zlmitchell/khealth-tui/commit/af0ce905130cfe294cd70df3bf49ef1779e4a018))
* etcd restore order for server: and rancher-system-agent ([994286e](https://github.com/zlmitchell/khealth-tui/commit/994286e61b696a38eb3ed1d3925b450801f153c2))
* security scan no longer hangs on a node that went down ([27da91a](https://github.com/zlmitchell/khealth-tui/commit/27da91a4180e596f6bf60c3491eec02ad02a3627))

## [1.3.4](https://github.com/zlmitchell/khealth-tui/compare/v1.3.3...v1.3.4) (2026-10-01)


### Bug Fixes

* incidents for nodes SSH cannot reach and for the API not answering ([e70ee59](https://github.com/zlmitchell/khealth-tui/commit/e70ee5927b8512fb082583f13caad6f400d57894))

## [1.3.3](https://github.com/zlmitchell/khealth-tui/compare/v1.3.2...v1.3.3) (2026-09-30)


### Bug Fixes

* health checks catch crash loops between back-offs and init-container image pulls ([#7](https://github.com/zlmitchell/khealth-tui/issues/7)) ([8b4d1e6](https://github.com/zlmitchell/khealth-tui/commit/8b4d1e60ec206d85118fc947334f46abe246480f))

## [1.3.2](https://github.com/zlmitchell/khealth-tui/compare/v1.3.1...v1.3.2) (2026-09-28)


### Bug Fixes

* RCA and gather fixes from live skeleton and Rancher runs ([#6](https://github.com/zlmitchell/khealth-tui/issues/6)) ([906b82e](https://github.com/zlmitchell/khealth-tui/commit/906b82e5531883e7eb7f3772d341cad54bc91d39))

## [1.3.1](https://github.com/zlmitchell/khealth-tui/compare/v1.3.0...v1.3.1) (2026-09-28)


### Bug Fixes

* distro-correct etcd and Pod Security advice, no containerd alarm on container exits ([c81528c](https://github.com/zlmitchell/khealth-tui/commit/c81528c7775eb5d5671912770533031c9e177e24))

# [1.3.0](https://github.com/zlmitchell/khealth-tui/compare/v1.2.0...v1.3.0) (2026-09-27)


### Features

* log bundles, offline analysis and an incident explorer with root-cause attribution ([#5](https://github.com/zlmitchell/khealth-tui/issues/5)) ([ef9914c](https://github.com/zlmitchell/khealth-tui/commit/ef9914c0891c0dbcaef1d17b9fd125ee327c6d9a))

# [1.2.0](https://github.com/zlmitchell/khealth-tui/compare/v1.1.2...v1.2.0) (2026-09-23)


### Features

* rescue and SSH dead ends, kubeadm backup discovery, image and secret clarity ([#4](https://github.com/zlmitchell/khealth-tui/issues/4)) ([f3935f6](https://github.com/zlmitchell/khealth-tui/commit/f3935f6ddb294e1439f99837c8a0c84ecaca5434))

## [1.1.2](https://github.com/zlmitchell/khealth-tui/compare/v1.1.1...v1.1.2) (2026-09-22)


### Bug Fixes

* read containerd's effective config so the sandbox image shows on containerd 2.x ([e261813](https://github.com/zlmitchell/khealth-tui/commit/e261813e333beb21b492d481321027862f79200e))
* stop cloud-init tracebacks at WARNING from reading as log errors ([94bc7eb](https://github.com/zlmitchell/khealth-tui/commit/94bc7eb57478f5f42e0522b828fec05a22f02928))

## [1.1.1](https://github.com/zlmitchell/khealth-tui/compare/v1.1.0...v1.1.1) (2026-09-22)


### Bug Fixes

* say who SSH tried to log in as when a node refuses the login ([#2](https://github.com/zlmitchell/khealth-tui/issues/2)) ([edd1798](https://github.com/zlmitchell/khealth-tui/commit/edd1798e055e505ae2dba28437300a2fe5676fcb))

# [1.1.0](https://github.com/zlmitchell/khealth-tui/compare/v1.0.5...v1.1.0) (2026-09-22)


### Features

* etcd rescue expansion, Rancher downstream fixes, RKE2 STIG in full ([#1](https://github.com/zlmitchell/khealth-tui/issues/1)) ([3d311cf](https://github.com/zlmitchell/khealth-tui/commit/3d311cf846fc065b2b4bfb8e88175685a50b0b6d))

## [1.0.5](https://github.com/zlmitchell/khealth-tui/compare/v1.0.4...v1.0.5) (2026-09-22)


### Bug Fixes

* reach a server that changed address for the etcd rejoin ([b60c9c3](https://github.com/zlmitchell/khealth-tui/commit/b60c9c3ab46731161b0a6469b5bf1506c3138227))

## [1.0.4](https://github.com/zlmitchell/khealth-tui/compare/v1.0.3...v1.0.4) (2026-09-22)


### Bug Fixes

* etcd rejoin of a server that changed address ([155f443](https://github.com/zlmitchell/khealth-tui/commit/155f443ac3ba546be871ff7d67452d2df7cad46d))
* read the YAML shape of vsphere.conf, not only the INI one ([56165d8](https://github.com/zlmitchell/khealth-tui/commit/56165d829f52cd17af1c0b57da345b2c269466e3))

## [1.0.3](https://github.com/zlmitchell/khealth-tui/compare/v1.0.2...v1.0.3) (2026-09-22)


### Bug Fixes

* unwrap the driver union in the TridentBackend config ([97c68f7](https://github.com/zlmitchell/khealth-tui/commit/97c68f7dbd66c289df1906721e9736b6de0e65e9))

## [1.0.2](https://github.com/zlmitchell/khealth-tui/compare/v1.0.1...v1.0.2) (2026-09-22)


### Bug Fixes

* dump the ACE authn webhook file, list Rancher's delivered config-files ([5139897](https://github.com/zlmitchell/khealth-tui/commit/513989798ed69026fb304166d4039cdf6da93089))
* system namespaces per deployment, Rancher System project, Trident hints ([de4188d](https://github.com/zlmitchell/khealth-tui/commit/de4188d9aefceed189031734d581d54453878692))

## [1.0.1](https://github.com/zlmitchell/khealth-tui/compare/v1.0.0...v1.0.1) (2026-09-21)


### Bug Fixes

* rke2 bootstrap names, host keys by key, Rancher JSON files, PSA config ([673bab8](https://github.com/zlmitchell/khealth-tui/commit/673bab8d7c87757f9f1118f3ced5cbfa43643fe3))

# 1.0.0 (2026-09-21)


### Bug Fixes

* executable bit on build.sh; patch x/crypto, x/text and spdystream ([78662e8](https://github.com/zlmitchell/khealth-tui/commit/78662e80a3a65ad3e83999bd88ac78a163aa0763))


### Features

* rename to khealth-tui with a CI/release pipeline and checksummed builds ([d2253ce](https://github.com/zlmitchell/khealth-tui/commit/d2253ce1a07f9a507893bea253f176bfb1205692))
