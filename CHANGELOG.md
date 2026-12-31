# Changelog

## [1.3.1](https://github.com/andrewheberle/ssh-ca-client/compare/v1.3.0...v1.3.1) (2026-12-31)


### Bug Fixes

* stop building and publishing the snap ([#372](https://github.com/andrewheberle/ssh-ca-client/issues/372)) ([1aa11ff](https://github.com/andrewheberle/ssh-ca-client/commit/1aa11ff8c140b6aa6fd2b8d3519dfeb3a58aad4a))

## [1.3.0](https://github.com/andrewheberle/ssh-ca-client/compare/v1.2.2...v1.3.0) (2026-12-30)


### Features

* accept a pasted callback URL during login ([#365](https://github.com/andrewheberle/ssh-ca-client/issues/365)) ([deba14e](https://github.com/andrewheberle/ssh-ca-client/commit/deba14eead9993822fc26c89d81260f4c15f8064))


### Bug Fixes

* **deps:** update module github.com/go-viper/mapstructure/v2 to v2.6.0 ([#361](https://github.com/andrewheberle/ssh-ca-client/issues/361)) ([5cbc9bd](https://github.com/andrewheberle/ssh-ca-client/commit/5cbc9bdcd0fc7d3a718476db1f1b4313bb768735))
* **deps:** update module github.com/oapi-codegen/runtime to v1.11.0 ([#371](https://github.com/andrewheberle/ssh-ca-client/issues/371)) ([bf81246](https://github.com/andrewheberle/ssh-ca-client/commit/bf81246b98af2eb8f4b1b1ec91df49840d310b5c))
* **deps:** update module github.com/zalando/go-keyring to v0.2.9 ([#350](https://github.com/andrewheberle/ssh-ca-client/issues/350)) ([4d74978](https://github.com/andrewheberle/ssh-ca-client/commit/4d7497892f1e8855801b1d10290abe6d7bfe8aa6))
* **deps:** update module golang.org/x/crypto to v0.62.0 ([#352](https://github.com/andrewheberle/ssh-ca-client/issues/352)) ([4bd4df4](https://github.com/andrewheberle/ssh-ca-client/commit/4bd4df4fca96fd793abaf892f155831652ec553f))

## [1.2.2](https://github.com/andrewheberle/ssh-ca-client/compare/v1.2.1...v1.2.2) (2026-12-10)


### Bug Fixes

* **ci:** sign executables and MSI on Windows ([8534227](https://github.com/andrewheberle/ssh-ca-client/commit/8534227ec6bd98b6501c751e19b84579a70d5294))
* **deps:** update module golang.org/x/crypto to v0.61.0 ([#312](https://github.com/andrewheberle/ssh-ca-client/issues/312)) ([67d589e](https://github.com/andrewheberle/ssh-ca-client/commit/67d589e0f98f563494db50d7846bb6025d825a95))
* **deps:** update module golang.org/x/sys to v0.51.0 ([#325](https://github.com/andrewheberle/ssh-ca-client/issues/325)) ([19434fb](https://github.com/andrewheberle/ssh-ca-client/commit/19434fb34697f5310f02413f393b54b7dbb68da4))

## [1.2.1](https://github.com/andrewheberle/ssh-ca-client/compare/v1.2.0...v1.2.1) (2026-12-09)


### Bug Fixes

* **deps:** update go toolchain directive to v1.27.5 ([#314](https://github.com/andrewheberle/ssh-ca-client/issues/314)) ([95845ab](https://github.com/andrewheberle/ssh-ca-client/commit/95845ab238843bce4353d732d3922ec080d597a0))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.22.0 ([#308](https://github.com/andrewheberle/ssh-ca-client/issues/308)) ([b143078](https://github.com/andrewheberle/ssh-ca-client/commit/b143078553fac6cd23a04c724195bcc5a3170545))
* **deps:** update module github.com/hiddeco/sshsig to v0.6.0 ([#306](https://github.com/andrewheberle/ssh-ca-client/issues/306)) ([2388d8d](https://github.com/andrewheberle/ssh-ca-client/commit/2388d8dee079bfb5930ebc98c632ba3e88ffa8c3))
* **deps:** update module github.com/oapi-codegen/runtime to v1.10.0 ([#313](https://github.com/andrewheberle/ssh-ca-client/issues/313)) ([dc4e2cf](https://github.com/andrewheberle/ssh-ca-client/commit/dc4e2cf9ba898aae4fd025caf06aee752409857f))

## [1.2.0](https://github.com/andrewheberle/ssh-ca-client/compare/v1.1.0...v1.2.0) (2026-11-21)


### Features

* **cli:** deprecate show --private ([#297](https://github.com/andrewheberle/ssh-ca-client/issues/297)) ([f378b45](https://github.com/andrewheberle/ssh-ca-client/commit/f378b45b08f886d9ca1267f429ed1e0c1b1bb127))

## [1.1.0](https://github.com/andrewheberle/ssh-ca-client/compare/v1.0.3...v1.1.0) (2026-11-21)


### Features

* **gui:** notify when a login is needed before the certificate expires ([#295](https://github.com/andrewheberle/ssh-ca-client/issues/295)) ([bf92c00](https://github.com/andrewheberle/ssh-ca-client/commit/bf92c008c049c2816c6dd11c938227e9e9d69128))


### Bug Fixes

* **krl:** refuse a KRL whose type doesn't match the request ([#290](https://github.com/andrewheberle/ssh-ca-client/issues/290)) ([06b61f8](https://github.com/andrewheberle/ssh-ca-client/commit/06b61f8af2b0b909faca407796186aed8c719405))

## [1.0.3](https://github.com/andrewheberle/ssh-ca-client/compare/v1.0.2...v1.0.3) (2026-11-20)


### Bug Fixes

* **config:** ignore values left in the Policy key by old Group Policy templates ([#285](https://github.com/andrewheberle/ssh-ca-client/issues/285)) ([661b6b9](https://github.com/andrewheberle/ssh-ca-client/commit/661b6b9747bead24e22e92e0927f5a98732932d1))
* **deps:** update module github.com/oapi-codegen/runtime to v1.9.1 ([#284](https://github.com/andrewheberle/ssh-ca-client/issues/284)) ([d8ce84c](https://github.com/andrewheberle/ssh-ca-client/commit/d8ce84ca1c82a43323ecf9f687e822a240a5cda1))

## [1.0.2](https://github.com/andrewheberle/ssh-ca-client/compare/v1.0.1...v1.0.2) (2026-11-15)


### Bug Fixes

* **msi:** record the exe's version so upgrades replace the programs ([#273](https://github.com/andrewheberle/ssh-ca-client/issues/273)) ([9c55f29](https://github.com/andrewheberle/ssh-ca-client/commit/9c55f293827a8315b83c1a5f9748049dafac438c))

## [1.0.1](https://github.com/andrewheberle/ssh-ca-client/compare/v1.0.0...v1.0.1) (2026-11-15)


### Bug Fixes

* **auth:** keep a login waiting after a callback that isn't its own ([#272](https://github.com/andrewheberle/ssh-ca-client/issues/272)) ([7c32806](https://github.com/andrewheberle/ssh-ca-client/commit/7c32806bef378c58a4fc1a0444df91e74d39e79d))
* **cli:** fail generate --dry-run when the real run would fail ([#270](https://github.com/andrewheberle/ssh-ca-client/issues/270)) ([516532c](https://github.com/andrewheberle/ssh-ca-client/commit/516532c6d9b9db4748b09207b64fbafc3a601d4c))
* **deb:** start enabled timers when the package is installed again ([#260](https://github.com/andrewheberle/ssh-ca-client/issues/260)) ([e87643b](https://github.com/andrewheberle/ssh-ca-client/commit/e87643bbe1a0ade268b2abd063b54e6ab1a552ff))
* **deps:** update module github.com/gen2brain/beeep to v0.12.0 ([#248](https://github.com/andrewheberle/ssh-ca-client/issues/248)) ([fd6474c](https://github.com/andrewheberle/ssh-ca-client/commit/fd6474cb8d848f5ef3514c04b2c61c076a6ce876))
* **gui:** escape newlines in Windows Event Log messages ([#269](https://github.com/andrewheberle/ssh-ca-client/issues/269)) ([cf9f7d0](https://github.com/andrewheberle/ssh-ca-client/commit/cf9f7d0951a12da234018466c7ff87da0a49df83))
* **gui:** keep the lock file when the GUI exits ([#259](https://github.com/andrewheberle/ssh-ca-client/issues/259)) ([224c1a2](https://github.com/andrewheberle/ssh-ca-client/commit/224c1a22bcaf62cfdc2f73e6819ac63159359c28))
* **gui:** leave the GUI out of builds for macOS and BSD ([#271](https://github.com/andrewheberle/ssh-ca-client/issues/271)) ([63d1335](https://github.com/andrewheberle/ssh-ca-client/commit/63d1335e20e4d01fe6407c813511fd3b201fe4d8))
* **gui:** log Pageant proxy failures on Windows ([#261](https://github.com/andrewheberle/ssh-ca-client/issues/261)) ([e7f5edf](https://github.com/andrewheberle/ssh-ca-client/commit/e7f5edf32f5157927be78a5db59d31a66b1a17fa))
* **gui:** show start-up errors in a message box on Windows ([#262](https://github.com/andrewheberle/ssh-ca-client/issues/262)) ([b21d555](https://github.com/andrewheberle/ssh-ca-client/commit/b21d55527c7bacc88bdf32fd6ae65471c6cbd9db))
* **host:** skip default host keys with no certificate when renewing ([#256](https://github.com/andrewheberle/ssh-ca-client/issues/256)) ([8fe83bf](https://github.com/andrewheberle/ssh-ca-client/commit/8fe83bf93e7dd2d402ed1dd0fa502b4275a37d4b))
* limit the size of responses read from the CA ([#263](https://github.com/andrewheberle/ssh-ca-client/issues/263)) ([e10c152](https://github.com/andrewheberle/ssh-ca-client/commit/e10c152f6825b06d116c465de9a2b75e7681097f))
* **msi:** quote the paths in the Run values ([#237](https://github.com/andrewheberle/ssh-ca-client/issues/237)) ([8e091d5](https://github.com/andrewheberle/ssh-ca-client/commit/8e091d574cac34cba639e5f2e402259116d3391c))
* **msi:** remember the install directory and options on upgrade ([#235](https://github.com/andrewheberle/ssh-ca-client/issues/235)) ([8e091d5](https://github.com/andrewheberle/ssh-ca-client/commit/8e091d574cac34cba639e5f2e402259116d3391c))
* **msi:** replace two placeholder component GUIDs ([#252](https://github.com/andrewheberle/ssh-ca-client/issues/252)) ([8246552](https://github.com/andrewheberle/ssh-ca-client/commit/824655291bb7d4f615244a873fbdbacca2a14494))
* **snap:** only write the configuration once the required options are set ([#258](https://github.com/andrewheberle/ssh-ca-client/issues/258)) ([97c1ce0](https://github.com/andrewheberle/ssh-ca-client/commit/97c1ce06fcc7cf73825a4582bc71eded9196cc64))
* **tray:** keep refreshing an expired certificate in the background ([1fc4d67](https://github.com/andrewheberle/ssh-ca-client/commit/1fc4d678ceb1addfcb0796898c5287ac379a0797))
* **tray:** stop automatic refreshes racing a renewal from the menu ([1fc4d67](https://github.com/andrewheberle/ssh-ca-client/commit/1fc4d678ceb1addfcb0796898c5287ac379a0797))
* **tray:** treat a refreshed certificate that couldn't be added to the agent as refreshed ([1fc4d67](https://github.com/andrewheberle/ssh-ca-client/commit/1fc4d678ceb1addfcb0796898c5287ac379a0797))
* **tray:** work out state from what is seen and refresh in the background ([#268](https://github.com/andrewheberle/ssh-ca-client/issues/268)) ([a5dec9d](https://github.com/andrewheberle/ssh-ca-client/commit/a5dec9d0d7ae6de89201f8b2988ea85a592802cc))

## [1.0.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.27.4...v1.0.0) (2026-11-13)


### ⚠ BREAKING CHANGES

* **systemd:** the system units can only write to /etc/ssh. A drop-in that renews keys, or writes a KRL, outside /etc/ssh, or a reload command that writes elsewhere, needs ReadWritePaths= for that directory.
* **config:** configuration that loaded before can now be refused. Unknown keys, YAML keys in a different case, values of the wrong type (such as a string for scopes or an unquoted numeric client_id), more than one trusted_ca key, and an http ca_url or issuer for a host other than localhost or a loopback address are now errors.
* positional arguments are now rejected by every command; `revoke --key` requires `--host`; `host --force` and `--renewat` require `--renew`; `login --add` can't be combined with `--force`, `--life` or `--skip-agent`; and `krl --force` is removed.

### Features

* **config:** reject unknown keys and loose types, and require https for the CA and issuer ([f01fd1d](https://github.com/andrewheberle/ssh-ca-client/commit/f01fd1d6fc73558951e956b23c94411522aca8f6))
* **systemd:** sandbox the packaged units ([8466bb6](https://github.com/andrewheberle/ssh-ca-client/commit/8466bb65a73c1a1937d23c0e44d00a26bea0545f))
* use hyphenated flag names, and call a user certificate refresh a refresh ([a21e5d6](https://github.com/andrewheberle/ssh-ca-client/commit/a21e5d641264a69096001e43d7920ee6c4ba24c4))


### Bug Fixes

* **auth:** listen on every address the redirect host resolves to ([#244](https://github.com/andrewheberle/ssh-ca-client/issues/244)) ([4d458b9](https://github.com/andrewheberle/ssh-ca-client/commit/4d458b96616d71ddcb90cf15f4b7f8411b54564a))
* **cert:** verify the signature, type and principals of issued certificates ([#240](https://github.com/andrewheberle/ssh-ca-client/issues/240)) ([16a80d9](https://github.com/andrewheberle/ssh-ca-client/commit/16a80d9e82275179148e6b74eb9ff1976f88441f))
* **deps:** update for the v1 ca release ([#204](https://github.com/andrewheberle/ssh-ca-client/issues/204)) ([b10915e](https://github.com/andrewheberle/ssh-ca-client/commit/b10915eb613da2fc52476ac0f89d07d6bae66806))
* **deps:** update module github.com/go-viper/mapstructure/v2 to v2.5.0 ([#243](https://github.com/andrewheberle/ssh-ca-client/issues/243)) ([6809a23](https://github.com/andrewheberle/ssh-ca-client/commit/6809a2315d97381322b744a6305196d5cc126853))
* **deps:** update module github.com/spf13/pflag to v1.1.0 ([#208](https://github.com/andrewheberle/ssh-ca-client/issues/208)) ([0e7a0cb](https://github.com/andrewheberle/ssh-ca-client/commit/0e7a0cb73e82b491ccca3b3fc2890caf4b6fb450))
* **deps:** update module golang.org/x/crypto to v0.59.0 ([#195](https://github.com/andrewheberle/ssh-ca-client/issues/195)) ([ad5e177](https://github.com/andrewheberle/ssh-ca-client/commit/ad5e17753ca90ea2d7d34892a8ee711c9553d336))
* **policy:** require a value for each enabled policy and ignore empty values ([#245](https://github.com/andrewheberle/ssh-ca-client/issues/245)) ([f65355a](https://github.com/andrewheberle/ssh-ca-client/commit/f65355adf004f9e42d9737c52d335b892dcf7642))
* **sshkey:** report unsupported PEM key types as ErrUnsupportedKeyType ([#207](https://github.com/andrewheberle/ssh-ca-client/issues/207)) ([795600f](https://github.com/andrewheberle/ssh-ca-client/commit/795600f5b1b6be61541b2d28249240f264d0aa83))


### Documentation

* add upgrading to 1.0 notes ([9af629a](https://github.com/andrewheberle/ssh-ca-client/commit/9af629a786fc3c9d0bd0b77efe9304eba34a5b23))

## [0.27.4](https://github.com/andrewheberle/ssh-ca-client/compare/v0.27.3...v0.27.4) (2026-11-13)


### Bug Fixes

* **deps:** update go toolchain directive to v1.27.4 ([#193](https://github.com/andrewheberle/ssh-ca-client/issues/193)) ([6c95b75](https://github.com/andrewheberle/ssh-ca-client/commit/6c95b7532787d04f0132ac44b345b75a89fd65c1))
* **deps:** update module github.com/oapi-codegen/runtime to v1.9.0 ([#194](https://github.com/andrewheberle/ssh-ca-client/issues/194)) ([4f588c8](https://github.com/andrewheberle/ssh-ca-client/commit/4f588c8452e02e84db160e0c8ca52287e58bcb12))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 ([#191](https://github.com/andrewheberle/ssh-ca-client/issues/191)) ([bde3b0f](https://github.com/andrewheberle/ssh-ca-client/commit/bde3b0fa19e05774d79b091e4acb0b21f836d671))
* **deps:** update module golang.org/x/sys to v0.50.0 ([#192](https://github.com/andrewheberle/ssh-ca-client/issues/192)) ([91eb0a4](https://github.com/andrewheberle/ssh-ca-client/commit/91eb0a4bce6c68c1c92b1340ae37bea6a732f58b))
* **deps:** update serverless ssh ca to v0.30.0 ([#166](https://github.com/andrewheberle/ssh-ca-client/issues/166)) ([a4cf633](https://github.com/andrewheberle/ssh-ca-client/commit/a4cf633c2a067b51f75c073164ef593e9be5fd26))
* **deps:** update serverless ssh ca to v0.31.0 ([#168](https://github.com/andrewheberle/ssh-ca-client/issues/168)) ([e3d85e0](https://github.com/andrewheberle/ssh-ca-client/commit/e3d85e04fac6cb67593aa3fa09b56e59a250be69))

## [0.27.3](https://github.com/andrewheberle/ssh-ca-client/compare/v0.27.2...v0.27.3) (2026-11-07)


### Bug Fixes

* **cli:** reload sshd with --reload-command when host certificates change ([#164](https://github.com/andrewheberle/ssh-ca-client/issues/164)) ([4727dc3](https://github.com/andrewheberle/ssh-ca-client/commit/4727dc3ba4051bf5d4f1193c7e9e447f5c851692))
* **deps:** update module github.com/go-jose/go-jose/v4 to v4.1.8 ([#149](https://github.com/andrewheberle/ssh-ca-client/issues/149)) ([b3e2a52](https://github.com/andrewheberle/ssh-ca-client/commit/b3e2a52cfc6d6c995e8b57ab55fcd37c7147f92d))
* **deps:** update module github.com/go-jose/go-jose/v4 to v4.1.9 ([#160](https://github.com/andrewheberle/ssh-ca-client/issues/160)) ([35265c8](https://github.com/andrewheberle/ssh-ca-client/commit/35265c8dd78767cb6aff17d4ba26255c51025f2e))
* **deps:** update serverless ssh ca to v0.29.0 ([#161](https://github.com/andrewheberle/ssh-ca-client/issues/161)) ([5d2a18d](https://github.com/andrewheberle/ssh-ca-client/commit/5d2a18d3b6fbe4977577a5327f7feeda76fb852c))

## [0.27.2](https://github.com/andrewheberle/ssh-ca-client/compare/v0.27.1...v0.27.2) (2026-11-03)


### Bug Fixes

* **deb:** reload systemd and stop timers in package scripts ([#151](https://github.com/andrewheberle/ssh-ca-client/issues/151)) ([d32c545](https://github.com/andrewheberle/ssh-ca-client/commit/d32c545ccfe9bb21f69cab7f80109d383e5af472))

## [0.27.1](https://github.com/andrewheberle/ssh-ca-client/compare/v0.27.0...v0.27.1) (2026-11-02)


### Bug Fixes

* **ci:** revert code generation change ([#146](https://github.com/andrewheberle/ssh-ca-client/issues/146)) ([02e53dc](https://github.com/andrewheberle/ssh-ca-client/commit/02e53dc4c09ae417f45d487c6933362b910e5674))

## [0.27.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.26.0...v0.27.0) (2026-11-02)


### Features

* remove stale certificates from the SSH agent ([#144](https://github.com/andrewheberle/ssh-ca-client/issues/144)) ([5fcb9c0](https://github.com/andrewheberle/ssh-ca-client/commit/5fcb9c0d6ac1dc7fe2b7b540a086cb68efbccab7))


### Bug Fixes

* **deps:** update module github.com/go-jose/go-jose/v4 to v4.1.7 ([#142](https://github.com/andrewheberle/ssh-ca-client/issues/142)) ([59fad1b](https://github.com/andrewheberle/ssh-ca-client/commit/59fad1b8da86a23964f972c93d81c30ecde635b8))

## [0.26.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.25.4...v0.26.0) (2026-10-27)


### Bug Fixes

* **windows:** load config when registry keys are absent and align GPO value names ([#137](https://github.com/andrewheberle/ssh-ca-client/issues/137)) ([57f28fe](https://github.com/andrewheberle/ssh-ca-client/commit/57f28fe078ec1d4187623cb9ad1c53fd0ac3df20))


### Miscellaneous Chores

* force release v0.26.0 ([#139](https://github.com/andrewheberle/ssh-ca-client/issues/139)) ([da48ef5](https://github.com/andrewheberle/ssh-ca-client/commit/da48ef50dc697f2dc9d5cdfdb68600333d18e91a))

## [0.25.4](https://github.com/andrewheberle/ssh-ca-client/compare/v0.25.3...v0.25.4) (2026-10-25)


### Bug Fixes

* **deps:** update module golang.org/x/crypto to v0.58.0 ([#35](https://github.com/andrewheberle/ssh-ca-client/issues/35)) ([98b775e](https://github.com/andrewheberle/ssh-ca-client/commit/98b775e3cff01cb6830f1c62c4ab3a4a060df6d9))
* **msi:** resolve issue that prevented MSI build being added to last release ([62b507f](https://github.com/andrewheberle/ssh-ca-client/commit/62b507fd0e7bcc562225c475da3e1746a5785f36))

## [0.25.3](https://github.com/andrewheberle/ssh-ca-client/compare/v0.25.2...v0.25.3) (2026-10-25)


### Bug Fixes

* **auth:** log login server error received during shutdown ([#129](https://github.com/andrewheberle/ssh-ca-client/issues/129)) ([c206242](https://github.com/andrewheberle/ssh-ca-client/commit/c2062428fbb0f942f3f403c8f2fde21eebf0d343))
* **deps:** update module github.com/gen2brain/beeep to v0.11.3 ([#125](https://github.com/andrewheberle/ssh-ca-client/issues/125)) ([ad81cf2](https://github.com/andrewheberle/ssh-ca-client/commit/ad81cf227e57876c39364dcad75e3c149722ffde))
* **deps:** update module github.com/knadh/koanf/v2 to v2.4.1 ([#123](https://github.com/andrewheberle/ssh-ca-client/issues/123)) ([11aae0a](https://github.com/andrewheberle/ssh-ca-client/commit/11aae0a67d20d3945b833e5948b5b260222249b6))
* **deps:** update module github.com/oapi-codegen/runtime to v1.8.0 ([#127](https://github.com/andrewheberle/ssh-ca-client/issues/127)) ([43183d6](https://github.com/andrewheberle/ssh-ca-client/commit/43183d6368d7ee43a65d5232ea06169478d25380))

## [0.25.2](https://github.com/andrewheberle/ssh-ca-client/compare/v0.25.1...v0.25.2) (2026-10-16)


### Bug Fixes

* **deps:** update module github.com/go-jose/go-jose/v4 to v4.1.6 ([#120](https://github.com/andrewheberle/ssh-ca-client/issues/120)) ([bab9bef](https://github.com/andrewheberle/ssh-ca-client/commit/bab9bef41d0ae06be2d6e74c883dfddbb6e71e22))

## [0.25.1](https://github.com/andrewheberle/ssh-ca-client/compare/v0.25.0...v0.25.1) (2026-10-14)


### Bug Fixes

* **krl:** allow an installed KRL to be replaced on Windows ([#116](https://github.com/andrewheberle/ssh-ca-client/issues/116)) ([074386e](https://github.com/andrewheberle/ssh-ca-client/commit/074386e9b505e415e39bffd01a0bfead1ca66b8c))

## [0.25.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.24.0...v0.25.0) (2026-10-12)


### Features

* **systemd:** add a user timer to refresh the host KRL ([#109](https://github.com/andrewheberle/ssh-ca-client/issues/109)) ([49244cf](https://github.com/andrewheberle/ssh-ca-client/commit/49244cfd4542aee9700ef58241f9ae7d36417d73))


### Bug Fixes

* **httpclient:** allow 15 seconds for requests to the CA ([#107](https://github.com/andrewheberle/ssh-ca-client/issues/107)) ([d22ea2a](https://github.com/andrewheberle/ssh-ca-client/commit/d22ea2a99a3521bbc5b1eb9a303abbc3300ed3aa))
* **krl:** don't rewrite the output file when the KRL is unchanged ([#108](https://github.com/andrewheberle/ssh-ca-client/issues/108)) ([7f6b730](https://github.com/andrewheberle/ssh-ca-client/commit/7f6b73033e7a71c58dfed9e8d0df6e0126713dd7))

## [0.24.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.23.1...v0.24.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* **api:** migrate to the v4 CA API- #97

### Features

* **api:** migrate to the v4 CA API- [#97](https://github.com/andrewheberle/ssh-ca-client/issues/97) ([7c40e1f](https://github.com/andrewheberle/ssh-ca-client/commit/7c40e1fc484b64e4ca8df8b28e05f7be81df1a98))
* **cli:** implement certificate revocation ([#100](https://github.com/andrewheberle/ssh-ca-client/issues/100)) ([e1d826c](https://github.com/andrewheberle/ssh-ca-client/commit/e1d826c5d4d2e0b7004b795689dd56bcc632a9cd))


### Bug Fixes

* **cert:** don't contact the SSH agent when revoking host certificates ([#101](https://github.com/andrewheberle/ssh-ca-client/issues/101)) ([2e7c05a](https://github.com/andrewheberle/ssh-ca-client/commit/2e7c05ab6cf939016fc1e1f6f4c1c02f8611f7c3))

## [0.23.1](https://github.com/andrewheberle/ssh-ca-client/compare/v0.23.0...v0.23.1) (2026-10-11)


### Bug Fixes

* **deps:** update module golang.org/x/sys to v0.49.0 ([#79](https://github.com/andrewheberle/ssh-ca-client/issues/79)) ([eb33b1a](https://github.com/andrewheberle/ssh-ca-client/commit/eb33b1ae0ff414383c10d893e6333b0acc1c115b))

## [0.23.0](https://github.com/andrewheberle/ssh-ca-client/compare/v0.22.1...v0.23.0) (2026-10-10)


### Features

* **krl:** reject a KRL older than the existing output file ([#88](https://github.com/andrewheberle/ssh-ca-client/issues/88)) ([8f5549d](https://github.com/andrewheberle/ssh-ca-client/commit/8f5549da2ab58e43b563125ecc3bf3d7e31986cc))
* **systemd:** add a timer to refresh the user KRL for sshd ([#92](https://github.com/andrewheberle/ssh-ca-client/issues/92)) ([4544373](https://github.com/andrewheberle/ssh-ca-client/commit/454437308b0b0dc6f3ead8f7e63f323cfa9a5bcd))


### Bug Fixes

* **cli:** report the verified KRL and deprecate krl --force ([#89](https://github.com/andrewheberle/ssh-ca-client/issues/89)) ([da50194](https://github.com/andrewheberle/ssh-ca-client/commit/da50194d5301bfb9e229a4c093e0d6fa5e60595b))
* include the CA's error messages in certificate request errors ([#91](https://github.com/andrewheberle/ssh-ca-client/issues/91)) ([c525807](https://github.com/andrewheberle/ssh-ca-client/commit/c525807a380ddac884eca6174055b37c49151579))
* **krl:** avoid nil pointer panics in Get and VerifyStrict ([#83](https://github.com/andrewheberle/ssh-ca-client/issues/83)) ([f1b6431](https://github.com/andrewheberle/ssh-ca-client/commit/f1b64314f59ceadc6f55b3f4d372e1ee69331f31))
* **krl:** pass context to Get and keep the default HTTP client ([#85](https://github.com/andrewheberle/ssh-ca-client/issues/85)) ([4038c2b](https://github.com/andrewheberle/ssh-ca-client/commit/4038c2b987f174a5700edef2af1eeef745c9d5a2))
* **krl:** verify the signature before parsing the KRL ([#86](https://github.com/andrewheberle/ssh-ca-client/issues/86)) ([b771164](https://github.com/andrewheberle/ssh-ca-client/commit/b7711645ff5f0012ca1d339ffc2fa1a4691c7a8d))
* **policy:** describe the trusted CA as required ([#90](https://github.com/andrewheberle/ssh-ca-client/issues/90)) ([b960c3e](https://github.com/andrewheberle/ssh-ca-client/commit/b960c3e658a7011ea351ce222c11633c243af169))

## [0.22.1](https://github.com/andrewheberle/ssh-ca-client/compare/v0.22.0...v0.22.1) (2026-10-09)


### Bug Fixes

* **deps:** update module github.com/knadh/koanf/v2 to v2.3.8 ([#65](https://github.com/andrewheberle/ssh-ca-client/issues/65)) ([c6deab6](https://github.com/andrewheberle/ssh-ca-client/commit/c6deab61ee4ccc02124f095d1095391a4ece03bd))
