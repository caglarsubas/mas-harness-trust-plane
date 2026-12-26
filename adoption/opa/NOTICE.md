# external.opa-engine (Open Policy Agent 1.23.3): licence and notice review

Pinned 2026-12-23T19:27:00Z for Linux AMD64 (TRUST-SAFE-ADOPT-PINS-001). OPA's own code is Apache-2.0
(LICENSE, 11,358 B, sha256 c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08). This record ships, installs and selects nothing.

| Artifact | Licence | Basis | Licence files |
| --- | --- | --- | --- |
| opa-1.23.3-static.index.json | Apache-2.0 AND BSD-3-Clause AND MIT AND MPL-2.0 | its linux/amd64 image; the same union | none in the file |
| opa-1.23.3-static.linux-amd64.manifest.json | Apache-2.0 AND BSD-3-Clause AND MIT AND MPL-2.0 | its two layers; the same union | none in the file |
| opa-1.23.3-static.linux-amd64.layer-1.tar.gz | MIT AND MPL-2.0 | the two base packages; declared, text not read | none in the file |
| opa-1.23.3-static.linux-amd64.layer-2.tar.gz | Apache-2.0 AND BSD-3-Clause AND MIT AND MPL-2.0 | holds only the OPA binary; the same union | none in the file |
| opa_linux_amd64_static | Apache-2.0 AND BSD-3-Clause AND MIT AND MPL-2.0 | union of OPA's own code (Apache-2.0, text c6596eb7), its 84 module rows and the Go standard library | none in the file |

The image holds no licence text, for OPA or for its base packages.

## Conditions for the packet that ships the image or the binary

From review round 1, word for word but for one internal name in A5:

| Id | Module | Condition | Licence file |
| --- | --- | --- | --- |
| A1 | github.com/klauspost/compress | Reproduce the whole LICENSE file (all sections and copyright lines) in the OPA asset's third-party notices, as BSD-3-Clause and MIT require for binary redistribution. If gzhttp is linked into OPA, the Apache-2.0 text goes with it (4a); NOTICE check per F-5. No endorsement use of contributor names. | LICENSE (sha256 0d9e582ee4bff57bf1189c9e514e6da7ce277f9cd3bc2d488b22fbb39a6d87cf, 16733 B) |
| A2 | go.yaml.in/yaml/v3 | Reproduce the LICENSE (MIT notice with its copyright lines, and the Apache-2.0 notice) in the OPA asset's third-party notices. Include an Apache-2.0 licence copy (4a). NOTICE check per F-5. | LICENSE (sha256 d18f6323b71b0b768bb5e9616e36da390fbd39369a81807cca352de4e4e6aa0b, 2151 B) |
| A5 | github.com/hashicorp/golang-lru/v2 | The module is compiled into the OPA binary, which is Executable Form (MPL 3.2). The asset must say how recipients can get the Source Code Form of golang-lru v2.0.7, for example a notice naming the module and version or the module zip shipped beside the asset, and must not restrict their rights to it. The copyleft covers the module's files only; OPA and our code stay a Larger Work (3.3). Keep the MPL-2.0 notice in third-party notices. Do not modify the module. | LICENSE (sha256 6c7088eb877b5d7e6e0e9d27e822ea25fcda2e83f9eba59bb5f1418a656796e0, 15957 B) |
| B1 | github.com/dustin/go-humanize | MIT notice (copyright line + permission notice) in third-party notices. | LICENSE (sha256 a973b4498c13eb74baa2a8e5c351426a6826f2fcdd909916dbe53ee2e755fd71, 1136 B) |
| B2 | github.com/munnerz/goautoneg | Reproduce the copyright line, conditions and disclaimer in the binary's notices; no endorsement use. | LICENSE (sha256 aa1376b9bc5dea6f30cdefde40c176a254f247d2814d0a9929395138631b2ae0, 1546 B) |
| B3 | github.com/opencontainers/go-digest | Apache-2.0 licence copy in notices (4a); NOTICE check per F-5. | LICENSE (sha256 aceb55133c41c50c2e170c5918e301fe74f592d0f28724bf2f7a7bfdcff1fc5f, 10801 B) |
| B4 | github.com/sergi/go-diff | MIT notice in third-party notices. | LICENSE (sha256 27d7f7a027a2ba48083cc7912e5146629de65718ddac8ce006c08eb411508b52, 1091 B) |
| B5 | golang.org/x/net | Reproduce the notice in binary notices; no endorsement use. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B6 | golang.org/x/sync | As B5. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B7 | golang.org/x/sys | As B5. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B8 | golang.org/x/term | As B5. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B9 | golang.org/x/text | As B5. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B10 | golang.org/x/time | As B5. | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| B11 | google.golang.org/protobuf | As B5. | LICENSE (sha256 4835612df0098ca95f8e7d9e3bffcb02358d435dbb38057c844c99d7f725eb20, 1479 B) |
| B12 | github.com/xeipuuv/gojsonpointer | Apache-2.0 licence copy in notices (4a); there is no NOTICE member in the archive. | LICENSE-APACHE-2.0.txt (sha256 745f8f53e61ad2f8463a27b77aac1636dc3a121ed8bd841e82397226fdcb4bae, 11338 B) |
| B13 | github.com/xeipuuv/gojsonreference | As B12. | LICENSE-APACHE-2.0.txt (sha256 745f8f53e61ad2f8463a27b77aac1636dc3a121ed8bd841e82397226fdcb4bae, 11338 B) |

13 OpenTelemetry modules share one licence text (LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B)).
It holds two licences: Apache-2.0 and, after it, the Go project's BSD-3-Clause notice. Reproduce the whole text in the
binary's notices; no endorsement use. The question about a NOTICE file below covers them too.

The Go standard library and runtime are compiled in (BSD-3-Clause): reproduce their notice in the binary's notices; no
endorsement use. The text was read from Go 1.26.7, not from 1.27.5. Read there: LICENSE and PATENTS, as listed below.

NOTICE files (F-5), from the file listing of each module's source at the pinned version:

| Module | NOTICE file | What follows |
| --- | --- | --- |
| github.com/klauspost/compress v1.20.5 | none, 528 files listed | no NOTICE duty |
| go.yaml.in/yaml/v3 v3.0.6 | NOTICE (sha256 f6c2dd3a67b576eafb89b80200b8b1627230bf3821a0c14cb99a22ac19107d00, 560 B) | it travels with the binary (Apache-2.0, 4(d)) |
| github.com/opencontainers/go-digest v1.0.0 | none, 21 files listed | no NOTICE duty |

The archives of xeipuuv/gojsonpointer and xeipuuv/gojsonreference hold none (B12, B13). Nobody checked the other 35
components under Apache-2.0 for a NOTICE file, OPA itself among them. Condition: the packet that ships the image or the
binary first looks for a NOTICE file in the source of each at its pinned version, and passes on every one it finds
(Apache-2.0, 4(d)). The 35:

- github.com/dgraph-io/badger/v4 v4.9.6
- github.com/dgraph-io/ristretto/v2 v2.2.0
- github.com/go-logr/logr v1.4.4
- github.com/go-logr/stdr v1.2.2
- github.com/google/flatbuffers v25.2.10+incompatible
- github.com/open-policy-agent/opa v1.23.3
- github.com/opencontainers/image-spec v1.1.1
- github.com/prometheus/client_golang v1.25.0
- github.com/prometheus/client_model v0.6.3
- github.com/prometheus/common v0.72.0
- github.com/prometheus/procfs v0.22.0
- github.com/reeflective/readline v1.3.0
- github.com/spf13/cobra v1.10.2
- github.com/tetratelabs/wazero v1.12.0
- github.com/yashtewari/glob-intersection v0.2.0
- go.opentelemetry.io/auto/sdk v1.2.1
- go.opentelemetry.io/contrib/bridges/prometheus v0.72.0
- go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.72.0
- go.opentelemetry.io/otel v1.47.0
- go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc v1.47.0
- go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp v1.47.0
- go.opentelemetry.io/otel/exporters/otlp/otlptrace v1.47.0
- go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc v1.47.0
- go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp v1.47.0
- go.opentelemetry.io/otel/log v1.47.0
- go.opentelemetry.io/otel/metric v1.47.0
- go.opentelemetry.io/otel/sdk v1.47.0
- go.opentelemetry.io/otel/sdk/metric v1.47.0
- go.opentelemetry.io/otel/trace v1.47.0
- go.opentelemetry.io/proto/otlp v1.11.1
- google.golang.org/genproto/googleapis/api v0.0.0-20260928230214-8a89bd6388cc
- google.golang.org/genproto/googleapis/rpc v0.0.0-20260928230214-8a89bd6388cc
- google.golang.org/grpc v1.85.0
- gopkg.in/ini.v1 v1.68.0
- oras.land/oras-go/v2 v2.7.0

klauspost/compress also has nine licence files in subfolders. The pinned binary names packages of five of those
folders, so gzhttp is linked (condition A1). Their licence files were listed, not read. The packet that ships OPA
reads these five and adds what the top LICENSE lacks:

| Member | git blob | Bytes |
| --- | --- | --- |
| gzhttp/LICENSE | df6192d36f223a65e07684347fe78098e36ee661 | 11361 |
| internal/snapref/LICENSE | 6050c10f4c8b4c22f50c83715f44f12419f763be | 1486 |
| s2/LICENSE | 1d2d645bd939f41c9cab546396cbb0e644f9069b | 1538 |
| snappy/LICENSE | 6050c10f4c8b4c22f50c83715f44f12419f763be | 1486 |
| zstd/internal/xxhash/LICENSE.txt | 24b53065f40b5d7d277a64375956ec19cb2123c5 | 1068 |

Not named in the binary: internal/lz4ref, snappy/xerial and the two folders under s2/cmd/internal.
The module's licence above rests on its top LICENSE, which review round 1 read (A1).

## Base packages of the image

Declared in the image's package record. Text not read: the image holds none.

| Package | Version | Licence |
| --- | --- | --- |
| wolfi-baselayout | 20230201-r31 | MIT |
| ca-certificates-bundle | 20261118-r0 | MPL-2.0 AND MIT |

From review round 2, word for word. "This packet" is TRUST-SAFE-ADOPT-PINS-001:

| Id | Package | Condition |
| --- | --- | --- |
| B1 | wolfi-baselayout | This packet: record the licence as declared, not as read from a text. Packet that mirrors, ships or passes on the image: first obtain the package's MIT text with its copyright line from the package source and put it in the notices; if it cannot be found, stop and settle the row again. |
| B2 | ca-certificates-bundle | This packet: record the licence as declared, not as read from a text. Packet that mirrors, ships or passes on the image: first obtain the MIT text with its copyright line and the MPL-2.0 text from the package source, put both in the notices, and tell recipients where the source of the MPL-2.0 part can be obtained. |

From the review's licence form, word for word:

- B1 wolfi-baselayout (MIT) and B2 ca-certificates-bundle (MPL-2.0 AND MIT): "declared, text not read". Whoever mirrors, ships or passes on the image gets the texts first, and stops if they cannot be found.
- Go standard library and runtime 1.27.5, compiled into OPA: BSD-3-Clause, read from Go 1.26.7 (LICENSE 911f8f57, PATENTS 96f408bf), not from 1.27.5. The pinned golang.org/x/net v0.64.0 carries the same LICENSE bytes.
- The OPA binary, its layer, the manifest and the index: Apache-2.0 AND BSD-3-Clause AND MIT AND MPL-2.0, derived.

## Go modules compiled into the binary

| Module | Version | Licence | Licence text read |
| --- | --- | --- | --- |
| github.com/agnivade/levenshtein | v1.2.2 | MIT | License.txt (sha256 911d0fb30ff3345e4df60da21c2f2340a69bd98c0e3d1e79d27ae6177ebeb617, 1083 B) |
| github.com/beorn7/perks | v1.0.1 | MIT | LICENSE (sha256 0db7c9ebb3717e526f34f87dd1ee8bc77d36846e29cb0cec9246f7138fbe962b, 1058 B) |
| github.com/cenkalti/backoff/v5 | v5.0.3 | MIT | LICENSE (sha256 5c0476add4c38b55d0ed5ac11b85e00c38f26e1caee20dfe3ab58190103d1fbc, 1077 B) |
| github.com/cespare/xxhash/v2 | v2.3.0 | MIT | LICENSE.txt (sha256 f566a9f97bacdaf00d9f21dd991e81dc11201c4e016c86b470799429a1c9a79c, 1068 B) |
| github.com/clipperhouse/displaywidth | v0.10.0 | MIT | LICENSE (sha256 fcdcc889a11c39c73d36019b838af41b418eb7811af12b746ace40c3074bb96c, 1069 B) |
| github.com/clipperhouse/uax29/v2 | v2.6.0 | MIT | LICENSE (sha256 07e9e3daaccc707c9b7d535ed1405a65d37919fdd42197fe55e68820e974688c, 1069 B) |
| github.com/dgraph-io/badger/v4 | v4.9.6 | Apache-2.0 | LICENSE (sha256 a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9, 10173 B) |
| github.com/dgraph-io/ristretto/v2 | v2.2.0 | Apache-2.0 | LICENSE (sha256 a6cba85bc92e0cff7a450b1d873c0eaa2e9fc96bf472df0247a26bec77bf3ff9, 10173 B) |
| github.com/dustin/go-humanize | v1.0.1 | MIT | LICENSE (sha256 a973b4498c13eb74baa2a8e5c351426a6826f2fcdd909916dbe53ee2e755fd71, 1136 B) |
| github.com/fatih/color | v1.18.0 | MIT | LICENSE.md (sha256 de95ed802d2f90e3c72cb3c9a927cca5f2aec234a3ef1250232db0f8178b2d93, 1079 B) |
| github.com/felixge/httpsnoop | v1.1.0 | MIT | LICENSE.txt (sha256 8108e14b5cb2b6bcd51583d3849ef0c2b5c4de61758256c20308bc70d1775dbb, 1101 B) |
| github.com/fsnotify/fsnotify | v1.10.1 | BSD-3-Clause | LICENSE (sha256 2dfbe6d2b5eb18b55148f3805d88648a09e0d17e38428123259afb08c8996e37, 1531 B) |
| github.com/go-logr/logr | v1.4.4 | Apache-2.0 | LICENSE (sha256 b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1, 11357 B) |
| github.com/go-logr/stdr | v1.2.2 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/gobwas/glob | v1.1.0 | MIT | LICENSE (sha256 e4d63d6f9b65f053ce5beb8c5225a83c7be73010cef4fb849aca0c52d92b9236, 1081 B) |
| github.com/google/flatbuffers | v25.2.10+incompatible | Apache-2.0 | LICENSE (sha256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30, 11358 B) |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | LICENSE (sha256 0a8d61ed3cbfd5312326e8126c31ce9c627a283adc99131b56896d29ada04b2d, 1480 B) |
| github.com/grpc-ecosystem/grpc-gateway/v2 | v2.31.0 | BSD-3-Clause | LICENSE (sha256 a15b1d1b168954c92ff7fb1620382418f7c72f4f4d251ee791d1098ad68ab0c4, 1511 B) |
| github.com/hashicorp/golang-lru/v2 | v2.0.7 | MPL-2.0 | LICENSE (sha256 6c7088eb877b5d7e6e0e9d27e822ea25fcda2e83f9eba59bb5f1418a656796e0, 15957 B) |
| github.com/huandu/go-clone | v1.7.3 | MIT | LICENSE (sha256 8f6e990c00ce758b8d2876117579932cf0ae6866f6c768f4c523092b50de4d3b, 1070 B) |
| github.com/huandu/go-sqlbuilder | v1.44.1 | MIT | LICENSE (sha256 edabe6348ddc0053285a8f8b3ee18a7784d11cb5dc9231d1d85148b22814845a, 1070 B) |
| github.com/huandu/xstrings | v1.4.0 | MIT | LICENSE (sha256 d298ca9d57c94e16547637f1d7122481ecdb83932c9b901fac349c4c382b82eb, 1075 B) |
| github.com/klauspost/compress | v1.20.5 | BSD-3-Clause AND Apache-2.0 AND MIT | LICENSE (sha256 0d9e582ee4bff57bf1189c9e514e6da7ce277f9cd3bc2d488b22fbb39a6d87cf, 16733 B) |
| github.com/lestrrat-go/blackmagic | v1.0.4 | MIT | LICENSE (sha256 b9b5b03485eb7446da7ecad22178664a53c7fcecceb74d69f905819a807d710e, 1068 B) |
| github.com/lestrrat-go/dsig | v1.4.0 | MIT | LICENSE (sha256 e3b1f8ee1abc27b58f28372cbcb539168766d6de71bcebad4146b8d05ba408e1, 1068 B) |
| github.com/lestrrat-go/httpcc | v1.0.1 | MIT | LICENSE (sha256 d5c8d4935994cfcfbc53d12fe756b28316858736d6e0a61acaff5fe4a84fca12, 1068 B) |
| github.com/lestrrat-go/httprc/v3 | v3.0.6 | MIT | LICENSE (sha256 4f4b72f6680d92713562d527612f6b016a0d50c5b47e6b5d39f177bb23d8ce52, 1065 B) |
| github.com/lestrrat-go/jwx/v3 | v3.4.0 | MIT | LICENSE (sha256 0c4868a07b1c2dbb67c75767b4f1b2936c392d02ca2c7ee9827cac1a9d60ab1d, 1076 B) |
| github.com/lestrrat-go/option/v2 | v2.0.0 | MIT | LICENSE (sha256 b9b5b03485eb7446da7ecad22178664a53c7fcecceb74d69f905819a807d710e, 1068 B) |
| github.com/mattn/go-colorable | v0.1.14 | MIT | LICENSE (sha256 88a2379b3ca34bf5c57127aff9dcb802bbb60ece0805cdbda65b3bd115f971d9, 1085 B) |
| github.com/mattn/go-isatty | v0.0.20 | MIT | LICENSE (sha256 08eab1118c80885fa1fa6a6dd7303f65a379fcb3733e063d20d1bbc2c76e6fa1, 1099 B) |
| github.com/mattn/go-runewidth | v0.0.19 | MIT | LICENSE (sha256 88a2379b3ca34bf5c57127aff9dcb802bbb60ece0805cdbda65b3bd115f971d9, 1085 B) |
| github.com/munnerz/goautoneg | v0.0.0-20191010083416-a7dc8b61c822 | BSD-3-Clause | LICENSE (sha256 aa1376b9bc5dea6f30cdefde40c176a254f247d2814d0a9929395138631b2ae0, 1546 B) |
| github.com/olekukonko/cat | v0.0.0-20250911104152-50322a0618f6 | MIT | LICENSE (sha256 6b2a3fd39696e823479c310d353d30ba32d3c3de7c975c6b5d0718b989082099, 1068 B) |
| github.com/olekukonko/errors | v1.2.0 | MIT | LICENSE (sha256 6b2a3fd39696e823479c310d353d30ba32d3c3de7c975c6b5d0718b989082099, 1068 B) |
| github.com/olekukonko/ll | v0.1.6 | MIT | LICENSE (sha256 6b2a3fd39696e823479c310d353d30ba32d3c3de7c975c6b5d0718b989082099, 1068 B) |
| github.com/olekukonko/tablewriter | v1.1.5 | MIT | LICENSE.md (sha256 0583acca2b32a7e4f7bc2d98422b2f55097333273731b3ba2a16d66f9e422744, 1058 B) |
| github.com/opencontainers/go-digest | v1.0.0 | Apache-2.0 | LICENSE (sha256 aceb55133c41c50c2e170c5918e301fe74f592d0f28724bf2f7a7bfdcff1fc5f, 10801 B) |
| github.com/opencontainers/image-spec | v1.1.1 | Apache-2.0 | LICENSE (sha256 b0a3f39513927db306adabea11d14c23f079d4febcea241d123a68d1a0d45418, 10767 B) |
| github.com/prometheus/client_golang | v1.25.0 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/prometheus/client_model | v0.6.3 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/prometheus/common | v0.72.0 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/prometheus/procfs | v0.22.0 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/reeflective/readline | v1.3.0 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| github.com/rivo/uniseg | v0.4.7 | MIT | LICENSE.txt (sha256 a59885f5f0f3b3c07cf9444db5fe399b6f0791eac82055f7b85cc65500551039, 1072 B) |
| github.com/sergi/go-diff | v1.4.5 | MIT | LICENSE (sha256 27d7f7a027a2ba48083cc7912e5146629de65718ddac8ce006c08eb411508b52, 1091 B) |
| github.com/sirupsen/logrus | v1.10.2 | MIT | LICENSE (sha256 51a0c9ec7f8b7634181b8d4c03e5b5d204ac21d6e72f46c313973424664b2e6b, 1082 B) |
| github.com/spf13/cobra | v1.10.2 | Apache-2.0 | LICENSE.txt (sha256 5e3400b93bbb099e83e52bab885e7441750673c21f97988ca3f1240639b63283, 10140 B) |
| github.com/spf13/pflag | v1.1.0 | BSD-3-Clause | LICENSE (sha256 b8514c577c1c4b46cee454d5a882b15fa411e72c5bd7f801f241591789fce61a, 1531 B) |
| github.com/tetratelabs/wazero | v1.12.0 | Apache-2.0 | LICENSE (sha256 c46f033d017a5af71a1de0105ec56c41bd47f81a0bbdf779fffe316336dc7c1f, 11349 B) |
| github.com/valyala/fastjson | v1.6.10 | MIT | LICENSE (sha256 424ae79c5b44daa99a297005ec06496f7631fcf7a3134a1704d5a689b6a4734e, 1088 B) |
| github.com/vektah/gqlparser/v2 | v2.5.64 | MIT | LICENSE (sha256 a97fb9b3f8513f978fd2efd5428937f73caf5747d0e9cc09e2190a4fd5e0a1f5, 1066 B) |
| github.com/xeipuuv/gojsonpointer | v0.0.0-20190905194746-02993c407bfb | Apache-2.0 | LICENSE-APACHE-2.0.txt (sha256 745f8f53e61ad2f8463a27b77aac1636dc3a121ed8bd841e82397226fdcb4bae, 11338 B) |
| github.com/xeipuuv/gojsonreference | v0.0.0-20180127040603-bd5ef7bd5415 | Apache-2.0 | LICENSE-APACHE-2.0.txt (sha256 745f8f53e61ad2f8463a27b77aac1636dc3a121ed8bd841e82397226fdcb4bae, 11338 B) |
| github.com/yashtewari/glob-intersection | v0.2.0 | Apache-2.0 | LICENSE (sha256 b40930bbcf80744c86c46a12bc9da056641d722716c378f5659b9e555ef833e1, 11357 B) |
| go.opentelemetry.io/auto/sdk | v1.2.1 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| go.opentelemetry.io/contrib/bridges/prometheus | v0.72.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp | v0.72.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetricgrpc | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/exporters/otlp/otlptrace | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/log | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/metric | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/sdk/metric | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/sdk | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel/trace | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/otel | v1.47.0 | Apache-2.0 AND BSD-3-Clause | LICENSE (sha256 1ae07514be1d7bb33f0698f8d91fb51b8b9fe1463157ec1c72081a49b9bc6f40, 12892 B) |
| go.opentelemetry.io/proto/otlp | v1.11.1 | Apache-2.0 | LICENSE (sha256 c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4, 11357 B) |
| go.yaml.in/yaml/v3 | v3.0.6 | MIT AND Apache-2.0 | LICENSE (sha256 d18f6323b71b0b768bb5e9616e36da390fbd39369a81807cca352de4e4e6aa0b, 2151 B) |
| golang.org/x/net | v0.64.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| golang.org/x/sync | v0.25.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| golang.org/x/sys | v0.50.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| golang.org/x/term | v0.48.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| golang.org/x/text | v0.44.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| golang.org/x/time | v0.16.0 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) |
| google.golang.org/genproto/googleapis/api | v0.0.0-20260928230214-8a89bd6388cc | Apache-2.0 | LICENSE (sha256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30, 11358 B) |
| google.golang.org/genproto/googleapis/rpc | v0.0.0-20260928230214-8a89bd6388cc | Apache-2.0 | LICENSE (sha256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30, 11358 B) |
| google.golang.org/grpc | v1.85.0 | Apache-2.0 | LICENSE (sha256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30, 11358 B) |
| google.golang.org/protobuf | v1.36.12 | BSD-3-Clause | LICENSE (sha256 4835612df0098ca95f8e7d9e3bffcb02358d435dbb38057c844c99d7f725eb20, 1479 B) |
| gopkg.in/ini.v1 | v1.68.0 | Apache-2.0 | LICENSE (sha256 f6918bd93ffe07f4b2c61b8287c32cb3122e08aed0be50f1c7d0eddc87877a8f, 10253 B) |
| gopkg.in/natefinch/lumberjack.v2 | v2.2.1 | MIT | LICENSE (sha256 9622cbfd055d92991dcf523a256840424cc6356eab93beb4a93a973dec046492, 1077 B) |
| oras.land/oras-go/v2 | v2.7.0 | Apache-2.0 | LICENSE (sha256 eccb04b94c71454ea03f00ecb518b997952c4f2f23aca50baab98230f5c8dc00, 11343 B) |
| Go standard library and runtime | 1.27.5 | BSD-3-Clause | LICENSE (sha256 911f8f5782931320f5b8d1160a76365b83aea6447ee6c04fa6d5591467db9dad, 1453 B) and PATENTS (sha256 96f408bfae65bf137fc2525d3ecb030271c50c1e90799f87abf8846d8dd505cc, 1303 B), both of Go 1.26.7 |

## Licence policy

This record states licences. It does not claim that the licence policy admits these artifacts. The policy is
legal/third-party-license-policy.yaml 0.3.0 with its amendments LIC-HOST-A1 and LIC-HOST-A2, in the repository that
holds the packet.
Every term of this record is one that the policy allows by default. One row is open for the packet that registers the
module: the catalogue's row for external.opa-engine names Apache-2.0 only, while this record shows Apache-2.0 AND
BSD-3-Clause AND MIT AND MPL-2.0.

## Notes

- linux/arm64 is named by the index and was never read. It is not pinned.
- The image's configuration object was read: user 1000:1000, entrypoint /opa.
- The files exist on one machine only. No signature was verified.
