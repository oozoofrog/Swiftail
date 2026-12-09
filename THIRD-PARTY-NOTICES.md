# Third-party notices

Swiftail's code is licensed under `LICENSE` (BSD-3-Clause). Some modules and tests port rules, test vectors, or selected functions from the upstream projects below to Swift. Because Swift source files in this repository do not carry comments, this document records the adapted sources, copyright notices, and original license texts.

The Swiftail library (`Sources/`) has no external package dependencies. The Go test tools in `Tools/interop` fetch the Go modules listed under "Test tool dependencies" at build time. The repository does not contain that code, with one exception. `Tools/interop/internal/testcontrol` is an adapted copy of Tailscale's test control server.

## Adapted code

| Source | License | Use |
| --- | --- | --- |
| Tailscale (`tailscale.com`) | BSD-3-Clause | Rules and selected functions for the control protocol, DERP, magicsock, Tailnet Lock, DNS, and certificate issuance. The copy in `Tools/interop/internal/testcontrol` |
| Go standard library and `golang.org/x/net` | BSD-3-Clause | edwards25519 operations, JSON encoding rules, DNS name resolution |
| wireguard-go (`github.com/tailscale/wireguard-go`) | MIT | Rules for WireGuard timers and the replay protection window |
| `github.com/fxamacker/cbor` | MIT | Validation rules for CBOR decoding in `SwiftailTKA` |
| `gvisor.dev/gvisor` | Apache-2.0 | TCP RST rules (`pkg/tcpip/transport/tcp/protocol.go` `replyWithReset`) in `SwiftailEngine` and TCP behavior/option constants in `SwiftailNetstack` |

## Adapted files and copyright notices

- **Tailscale (`tailscale.com` v1.104.6–v1.104.7, BSD-3-Clause — `Copyright (c) Tailscale Inc & contributors` / `Copyright (c) Tailscale Inc & AUTHORS`)**:
  `SwiftailBase` (`types/key`), `SwiftailIO` (`util/backoff`, `net/tsaddr`, TLS expected cert verification), `SwiftailDERP` (`derp`, `derphttp`, `wgengine/magicsock/derp.go`), `SwiftailMagicsock` (`disco`, `net/stun`, `net/netcheck`, `wgengine/magicsock`), `SwiftailControl` (`tailcfg`, `control/controlbase`, `control/controlhttp`, `control/controlclient`, `control/ts2021`, `ipn/ipnlocal/tailnet-lock.go`, `types/key/nl.go`, `tka/sig.go`), `SwiftailTKA` (`tka`), `SwiftailEngine` (`net/routemanager`, `wgengine/filter`, `net/packet`, `net/dns/resolver`, `util/dnsname`, `ipn/ipnlocal`), `Swiftail` (`derphttp_client.go`, `tailcfg.go`, `netcheck.go`), `SwiftailCertificates` (`atomicfile/atomicfile.go`), `SwiftailPairing` (`client/tailscale/keys.go`, `cmd/get-authkey`, `tailcfg.CheckTag`), and Go comparison test fixtures (`SwiftailControlTests`, `SwiftailCryptoTests`, `SwiftailDERPTests`, `SwiftailEngineTests`, `SwiftailInteropTests`, `SwiftailIOTests`, `SwiftailMagicsockTests`, `SwiftailTKATests`, `SwiftailTests`).
- **Go standard library (`1.27.3`), `golang.org/x/net` (`v0.60.0`), `golang.org/x/crypto` (`v0.58.0`), `golang.org/x/oauth2` (`v0.37.0`), and `filippo.io/edwards25519` (`v1.2.0`) (BSD-3-Clause — `Copyright (c) 2009 / 2010 / 2014 / 2016 / 2017 / 2024 The Go Authors`)**:
  `SwiftailCrypto` (`crypto/internal/fips140/edwards25519`, `argon2`, `ed25519`), `SwiftailEngine` (`golang.org/x/net/dns/dnsmessage`), `SwiftailCertificates` (`encoding/json/encode.go`), `SwiftailIO` (hostname matching rules), and `SwiftailPairing` (`golang.org/x/oauth2/internal/token.go`).
- **`github.com/hdevalence/ed25519consensus` (`v0.2.0`, BSD-3-Clause — `Copyright 2016 The Go Authors`, `Copyright 2016 Henry de Valence`, clause 3 names `Google Inc.`)**:
  `SwiftailCrypto` (`Ed25519Verification`, ZIP-215 Ed25519 verification procedure following `ed25519.go` `Verify`).
- **`github.com/tailscale/wireguard-go` (`v0.0.0-20261106233718-9e0ab45c16ca`, MIT — `Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.`)**:
  `SwiftailWireGuard` (`device/`, `replay/`, `ratelimiter/`, `tai64n/`), `SwiftailIO` (`tun/tun_darwin.go` behavior), and `SwiftailWireGuardTests` (`CookieTests`, `RateLimiterTests`, `ReplayFilterTests`, `TAI64NTests`).
- **`github.com/fxamacker/cbor` (`v2.9.3`, MIT — `Copyright (c) 2019-present Faye Amacker`)**:
  `SwiftailTKA` (`valid.go` and `decode.go` CBOR well-formedness and structure decoding validation rules).
- **`gvisor.dev/gvisor` (`v0.0.0-20230927004350-cbd86285d259`, Apache-2.0 — `Copyright 2018 The gVisor Authors`)**:
  `SwiftailEngine` (`pkg/tcpip/transport/tcp/protocol.go` `replyWithReset` TCP RST response rules) and `SwiftailNetstack` (TCP state/option rules).

### Tailscale

```
BSD 3-Clause License

Copyright (c) 2020 Tailscale Inc & contributors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### Go standard library, `golang.org/x/net`

```
Copyright 2009 The Go Authors.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google LLC nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

### wireguard-go

The adapted modules and tests carry the copyright notice `Copyright (C) 2017-2023 WireGuard LLC. All Rights Reserved.`

```
Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### fxamacker/cbor

```
MIT License

Copyright (c) 2019-present Faye Amacker

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### gvisor.dev/gvisor

Licensed under the Apache License, Version 2.0 (`Copyright 2018 The gVisor Authors`, https://www.apache.org/licenses/LICENSE-2.0). Use in `SwiftailEngine` reproduces the RFC 9293 `replyWithReset` rule from `pkg/tcpip/transport/tcp/protocol.go`.

## Test tool dependencies

These are the direct dependencies in `Tools/interop/go.mod`. The build fetches them at build time. Their source code is absent from this repository. Each module's `LICENSE` file specifies its license.

| Module | License |
| --- | --- |
| `tailscale.com` | BSD-3-Clause |
| `github.com/tailscale/wireguard-go` | MIT |
| `golang.org/x/net` | BSD-3-Clause |
| `golang.org/x/oauth2` | BSD-3-Clause |
| `filippo.io/edwards25519` | BSD-3-Clause |
| `github.com/hdevalence/ed25519consensus` | BSD-3-Clause |
| `github.com/miekg/dns` | BSD-3-Clause |
| `github.com/letsencrypt/pebble/v2` | MPL-2.0 |
| `github.com/letsencrypt/challtestsrv` | MPL-2.0 |
