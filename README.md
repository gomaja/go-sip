# go-sip

Go library for building high-performance SIP services, clients, servers, stateful proxies, and dialogs.

## Installation

```sh
go get github.com/gomaja/go-sip
```

## Capabilities

- SIP message parser and serializer (RFC 3261)
- Stateful client and server transaction layers (RFC 3261, RFC 6026)
- Transports: UDP, TCP, TLS, WS, WSS
- Symmetric response routing (RFC 3581) and DNS resolution (RFC 3263)
- User Agent (`UA`), `Client`, `Server`, and `DialogClientSession` / `DialogServerSession` primitives
- Digest authentication helpers and in-memory test utilities (`siptest`)

## Quick Start

```go
package main

import (
	"context"
	"log"

	gosip "github.com/gomaja/go-sip"
	"github.com/gomaja/go-sip/sip"
)

func main() {
	ua, err := gosip.NewUA()
	if err != nil {
		log.Fatal(err)
	}
	defer ua.Close()

	srv, err := gosip.NewServer(ua)
	if err != nil {
		log.Fatal(err)
	}

	srv.OnInvite(func(req *sip.Request, tx sip.ServerTransaction) {
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		_ = tx.Respond(res)
	})

	if err := srv.ListenAndServe(context.Background(), "udp", "127.0.0.1:5060"); err != nil {
		log.Fatal(err)
	}
}
```

## Packages

- `github.com/gomaja/go-sip` (`gosip`): User Agent, client, server, and dialog management.
- `github.com/gomaja/go-sip/sip`: Core SIP protocol types, parser, transports, and transaction state machines.
- `github.com/gomaja/go-sip/siptest`: Recording and request/response helpers for unit and integration tests.
- `example/`: Standalone client, register, and stateful proxy examples.

## License

BSD 2-Clause License. See [LICENSE](LICENSE).
