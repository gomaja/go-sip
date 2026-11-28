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

	srv.OnInvite(func(ctx context.Context, req *sip.Request, tx sip.ServerTransaction) error {
		res := sip.NewResponseFromRequest(req, sip.StatusOK, "OK", nil)
		return tx.Respond(res)
	})

	if err := srv.ListenAndServe(context.Background(), "udp", "127.0.0.1:5060"); err != nil {
		log.Fatal(err)
	}
}
```

## Server lifecycle

Request handlers receive a context and return an error. The context is canceled
when shutdown begins or the transaction terminates. Register middleware with
`Server.UseRequest` and `Server.UseResponse`; a response middleware error prevents
that response from being sent. Middleware also observes automatic transaction
responses and retransmissions; each invocation receives a fresh response clone.
Stateless responses can have a nil request. Middleware must return promptly;
automatic response middleware must not synchronously send on the same transaction
connection. Handler errors are logged by the server.

Call `Server.Shutdown(ctx)` to stop inbound admission and drain handlers and
server transactions. Call `UserAgent.Shutdown(ctx)` to drain the entire user agent,
including client transactions, and release its transports. A deadline forces
remaining resources to close. `Close` provides immediate cleanup.

`WithUserAgentProduct`, `WithServerAllow`, and `WithServerSupported` configure
product and capability headers. Default 405 responses always include `Allow`.
`WithClientOutboundProxy` prepends a loose route outside dialogs; dialog route
sets remain authoritative. Dialog request options `WithDialogTransport` and
`WithDialogFlow` select a transport or an existing bound flow.

## Digest authentication

Digest authentication selects SHA-512-256 before SHA-256. Legacy MD5 requires
`DigestAuth.AllowMD5` (or `AnswerOptions.AllowMD5`) explicitly. Use
`Client.DoDigestAuth` to retry a challenged request, and `DialogUA.DigestAuth` for
subsequent dialog requests. `WaitAnswer` also accepts credentials in its
`AnswerOptions`.

`DigestClient.Apply` signs the finalized Request-URI, so route planning must
precede signing. Reuse a `DigestClient` for the lifetime of its authentication
sessions to preserve atomic nonce counts. `DigestVerifier` provides expiring,
bounded nonce storage, body integrity checking, constant-time digest comparison,
and nonce-count replay protection. Its default challenges advertise SHA-512-256
and SHA-256; applications supply their credential lookup to `Verify`.

Authentication failures expose `ErrAuthMissingCredentials`,
`ErrAuthRetriesExhausted`, `ErrAuthUnsupportedAlgorithm`, and
`ErrAuthMalformedChallenge`. A dialog peer's ordinary final rejection remains an
`*ErrDialogResponse`.

Use `Dialog.WatchState` for state subscriptions and call its unsubscribe function
when finished. Ending a dialog closes all remaining subscriptions. Dialog identifiers
are opaque, collision-safe encodings; callers must not split them into tags.

## Packages

- `github.com/gomaja/go-sip` (`gosip`): User Agent, client, server, and dialog management.
- `github.com/gomaja/go-sip/sip`: Core SIP protocol types, parser, transports, and transaction state machines.
- `github.com/gomaja/go-sip/siptest`: Recording and request/response helpers for unit and integration tests.
- `example/`: Standalone client, register, and stateful proxy examples.

## License

BSD 2-Clause License. See [LICENSE](LICENSE).
