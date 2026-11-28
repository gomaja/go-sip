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
- Reliable provisional responses and PRACK, UPDATE, session timers, INFO packages, and MESSAGE
- Reusable `StatefulProxy` and two-leg `B2BUA` handlers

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

## Dialog extensions

Use `DialogServerSession.RespondReliable` for reliable 101–199 responses and
route incoming PRACK through `DialogServerCache.ReadPrack`. The response call
waits for its matching PRACK or its deadline. A client can acknowledge reliable
responses with `Prack`, or enable `AnswerOptions{AutoPrack: true}`. Duplicate and
out-of-order reliable responses do not create additional PRACK requests.

Both dialog session types provide `Update`, `SendInfo`, and `SendMessage`.
`Client.SendMessage` sends outside a dialog. Set `DialogUA.InfoPackages` to an
`InfoPackageRegistry` to advertise received INFO packages; `ReadInfo` validates
the package before the application answers it. `ReadUpdate` automatically answers
bodyless requests. Supply `DialogUA.UpdateHandler` to negotiate requests with
bodies and return the response; requests with bodies receive 488 without a handler.

For session timers, call `NegotiateSessionTimer` on the incoming INVITE, apply
the returned negotiation to its successful response with `Apply`, and attach it
with the session's `StartSessionTimer`. Use `RetrySessionTimer` to build a fresh
initial INVITE after 422. `UseUpdate` refreshes without SDP renegotiation; use a
custom `NewSessionTimerController` refresh callback when re-INVITE requires an
application-provided SDP answer in ACK. Closing the dialog stops its controller.

## Proxy and B2BUA

`NewStatefulProxy` accepts a server, client, and next-hop routing callback. Configure
the client's stable Via address with `WithClientAddr` before construction. Set
`RecordRoute` to insert a loose route, then call `Register` to install the proxy
as the server's fallback handler.

`NewB2BUA` accepts a server, client, local Contact, and outbound routing callback.
Its `Register` method installs handlers for both dialog legs. Each leg keeps its
own identifiers, sequence numbers, routing, ACK exchanges, and target refreshes.
The runnable example bridges signaling and passes SDP between the peers:

```sh
go run ./example/b2bua -listen 127.0.0.1:5060 -target sip:bob@127.0.0.1:5070
```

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
