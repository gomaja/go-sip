# go-sip

Go library for building high-performance SIP services, clients, servers, stateful proxies, and dialogs.

## Installation

```sh
go get github.com/gomaja/go-sip@main
```

## Capabilities

- SIP message parser and serializer (RFC 3261)
- Stateful client and server transaction layers (RFC 3261, RFC 6026)
- Transports: UDP, TCP, TLS, WS, WSS, SCTP (Linux)
- Symmetric response routing (RFC 3581) and DNS resolution (RFC 3263)
- User Agent (`UA`), `Client`, `Server`, and `DialogClientSession` / `DialogServerSession` primitives
- Digest authentication helpers and in-memory test utilities (`siptest`)
- Reliable provisional responses and PRACK, UPDATE, session timers, INFO packages, and MESSAGE
- Reusable `StatefulProxy` and two-leg `B2BUA` handlers
- Typed IMS headers, bounded MIME multipart bodies, USSI XML, and SMS-over-IP RPDUs

## Architecture and standards coverage

The library separates application orchestration from SIP signaling and IMS
payloads. Applications use `gosip` for user agents, handlers, transactions, and
dialogs. The `sip` package owns message parsing, header types, serialization,
DNS routing, transport connections, and transaction state machines. The
`sip/ussi` and `sip/smsip` packages encode IMS payloads and attach them to SIP
messages; they share the core MIME parser when payloads arrive alongside SDP.
`siptest` supplies in-memory peers and transaction recorders for testing without
opening network sockets.

Implemented standards areas include:

| Area | Documents and supported behavior |
| --- | --- |
| SIP core | RFC 3261, RFC 6026, RFC 4320: message grammar, client/server transactions, ACK/CANCEL, retransmission and timeout behavior |
| Routing and transport | RFC 3263, RFC 2782, RFC 7984, RFC 3581: DNS service selection, dual-stack routing, symmetric responses; RFC 5626 and RFC 5923: keepalives and connection reuse |
| Secure and framed transports | RFC 5922, RFC 5924, RFC 8996: SIP TLS identities and TLS version policy; RFC 6455 and RFC 7118: WS/WSS framing; RFC 4168: SIP over SCTP |
| Dialog extensions | RFC 3262: reliable provisional responses and PRACK; RFC 3311: UPDATE; RFC 4028: session timers; RFC 6086: INFO packages; RFC 3428: MESSAGE; RFC 6141: target refresh handling |
| Proxy behavior | RFC 3261 and RFC 5393: stateful forwarding, Timer C, loop detection, and Max-Forwards; RFC 5658: dialog route handling |
| Authentication | RFC 8760 and RFC 7616: digest challenges, SHA-256/SHA-512-256, nonce counts and replay protection |
| URI and header grammar | RFC 3966 and RFC 5341: telephone URIs; RFC 5954 and RFC 8217: IPv6 URI and name-address handling; RFC 3840 and RFC 3841: feature preferences; RFC 6809: Feature-Caps; RFC 7989: Session-ID; RFC 9366 and RFC 8606: Reason and Q.850 location |
| IMS headers and bodies | RFC 3325, RFC 5876, RFC 5502, RFC 8498, RFC 7315, RFC 7913, RFC 9878: IMS identities, served users, access and charging metadata; RFC 3608 and RFC 3327: Service-Route and Path; RFC 5621 and RFC 8262: bounded multipart processing and Content-ID |
| USSI | 3GPP TS 24.390 Release 19 §5.1.3.4: `application/vnd.3gpp.ussd+xml`, language, USSD string, error code, alerting pattern and namespace extensions; INVITE/INFO/BYE helpers |
| SMS over IP | 3GPP TS 24.341 Release 19 §5.3 and TS 24.011 §§7.3, 8.2: binary RP-DATA, RP-ACK, RP-ERROR and RP-SMMA, BCD addresses, causes and MESSAGE/report correlation |

These are supported protocol areas, rather than a claim that every optional
feature in each document is implemented. Applications supply SDP negotiation,
media handling, USSD service logic, SMS TPDU interpretation and persistence.
SCTP socket operation requires Linux; test it in Docker on other platforms.

IMS payload builders return requests for the client and dialog APIs to send.
Supply the appropriate identities, routing and dialog headers; creating a
payload does not establish a dialog. Use `ussi.Attach` or `smsip.Attach` when
adding a body to an existing request or response, and `Extract` to recognize
direct or multipart payloads. SMS user data stays binary and opaque; interpret
the TPDU in the application. USSI decoding defaults to a 64 KiB XML limit.

Register `g.3gpp.ussd` in the receiving `DialogUA.InfoPackages` registry.
Send USSI INFO only after the peer advertises the package in `Recv-Info`
(RFC 6086 §§4.2–4.3). For an initial USSI INVITE, combine the XML with your
SDP offer in `multipart/mixed` and set the part dispositions for your role
(3GPP TS 24.390 §§4.5.4.1, 4.5.5.1). For SMS delivery and submit reports,
supply the gateway identity in `P-Asserted-Identity`. The builders preserve
explicit gateway routing directives (3GPP TS 24.341 §§5.3.3.4.2–5.3.3.4.4).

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

## Resource limits

Source limits use the observed peer address, ignoring the port and IPv6 zone.
Each IPv4 address (including IPv4-mapped IPv6) has its own bucket. IPv6
addresses share a bucket within each /64.

| Resource | Default |
| --- | --- |
| Server transactions, including setup | 8,192 total and 512 per source |
| TCP, TLS, WS and WSS connections | 1,024 per transport, including handshakes, with 64 inbound per source and 128 slots reserved for outbound dials |
| SCTP associations | 1,024 |
| SIP parser | 65,535 bytes per message, 16,384 header bytes, 128 headers and 64 parameters per field |
| TCP and TLS framing | 10 seconds for headers and a separate 30 seconds for the body, starting when headers finish |
| WS and WSS framing | 65,535 bytes and 10 seconds for a complete message across all fragments |
| Stream and WebSocket connections | 10 seconds for a handshake, 2 minutes for idle reads, 10 seconds for writes and 8 malformed messages per connection |

Use `sip.WithServerTransactionLimits(total, perIP)` to tune admission. New
requests over the source limit are dropped. Global exhaustion normally returns
503 with `Retry-After: 1`. Retransmissions and matching CANCELs still reach
existing transactions. Limit warnings report aggregate drop counts at most
once per minute per transaction layer or transport.

Configure `MaxConnections`, `MaxConnectionsPerIP`, `ReservedOutbound` and
`MaxBadMessages` on each stream or WebSocket transport. The default reserve
is one eighth of the connection limit, with at least one slot for limits
above one. TCP and TLS INVITE response reconnects use the inbound budget and
only dial the observed IP at the Via port or transport default. This deliberately
omits the DNS fallback recommended by RFC 3261 §18.2.2.

Set `HeaderTimeout` and, for TCP and TLS, `BodyTimeout` to change the absolute
deadlines. Partial reads do not extend them. Zero selects defaults and negative
values disable the corresponding transaction, stream or WebSocket admission
limit or timeout. Set parser limits with `sip.WithMaxMessageSize`,
`sip.WithMaxHeaderBytes`, `sip.WithMaxHeaders` and `sip.WithMaxHeaderParams`.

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

RFC 8760 §2.4 recommends the first supported challenge for a realm and permits
a local policy to override that order. This client uses a strongest-first
policy within each realm, preferring SHA-512-256 over SHA-256. Legacy MD5 requires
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
- `github.com/gomaja/go-sip/sip/ussi`: Validated USSI XML, multipart extraction, and INVITE/INFO/BYE builders for IMS USSD services.
- `github.com/gomaja/go-sip/sip/smsip`: Binary RPDU codecs, multipart extraction, and SMS MESSAGE, delivery and correlated report builders.
- `github.com/gomaja/go-sip/siptest`: Recording and request/response helpers for unit and integration tests.
- `example/`: Runnable B2BUA, registration client/server, and stateful proxy examples. `example/proxysip` is a separate Go module.

## License

BSD 2-Clause License. See [LICENSE](LICENSE).
