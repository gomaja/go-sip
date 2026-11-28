// Run with go run ./example/b2bua -listen 127.0.0.1:5060 -target sip:bob@127.0.0.1:5070.
// A caller can INVITE the listening address; provisional responses, in-dialog
// INFO/UPDATE/re-INVITE, cancellation and teardown are bridged to the target.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"os"
	"os/signal"

	gosip "github.com/gomaja/go-sip"
	"github.com/gomaja/go-sip/sip"
)

func main() {
	if err := run(); err != nil {
		slog.Error("B2BUA stopped", "error", err)
		os.Exit(1)
	}
}
func run() error {
	listen := flag.String("listen", "127.0.0.1:5060", "SIP listening address")
	target := flag.String("target", "sip:bob@127.0.0.1:5070", "outbound SIP target")
	transport := flag.String("transport", "udp", "SIP transport: udp, tcp or sctp")
	flag.Parse()
	var uri sip.Uri
	if err := sip.ParseUri(*target, &uri); err != nil {
		return err
	}
	host, port, err := sip.ParseAddr(*listen)
	if err != nil {
		return err
	}
	ua, err := gosip.NewUA()
	if err != nil {
		return err
	}
	defer func() { _ = ua.Close() }()
	server, err := gosip.NewServer(ua)
	if err != nil {
		return err
	}
	client, err := gosip.NewClient(ua, gosip.WithClientAddr(*listen))
	if err != nil {
		return err
	}
	contact := sip.ContactHeader{Address: sip.Uri{Scheme: "sip", User: "bridge", Host: host, Port: port}}
	contact.Address.UriParams.Add("transport", *transport)
	bridge, err := gosip.NewB2BUA(server, client, contact, func(context.Context, *sip.Request) (sip.Uri, error) { return uri, nil })
	if err != nil {
		return err
	}
	bridge.Register()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	slog.Info("B2BUA listening", "address", *listen, "target", *target, "transport", *transport)
	err = server.ListenAndServe(ctx, *transport, *listen)
	if errors.Is(err, context.Canceled) {
		return nil
	}
	return err
}
