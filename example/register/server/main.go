package main

import (
	"context"
	"crypto/tls"
	"flag"
	"log/slog"
	"os"
	"strings"
	"time"

	gosip "github.com/gomaja/go-sip"
	"github.com/gomaja/go-sip/sip"

	"net/http"
	_ "net/http/pprof"
)

func main() {
	extIP := flag.String("ip", "127.0.0.1:5060", "My external IP")
	creds := flag.String("u", "alice:alice", "Comma separated username:password list")
	tran := flag.String("t", "udp", "Transport")
	tlskey := flag.String("tlskey", "", "TLS key path")
	tlscrt := flag.String("tlscrt", "", "TLS crt path")
	flag.Parse()

	// Make SIP Debugging available
	sip.SIPDebug.Store(os.Getenv("SIP_DEBUG") != "")

	log := getLogger()

	registry := make(map[string]string)
	for _, c := range strings.Split(*creds, ",") {
		username, password, ok := strings.Cut(c, ":")
		if !ok || username == "" {
			log.Error("Credentials must be username:password")
			return
		}
		registry[username] = password
	}

	ua, err := gosip.NewUA(
		gosip.WithUserAgent("go-sip"),
	// gosip.WithUserAgentIP(*extIP),
	)
	if err != nil {
		log.Error("Fail to setup user agent", "error", err)
		return
	}

	srv, err := gosip.NewServer(ua)
	if err != nil {
		log.Error("Fail to setup server handle", "error", err)
		return
	}

	ctx := context.TODO()

	nonces := newNonceStore(1024, 5*time.Minute)
	srv.OnRegister(registrationHandler(registry, nonces, log))
	log.Info("Listening on", "addr", *extIP)

	go func() {
		if err := http.ListenAndServe("127.0.0.1:6060", nil); err != nil {
			log.Error("Debug server stopped", "error", err)
		}
	}()

	switch *tran {
	case "tls", "wss":
		cert, err := tls.LoadX509KeyPair(*tlscrt, *tlskey)
		if err != nil {
			log.Error("Fail to load  x509 key and crt", "error", err)
			return
		}
		if err := srv.ListenAndServeTLS(ctx, *tran, *extIP, &tls.Config{Certificates: []tls.Certificate{cert}}); err != nil {
			log.Info("Listening stop", "error", err)
		}
		return
	}

	if err := srv.ListenAndServe(ctx, *tran, *extIP); err != nil {
		log.Error("Failed to listen", "error", err)
	}
}

func getLogger() *slog.Logger {
	// zerolog.TimeFieldFormat = zerolog.TimeFormatUnixMicro
	// zlog := zerolog.New(zerolog.ConsoleWriter{
	// 	Out:        os.Stdout,
	// 	TimeFormat: time.StampMicro,
	// }).With().Timestamp().Logger().Level(zerolog.InfoLevel)

	// logger := slog.New(slogzerolog.Option{Level: lvl, Logger: &zlog}.NewZerologHandler())
	// h := slog.NewTextHandler(os.Stdin, &slog.HandlerOptions{Level: lvl})
	// slog.SetDefault(slog.New(h))
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(os.Getenv("LOG_LEVEL"))); err != nil {
		lvl = slog.LevelInfo
	}
	slog.SetLogLoggerLevel(lvl)
	return slog.Default()
}
