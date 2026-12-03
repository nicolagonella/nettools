package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"strumentiweb/internal/dnsq"
	"strumentiweb/internal/mailcheck"
	"strumentiweb/internal/netguard"
	"strumentiweb/internal/web"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func envDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
		fmt.Fprintf(os.Stderr, "%s non valido (%q): uso %s\n", key, v, def)
	}
	return def
}

func main() {
	host, _ := os.Hostname()
	listen := flag.String("listen", env("STRUMENTIWEB_LISTEN", "127.0.0.1:8080"), "indirizzo HTTP")
	resolver := flag.String("resolver", env("STRUMENTIWEB_RESOLVER", "127.0.0.1:53"), "resolver DNS ricorsivo (unbound locale)")
	ehlo := flag.String("ehlo", env("STRUMENTIWEB_EHLO", host), "nome usato in EHLO nei test SMTP")
	rate := flag.Duration("ratelimit", envDuration("STRUMENTIWEB_RATELIMIT", 5*time.Second), "intervallo minimo tra due richieste API dello stesso IP (0 = nessun limite)")
	flag.Parse()

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	dnsClient := dnsq.New(*resolver)
	httpClient := netguard.HTTPClient(10 * time.Second)
	dial := netguard.Dialer(10 * time.Second).DialContext
	srv := &web.Server{
		RateEvery: *rate,
		DNS:       dnsClient,
		Mail: &mailcheck.Checker{
			DNS:      dnsClient,
			HTTP:     httpClient,
			Dial:     dial,
			EHLOName: *ehlo,
		},
		Log:  log,
		Dial: dial,
		HTTP: httpClient,
	}
	hs := &http.Server{
		Addr:              *listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      90 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()

	log.Info("avvio", "listen", *listen, "resolver", *resolver, "ehlo", *ehlo, "ratelimit", *rate)
	if err := hs.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server", "err", err)
		os.Exit(1)
	}
}
