// Command pramaan runs the Pramaan verifier and produces evidence packs.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Breaktroughf1/pramaan/server/internal/audit"
	"github.com/Breaktroughf1/pramaan/server/internal/config"
	"github.com/Breaktroughf1/pramaan/server/internal/evidence"
)

// Version is set at build time.
var Version = "dev"

const usage = `pramaan: RBI-style two-factor verification for payment apps.

Usage:
  pramaan serve      --config pramaan.json
  pramaan evidence   --config pramaan.json [--controls controls.json] [--out evidence.md]
  pramaan verify-log --audit data/audit.jsonl
  pramaan gen-key    print a random 32-byte hex key (for PRAMAAN_AUDIT_KEY / PRAMAAN_STORE_KEY / API keys)
  pramaan version

Secrets come from the environment: PRAMAAN_API_KEYS, PRAMAAN_AUDIT_KEY, PRAMAAN_STORE_KEY.
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, os.Getenv))
}

func run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "serve":
		err = serve(args[1:], stderr, getenv)
	case "evidence":
		err = evidenceCmd(args[1:], stdout, getenv)
	case "verify-log":
		err = verifyLog(args[1:], stdout, getenv)
	case "gen-key":
		b := make([]byte, 32)
		if _, err := rand.Read(b); err != nil {
			fmt.Fprintln(stderr, err)
			return 3
		}
		fmt.Fprintln(stdout, hex.EncodeToString(b))
	case "version":
		fmt.Fprintln(stdout, "pramaan", Version)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
	default:
		fmt.Fprintf(stderr, "pramaan: unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "pramaan %s: %v\n", args[0], err)
		var ve verifyError
		if errors.As(err, &ve) {
			return 1
		}
		return 3
	}
	return 0
}

func serve(args []string, stderr io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "pramaan.json", "configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(stderr, nil))
	srv, err := config.Build(cfg, getenv, logger)
	if err != nil {
		return err
	}
	defer func() { _ = srv.Close() }()
	hs := &http.Server{Addr: cfg.Listen, Handler: srv.Handler, ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errc := make(chan error, 1)
	go func() {
		logger.Info("pramaan listening", "addr", cfg.Listen, "version", Version, "tls", cfg.TLSCert != "")
		if cfg.TLSCert != "" {
			errc <- hs.ListenAndServeTLS(cfg.TLSCert, cfg.TLSKey)
		} else {
			errc <- hs.ListenAndServe()
		}
	}()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shut, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return hs.Shutdown(shut)
}

func evidenceCmd(args []string, stdout io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("evidence", flag.ContinueOnError)
	cfgPath := fs.String("config", "pramaan.json", "configuration file")
	controls := fs.String("controls", "", "JSON map of control ID to regulation paragraph reference")
	out := fs.String("out", "", "write the report to a file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	key, err := config.HexKey("PRAMAAN_AUDIT_KEY", getenv)
	if err != nil {
		return err
	}
	entries, res, err := audit.ReadAll(filepath.Join(cfg.DataDir, "audit.jsonl"), key)
	if err != nil {
		return verifyError{err}
	}
	refs := map[string]string{}
	if *controls != "" {
		if refs, err = evidence.LoadControls(*controls); err != nil {
			return err
		}
	}
	w := stdout
	if *out != "" {
		f, err := os.Create(*out)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	return evidence.Write(w, evidence.Input{Organisation: cfg.Organisation, Entries: entries, Chain: res, Keyed: true,
		Policy: cfg.PolicyConfig(), Attestation: cfg.AttestationSummary(), Factors: cfg.Factors(), References: refs,
		Generated: time.Now()})
}

type verifyError struct{ error }

func verifyLog(args []string, stdout io.Writer, getenv func(string) string) error {
	fs := flag.NewFlagSet("verify-log", flag.ContinueOnError)
	path := fs.String("audit", "data/audit.jsonl", "audit log path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	key, err := config.HexKey("PRAMAAN_AUDIT_KEY", getenv)
	if err != nil {
		return err
	}
	f, err := os.Open(*path)
	if err != nil {
		return err
	}
	defer f.Close()
	res, err := audit.Verify(f, key)
	if err != nil {
		return verifyError{err}
	}
	fmt.Fprintf(stdout, "ok: %d entries, %s → %s\nhead %s\n", res.Entries, res.First, res.Last, res.Head)
	for t, n := range res.ByType {
		fmt.Fprintf(stdout, "  %-20s %d\n", t, n)
	}
	return nil
}
