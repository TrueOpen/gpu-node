// Command cortex-relay runs a stateless L4 TLS-SNI passthrough reverse relay
// for outbound-only GPU nodes. It never terminates the outer verifier/builder
// <-> worker TLS session and never sees plaintext audit keys or bundles.
package main

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/TrueOpen/cortex/internal/buildinfo"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/outboundrelay"
)

func main() {
	var (
		showVersion     = flag.Bool("version", false, "print version and exit")
		publicListen    = flag.String("public-listen", ":443", "public TCP listen address for verifier/builder TLS traffic")
		controlListen   = flag.String("control-listen", ":18465", "TLS 1.3 listen address for worker control and data connections")
		tlsCert         = flag.String("tls-cert", "", "PEM TLS certificate file for the control/data port (required)")
		tlsKey          = flag.String("tls-key", "", "PEM TLS private key file for the control/data port (required)")
		authMode        = flag.String("auth-mode", outboundrelay.AuthModeServiceKey, "worker authentication mode: service_key or token")
		tokenFile       = flag.String("token-file", "", "0600 shared token file when auth-mode=token")
		relayDomain     = flag.String("relay-domain", "", "optional relay base domain (e.g. relay.example.com); requires wildcard DNS *.<relay-domain>")
		allowedSNI      = flag.String("allowed-sni", "", "optional comma-separated allowlist of SNI hostnames")
		chainID         = flag.String("chain-id", "", "chain ID when auth-mode=service_key")
		chainRPC        = flag.String("chain-rpc", "", "chain RPC endpoint (https://...) for ABCI service key lookup when auth-mode=service_key")
		maxWorkers      = flag.Int("max-workers", 512, "maximum registered workers")
		maxConnsWorker  = flag.Int("max-conns-per-worker", 16, "maximum concurrent proxied connections per worker")
		maxTotalConns   = flag.Int("max-total-conns", 2048, "maximum total concurrent proxied connections")
		idleTimeout     = flag.Duration("idle-timeout", 3*time.Minute, "bidirectional idle timeout per proxied connection")
		maxConnDuration = flag.Duration("max-conn-duration", 30*time.Minute, "maximum lifetime per proxied connection")
	)
	flag.Parse()
	if *showVersion {
		fmt.Println(buildinfo.Current())
		return
	}
	if strings.TrimSpace(*tlsCert) == "" || strings.TrimSpace(*tlsKey) == "" {
		slog.Error("cortex-relay: -tls-cert and -tls-key are required")
		os.Exit(2)
	}
	cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
	if err != nil {
		slog.Error("cortex-relay: load TLS keypair failed", "error", err)
		os.Exit(2)
	}

	cfg := outboundrelay.ServerConfig{
		PublicListen:      *publicListen,
		ControlListen:     *controlListen,
		ControlTLS:        cert,
		AuthMode:          strings.TrimSpace(*authMode),
		RelayDomain:       strings.TrimSpace(*relayDomain),
		MaxWorkers:        *maxWorkers,
		MaxConnsPerWorker: *maxConnsWorker,
		MaxTotalConns:     *maxTotalConns,
		IdleTimeout:       *idleTimeout,
		MaxConnDuration:   *maxConnDuration,
		Logger:            slog.Default(),
	}
	if strings.TrimSpace(*allowedSNI) != "" {
		for _, item := range strings.Split(*allowedSNI, ",") {
			if h := strings.TrimSpace(item); h != "" {
				cfg.AllowedSNIHosts = append(cfg.AllowedSNIHosts, h)
			}
		}
	}
	switch cfg.AuthMode {
	case outboundrelay.AuthModeToken:
		if strings.TrimSpace(*tokenFile) == "" {
			slog.Error("cortex-relay: -token-file is required when -auth-mode=token")
			os.Exit(2)
		}
		token, err := outboundrelay.ReadTokenFile(*tokenFile)
		if err != nil {
			slog.Error("cortex-relay: read token file failed", "error", err)
			os.Exit(2)
		}
		cfg.Token = token
	case outboundrelay.AuthModeServiceKey:
		if strings.TrimSpace(*chainID) == "" || strings.TrimSpace(*chainRPC) == "" {
			slog.Error("cortex-relay: -chain-id and -chain-rpc are required when -auth-mode=service_key")
			os.Exit(2)
		}
		cfg.ChainID = strings.TrimSpace(*chainID)
		lookup, err := newABCIServiceKeyLookup(*chainRPC)
		if err != nil {
			slog.Error("cortex-relay: invalid chain RPC config", "error", err)
			os.Exit(2)
		}
		cfg.LookupKey = lookup
	default:
		slog.Error("cortex-relay: unsupported -auth-mode", "auth_mode", cfg.AuthMode)
		os.Exit(2)
	}

	srv, err := outboundrelay.NewServer(cfg)
	if err != nil {
		slog.Error("cortex-relay: invalid server config", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := srv.Serve(ctx); err != nil {
		slog.Error("cortex-relay: server exited with error", "error", err)
		os.Exit(1)
	}
}

func newABCIServiceKeyLookup(rpcURL string) (outboundrelay.ServiceKeyLookup, error) {
	base := strings.TrimRight(strings.TrimSpace(rpcURL), "/")
	u, err := url.Parse(base)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("invalid -chain-rpc URL %q", rpcURL)
	}
	keeper := chainclient.NewKeeperABCIClient(base)
	return func(ctx context.Context, operator string) (outboundrelay.ServiceKeyRecord, error) {
		snap, _, err := keeper.CommittedCurrentServiceKey(ctx, chainclient.ParticipantTypeCortexNode, operator)
		if err != nil {
			return outboundrelay.ServiceKeyRecord{}, err
		}
		if snap.OperatorAddress != operator {
			return outboundrelay.ServiceKeyRecord{}, fmt.Errorf("service key answered for %s, asked %s", snap.OperatorAddress, operator)
		}
		pub, err := hex.DecodeString(strings.TrimPrefix(strings.TrimSpace(snap.ServicePubkey), "0x"))
		if err != nil || len(pub) != 33 {
			return outboundrelay.ServiceKeyRecord{}, fmt.Errorf("service pubkey of %s is not a compressed secp256k1 key", operator)
		}
		return outboundrelay.ServiceKeyRecord{
			PubKey:    pub,
			AuthNonce: snap.AuthorizationNonce.Uint64(),
			Active:    snap.Status == "ACTIVE",
		}, nil
	}, nil
}
