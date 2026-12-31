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
		showVersion           = flag.Bool("version", false, "print version and exit")
		publicListen          = flag.String("public-listen", ":443", "public TCP listen address for verifier/builder TLS traffic")
		controlListen         = flag.String("control-listen", ":18465", "TLS 1.3 listen address for worker control and data connections")
		tlsCert               = flag.String("tls-cert", "", "PEM TLS certificate file for the control/data port (required)")
		tlsKey                = flag.String("tls-key", "", "PEM TLS private key file for the control/data port (required)")
		authMode              = flag.String("auth-mode", outboundrelay.AuthModeServiceKey, "worker authentication mode: service_key or token")
		tokenFile             = flag.String("token-file", "", "0600 shared token file when auth-mode=token")
		relayDomain           = flag.String("relay-domain", "", "optional relay base domain (e.g. relay.example.com); requires wildcard DNS *.<relay-domain>")
		allowedSNI            = flag.String("allowed-sni", "", "optional comma-separated allowlist of SNI hostnames")
		chainID               = flag.String("chain-id", "", "chain ID when auth-mode=service_key")
		chainRPC              = flag.String("chain-rpc", "", "chain RPC endpoint (https://...) for ABCI service key lookup when auth-mode=service_key")
		maxWorkers            = flag.Int("max-workers", 512, "maximum registered workers")
		maxConnsWorker        = flag.Int("max-conns-per-worker", 64, "maximum concurrent proxied connections per worker")
		maxTotalConns         = flag.Int("max-total-conns", 2048, "maximum total concurrent proxied connections")
		reservedBuilderIPs    = flag.String("reserved-builder-ips", "", "comma-separated static Builder IPs exempt from public per-IP limits with reserved worker slots (keep synchronized when active Builders change)")
		reservedBuilderWorker = flag.Int("reserved-builder-conns-per-worker", 16, "per-worker connection slots reserved exclusively for -reserved-builder-ips")
		maxConnsIPWorker      = flag.Int("max-conns-per-ip-per-worker", 4, "maximum concurrent public connections per non-builder source IP to a single worker (-1 disables)")
		maxPublicConnsIP      = flag.Int("max-public-conns-per-ip", 16, "maximum concurrent public connections per non-builder source IP (-1 disables)")
		maxPublicPreHSIP      = flag.Int("max-public-prehandshake-per-ip", 8, "maximum concurrent pre-ClientHello public connections per non-builder source IP (-1 disables)")
		publicConnRateIP      = flag.Float64("public-conn-rate-per-ip", 30.0, "maximum new public connections/sec per non-builder source IP (-1 disables)")
		maxUnauthControlIP    = flag.Int("max-unauth-control-conns-per-ip", 16, "maximum concurrent unauthenticated pre-handshake control connections per source IP (-1 disables)")
		controlConnRateIP     = flag.Float64("control-conn-rate-per-ip", 30.0, "maximum new control connections/sec per source IP (-1 disables)")
		lookupRateIP          = flag.Float64("lookup-rate-per-ip", 2.0, "maximum service-key ABCI lookups/sec per source IP (-1 disables)")
		lookupRateGlobal      = flag.Float64("lookup-rate-global", 20.0, "maximum global service-key ABCI lookups/sec (-1 disables)")
		lookupNegCacheTTL     = flag.Duration("lookup-negative-cache-ttl", 30*time.Second, "negative cache TTL for failed or inactive service-key lookups (<0 disables)")
		maxWorkerBytesPerSec  = flag.Int64("max-worker-bytes-per-sec", 10<<20, "maximum bidirectional throughput in bytes/sec per worker (-1 disables)")
		maxDailyBytesWorker   = flag.Int64("max-daily-bytes-per-worker", 20<<30, "maximum proxied bytes per UTC day per worker before auto-disconnect (-1 disables)")
		maxDailyBytesGlobal   = flag.Int64("max-daily-bytes-global", 100<<30, "maximum global proxied bytes per UTC day before auto-disconnect (-1 disables)")
		blockedOperatorsFile  = flag.String("blocked-operators-file", "", "optional newline-delimited file of blocked operator addresses or SNI hosts (reloaded on SIGHUP)")
		idleTimeout           = flag.Duration("idle-timeout", 3*time.Minute, "bidirectional idle timeout per proxied connection")
		maxConnDuration       = flag.Duration("max-conn-duration", 30*time.Minute, "maximum lifetime per proxied connection")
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
		PublicListen:                  *publicListen,
		ControlListen:                 *controlListen,
		ControlTLS:                    cert,
		AuthMode:                      strings.TrimSpace(*authMode),
		RelayDomain:                   strings.TrimSpace(*relayDomain),
		MaxWorkers:                    *maxWorkers,
		MaxConnsPerWorker:             *maxConnsWorker,
		MaxTotalConns:                 *maxTotalConns,
		ReservedBuilderIPs:            splitCSV(*reservedBuilderIPs),
		ReservedBuilderConnsPerWorker: *reservedBuilderWorker,
		MaxConnsPerIPPerWorker:        *maxConnsIPWorker,
		MaxPublicConnsPerIP:           *maxPublicConnsIP,
		MaxPublicPreHandshakePerIP:    *maxPublicPreHSIP,
		PublicConnRatePerIP:           *publicConnRateIP,
		MaxUnauthControlConnsPerIP:    *maxUnauthControlIP,
		ControlConnRatePerIP:          *controlConnRateIP,
		LookupRatePerIP:               *lookupRateIP,
		LookupRateGlobal:              *lookupRateGlobal,
		LookupNegativeCacheTTL:        *lookupNegCacheTTL,
		MaxWorkerBytesPerSec:          *maxWorkerBytesPerSec,
		MaxDailyBytesPerWorker:        *maxDailyBytesWorker,
		MaxDailyBytesGlobal:           *maxDailyBytesGlobal,
		IdleTimeout:                   *idleTimeout,
		MaxConnDuration:               *maxConnDuration,
		Logger:                        slog.Default(),
	}
	cfg.AllowedSNIHosts = splitCSV(*allowedSNI)
	if blockPath := strings.TrimSpace(*blockedOperatorsFile); blockPath != "" {
		blocked, err := outboundrelay.ReadBlocklistFile(blockPath)
		if err != nil {
			slog.Error("cortex-relay: read blocked operators file failed", "path", blockPath, "error", err)
			os.Exit(2)
		}
		cfg.BlockedOperators = blocked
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

	if blockPath := strings.TrimSpace(*blockedOperatorsFile); blockPath != "" {
		hupCh := make(chan os.Signal, 1)
		signal.Notify(hupCh, syscall.SIGHUP)
		defer signal.Stop(hupCh)
		go func() {
			for {
				select {
				case <-ctx.Done():
					return
				case <-hupCh:
					blocked, err := outboundrelay.ReadBlocklistFile(blockPath)
					if err != nil {
						slog.Error("cortex-relay: reload blocked operators file failed", "path", blockPath, "error", err)
						continue
					}
					kicked := srv.SetBlockedOperators(blocked)
					slog.Info("cortex-relay: reloaded blocked operators",
						"path", blockPath, "entries", len(blocked), "disconnected", kicked)
				}
			}
		}()
	}

	if err := srv.Serve(ctx); err != nil {
		slog.Error("cortex-relay: server exited with error", "error", err)
		os.Exit(1)
	}
}

func splitCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	for _, item := range strings.Split(raw, ",") {
		if v := strings.TrimSpace(item); v != "" {
			out = append(out, v)
		}
	}
	return out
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
