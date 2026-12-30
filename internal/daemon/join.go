package daemon

// What `cortexctl join` needs of the node's configuration: the chain reads, the
// operator's transactions and the material endpoint this node serves.

import (
	"context"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/TrueOpen/cortex/internal/auditmat"
	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/codec"
	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// ErrNoAccount: the signer's address has no account on chain.
var ErrNoAccount = errors.New("the address has no account on chain")

// RefusedError is the chain's refusal of a message, told by a simulation before
// anything was sent.
type RefusedError struct{ Reason string }

func (e *RefusedError) Error() string { return "the chain refuses the message: " + e.Reason }

// SubmitPayload sends one message and waits for its inclusion. The message is
// simulated first: one that would fail is a RefusedError and costs no fee.
func (o OperatorTx) SubmitPayload(ctx context.Context, kind txclient.Kind, payload []byte) (txclient.Observation, error) {
	if err := o.check(ctx, kind, payload); err != nil {
		return txclient.Observation{}, err
	}
	digest := codec.HashWithDomain("TRUEOPEN_V1_OPERATOR_MSG_V1", payload)
	// A refusal goes back to the operator at once, who runs the command again.
	return o.Client.Submit(ctx, txclient.Request{TaskID: "operator-" + hex.EncodeToString(digest[:8]), Kind: kind, Payload: payload,
		FeeCap: o.FeeCap, MaterialDigest: digest, CallerRetries: true})
}

func (o OperatorTx) check(ctx context.Context, kind txclient.Kind, payload []byte) error {
	account, err := o.rpc.Account(ctx, o.Address)
	var status *txclient.HTTPStatusError
	if errors.As(err, &status) && status.Status == 404 {
		return ErrNoAccount
	}
	if err != nil {
		return err
	}
	// With the fee, so that a message that needs the fee's money too is refused
	// here. Without a known price, or for a message that
	// may be free, the fee is left out.
	fee, err := fullFee(ctx, o.rpc, o.tx)
	if err != nil || txclient.ProtocolFeeExempt(kind) {
		fee = txclient.Coin{Denom: o.FeeCap.Denom}
	}
	signed, err := o.signer.Sign(ctx, txclient.SignRequest{ChainID: o.chainID, Kind: kind, Payload: payload, GasPayer: o.Address,
		Fee: fee, AccountSequence: account.Sequence, AccountNumber: account.AccountNumber, GasLimit: o.tx.GasLimit})
	if err != nil {
		return err
	}
	_, err = o.rpc.Simulate(ctx, signed)
	if reason, failed := txclient.SimulatedFailure(err); failed {
		return &RefusedError{Reason: reason}
	}
	return nil // anything else is for the broadcast to decide
}

// joinGasLimit is the least gas of a transaction signed elsewhere, which cannot
// be simulated here. A registration, the largest, used 215,772.
const joinGasLimit = 400_000

// JoinChain is the Keeper client and the unsigned transactions' fee.
type JoinChain struct {
	*chainclient.KeeperABCIClient
	rpc *txclient.CosmosHTTPClient
	tx  config.TxConfig
}

func NewJoinChain(cfg config.Config) (*JoinChain, error) {
	transport, err := nodeHTTPTransport(cfg)
	if err != nil {
		return nil, err
	}
	keeper, err := newNodeKeeperClient(cfg, transport)
	if err != nil {
		return nil, err
	}
	cfg.Tx.GasLimit = max(cfg.Tx.GasLimit, joinGasLimit)
	return &JoinChain{KeeperABCIClient: keeper, tx: cfg.Tx,
		rpc: txclient.NewCosmosHTTPClient(txclient.CosmosHTTPConfig{Endpoint: cfg.Node.RESTEndpoint, Transport: transport})}, nil
}

// FullFee is a gas limit that suffices for every join message, and its fee: what a transaction signed elsewhere
// pays, and what one sent from here is expected not to exceed.
func (c *JoinChain) FullFee(ctx context.Context) (gas uint64, fee txclient.Coin, err error) {
	fee, err = fullFee(ctx, c.rpc, c.tx)
	return c.tx.GasLimit, fee, err
}

func fullFee(ctx context.Context, rpc *txclient.CosmosHTTPClient, tx config.TxConfig) (txclient.Coin, error) {
	fee := txclient.Coin{Denom: tx.FeeDenom}
	price, known := rpc.ChainGasPrice(ctx, fee.Denom)
	if own := tx.GasPriceRat(); own != nil && (!known || price == nil || own.Cmp(price) > 0) {
		price = own
	} else if !known {
		return fee, fmt.Errorf("%w: the gas price cannot be read", txclient.ErrRetryableCosmos)
	}
	if price == nil || price.Sign() == 0 {
		return fee, nil
	}
	amount := new(big.Rat).Mul(new(big.Rat).SetUint64(tx.GasLimit), price)
	q, r := new(big.Int).QuoRem(amount.Num(), amount.Denom(), new(big.Int))
	if r.Sign() != 0 {
		q.Add(q, big.NewInt(1))
	}
	if !q.IsUint64() || q.Uint64() > tx.MaxFeeAmount {
		return fee, fmt.Errorf("the fee %s%s is above tx.max_fee_amount %d", q, fee.Denom, tx.MaxFeeAmount)
	}
	fee.Amount = q.Uint64()
	return fee, nil
}

var (
	// ErrMaterialOff: the configuration serves no material.
	ErrMaterialOff = errors.New("audit_material is not enabled")
	// ErrMaterialVersion: the protocol version cannot be told from the file.
	ErrMaterialVersion = errors.New("set audit_material.disk_key_file or signer.password_file")
	// ErrNotPublic: the network cannot reach the endpoint's address.
	ErrNotPublic = errors.New("the material endpoint is not a public address")
)

// ownMaterialVersion is AuditMaterialPlane.materialProtocolVersion told from the
// configuration file alone.
func ownMaterialVersion(cfg config.Config) (string, error) {
	var diffusion *DiffusionWorker
	switch d := cfg.Diffusion; {
	case !d.Enabled():
	case d.MM7Loopback:
		diffusion = &DiffusionWorker{cfg: DiffusionWorkerConfig{MM7Loopback: &imgvid.MM7LoopbackClient{}}}
	default:
		registry, err := LoadDiffusionRegistry(d.RegistryPath, d.RegistrySHA256)
		if err != nil {
			// Not wrapped: os.ErrNotExist means a missing certificate to the caller.
			return "", fmt.Errorf("the models of diffusion.registry_path: %v", err)
		}
		diffusion = &DiffusionWorker{cfg: DiffusionWorkerConfig{Service: &imgvid.Service{}, Registry: registry}}
	}
	a := cfg.AuditMaterial
	switch {
	case unsampledKept(diffusion, false):
		return materialProtocolV2, nil
	case a.MemoryOnly || !unsampledKept(diffusion, true):
		return materialProtocolV1, nil
	case strings.TrimSpace(a.DiskKeyFile) == "" && strings.TrimSpace(cfg.Signer.PasswordFile) == "":
		return "", ErrMaterialVersion // the disk copy may have a secret this file does not name
	}
	return materialProtocolV2, nil
}

// OwnMaterialEndpoint is what this node must publish in its service descriptor.
// It changes nothing. Before the node's first start it is os.ErrNotExist: the
// node makes the certificate.
func OwnMaterialEndpoint(ctx context.Context, cfg config.Config) (*hubv1.ServiceEndpointV1, error) {
	a := cfg.AuditMaterial
	if !a.Enabled {
		return nil, ErrMaterialOff
	}
	version, err := ownMaterialVersion(cfg)
	if err != nil {
		return nil, err
	}
	identity, err := auditmat.ReadKeyServiceTLS(filepath.Join(cfg.Artifacts.Root, "audit-tls"), a.KeyServiceTLSCertFile, a.KeyServiceTLSKeyFile)
	if err != nil {
		return nil, err
	}
	host, err := auditmat.ParseKeyServiceEndpoint(a.KeyServiceEndpoint)
	if err != nil {
		return nil, err
	}
	if !cfg.V1Verify.AllowPrivateDownloadHosts {
		if err := publiclyDialable(ctx, host); errors.Is(err, errEndpointUnread) {
			return nil, err
		} else if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrNotPublic, err)
		}
	}
	return &hubv1.ServiceEndpointV1{EndpointKind: hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_WORKER_MATERIAL,
		Uri: a.KeyServiceEndpoint, ProtocolVersion: version, TlsPubkeyHash: append([]byte(nil), identity.SPKISHA256[:]...)}, nil
}

// ErrOtherServer: something else than this node answers at its endpoint.
var ErrOtherServer = errors.New("another server answers at the material endpoint")

// DialMaterialEndpoint connects to the endpoint from this machine. Some
// networks cannot reach their own public address, so only ErrOtherServer is
// proof of a fault.
func DialMaterialEndpoint(ctx context.Context, e *hubv1.ServiceEndpointV1) error {
	u, err := url.Parse(e.GetUri())
	if err != nil {
		return err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(u.Hostname(), port))
	if err != nil {
		return err
	}
	defer raw.Close()
	conn := tls.Client(raw, pinnedTLS([32]byte(e.GetTlsPubkeyHash())))
	if err := conn.HandshakeContext(ctx); errors.Is(err, errWrongPin) {
		return ErrOtherServer
	} else if err != nil {
		return err
	}
	return nil
}
