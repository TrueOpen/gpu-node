package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/identity"
	"github.com/TrueOpen/cortex/internal/imgvid"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
	sharedv1 "github.com/TrueOpen/cortex/proto/shared/v1"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

type joinReader interface {
	CortexNode(ctx context.Context, operator string) (chainclient.CortexNodeSnapshot, error)
	ServiceBond(ctx context.Context, operator string) (chainclient.ServiceBondSnapshot, error)
	ServiceRoleLock(ctx context.Context, operator string) (hubv1.ServiceRoleLockV1, error)
	OperatorEnvClass(ctx context.Context, operator string, modelID []byte) (*taskv1.QueryOperatorEnvClassResponse, error)
	InferenceSupportLive(ctx context.Context, operator, modelID string) (bool, error)
	ServiceDescriptor(ctx context.Context, participantType, operator string, height uint64) (chainclient.ServiceDescriptorSnapshot, error)
	payoutReader
}

func (j *joinRun) sendMsg(ctx context.Context, name string, kind txclient.Kind, msg proto.Message) error {
	payload, err := txclient.MarshalDispatchMessage(kind, msg)
	if err != nil {
		return err
	}
	return j.send(ctx, name, kind, payload)
}

// chainErr marks a failed read: nothing was sent.
func chainErr(err error) error {
	if err == nil {
		return nil
	}
	return &joinError{State: stateError, Code: "CHAIN_UNREACHABLE", Retryable: true, Err: err, ZH: "读取链上状态失败", EN: "Could not read the chain"}
}

// node returns the registered node, or false when there is none. A node of
// another service key or one that is leaving is refused.
func (j *joinRun) node(ctx context.Context) (chainclient.CortexNodeSnapshot, bool, error) {
	op := j.account.OperatorAddress
	node, err := j.chain.CortexNode(ctx, op)
	if errors.Is(err, chainclient.ErrNotFound) {
		return node, false, nil
	}
	if err != nil {
		return node, false, chainErr(err)
	}
	if node.CurrentServiceAddress != j.account.ServiceAddress {
		return node, false, refused("KEY_MISMATCH", "链上登记的服务密钥不是本机这一把："+node.CurrentServiceAddress,
			"The service key on chain is not this machine's: "+node.CurrentServiceAddress)
	}
	bond, err := j.chain.ServiceBond(ctx, op)
	if err != nil {
		return node, false, chainErr(err)
	}
	if !bond.CandidateEligible() {
		return node, false, refused("SERVICE_ENDED", "这个操作者已经或正在退出服务："+bond.Status, "This operator has left or is leaving the service: "+bond.Status)
	}
	return node, true, nil
}

func (j *joinRun) registered(ctx context.Context) (chainclient.CortexNodeSnapshot, error) {
	node, ok, err := j.node(ctx)
	if err == nil && !ok {
		err = refused("NOT_REGISTERED", "节点还没有登记，先运行 cortexctl join register", "The node is not registered; run cortexctl join register first")
	}
	return node, err
}

func (j *joinRun) register(ctx context.Context, amount uint64) error {
	op := j.account.OperatorAddress
	_, ok, err := j.node(ctx)
	if err != nil {
		return err
	}
	role := hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_UNSPECIFIED
	if ok {
		if role, err = j.chain.ServiceRoleLock(ctx, op); err != nil {
			return chainErr(err)
		}
		if role == hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER {
			return refused("ROLE_LOCKED", "这个操作者已锁定为核验角色，请换一个操作者地址", "This operator is locked to the Verifier role; use another operator address")
		}
	} else {
		msg, err := j.registration(ctx, amount)
		if err != nil {
			return err
		}
		if err := j.sendMsg(ctx, "1-register", txclient.MsgStakeService, msg); err != nil {
			return err
		}
	}
	if role != hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER {
		if err := j.sendMsg(ctx, "2-role-lock", txclient.MsgSwitchServiceRoleLock,
			&hubv1.MsgSwitchServiceRoleLock{OperatorAddress: op, NewRole: hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER}); err != nil {
			return err
		}
	}
	j.message("节点已登记", "The node is registered")
	return nil
}

func (j *joinRun) message(zh, en string) {
	if j.res.State == "" {
		j.res.MessageZH, j.res.MessageEN = zh, en
	}
}

func (j *joinRun) registration(ctx context.Context, amount uint64) (*hubv1.MsgStakeService, error) {
	dir, err := joinKeyDir(j.cfg)
	if err != nil {
		return nil, err
	}
	ref, op := j.account.ServiceKeyRef, j.account.OperatorAddress
	address, local, err := localKey(dir, j.cfg.Signer.PasswordFile, bech32HRPOf(op), ref)
	if err != nil {
		return nil, err
	}
	if address != j.account.ServiceAddress {
		return nil, refused("KEY_MISMATCH", "服务密钥文件和 join.json 不一致", "The service key file does not match join.json")
	}
	var pubkeyHex string
	for _, k := range local.Keys() {
		if k.Ref == ref {
			pubkeyHex = k.CompressedPubkey
		}
	}
	pubkey, err := hex.DecodeString(pubkeyHex)
	if err != nil {
		return nil, err
	}
	digest, err := nodewire.CortexServiceRegistrationDigest(j.cfg.ChainID, op, pubkey)
	if err != nil {
		return nil, err
	}
	proof, err := local.SignDigest(ctx, signer.DigestRequest{KeyRef: ref, ExpectedSignerAddress: address, Digest: digest})
	if err != nil {
		return nil, err
	}
	if err := signer.VerifyDigestSignature(pubkeyHex, digest, proof); err != nil {
		return nil, fmt.Errorf("verify the registration proof: %w", err)
	}
	return &hubv1.MsgStakeService{OperatorAddress: op, Action: &hubv1.ServiceStakeActionV1{Action: &hubv1.ServiceStakeActionV1_Register{
		Register: &hubv1.RegisterServiceV1{ServicePubkey: pubkey, ServiceKeyProof: proof, Amount: &sharedv1.Amount{AtomicUnits: strconv.FormatUint(amount, 10)}}}}}, nil
}

// registeredCard reads a public registration file: the environment class id,
// recomputed from the content, and the one card it is for.
func registeredCard(path string) (envClassID, card string, err error) {
	invalid := func(err error) (string, string, error) {
		return "", "", &joinError{State: stateRefused, Code: "REGISTRY_INVALID", Err: err, ZH: "登记文件读不了", EN: "The registration file cannot be read"}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return invalid(err)
	}
	var file struct {
		EnvClass   json.RawMessage `json:"env_class"`
		EnvClassID string          `json:"env_class_id"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		return invalid(err)
	}
	id, err := imgvid.EnvClassID(file.EnvClass)
	if err != nil {
		return invalid(err)
	}
	var env struct {
		GPUName string `json:"gpu_name"`
		GPU     struct {
			Name string `json:"name"`
		} `json:"gpu"`
		Hardware struct {
			GPUName string `json:"gpu_name"`
		} `json:"hardware"`
	}
	if err := json.Unmarshal(file.EnvClass, &env); err != nil {
		return invalid(err)
	}
	for _, name := range []string{env.GPUName, env.GPU.Name, env.Hardware.GPUName} {
		if name == "" {
			continue
		}
		if card != "" && name != card {
			return "", "", refused("REGISTRY_INVALID", "登记文件写了两种显卡", "The registration file names two cards")
		}
		card = name
	}
	if id != file.EnvClassID || card == "" {
		return "", "", refused("REGISTRY_INVALID", "登记文件的环境类编号和内容对不上，或没有写显卡", "The registration file's env_class_id does not match its content, or it names no card")
	}
	return id, card, nil
}

func (j *joinRun) declare(ctx context.Context, modelID, registry string) error {
	op, modelID := j.account.OperatorAddress, strings.ToLower(strings.TrimPrefix(modelID, "0x"))
	model, err := identity.ModelIDBytes(modelID)
	if err != nil {
		return refused("MODEL_ID_INVALID", "模型 ID 必须是 32 字节十六进制", "The model id must be 32 bytes of hex")
	}
	envClass, card, err := registeredCard(registry)
	if err != nil {
		return err
	}
	j.res.ModelID, j.res.EnvClassID = modelID, envClass
	names, err := j.gpuNames(ctx)
	if err != nil {
		return &joinError{State: stateError, Code: "GPU_UNREADABLE", Err: err, ZH: "读不到本机显卡", EN: "This machine's card cannot be read"}
	}
	if !slices.Contains(names, card) {
		have := strings.Join(names, ", ")
		return refused("CARD_NOT_SUPPORTED", fmt.Sprintf("登记的显卡是 %s，本机是 %s", card, have), fmt.Sprintf("The registration is for %s, this machine has %s", card, have))
	}
	if _, err := j.registered(ctx); err != nil {
		return err
	}
	declared, err := j.chain.OperatorEnvClass(ctx, op, model)
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) {
		return chainErr(err)
	}
	switch onChain := strings.TrimPrefix(declared.GetState().GetEnvClassId(), "0x"); {
	case !declared.GetDeclared() || onChain == "":
		if err := j.sendMsg(ctx, "3-env-class-"+modelID[:8], txclient.MsgDeclareOperatorEnvClass,
			&taskv1.MsgDeclareOperatorEnvClass{OperatorAddress: op, EnvClassId: envClass, ModelId: model}); err != nil {
			return err
		}
	case onChain != envClass:
		return refused("ENV_CLASS_CONFLICT", "这个操作者已声明另一个环境类；一种引擎用一个操作者地址", "This operator has declared another environment class; use one operator address per engine")
	case !declared.GetAllowedForModel():
		return refused("ENV_CLASS_NOT_ALLOWED", "模型不允许这个环境类", "The model does not allow this environment class")
	}
	live, err := j.chain.InferenceSupportLive(ctx, op, modelID)
	if err != nil {
		return chainErr(err)
	}
	if !live {
		payload, err := txclient.MarshalMessage(txclient.MsgDeclareModelSupport,
			txclient.DeclareModelSupportMessage{OperatorAddress: op, ModelID: txclient.ProtoBytes32(modelID), InferenceCapability: true})
		if err != nil {
			return err
		}
		if err := j.send(ctx, "4-model-"+modelID[:8], txclient.MsgDeclareModelSupport, payload); err != nil {
			return err
		}
	}
	j.message("模型和环境类已声明，模型下一个周期生效", "The model and the environment class are declared; the model takes effect in the next epoch")
	return nil
}

func (j *joinRun) publishEndpoint(ctx context.Context) error {
	own, err := j.endpoint(ctx, j.cfg)
	switch {
	case errors.Is(err, os.ErrNotExist) && j.cfg.AuditMaterial.KeyServiceTLSCertFile != "":
		return refused("CONFIG_INCOMPLETE", "节点配置里的证书文件不存在："+err.Error(), "The certificate file of the node configuration does not exist: "+err.Error())
	case errors.Is(err, os.ErrNotExist):
		return refused("NODE_NOT_STARTED", "节点还没有生成证书，先启动节点再重试", "The node has no certificate yet; start the node and try again")
	case errors.Is(err, daemon.ErrNotPublic):
		return refused("ENDPOINT_NOT_PUBLIC", err.Error(), err.Error())
	case errors.Is(err, daemon.ErrMaterialOff), errors.Is(err, daemon.ErrMaterialVersion):
		return refused("CONFIG_INCOMPLETE", "节点配置不完整："+err.Error(), "The node configuration is incomplete: "+err.Error())
	case err != nil:
		return err
	}
	node, err := j.registered(ctx)
	if err != nil {
		return err
	}
	if err := j.dial(ctx, own); errors.Is(err, daemon.ErrOtherServer) {
		return refused("ENDPOINT_OTHER_SERVER", "公网地址上应答的不是本节点，请检查端口转发", "Another server answers at the public address; check the port forwarding")
	} else if err != nil {
		// Many networks cannot reach their own public address.
		j.res.Warnings = append(j.res.Warnings, "ENDPOINT_NOT_VERIFIED")
	}
	version := node.CurrentDescriptorVersion.Uint64()
	var endpoints []*hubv1.ServiceEndpointV1
	if version > 0 {
		current, err := j.chain.ServiceDescriptor(ctx, chainclient.ParticipantTypeCortexNode, j.account.OperatorAddress, 0)
		if err != nil {
			return chainErr(err)
		}
		if current.DescriptorVersion != version {
			return chainErr(fmt.Errorf("the descriptor changed during the read"))
		}
		for _, e := range current.Wire() {
			if e.GetEndpointKind() != own.GetEndpointKind() {
				endpoints = append(endpoints, e)
			} else if e.GetUri() == own.GetUri() && e.GetProtocolVersion() == own.GetProtocolVersion() && bytes.Equal(e.GetTlsPubkeyHash(), own.GetTlsPubkeyHash()) {
				j.message("材料端点已登记", "The material endpoint is published")
				return nil
			}
		}
	}
	// The message replaces the whole list, in ascending order of the kind.
	endpoints = append(endpoints, own)
	slices.SortFunc(endpoints, func(a, b *hubv1.ServiceEndpointV1) int { return int(a.GetEndpointKind()) - int(b.GetEndpointKind()) })
	if err := j.sendMsg(ctx, "5-endpoint", txclient.MsgUpdateServiceDescriptor, &hubv1.MsgUpdateServiceDescriptor{
		ParticipantType: sharedv1.ParticipantType_PARTICIPANT_TYPE_CORTEX, ExpectedDescriptorVersion: version,
		Descriptor_: &hubv1.ServiceDescriptorV1{Endpoints: endpoints}, OperatorAddress: j.account.OperatorAddress}); err != nil {
		return err
	}
	j.message("材料端点已登记", "The material endpoint is published")
	return nil
}

// writeUnsigned writes a transaction for `noded tx sign`.
func (j *joinRun) writeUnsigned(ctx context.Context, name string, kind txclient.Kind, payload []byte) (string, error) {
	gas, fee, err := j.chain.FullFee(ctx)
	if err != nil {
		return "", err
	}
	var message map[string]any
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	if err := decoder.Decode(&message); err != nil {
		return "", err
	}
	message["@type"] = string(kind)
	coins := []any{}
	if fee.Amount > 0 {
		coins = append(coins, map[string]any{"denom": fee.Denom, "amount": strconv.FormatUint(fee.Amount, 10)})
	}
	raw, err := json.MarshalIndent(map[string]any{
		"body":       map[string]any{"messages": []any{message}, "memo": "", "timeout_height": "0", "extension_options": []any{}, "non_critical_extension_options": []any{}},
		"auth_info":  map[string]any{"signer_infos": []any{}, "fee": map[string]any{"amount": coins, "gas_limit": strconv.FormatUint(gas, 10), "payer": "", "granter": ""}},
		"signatures": []any{},
	}, "", "  ")
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(j.out, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(j.out, name+".json")
	return path, writeNew(path, append(raw, '\n'), true)
}
