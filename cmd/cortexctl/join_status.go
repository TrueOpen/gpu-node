package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/TrueOpen/cortex/internal/chainclient"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/identity"
	"github.com/TrueOpen/cortex/internal/txclient"
	hubv1 "github.com/TrueOpen/cortex/proto/hub/v1"
)

// joinModel is one model in the result of `join status`.
type joinModel struct {
	ModelID    string `json:"model_id"`
	EnvClassID string `json:"env_class_id"`
	Declared   bool   `json:"declared"`
	// Admission is not_needed, not_requested, pending, testing, passed, failed
	// or unknown.
	Admission string `json:"admission"`
	Reason    string `json:"reason,omitempty"`
	// RetryHeight is the height from which a failed check may be asked for again.
	RetryHeight uint64 `json:"retry_height,omitempty"`
	// TakesOrders is false for a passed check until the next epoch.
	TakesOrders bool `json:"takes_orders"`
}

const (
	admissionNotNeeded    = "not_needed"
	admissionNotRequested = "not_requested"
	admissionPending      = "pending"
	admissionTesting      = "testing"
	admissionPassed       = "passed"
	admissionFailed       = "failed"
	admissionUnknown      = "unknown"
)

var admissionStatus = map[hubv1.AdmissionCheckStatus]string{
	hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PENDING: admissionPending,
	hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_TESTING: admissionTesting,
	hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_PASSED:  admissionPassed,
	hubv1.AdmissionCheckStatus_ADMISSION_CHECK_STATUS_FAILED:  admissionFailed,
}

func (m *joinModel) admission(v chainclient.AdmissionCheckView) {
	switch status, known := admissionStatus[v.State.GetStatus()]; {
	case v.Rule == 0:
		m.Admission = admissionNotNeeded
	case v.State == nil:
		m.Admission = admissionNotRequested
	case !known:
		m.Admission = admissionUnknown // a status of a later chain
	default:
		m.Admission = status
	}
	if m.Admission == admissionFailed {
		m.Reason = strings.ToLower(strings.TrimPrefix(v.State.GetReason().String(), "ADMISSION_CHECK_REASON_"))
		m.RetryHeight = v.State.GetRetryHeight()
	}
	m.TakesOrders = m.Declared && (m.Admission == admissionNotNeeded || m.Admission == admissionPassed && v.InForce)
}

func joinModelID(raw string) (string, []byte, error) {
	id := strings.ToLower(strings.TrimPrefix(raw, "0x"))
	model, err := identity.ModelIDBytes(id)
	if err != nil {
		return "", nil, refused("MODEL_ID_INVALID", "模型 ID 必须是 32 字节十六进制", "The model id must be 32 bytes of hex")
	}
	return id, model, nil
}

// declared reads whether the chain has a live declaration of the model and an
// environment class the model allows.
func (j *joinRun) declared(ctx context.Context, id string, model []byte) (joinModel, error) {
	m := joinModel{ModelID: id, Admission: admissionUnknown}
	class, err := j.chain.OperatorEnvClass(ctx, j.account.OperatorAddress, model)
	if err != nil && !errors.Is(err, chainclient.ErrNotFound) {
		return m, err
	}
	live, err := j.chain.ModelSupportLive(ctx, j.account.OperatorAddress, id, !j.cfg.DiffusionOnly())
	if err != nil {
		return m, err
	}
	if class.GetDeclared() {
		m.EnvClassID = strings.TrimPrefix(class.GetState().GetEnvClassId(), "0x")
	}
	m.Declared = live && m.EnvClassID != "" && class.GetAllowedForModel()
	return m, nil
}

// notFinished ends `join status` at the first step that is missing.
func (j *joinRun) notFinished(step string) error {
	j.res.NextStep = step
	return &joinError{State: stateIncomplete, Code: "STEP_MISSING", ZH: "还差一步：cortexctl join " + step, EN: "A step is missing: cortexctl join " + step}
}

func waiting(code, zh, en string, err error) error {
	return &joinError{State: stateWaiting, Code: code, Retryable: true, ZH: zh, EN: en, Err: err}
}

// status reads the chain and changes nothing.
func (j *joinRun) status(ctx context.Context, models []string) error {
	node, ok, err := j.node(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return j.notFinished("register")
	}
	role, err := j.chain.ServiceRoleLock(ctx, j.account.OperatorAddress)
	if err != nil {
		return chainErr(err)
	}
	switch role {
	case hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_WORKER:
	case hubv1.ServiceRoleLockV1_SERVICE_ROLE_LOCK_V1_VERIFIER:
		return errVerifierRole()
	default:
		return j.notFinished("register")
	}

	if len(models) == 0 {
		return refused("CONFIG_INCOMPLETE", "节点配置里没有模型", "The node configuration has no model")
	}
	missing := ""
	var unread, end error
	for _, raw := range models {
		id, model, err := joinModelID(raw)
		if err != nil {
			return err
		}
		m, err := j.declared(ctx, id, model)
		if err != nil {
			return chainErr(err)
		}
		view, err := j.chain.AdmissionCheck(ctx, j.account.OperatorAddress, model)
		if err != nil {
			unread = err
		} else {
			m.admission(view)
		}
		j.res.Models = append(j.res.Models, m)
		if !m.Declared {
			missing = "declare"
		}
		if m.Admission == admissionFailed {
			end = checkFailed(m)
			if view.Retry {
				j.res.NextStep = "request-check"
			}
		}
	}
	if missing != "" {
		return j.notFinished(missing)
	}
	if published, err := j.endpointPublished(ctx, node); err != nil {
		return chainErr(err)
	} else if !published {
		return j.notFinished("publish-endpoint")
	}
	if unread != nil {
		return waiting("CHAIN_UNREACHABLE", "准入核验状态读不到，先当作没有通过", "The admission check cannot be read; it is taken as not passed", unread)
	}
	if end != nil {
		return end
	}
	for _, m := range j.res.Models {
		switch m.Admission {
		case admissionNotNeeded, admissionPassed:
		case admissionNotRequested:
			j.res.NextStep = "request-check"
			return waiting("CHECK_NOT_REQUESTED", "还没有申请准入核验；节点会自己申请，也可以运行 cortexctl join request-check",
				"The admission check was not asked for yet; the node asks for it, and so does cortexctl join request-check", nil)
		default:
			return errCheckRunning()
		}
	}
	for _, m := range j.res.Models {
		if !m.TakesOrders {
			j.message("准入核验已通过，下一个周期起接单", "The admission check is passed; orders come from the next epoch on")
			return nil
		}
	}
	j.message("登记已完成", "The registration is complete")
	return nil
}

func (j *joinRun) endpointPublished(ctx context.Context, node chainclient.CortexNodeSnapshot) (bool, error) {
	if node.CurrentDescriptorVersion.Uint64() == 0 {
		return false, nil
	}
	current, err := j.chain.ServiceDescriptor(ctx, chainclient.ParticipantTypeCortexNode, j.account.OperatorAddress, 0)
	if err != nil {
		return false, err
	}
	own, ownErr := j.endpoint(ctx, j.cfg)
	for _, e := range current.Wire() {
		if e.GetEndpointKind() == hubv1.ServiceEndpointKind_SERVICE_ENDPOINT_KIND_WORKER_MATERIAL {
			if ownErr != nil {
				// Nothing to compare with: what is published may be out of date.
				j.res.Warnings = append(j.res.Warnings, "ENDPOINT_NOT_COMPARED")
				return true, nil
			}
			return sameEndpoint(e, own), nil
		}
	}
	return false, nil
}

func sameEndpoint(a, b *hubv1.ServiceEndpointV1) bool {
	return a.GetUri() == b.GetUri() && a.GetProtocolVersion() == b.GetProtocolVersion() && bytes.Equal(a.GetTlsPubkeyHash(), b.GetTlsPubkeyHash())
}

func errVerifierRole() error {
	return refused("ROLE_LOCKED", "这个操作者已锁定为核验角色，请换一个操作者地址", "This operator is locked to the Verifier role; use another operator address")
}

func errCheckRunning() error {
	return waiting("CHECK_RUNNING", "准入核验还没有结论", "The admission check has no result yet", nil)
}

func checkFailed(m joinModel) error {
	return refused("CHECK_FAILED", fmt.Sprintf("准入核验没有通过（%s），从高度 %d 起可以重新申请", m.Reason, m.RetryHeight),
		fmt.Sprintf("The admission check failed (%s); it can be asked for again from height %d on", m.Reason, m.RetryHeight))
}

// requestCheck asks for the admission check of one model. The operator signs, or
// the service key when the operator key is kept elsewhere.
func (j *joinRun) requestCheck(ctx context.Context, modelID string) error {
	id, model, err := joinModelID(modelID)
	if err != nil {
		return err
	}
	j.res.ModelID = id
	if _, err := j.registered(ctx); err != nil {
		return err
	}
	view, err := j.chain.AdmissionCheck(ctx, j.account.OperatorAddress, model)
	if err != nil {
		return chainErr(err)
	}
	m, err := j.declared(ctx, id, model)
	if err != nil {
		return chainErr(err)
	}
	m.admission(view)
	switch m.Admission {
	case admissionNotNeeded:
		j.message("这条链现在不需要准入核验", "This chain needs no admission check now")
		return nil
	case admissionPassed:
		j.message("准入核验已通过", "The admission check is passed")
		return nil
	case admissionFailed:
		if !view.Retry {
			return checkFailed(m)
		}
	case admissionNotRequested:
	default:
		return errCheckRunning()
	}
	if !m.Declared {
		return refused("NOT_DECLARED", "模型或环境类还没有声明，先运行 cortexctl join declare", "The model or the environment class is not declared; run cortexctl join declare first")
	}
	err = j.sendMsg(ctx, "6-check-"+id[:8], txclient.MsgRequestAdmissionCheck,
		&hubv1.MsgRequestAdmissionCheck{SubmitterAddress: j.submitter, OperatorAddress: j.account.OperatorAddress, ModelId: model})
	var rejected *daemon.RefusedError
	switch {
	case errors.Is(err, daemon.ErrNoAccount) && j.submitter != j.account.OperatorAddress:
		return refused("ACCOUNT_NOT_FOUND", "服务地址在链上还没有账户，请加 --unsigned-out，用操作者密钥签名申请", "The service address has no account on chain; pass --unsigned-out and sign with the operator key")
	case errors.As(err, &rejected):
		// The node may have asked in the meantime.
		if view, readErr := j.chain.AdmissionCheck(ctx, j.account.OperatorAddress, model); readErr == nil && view.State != nil {
			if m.admission(view); m.Admission != admissionFailed {
				break
			}
		}
		return err
	case err != nil:
		return err
	case j.tx == nil:
		return nil // written, not sent
	}
	return errCheckRunning()
}
