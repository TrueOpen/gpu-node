package txclient

import (
	"fmt"

	"google.golang.org/protobuf/proto"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// MsgSetWorkerServicePause stops or resumes the orders of a Worker. It is signed by the
// operator or its current service address.
const MsgSetWorkerServicePause Kind = "/task.v1.MsgSetWorkerServicePause"

func init() {
	dispatchKinds[MsgSetWorkerServicePause] = func() proto.Message { return &taskv1.MsgSetWorkerServicePause{} }
	// Free for the service address of a Worker, and only if it changes something.
	protocolFeeExemptKinds[MsgSetWorkerServicePause] = true
}

func validateWorkerServicePause(m *taskv1.MsgSetWorkerServicePause) error {
	if m.GetSenderAddress() == "" || m.GetOperatorAddress() == "" {
		return fmt.Errorf("worker service pause needs sender_address and operator_address")
	}
	return nil
}
