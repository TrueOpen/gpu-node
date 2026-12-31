package txclient

import (
	"testing"

	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

func TestWorkerServicePauseMessage(t *testing.T) {
	payload, err := MarshalDispatchMessage(MsgSetWorkerServicePause, &taskv1.MsgSetWorkerServicePause{SenderAddress: "s", OperatorAddress: "o", Paused: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateMessagePayload(MsgSetWorkerServicePause, payload); err != nil {
		t.Fatal(err)
	}
	if !ProtocolFeeExempt(MsgSetWorkerServicePause) {
		t.Fatal("it is tried without a fee first")
	}
	for _, m := range []*taskv1.MsgSetWorkerServicePause{{SenderAddress: "s"}, {OperatorAddress: "o"}} {
		if _, err := MarshalDispatchMessage(MsgSetWorkerServicePause, m); err == nil {
			t.Fatalf("%v must be refused", m)
		}
	}
}
