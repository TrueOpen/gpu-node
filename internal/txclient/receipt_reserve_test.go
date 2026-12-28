package txclient

import "testing"

// A receipt whose path changes between its simulation and its block still fits: 282,565 gas was
// simulated for one that waits, 398,718 was the most one that is drawn at once used.
func TestInferReceiptReserveCoversTheOtherPath(t *testing.T) {
	const simulated, used = 282_565, 398_718
	gas := (simulated+unsimulatedGasReserve(MsgSubmitInferReceipt, nil))*simulatedGasMarginNum/simulatedGasMarginDen + simulatedGasHeadroom
	if gas < used*105/100 {
		t.Fatalf("a receipt is signed at %d gas, %d was used", gas, used)
	}
}
