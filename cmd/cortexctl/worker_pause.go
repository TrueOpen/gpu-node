package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/daemon"
	"github.com/TrueOpen/cortex/internal/signer"
	"github.com/TrueOpen/cortex/internal/txclient"
	taskv1 "github.com/TrueOpen/cortex/proto/task/v1"
)

// payloadSender is the part of daemon.OperatorTx that setWorkerPause uses.
type payloadSender interface {
	SubmitPayload(ctx context.Context, kind txclient.Kind, payload []byte) (txclient.Observation, error)
}

// newWorkerPauseCommand stops and resumes the orders of a Worker on the chain. Unlike the
// other operator commands it also takes the node's service key, which the chain lets do
// this without a fee.
func newWorkerPauseCommand(stdout io.Writer, configPath, keyRef, passwordFile *string) *cobra.Command {
	return &cobra.Command{
		Use: "set-worker-pause true|false", Short: "Stop or resume taking orders as a Worker", Args: cobra.ExactArgs(1),
		Long: `Stop (true) or resume (false) taking orders as a Worker.

Orders taken before are finished and paid as usual. Stop first, let them finish, and
only then take the bond out. The chain refuses to stop while a freeze, a penalty or a
review of this Worker is open; its reason is printed as it is, and nothing is charged.

--key-ref may name the operator key or the node's service key. With the service key the
transaction carries no fee on a chain that exempts it.`,
		RunE: func(c *cobra.Command, args []string) error {
			paused, err := strconv.ParseBool(args[0])
			if err != nil {
				return fmt.Errorf("pause must be true or false")
			}
			if strings.TrimSpace(*configPath) == "" {
				return fmt.Errorf("--config is required")
			}
			cfg, err := config.LoadFileWithOverrides(*configPath, nil)
			if err != nil {
				return err
			}
			op, err := daemon.NewOperatorTx(cfg, *keyRef, signer.OpenOptions{PasswordFile: *passwordFile})
			if err != nil {
				return err
			}
			operator := cfg.LocalIdentity.OperatorAddress
			if op.Address != operator && *keyRef != cfg.LocalIdentity.ServiceKeyRef {
				return fmt.Errorf("key %s is %s, neither the configured operator %s nor the service key", *keyRef, op.Address, operator)
			}
			ctx, cancel := context.WithTimeout(c.Context(), 2*time.Minute)
			defer cancel()
			return setWorkerPause(ctx, stdout, op, op.Address, operator, paused)
		},
	}
}

func setWorkerPause(ctx context.Context, stdout io.Writer, tx payloadSender, sender, operator string, paused bool) error {
	kind := txclient.MsgSetWorkerServicePause
	payload, err := txclient.MarshalDispatchMessage(kind, &taskv1.MsgSetWorkerServicePause{SenderAddress: sender, OperatorAddress: operator, Paused: paused})
	if err != nil {
		return err
	}
	obs, err := tx.SubmitPayload(ctx, kind, payload)
	var refused *daemon.RefusedError
	if errors.As(err, &refused) {
		return fmt.Errorf("%s refused: %s", kind, refused.Reason)
	}
	if err != nil {
		return err
	}
	if obs.Rejected || !obs.Accepted {
		return fmt.Errorf("%s refused: %s", kind, obs.RejectReason)
	}
	_, err = fmt.Fprintf(stdout, "%s paused=%t accepted tx=%s height=%d\n", kind, paused, obs.TxHash, obs.IncludedHeight)
	return err
}
