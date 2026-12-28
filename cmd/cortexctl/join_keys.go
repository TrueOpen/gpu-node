package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TrueOpen/cortex/internal/config"
	"github.com/TrueOpen/cortex/internal/nodewire"
	"github.com/TrueOpen/cortex/internal/signer"
)

const (
	operatorKeyFile = "operator.json"
	serviceKeyFile  = "service.json"
	joinAccountFile = "join.json"
)

// joinAccount is join.json in the key directory. It holds no secret.
type joinAccount struct {
	Format          string `json:"format"`
	ChainID         string `json:"chain_id"`
	OperatorAddress string `json:"operator_address"`
	// OperatorKeyRef is empty when the operator key is kept elsewhere.
	OperatorKeyRef string      `json:"operator_key_ref"`
	ServiceAddress string      `json:"service_address"`
	ServiceKeyRef  string      `json:"service_key_ref"`
	Payout         *joinPayout `json:"payout,omitempty"`
}

// joinPayout says where earnings go when the operator key is on this machine.
// Amounts are in millionths of a USDC.
type joinPayout struct {
	Address string `json:"address"`
	// MinAmount is the least that is worth a transfer.
	MinAmount uint64 `json:"min_amount"`
	// Reserve stays on the operator address for fees.
	Reserve         uint64 `json:"reserve"`
	IntervalSeconds uint64 `json:"interval_seconds"`
}

func (p joinPayout) validate(operator, service string) error {
	if _, err := nodewire.CanonicalOperatorAddressBytes("payout address", p.Address); err != nil {
		return refused("PAYOUT_ADDRESS_INVALID", "收款地址写错了："+err.Error(), "The payout address is wrong: "+err.Error())
	}
	if bech32HRPOf(p.Address) != bech32HRPOf(operator) || p.Address == operator || p.Address == service {
		return refused("PAYOUT_ADDRESS_INVALID", "收款地址必须是这条链上你自己另外保管的地址，不能是本机的操作者或服务地址",
			"The payout address must be another address of yours on this chain, not this machine's operator or service address")
	}
	if p.MinAmount == 0 || p.IntervalSeconds < 60 {
		return refused("PAYOUT_CONFIG_INVALID", "payout.min_amount 要大于 0，payout.interval_seconds 至少 60",
			"payout.min_amount must be above 0 and payout.interval_seconds at least 60")
	}
	return nil
}

func joinKeyDir(cfg config.Config) (string, error) {
	u, err := url.Parse(cfg.Signer.URI)
	if err != nil || u.Scheme != "file" || u.Host != "" || !filepath.IsAbs(u.Path) {
		return "", refused("SIGNER_NOT_LOCAL", "signer.uri 必须是本机密钥目录，例如 file:///opt/trueopen-gpu/keys",
			"signer.uri must be a key directory on this machine, for example file:///opt/trueopen-gpu/keys")
	}
	return u.Path, nil
}

func readJoinAccount(dir string) (joinAccount, error) {
	var a joinAccount
	raw, err := os.ReadFile(filepath.Join(dir, joinAccountFile))
	if err != nil {
		return a, err
	}
	if err := json.Unmarshal(raw, &a); err != nil {
		return a, fmt.Errorf("%s: %w", joinAccountFile, err)
	}
	if a.Format != joinFormat || a.ChainID == "" || a.OperatorAddress == "" || a.ServiceAddress == "" || a.ServiceKeyRef == "" {
		return a, fmt.Errorf("%s is not a %s file", joinAccountFile, joinFormat)
	}
	return a, nil
}

// writeNew writes a file whole or not at all and never replaces one unless told.
func writeNew(path string, data []byte, replace bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".join-*") // mode 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(data)
	err = errors.Join(err, tmp.Sync(), tmp.Close())
	if err != nil {
		return err
	}
	if replace {
		return os.Rename(tmp.Name(), path)
	}
	return os.Link(tmp.Name(), path) // fails if path exists
}

func checkPrivate(path string, wantDir bool) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if info.IsDir() != wantDir || !wantDir && !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return refused("FILE_MODE", path+" 只能由所有者读写（目录 700，文件 600），且不能是链接",
			path+" must be readable by its owner only (directory 700, file 600) and not a link")
	}
	return nil
}

type joinKeysOptions struct {
	chainID, hrp, keyDir, passwordFile, operator string
	payout                                       joinPayout
	replacePayout                                bool
}

func newJoinKeysCommand(stdout io.Writer) *cobra.Command {
	var o joinKeysOptions
	cmd := &cobra.Command{Use: "keys", Short: "Make the operator and service keys on this machine, or check the ones that are there", Args: cobra.NoArgs}
	cmd.Flags().StringVar(&o.chainID, "chain-id", "", "chain id (required)")
	cmd.Flags().StringVar(&o.keyDir, "key-dir", "", "key directory, the one signer.uri names (required)")
	cmd.Flags().StringVar(&o.passwordFile, "password-file", "", "file with the keys' password, mode 600 (required)")
	cmd.Flags().StringVar(&o.operator, "operator", "", "the operator address, when its key is kept elsewhere")
	cmd.Flags().StringVar(&o.payout.Address, "payout-address", "", "address that receives the earnings; required without --operator")
	cmd.Flags().Uint64Var(&o.payout.MinAmount, "payout-min", 1_000_000, "least amount to transfer, in millionths of a USDC")
	cmd.Flags().Uint64Var(&o.payout.Reserve, "payout-reserve", 1_000_000, "amount kept on the operator address for fees, in millionths of a USDC")
	cmd.Flags().Uint64Var(&o.payout.IntervalSeconds, "payout-interval", 600, "seconds between two looks of `join payout --watch`")
	cmd.Flags().BoolVar(&o.replacePayout, "replace-payout", false, "replace the payout settings that are there")
	cmd.Flags().StringVar(&o.hrp, "address-prefix", "trueopen", "address prefix of the chain")
	for _, name := range []string{"chain-id", "key-dir", "password-file"} {
		_ = cmd.MarkFlagRequired(name)
	}
	cmd.RunE = func(*cobra.Command, []string) error {
		res := &joinResult{Format: joinFormat, Step: "keys"}
		return res.end(stdout, joinKeys(o, res))
	}
	return cmd
}

func joinKeys(o joinKeysOptions, res *joinResult) error {
	if o.operator == "" && o.payout.Address == "" {
		return refused("PAYOUT_ADDRESS_REQUIRED", "操作者密钥放在本机时，必须填 --payout-address",
			"--payout-address is required when the operator key is kept on this machine")
	}
	if o.operator != "" {
		if o.payout.Address != "" {
			return refused("PAYOUT_NOT_APPLICABLE", "操作者密钥不在本机时，本机无法转出收入，不要填 --payout-address",
				"This machine cannot move earnings without the operator key; leave out --payout-address")
		}
		if _, err := nodewire.CanonicalOperatorAddressBytes("operator", o.operator); err != nil {
			return err
		}
		o.hrp = bech32HRPOf(o.operator)
	}
	if !filepath.IsAbs(o.keyDir) {
		return refused("KEY_DIR_INVALID", "--key-dir 必须是绝对路径", "--key-dir must be an absolute path")
	}
	if err := os.MkdirAll(o.keyDir, 0o700); err != nil {
		return err
	}
	if err := checkPrivate(o.keyDir, true); err != nil {
		return err
	}
	if err := checkPrivate(o.passwordFile, false); err != nil {
		return err
	}
	old, err := readJoinAccount(o.keyDir)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if exists && (old.ChainID != o.chainID || (old.OperatorKeyRef == "") != (o.operator != "") || o.operator != "" && old.OperatorAddress != o.operator) {
		return refused("KEY_MISMATCH", "密钥目录属于另一条链或另一个操作者，请换一个目录", "The key directory belongs to another chain or operator; use another one")
	}
	account := joinAccount{Format: joinFormat, ChainID: o.chainID, OperatorAddress: o.operator, ServiceKeyRef: serviceKeyFile}
	if o.operator == "" {
		// Checked before a key exists, so that a typing mistake leaves nothing behind.
		if err := o.payout.validate(o.hrp+"1", ""); err != nil {
			return err
		}
		account.OperatorKeyRef = operatorKeyFile
		if account.OperatorAddress, err = o.key(operatorKeyFile, exists, res); err != nil {
			return err
		}
	}
	if account.ServiceAddress, err = o.key(serviceKeyFile, exists, res); err != nil {
		return err
	}
	res.OperatorAddress, res.ServiceAddress = account.OperatorAddress, account.ServiceAddress
	if exists && (old.OperatorAddress != account.OperatorAddress || old.ServiceAddress != account.ServiceAddress) {
		return refused("KEY_MISMATCH", "密钥文件和 join.json 记录的地址不一致", "The key files do not match the addresses in join.json")
	}
	if o.operator == "" {
		if err := o.payout.validate(account.OperatorAddress, account.ServiceAddress); err != nil {
			return err
		}
		account.Payout = &o.payout
		if exists && !o.replacePayout {
			if old.Payout == nil || old.Payout.Address != o.payout.Address {
				return refused("PAYOUT_MISMATCH", "已经登记了另一个收款地址；确实要换，加 --replace-payout",
					"Another payout address is set; to change it pass --replace-payout")
			}
			account.Payout = old.Payout // amounts edited in the file stand
		}
		res.PayoutAddress = account.Payout.Address
	}
	raw, err := json.MarshalIndent(account, "", "  ")
	if err != nil {
		return err
	}
	if !exists || o.replacePayout {
		if err := writeNew(filepath.Join(o.keyDir, joinAccountFile), append(raw, '\n'), true); err != nil {
			return err
		}
		res.Changed = true
	}
	res.MessageZH = "密钥已就绪。立即备份整个密钥目录和密码文件，再给操作者地址转入少量 USDC 付手续费"
	res.MessageEN = "The keys are ready. Back up the whole key directory and the password file now, then send the operator address a small amount of USDC for fees"
	return nil
}

// key returns the address of a key file, making the key when there is none.
func (o joinKeysOptions) key(name string, mustExist bool, res *joinResult) (string, error) {
	path := filepath.Join(o.keyDir, name)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if mustExist {
			return "", keyFilePresent(path)
		}
		password, err := readKeystorePassword(nil, o.passwordFile)
		if err != nil {
			return "", err
		}
		defer wipe(password)
		key, err := signer.GenerateServiceKey(o.hrp)
		if err != nil {
			return "", err
		}
		document, err := signer.EncryptKeystoreV3(key.PrivateKeyHex, password)
		if err != nil {
			return "", err
		}
		if err := writeNew(path, document, false); err != nil {
			return "", err
		}
		res.Changed = true
	} else if err != nil {
		return "", err
	}
	if err := checkPrivate(path, false); err != nil {
		return "", err
	}
	address, _, err := localKey(o.keyDir, o.passwordFile, o.hrp, name)
	return address, err
}

func keyFilePresent(path string) error {
	_, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return refused("KEYS_MISSING", "密钥文件不见了："+path+"。请从备份恢复，不要重新生成", "A key file is gone: "+path+". Restore it from the backup; do not make a new one")
	}
	return err
}

func localKey(dir, passwordFile, hrp, name string) (string, *signer.LocalSigner, error) {
	s, err := signer.Open((&url.URL{Scheme: "file", Path: dir}).String(), signer.OpenOptions{PasswordFile: passwordFile, HRP: hrp, KeyRefs: []signer.KeyRef{{Ref: name}}})
	if err != nil {
		return "", nil, err
	}
	local, ok := s.(*signer.LocalSigner)
	if !ok {
		return "", nil, fmt.Errorf("%s is not a local key", name)
	}
	address, ok := local.AddressFor(name)
	if !ok || strings.TrimSpace(address) == "" {
		return "", nil, fmt.Errorf("no key in %s", name)
	}
	return address, local, nil
}
