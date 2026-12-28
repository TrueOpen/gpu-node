package outboundrelay

import (
	"bytes"
	"errors"
	"fmt"
	"os"
)

const minTokenBytes = 16

// ReadTokenFile loads a shared relay token from path, refusing files that are
// not regular files or that grant group or world permissions (must be 0600 or
// stricter). The token bytes are never included in errors.
func ReadTokenFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat relay token file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("relay token file must be a regular file")
	}
	if info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("relay token file permissions %04o are too open; require 0600 or stricter", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read relay token file: %w", err)
	}
	token := bytes.TrimSpace(raw)
	if len(token) < minTokenBytes {
		return nil, fmt.Errorf("relay token must be at least %d bytes", minTokenBytes)
	}
	return token, nil
}
