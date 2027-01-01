package imgvid

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// A generated image is given back only when its input, file and opening together are within the
// registered limit.
func TestGenerateKeepsTheRegisteredBundleLimit(t *testing.T) {
	const secret = "mm7-size-secret-0123456789"
	id, input, file := strings.Repeat("1b", 32), []byte(`{"prompt":"a"}`), append(bytes.Clone(pngSignature), 1, 2, 3)
	opening := []byte(`{"schema":"` + MM7SchemaIVOv1 + `","order_id":"` + id + `","model_id":"m","seed":7,"meta":{}}`)
	generated := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256(opening)
		w.Header().Set(HeaderMM7CommitmentSHA256, hex.EncodeToString(sum[:]))
		if r.Method == http.MethodPost {
			generated++
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]string{{"b64_json": base64.StdEncoding.EncodeToString(file)}}})
			return
		}
		_, _ = w.Write(opening)
	}))
	defer srv.Close()
	c := &MM7LoopbackClient{BaseURL: srv.URL, Secret: secret, AllowInsecurePlainHTTPForTests: true}
	total := len(input) + len(file) + len(opening)
	for _, k := range []struct {
		name      string
		limit     int
		generated int
		refused   bool
	}{
		{"no limit registered", 0, 1, false},
		{"at the limit", total, 1, false},
		{"one byte above the limit", total - 1, 1, true},
		{"the input alone above the limit", len(input) - 1, 0, true},
	} {
		reg := Registry{Format: RegistryFormat, Models: map[string]json.RawMessage{"m": json.RawMessage(fmt.Sprintf(
			`{"kind":"image","worker_model":"m","calls_per_step":1,"max_stage_bundle_bytes":%d,"specs":[{"width":64,"height":64,"steps":2,"n":1,"batch_cap":1,"work_units":100}]}`, k.limit))}}
		generated = 0
		_, err := c.GenerateWithInput(context.Background(), reg, Request{RequestID: id, Model: "m", Prompt: "a", Seed: 7, Guidance: 7, Width: 64, Height: 64, Steps: 2, N: 1}, input, ImageGeneration, 5*time.Second)
		var refusal *InputError
		if errors.As(err, &refusal) != k.refused || !k.refused && err != nil || generated != k.generated {
			t.Errorf("%s: generated %d, %v", k.name, generated, err)
		}
	}
	if (Entry{MaxStageBundleBytes: 1}).AboveBundleLimit(SpeechGeneration, 2) {
		t.Error("the limit was applied to speech")
	}
}
