package modelservice

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// The V1 billing check tokenizes the order input as the inference path sends
// it: a chat request through the chat template with a generation prompt, a
// raw prompt with the tokenizer's special tokens (package C round 1, 问题 7).
func TestTokenizeOrderInputFollowsTheInferencePath(t *testing.T) {
	var mu sync.Mutex
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/models":
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []map[string]any{{"id": "Qwen/Qwen3-8B"}}})
		case "/tokenize":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			bodies = append(bodies, body)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"tokens": []int{11, 12, 13}, "count": 3})
		case "/detokenize":
			_ = json.NewEncoder(w).Encode(map[string]any{"prompt": "abc"})
		default:
			http.Error(w, "unexpected", http.StatusNotFound)
		}
	}))
	defer srv.Close()
	svc := newBoundLocalService(srv.URL, "local-svc", 4, 0, time.Second)
	svc.mu.Lock()
	svc.detokenizeCalibrated = map[string]bool{"Qwen/Qwen3-8B": true}
	svc.mu.Unlock()
	ctx := context.Background()
	ids, err := svc.TokenizeOrderInput(ctx, testQwenModelID(), "1", []byte(`{"messages":[{"role":"user","content":"hi"}],"tools":[{"type":"function"}]}`))
	if err != nil || len(ids) != 3 || ids[0] != 11 {
		t.Fatalf("chat: %v %v", ids, err)
	}
	if _, err := svc.TokenizeOrderInput(ctx, testQwenModelID(), "1", []byte("plain prompt")); err != nil {
		t.Fatal(err)
	}
	if len(bodies) != 2 {
		t.Fatalf("bodies %v", bodies)
	}
	chat, raw := bodies[0], bodies[1]
	if chat["add_generation_prompt"] != true || chat["messages"] == nil || chat["tools"] == nil || chat["prompt"] != nil {
		t.Fatalf("chat body %v", chat)
	}
	if raw["prompt"] != "plain prompt" || raw["add_special_tokens"] != true || raw["messages"] != nil {
		t.Fatalf("raw body %v", raw)
	}
	if _, err := svc.TokenizeOrderInput(ctx, testQwenModelID(), "1", []byte(`{"messages":[{"role":"user","content":"hi"}],"max_tokens":5}`)); err == nil {
		t.Fatal("a chat input the inference path refuses is refused here too")
	}
	got, err := svc.DetokenizeIDs(ctx, testQwenModelID(), "1", []uint32{11, 12})
	if err != nil || string(got) != "abc" {
		t.Fatalf("detokenize: %q %v", got, err)
	}
}

// vLLM renames reasoning_content on /v1/chat/completions and not on /tokenize, so
// both paths get the messages renamed already. The first two cases rendered
// differently on vLLM 0.36 with Qwen4 (45 and 43 tokens, 44 and 43).
func TestReasoningContentIsRenamedForBothPaths(t *testing.T) {
	const wrap = `{"messages":[%s]}`
	for in, want := range map[string]string{
		`{"role":"assistant","content":"ok","reasoning_content":"I think"}`:              `{"content":"ok","reasoning":"I think","role":"assistant"}`,
		`{"role":"assistant","reasoning":null,"reasoning_content":"two"}`:                `{"reasoning":"two","role":"assistant"}`,
		`{"role":"assistant","reasoning":"one","reasoning_content":"two"}`:               `{"reasoning":"one","role":"assistant"}`,
		`{"role":"assistant","content":"ok","reasoning_content":null}`:                   `{"content":"ok","role":"assistant"}`,
		`{"role":"user", "content":"say \"reasoning_content\"", "z":1}`:                  `{"role":"user", "content":"say \"reasoning_content\"", "z":1}`,
		`{"role":"user","content":"a <b>"},{"role":"assistant","reasoning_content":"c"}`: `{"role":"user","content":"a \u003cb\u003e"},{"reasoning":"c","role":"assistant"}`,
	} {
		chat, isChat, err := parseChatInferInput([]byte(fmt.Sprintf(wrap, in)))
		if err != nil || !isChat {
			t.Fatalf("%s: %v %v", in, isChat, err)
		}
		if got := string(chat.Messages); got != "["+want+"]" {
			t.Errorf("%s:\n got %s\nwant [%s]", in, got, want)
		}
	}
}
