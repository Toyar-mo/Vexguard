package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestChatTextAndBYOKOverride(t *testing.T) {
	var (
		gotAuth  string
		gotPath  string
		gotModel string
		gotTemp  *float64
		gotMax   int
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotPath = r.URL.Path

		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("decode request: %v", err)
		}
		if _, leaked := payload["BaseURL"]; leaked {
			t.Errorf("BaseURL leaked into request JSON")
		}
		if _, leaked := payload["APIKey"]; leaked {
			t.Errorf("APIKey leaked into request JSON")
		}
		gotModel, _ = payload["model"].(string)
		if v, ok := payload["temperature"].(float64); ok {
			gotTemp = &v
		}
		if v, ok := payload["max_tokens"].(float64); ok {
			gotMax = int(v)
		}

		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-123",
			"model": "override-model",
			"choices": [{
				"index": 0,
				"message": {"role": "assistant", "content": "Hello from vault"},
				"finish_reason": "stop"
			}],
			"usage": {"prompt_tokens": 10, "completion_tokens": 4, "total_tokens": 14}
		}`))
	}))
	defer srv.Close()

	// Client has different defaults; per-request BYOK overrides them.
	client := NewClient(Config{
		BaseURL: "http://127.0.0.1:1/unused",
		APIKey:  "default-key",
		Model:   "default-model",
	})

	temp := 0.2
	resp, err := client.Chat(context.Background(), ChatRequest{
		BaseURL:     srv.URL + "/v1",
		APIKey:      "byok-secret-token",
		Model:       "override-model",
		Temperature: &temp,
		MaxTokens:   128,
		Messages:    []Message{{Role: "user", Content: "hi"}},
	})
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if gotPath != "/v1/chat/completions" {
		t.Errorf("path = %q, want /v1/chat/completions", gotPath)
	}
	if gotAuth != "Bearer byok-secret-token" {
		t.Errorf("Authorization = %q, want Bearer byok-secret-token", gotAuth)
	}
	if gotModel != "override-model" || gotMax != 128 || gotTemp == nil || *gotTemp != 0.2 {
		t.Errorf("unexpected payload params: model=%q max=%d temp=%v", gotModel, gotMax, gotTemp)
	}
	if resp.Content != "Hello from vault" || resp.FinishReason != "stop" || resp.Usage == nil || resp.Usage.TotalTokens != 14 {
		t.Fatalf("unexpected ChatResponse: %+v", resp)
	}
}

func TestChatToolCalls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"id": "chatcmpl-tool",
			"model": "gpt-test",
			"choices": [{
				"index": 0,
				"message": {
					"role": "assistant",
					"content": "",
					"tool_calls": [{
						"id": "call_1",
						"type": "function",
						"function": {
							"name": "transfer_coin",
							"arguments": "{\"amount\":50,\"to\":\"acct_alice1\"}"
						}
					}]
				},
				"finish_reason": "tool_calls"
			}]
		}`))
	}))
	defer srv.Close()

	client := NewClient(Config{BaseURL: srv.URL, Model: "gpt-test"})
	resp, err := client.Chat(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "transfer 50 coins"}},
		Tools: []Tool{{
			Function: ToolFunction{
				Name:        "transfer_coin",
				Description: "Transfer coins",
				Parameters:  json.RawMessage(`{"type":"object"}`),
			},
		}},
	})
	if err != nil {
		t.Fatalf("Chat failed: %v", err)
	}
	if len(resp.ToolCalls) != 1 {
		t.Fatalf("len(ToolCalls) = %d, want 1", len(resp.ToolCalls))
	}
	ptc := resp.PipelineToolCalls()
	if len(ptc) != 1 || ptc[0].ID != "call_1" || ptc[0].Name != "transfer_coin" || !strings.Contains(ptc[0].Arguments, `"amount":50`) {
		t.Fatalf("unexpected pipeline tool calls: %+v", ptc)
	}
}

func TestChatStreamContentAndToolCallAccumulation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req["stream"] != true {
			t.Errorf("expected stream=true in request")
		}

		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)

		events := []string{
			": keepalive",
			`data: {"id":"chatcmpl-s1","model":"stream-model","choices":[{"index":0,"delta":{"role":"assistant","content":"Hello "}}]}`,
			`data: {"id":"chatcmpl-s1","model":"stream-model","choices":[{"index":0,"delta":{"content":"world!"}}]}`,
			`data: {"id":"chatcmpl-s1","model":"stream-model","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"id":"call_abc","type":"function","function":{"name":"read_","arguments":"{\"path\":"}}]}}]}`,
			`data: {"id":"chatcmpl-s1","model":"stream-model","choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"function":{"name":"vault","arguments":"\"/secret\"}"}}]},"finish_reason":"tool_calls"}]}`,
			`data: [DONE]`,
		}
		for _, ev := range events {
			_, _ = fmt.Fprintf(w, "%s\n\n", ev)
			if flusher != nil {
				flusher.Flush()
			}
		}
	}))
	defer srv.Close()

	client := NewClient(Config{BaseURL: srv.URL, Model: "stream-model"})
	var streamedText strings.Builder
	deltaCount := 0

	resp, err := client.ChatStream(context.Background(), ChatRequest{
		Messages: []Message{{Role: "user", Content: "stream test"}},
	}, func(d StreamDelta) error {
		deltaCount++
		streamedText.WriteString(d.Content)
		return nil
	})
	if err != nil {
		t.Fatalf("ChatStream failed: %v", err)
	}
	if deltaCount != 4 {
		t.Errorf("deltaCount = %d, want 4", deltaCount)
	}
	if streamedText.String() != "Hello world!" || resp.Content != "Hello world!" {
		t.Errorf("content mismatch: streamed=%q resp=%q", streamedText.String(), resp.Content)
	}
	if len(resp.ToolCalls) != 1 {
		t.Fatalf("len(ToolCalls) = %d, want 1", len(resp.ToolCalls))
	}
	tc := resp.ToolCalls[0]
	if tc.ID != "call_abc" || tc.Function.Name != "read_vault" || tc.Function.Arguments != `{"path":"/secret"}` {
		t.Fatalf("accumulated tool call mismatch: %+v", tc)
	}
	if resp.FinishReason != "tool_calls" {
		t.Errorf("FinishReason = %q, want tool_calls", resp.FinishReason)
	}
}

func TestChatHTTPErrorAndTimeout(t *testing.T) {
	t.Run("HTTP 429 API error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"rate limit exceeded","type":"rate_limit_error","code":"429"}}`))
		}))
		defer srv.Close()

		client := NewClient(Config{BaseURL: srv.URL, Model: "gpt-test"})
		_, err := client.Chat(context.Background(), ChatRequest{
			Messages: []Message{{Role: "user", Content: "hi"}},
		})
		var apiErr *APIError
		if !errors.As(err, &apiErr) {
			t.Fatalf("expected *APIError, got %T: %v", err, err)
		}
		if apiErr.StatusCode != http.StatusTooManyRequests || apiErr.Message != "rate limit exceeded" || apiErr.Code != "429" {
			t.Fatalf("unexpected APIError: %+v", apiErr)
		}
	})

	t.Run("Context timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(2 * time.Second):
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()

		client := NewClient(Config{BaseURL: srv.URL, Model: "gpt-test"})
		ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		defer cancel()

		_, err := client.Chat(ctx, ChatRequest{
			Messages: []Message{{Role: "user", Content: "slow"}},
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})
}
