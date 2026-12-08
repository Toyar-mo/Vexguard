package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/Toyar-mo/Vexguard/internal/pipeline"
)

const (
	defaultTimeout      = 60 * time.Second
	maxResponseBytes    = 8 << 20 // 8 MiB cap on non-streaming responses
	maxSSELineBytes     = 4 << 20 // 4 MiB cap per SSE line
	maxErrorBodyPreview = 400
)

// Config holds default connection settings for an OpenAI-compatible LLM client.
type Config struct {
	BaseURL    string
	APIKey     string
	Model      string
	HTTPClient *http.Client
}

// Client calls OpenAI-compatible /chat/completions endpoints (sync and SSE streaming).
type Client struct {
	baseURL    string
	apiKey     string
	model      string
	httpClient *http.Client
}

// NewClient constructs a Client with safe defaults.
func NewClient(cfg Config) *Client {
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: defaultTimeout}
	}
	return &Client{
		baseURL:    strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/"),
		apiKey:     strings.TrimSpace(cfg.APIKey),
		model:      strings.TrimSpace(cfg.Model),
		httpClient: hc,
	}
}

// Configured reports whether a default BaseURL is configured on this client.
func (c *Client) Configured() bool {
	return c != nil && c.baseURL != ""
}

// DefaultModel returns the client's configured default model name.
func (c *Client) DefaultModel() string {
	if c == nil {
		return ""
	}
	return c.model
}

// Message models an OpenAI chat message.
type Message struct {
	Role       string     `json:"role"`
	Content    string     `json:"content"`
	Name       string     `json:"name,omitempty"`
	ToolCallID string     `json:"tool_call_id,omitempty"`
	ToolCalls  []ToolCall `json:"tool_calls,omitempty"`
}

// Tool models an OpenAI function tool definition.
type Tool struct {
	Type     string       `json:"type"`
	Function ToolFunction `json:"function"`
}

// ToolFunction describes a callable tool's name, description, and JSON Schema parameters.
type ToolFunction struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	Parameters  json.RawMessage `json:"parameters,omitempty"`
}

// ToolCall models an OpenAI assistant tool invocation.
type ToolCall struct {
	Index    int          `json:"index,omitempty"`
	ID       string       `json:"id,omitempty"`
	Type     string       `json:"type,omitempty"`
	Function FunctionCall `json:"function"`
}

// FunctionCall holds the function name and JSON-encoded arguments string.
type FunctionCall struct {
	Name      string `json:"name"`
	Arguments string `json:"arguments"`
}

// ToPipeline converts an llm.ToolCall to a pipeline.ToolCall for L4 inspection.
func (tc ToolCall) ToPipeline() pipeline.ToolCall {
	return pipeline.ToolCall{
		ID:        tc.ID,
		Name:      tc.Function.Name,
		Arguments: tc.Function.Arguments,
	}
}

// ChatRequest carries chat parameters plus optional per-request BYOK overrides.
type ChatRequest struct {
	// Per-request BYOK overrides; fall back to Client defaults when empty.
	BaseURL string `json:"-"`
	APIKey  string `json:"-"`

	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Tools       []Tool    `json:"tools,omitempty"`
	Temperature *float64  `json:"temperature,omitempty"`
	MaxTokens   int       `json:"max_tokens,omitempty"`
	Stream      bool      `json:"stream,omitempty"`
}

// Usage holds token usage counts reported by the upstream LLM.
type Usage struct {
	PromptTokens     int `json:"prompt_tokens"`
	CompletionTokens int `json:"completion_tokens"`
	TotalTokens      int `json:"total_tokens"`
}

// ChatResponse is the normalized result of Chat or the accumulated result of ChatStream.
type ChatResponse struct {
	ID           string     `json:"id,omitempty"`
	Model        string     `json:"model,omitempty"`
	Content      string     `json:"content"`
	ToolCalls    []ToolCall `json:"tool_calls,omitempty"`
	FinishReason string     `json:"finish_reason,omitempty"`
	Usage        *Usage     `json:"usage,omitempty"`
	RawJSON      []byte     `json:"-"`
}

// PipelineToolCalls converts all response tool calls into pipeline.ToolCall values.
func (r ChatResponse) PipelineToolCalls() []pipeline.ToolCall {
	if len(r.ToolCalls) == 0 {
		return nil
	}
	out := make([]pipeline.ToolCall, len(r.ToolCalls))
	for i, tc := range r.ToolCalls {
		out[i] = tc.ToPipeline()
	}
	return out
}

// StreamDelta represents one incremental chunk received from an SSE chat stream.
type StreamDelta struct {
	ID           string     `json:"id,omitempty"`
	Model        string     `json:"model,omitempty"`
	Content      string     `json:"content,omitempty"`
	ToolCalls    []ToolCall `json:"tool_calls,omitempty"`
	FinishReason string     `json:"finish_reason,omitempty"`
}

// APIError is returned when the upstream endpoint responds with a non-2xx status or API error payload.
type APIError struct {
	StatusCode int
	Type       string
	Code       string
	Message    string
	Body       string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("llm API error (HTTP %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("llm HTTP %d: %s", e.StatusCode, truncatePreview(e.Body, maxErrorBodyPreview))
}

type apiErrorEnvelope struct {
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error,omitempty"`
}

type wireChatResponse struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index   int `json:"index"`
		Message struct {
			Role      string     `json:"role"`
			Content   string     `json:"content"`
			ToolCalls []ToolCall `json:"tool_calls,omitempty"`
		} `json:"message"`
		FinishReason string `json:"finish_reason"`
	} `json:"choices"`
	Usage *Usage `json:"usage,omitempty"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error,omitempty"`
}

type wireStreamChunk struct {
	ID      string `json:"id"`
	Model   string `json:"model"`
	Choices []struct {
		Index int `json:"index"`
		Delta struct {
			Role      string     `json:"role,omitempty"`
			Content   string     `json:"content,omitempty"`
			ToolCalls []ToolCall `json:"tool_calls,omitempty"`
		} `json:"delta"`
		FinishReason string `json:"finish_reason,omitempty"`
	} `json:"choices"`
	Usage *Usage `json:"usage,omitempty"`
	Error *struct {
		Message string `json:"message"`
		Type    string `json:"type"`
		Code    any    `json:"code"`
	} `json:"error,omitempty"`
}

// Chat sends a non-streaming /chat/completions request and returns the parsed response.
func (c *Client) Chat(ctx context.Context, req ChatRequest) (ChatResponse, error) {
	req.Stream = false
	httpReq, err := c.buildRequest(ctx, req)
	if err != nil {
		return ChatResponse{}, err
	}

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("llm chat request: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return ChatResponse{}, fmt.Errorf("read llm response: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ChatResponse{}, parseAPIError(resp.StatusCode, body)
	}
	return decodeChatResponse(resp.StatusCode, body)
}

// ChatStream sends a streaming /chat/completions request (stream=true), invokes onDelta
// for each SSE chunk (when non-nil), and returns the fully accumulated ChatResponse
// including merged content and streamed delta.tool_calls.
func (c *Client) ChatStream(ctx context.Context, req ChatRequest, onDelta func(StreamDelta) error) (ChatResponse, error) {
	req.Stream = true
	httpReq, err := c.buildRequest(ctx, req)
	if err != nil {
		return ChatResponse{}, err
	}
	httpReq.Header.Set("Accept", "text/event-stream")

	resp, err := c.httpClient.Do(httpReq)
	if err != nil {
		return ChatResponse{}, fmt.Errorf("llm stream request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		return ChatResponse{}, parseAPIError(resp.StatusCode, body)
	}

	// Fallback if an upstream server ignores stream=true and replies with JSON directly.
	if strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "application/json") {
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		if err != nil {
			return ChatResponse{}, fmt.Errorf("read llm json response: %w", err)
		}
		out, err := decodeChatResponse(resp.StatusCode, body)
		if err != nil {
			return ChatResponse{}, err
		}
		if onDelta != nil {
			if err := onDelta(StreamDelta{
				ID:           out.ID,
				Model:        out.Model,
				Content:      out.Content,
				ToolCalls:    out.ToolCalls,
				FinishReason: out.FinishReason,
			}); err != nil {
				return out, err
			}
		}
		return out, nil
	}

	var (
		result     ChatResponse
		contentBuf strings.Builder
		toolAcc    = make(map[int]*ToolCall)
		dataLines  []string
	)

	flushEvent := func() (done bool, err error) {
		if len(dataLines) == 0 {
			return false, nil
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		dataLines = dataLines[:0]
		if payload == "" {
			return false, nil
		}
		if payload == "[DONE]" {
			return true, nil
		}

		var chunk wireStreamChunk
		if err := json.Unmarshal([]byte(payload), &chunk); err != nil {
			return false, fmt.Errorf("parse llm stream chunk: %w", err)
		}
		if chunk.Error != nil && chunk.Error.Message != "" {
			return false, &APIError{
				StatusCode: resp.StatusCode,
				Type:       chunk.Error.Type,
				Code:       stringifyCode(chunk.Error.Code),
				Message:    chunk.Error.Message,
				Body:       payload,
			}
		}
		if chunk.ID != "" {
			result.ID = chunk.ID
		}
		if chunk.Model != "" {
			result.Model = chunk.Model
		}
		if chunk.Usage != nil {
			result.Usage = chunk.Usage
		}
		if len(chunk.Choices) == 0 {
			return false, nil
		}

		ch := chunk.Choices[0]
		if ch.Delta.Content != "" {
			contentBuf.WriteString(ch.Delta.Content)
		}
		for _, tc := range ch.Delta.ToolCalls {
			acc, ok := toolAcc[tc.Index]
			if !ok {
				acc = &ToolCall{Index: tc.Index, Type: "function"}
				toolAcc[tc.Index] = acc
			}
			if tc.ID != "" {
				acc.ID = tc.ID
			}
			if tc.Type != "" {
				acc.Type = tc.Type
			}
			if tc.Function.Name != "" {
				acc.Function.Name += tc.Function.Name
			}
			if tc.Function.Arguments != "" {
				acc.Function.Arguments += tc.Function.Arguments
			}
		}
		if ch.FinishReason != "" {
			result.FinishReason = ch.FinishReason
		}

		if onDelta != nil {
			if err := onDelta(StreamDelta{
				ID:           chunk.ID,
				Model:        chunk.Model,
				Content:      ch.Delta.Content,
				ToolCalls:    ch.Delta.ToolCalls,
				FinishReason: ch.FinishReason,
			}); err != nil {
				return false, err
			}
		}
		return false, nil
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), maxSSELineBytes)
	for scanner.Scan() {
		line := strings.TrimSuffix(scanner.Text(), "\r")
		if line == "" {
			done, err := flushEvent()
			if err != nil {
				return ChatResponse{}, err
			}
			if done {
				break
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue // SSE comment / keepalive
		}
		if after, ok := strings.CutPrefix(line, "data:"); ok {
			dataLines = append(dataLines, strings.TrimPrefix(after, " "))
		}
	}
	if err := scanner.Err(); err != nil {
		return ChatResponse{}, fmt.Errorf("read llm stream: %w", err)
	}
	// Handle a final event not terminated by a trailing blank line.
	if _, err := flushEvent(); err != nil {
		return ChatResponse{}, err
	}

	result.Content = contentBuf.String()
	if len(toolAcc) > 0 {
		indices := make([]int, 0, len(toolAcc))
		for idx := range toolAcc {
			indices = append(indices, idx)
		}
		sort.Ints(indices)
		result.ToolCalls = make([]ToolCall, 0, len(indices))
		for _, idx := range indices {
			result.ToolCalls = append(result.ToolCalls, *toolAcc[idx])
		}
	}
	return result, nil
}

func (c *Client) buildRequest(ctx context.Context, req ChatRequest) (*http.Request, error) {
	baseURL := strings.TrimRight(strings.TrimSpace(req.BaseURL), "/")
	if baseURL == "" && c != nil {
		baseURL = c.baseURL
	}
	if baseURL == "" {
		return nil, errors.New("llm: base URL is required")
	}

	apiKey := strings.TrimSpace(req.APIKey)
	if apiKey == "" && c != nil {
		apiKey = c.apiKey
	}

	if strings.TrimSpace(req.Model) == "" && c != nil {
		req.Model = c.model
	}
	if strings.TrimSpace(req.Model) == "" {
		return nil, errors.New("llm: model is required")
	}

	for i := range req.Tools {
		if req.Tools[i].Type == "" {
			req.Tools[i].Type = "function"
		}
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal llm request: %w", err)
	}

	endpoint := baseURL
	if !strings.HasSuffix(endpoint, "/chat/completions") {
		endpoint += "/chat/completions"
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, fmt.Errorf("create llm request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if apiKey != "" {
		httpReq.Header.Set("Authorization", "Bearer "+apiKey)
	}
	return httpReq, nil
}

func decodeChatResponse(statusCode int, body []byte) (ChatResponse, error) {
	var parsed wireChatResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return ChatResponse{}, fmt.Errorf("parse llm response: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return ChatResponse{}, &APIError{
			StatusCode: statusCode,
			Type:       parsed.Error.Type,
			Code:       stringifyCode(parsed.Error.Code),
			Message:    parsed.Error.Message,
			Body:       string(body),
		}
	}
	if len(parsed.Choices) == 0 {
		return ChatResponse{}, errors.New("llm: response contained no choices")
	}
	ch := parsed.Choices[0]
	return ChatResponse{
		ID:           parsed.ID,
		Model:        parsed.Model,
		Content:      ch.Message.Content,
		ToolCalls:    ch.Message.ToolCalls,
		FinishReason: ch.FinishReason,
		Usage:        parsed.Usage,
		RawJSON:      body,
	}, nil
}

func parseAPIError(statusCode int, body []byte) error {
	apiErr := &APIError{
		StatusCode: statusCode,
		Body:       string(body),
	}
	var env apiErrorEnvelope
	if err := json.Unmarshal(body, &env); err == nil && env.Error != nil {
		apiErr.Message = env.Error.Message
		apiErr.Type = env.Error.Type
		apiErr.Code = stringifyCode(env.Error.Code)
	}
	return apiErr
}

func stringifyCode(v any) string {
	if v == nil {
		return ""
	}
	return fmt.Sprint(v)
}

func truncatePreview(s string, maxRunes int) string {
	rs := []rune(s)
	if len(rs) <= maxRunes {
		return s
	}
	return string(rs[:maxRunes])
}
