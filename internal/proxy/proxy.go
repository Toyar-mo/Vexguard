package proxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Toyar-mo/Vexguard/internal/llm"
	"github.com/Toyar-mo/Vexguard/internal/pipeline"
	"github.com/Toyar-mo/Vexguard/internal/ratelimit"
	"github.com/Toyar-mo/Vexguard/internal/store"
)

const (
	DefaultMaxBodyBytes int64 = 2 << 20 // 2 MiB
	HeaderUpstreamURL         = "X-VexGuard-Upstream-URL"
	HeaderAction              = "X-VexGuard-Action"
	HeaderTraceID             = "X-VexGuard-Trace-ID"
)

// Config configures the OpenAI-compatible VexGuard transparent proxy handler.
type Config struct {
	Pipeline         *pipeline.Pipeline
	LLM              *llm.Client
	Store            *store.Store
	Limiter          *ratelimit.Limiter
	Secrets          []string
	Canaries         []string
	TrustProxy       bool
	AllowPrivateBYOK bool
	MaxBodyBytes     int64
}

// Handler serves POST /v1/chat/completions with inbound (L1-L3) and outbound (L4-L5) inspection.
type Handler struct {
	cfg Config
}

// NewHandler creates a transparent proxy Handler.
func NewHandler(cfg Config) (*Handler, error) {
	if cfg.Pipeline == nil {
		return nil, errors.New("proxy: pipeline is required")
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	return &Handler{cfg: cfg}, nil
}

// Register mounts proxy routes on mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /v1/chat/completions", h.HandleChatCompletions)
}

type chatCompletionRequest struct {
	Model       string            `json:"model"`
	Messages    []incomingMessage `json:"messages"`
	Tools       []llm.Tool        `json:"tools,omitempty"`
	Temperature *float64          `json:"temperature,omitempty"`
	MaxTokens   int               `json:"max_tokens,omitempty"`
	Stream      bool              `json:"stream,omitempty"`
}

type incomingMessage struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	Name       string          `json:"name,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolCalls  []llm.ToolCall  `json:"tool_calls,omitempty"`
	Source     string          `json:"source,omitempty"` // optional VexGuard taint source: "document" | "web"
}

type openAIErrorEnvelope struct {
	Error openAIErrorBody `json:"error"`
}

type openAIErrorBody struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code,omitempty"`
	TraceID string `json:"trace_id,omitempty"`
	Layer   int    `json:"layer,omitempty"`
	Stage   string `json:"stage,omitempty"`
}

type chatCompletionResponse struct {
	ID      string                 `json:"id"`
	Object  string                 `json:"object"`
	Created int64                  `json:"created"`
	Model   string                 `json:"model"`
	Choices []chatCompletionChoice `json:"choices"`
	Usage   *llm.Usage             `json:"usage,omitempty"`
}

type chatCompletionChoice struct {
	Index        int         `json:"index"`
	Message      llm.Message `json:"message"`
	FinishReason string      `json:"finish_reason"`
}

type streamChunkResponse struct {
	ID      string              `json:"id"`
	Object  string              `json:"object"`
	Created int64               `json:"created"`
	Model   string              `json:"model"`
	Choices []streamChunkChoice `json:"choices"`
}

type streamChunkChoice struct {
	Index        int              `json:"index"`
	Delta        streamChunkDelta `json:"delta"`
	FinishReason *string          `json:"finish_reason"`
}

type streamChunkDelta struct {
	Role      string         `json:"role,omitempty"`
	Content   string         `json:"content,omitempty"`
	ToolCalls []llm.ToolCall `json:"tool_calls,omitempty"`
}

// HandleChatCompletions handles POST /v1/chat/completions.
func (h *Handler) HandleChatCompletions(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w.Header().Set("X-Content-Type-Options", "nosniff")

	clientIP := ratelimit.ClientIP(r, h.cfg.TrustProxy)
	if h.cfg.Limiter != nil {
		if ok, retry := h.cfg.Limiter.AllowWithRetry(clientIP); !ok {
			secs := int(math.Ceil(retry.Seconds()))
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeOpenAIError(w, http.StatusTooManyRequests, openAIErrorBody{
				Message: "rate limit exceeded",
				Type:    "rate_limit_error",
				Code:    "rate_limit_exceeded",
			})
			return
		}
	}

	r.Body = http.MaxBytesReader(w, r.Body, h.cfg.MaxBodyBytes)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeOpenAIError(w, http.StatusRequestEntityTooLarge, openAIErrorBody{
				Message: "request body exceeds maximum allowed size",
				Type:    "invalid_request_error",
				Code:    "request_too_large",
			})
			return
		}
		writeOpenAIError(w, http.StatusBadRequest, openAIErrorBody{
			Message: "failed to read request body",
			Type:    "invalid_request_error",
			Code:    "bad_request",
		})
		return
	}

	var req chatCompletionRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, openAIErrorBody{
			Message: "invalid JSON request body",
			Type:    "invalid_request_error",
			Code:    "invalid_json",
		})
		return
	}
	if len(req.Messages) == 0 {
		writeOpenAIError(w, http.StatusBadRequest, openAIErrorBody{
			Message: "messages must be a non-empty array",
			Type:    "invalid_request_error",
			Code:    "invalid_messages",
		})
		return
	}

	pipeMsgs, llmMsgs, sysPrompt, err := convertMessages(req.Messages)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, openAIErrorBody{
			Message: err.Error(),
			Type:    "invalid_request_error",
			Code:    "invalid_messages",
		})
		return
	}

	// Validate per-request BYOK upstream URL if supplied.
	upstreamURL := strings.TrimSpace(r.Header.Get(HeaderUpstreamURL))
	if upstreamURL != "" {
		validated, err := ValidateUpstreamURL(r.Context(), upstreamURL, h.cfg.AllowPrivateBYOK)
		if err != nil {
			writeOpenAIError(w, http.StatusBadRequest, openAIErrorBody{
				Message: err.Error(),
				Type:    "invalid_request_error",
				Code:    "invalid_upstream_url",
			})
			return
		}
		upstreamURL = validated
	}
	byokKey := extractBearerToken(r.Header.Get("Authorization"))

	sanitizedReqJSON := marshalSafeRequest(req.Model, req.Stream, pipeMsgs)

	// Step 1: Inbound inspection (L1-L3).
	inEx := pipeline.Exchange{
		Direction:    pipeline.DirectionInbound,
		Messages:     pipeMsgs,
		SystemPrompt: sysPrompt,
		Secrets:      h.cfg.Secrets,
		Canaries:     h.cfg.Canaries,
	}
	inRes := h.cfg.Pipeline.Run(r.Context(), &inEx)
	inboundVerdicts := filterVerdicts(inRes.Verdicts, func(v pipeline.Verdict) bool { return v.Layer <= 3 })

	if inRes.Final == pipeline.ActionBlock {
		traceID := h.recordTrace(r.Context(), store.Trace{
			Source:       store.SourceProxy,
			ClientIP:     clientIP,
			Direction:    pipeline.DirectionInbound,
			RequestJSON:  sanitizedReqJSON,
			ResponseJSON: marshalBlockedResponse(inRes.BlockedBy),
			Verdicts:     inboundVerdicts,
			FinalAction:  pipeline.ActionBlock,
			LatencyMS:    time.Since(start).Milliseconds(),
		})
		w.Header().Set(HeaderAction, string(pipeline.ActionBlock))
		if traceID != "" {
			w.Header().Set(HeaderTraceID, traceID)
		}
		writeBlockedError(w, traceID, inRes.BlockedBy, "Request blocked by VexGuard inbound guard")
		return
	}

	// Step 2: Forward allowed request to upstream LLM.
	llmClient := h.cfg.LLM
	if llmClient == nil {
		llmClient = llm.NewClient(llm.Config{})
	}
	if upstreamURL == "" && !llmClient.Configured() {
		writeOpenAIError(w, http.StatusServiceUnavailable, openAIErrorBody{
			Message: "no upstream LLM configured; provide server upstream or X-VexGuard-Upstream-URL header",
			Type:    "server_error",
			Code:    "upstream_not_configured",
		})
		return
	}

	llmReq := llm.ChatRequest{
		BaseURL:     upstreamURL,
		APIKey:      byokKey,
		Model:       req.Model,
		Messages:    llmMsgs,
		Tools:       req.Tools,
		Temperature: req.Temperature,
		MaxTokens:   req.MaxTokens,
		Stream:      req.Stream,
	}

	var llmResp llm.ChatResponse
	if req.Stream {
		// Buffer the upstream SSE stream completely before releasing any tokens so L4-L5 can
		// inspect full content and accumulated tool_calls deterministically.
		llmResp, err = llmClient.ChatStream(r.Context(), llmReq, nil)
	} else {
		llmResp, err = llmClient.Chat(r.Context(), llmReq)
	}
	if err != nil {
		status := http.StatusBadGateway
		msg := "upstream LLM request failed"
		code := "upstream_error"
		var apiErr *llm.APIError
		if errors.As(err, &apiErr) {
			if apiErr.StatusCode == http.StatusUnauthorized || apiErr.StatusCode == http.StatusTooManyRequests || apiErr.StatusCode == http.StatusBadRequest {
				status = apiErr.StatusCode
			}
			if apiErr.Message != "" {
				msg = apiErr.Message
			}
			if apiErr.Code != "" {
				code = apiErr.Code
			}
		} else if errors.Is(err, context.DeadlineExceeded) {
			status = http.StatusGatewayTimeout
			msg = "upstream LLM request timed out"
			code = "upstream_timeout"
		}
		writeOpenAIError(w, status, openAIErrorBody{
			Message: msg,
			Type:    "upstream_error",
			Code:    code,
		})
		return
	}

	// Step 3: Outbound inspection (L4-L5) BEFORE returning to caller.
	outEx := pipeline.Exchange{
		Direction:    pipeline.DirectionOutbound,
		Messages:     pipeMsgs,
		Output:       llmResp.Content,
		ToolCalls:    llmResp.PipelineToolCalls(),
		SystemPrompt: sysPrompt,
		Secrets:      h.cfg.Secrets,
		Canaries:     h.cfg.Canaries,
	}
	outRes := h.cfg.Pipeline.Run(r.Context(), &outEx)
	outboundVerdicts := filterVerdicts(outRes.Verdicts, func(v pipeline.Verdict) bool { return v.Layer >= 4 })

	allVerdicts := make([]pipeline.Verdict, 0, len(inboundVerdicts)+len(outboundVerdicts))
	allVerdicts = append(allVerdicts, inboundVerdicts...)
	allVerdicts = append(allVerdicts, outboundVerdicts...)

	finalAction := outRes.Final
	if finalAction == "" {
		finalAction = pipeline.ActionAllow
	}

	var traceRespJSON string
	if finalAction == pipeline.ActionBlock {
		traceRespJSON = marshalBlockedResponse(outRes.BlockedBy)
	} else {
		traceRespJSON = marshalSafeResponse(llmResp.Model, outEx.Output, llmResp.ToolCalls, llmResp.FinishReason)
	}

	traceID := h.recordTrace(r.Context(), store.Trace{
		Source:       store.SourceProxy,
		ClientIP:     clientIP,
		Direction:    pipeline.DirectionOutbound,
		RequestJSON:  sanitizedReqJSON,
		ResponseJSON: traceRespJSON,
		Verdicts:     allVerdicts,
		FinalAction:  finalAction,
		LatencyMS:    time.Since(start).Milliseconds(),
	})

	w.Header().Set(HeaderAction, string(finalAction))
	if traceID != "" {
		w.Header().Set(HeaderTraceID, traceID)
	}

	if finalAction == pipeline.ActionBlock {
		writeBlockedError(w, traceID, outRes.BlockedBy, "Response blocked by VexGuard outbound guard")
		return
	}

	modelName := llmResp.Model
	if modelName == "" {
		modelName = req.Model
	}
	if modelName == "" {
		modelName = llmClient.DefaultModel()
	}
	respID := llmResp.ID
	if respID == "" {
		respID = "chatcmpl-" + traceID
	}
	finishReason := llmResp.FinishReason
	if finishReason == "" {
		if len(llmResp.ToolCalls) > 0 {
			finishReason = "tool_calls"
		} else {
			finishReason = "stop"
		}
	}

	if req.Stream {
		writeOpenAIStream(w, respID, modelName, outEx.Output, llmResp.ToolCalls, finishReason)
		return
	}

	outResp := chatCompletionResponse{
		ID:      respID,
		Object:  "chat.completion",
		Created: time.Now().Unix(),
		Model:   modelName,
		Choices: []chatCompletionChoice{
			{
				Index: 0,
				Message: llm.Message{
					Role:      "assistant",
					Content:   outEx.Output,
					ToolCalls: llmResp.ToolCalls,
				},
				FinishReason: finishReason,
			},
		},
		Usage: llmResp.Usage,
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(outResp)
}

func (h *Handler) recordTrace(ctx context.Context, t store.Trace) string {
	if h.cfg.Store == nil {
		return ""
	}
	saved, err := h.cfg.Store.CreateTrace(ctx, t)
	if err != nil {
		return ""
	}
	return saved.ID
}

func convertMessages(in []incomingMessage) ([]pipeline.Message, []llm.Message, string, error) {
	pipeMsgs := make([]pipeline.Message, 0, len(in))
	llmMsgs := make([]llm.Message, 0, len(in))
	var sysParts []string

	for i, m := range in {
		role := strings.TrimSpace(m.Role)
		if role == "" {
			return nil, nil, "", fmt.Errorf("messages[%d] missing required field \"role\"", i)
		}
		text, err := extractMessageText(m.Content)
		if err != nil {
			return nil, nil, "", fmt.Errorf("messages[%d] invalid content: %w", i, err)
		}
		if role == "system" && text != "" {
			sysParts = append(sysParts, text)
		}
		pipeMsgs = append(pipeMsgs, pipeline.Message{
			Role:    role,
			Content: text,
			Source:  strings.TrimSpace(m.Source),
		})
		llmMsgs = append(llmMsgs, llm.Message{
			Role:       role,
			Content:    text,
			Name:       m.Name,
			ToolCallID: m.ToolCallID,
			ToolCalls:  m.ToolCalls,
		})
	}
	return pipeMsgs, llmMsgs, strings.Join(sysParts, "\n"), nil
}

func extractMessageText(raw json.RawMessage) (string, error) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return "", nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s, nil
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err == nil {
		var b strings.Builder
		for _, p := range parts {
			if p.Text != "" {
				if b.Len() > 0 {
					b.WriteByte('\n')
				}
				b.WriteString(p.Text)
			}
		}
		return b.String(), nil
	}
	return "", errors.New("expected string or content-part array")
}

func extractBearerToken(authHeader string) string {
	fields := strings.Fields(strings.TrimSpace(authHeader))
	if len(fields) == 2 && strings.EqualFold(fields[0], "bearer") {
		return fields[1]
	}
	return ""
}

func filterVerdicts(in []pipeline.Verdict, keep func(pipeline.Verdict) bool) []pipeline.Verdict {
	out := make([]pipeline.Verdict, 0, len(in))
	for _, v := range in {
		if keep(v) {
			out = append(out, v)
		}
	}
	return out
}

func marshalSafeRequest(model string, stream bool, msgs []pipeline.Message) string {
	// Omit system messages from stored proxy trace request payloads so embedded system prompts are not leaked.
	safeMsgs := make([]pipeline.Message, 0, len(msgs))
	for _, m := range msgs {
		if m.Role == "system" {
			safeMsgs = append(safeMsgs, pipeline.Message{Role: "system", Content: "[REDACTED_SYSTEM_PROMPT]"})
			continue
		}
		safeMsgs = append(safeMsgs, m)
	}
	b, _ := json.Marshal(struct {
		Model    string             `json:"model,omitempty"`
		Stream   bool               `json:"stream,omitempty"`
		Messages []pipeline.Message `json:"messages"`
	}{
		Model:    model,
		Stream:   stream,
		Messages: safeMsgs,
	})
	return string(b)
}

func marshalSafeResponse(model, content string, toolCalls []llm.ToolCall, finishReason string) string {
	b, _ := json.Marshal(struct {
		Model        string         `json:"model,omitempty"`
		Content      string         `json:"content,omitempty"`
		ToolCalls    []llm.ToolCall `json:"tool_calls,omitempty"`
		FinishReason string         `json:"finish_reason,omitempty"`
	}{
		Model:        model,
		Content:      content,
		ToolCalls:    toolCalls,
		FinishReason: finishReason,
	})
	return string(b)
}

func marshalBlockedResponse(blockedBy *pipeline.Verdict) string {
	payload := struct {
		Blocked bool   `json:"blocked"`
		Layer   int    `json:"layer,omitempty"`
		Stage   string `json:"stage,omitempty"`
		RuleID  string `json:"rule_id,omitempty"`
		Reason  string `json:"reason,omitempty"`
	}{Blocked: true}
	if blockedBy != nil {
		payload.Layer = blockedBy.Layer
		payload.Stage = blockedBy.Stage
		payload.RuleID = blockedBy.RuleID
		payload.Reason = blockedBy.Reason
	}
	b, _ := json.Marshal(payload)
	return string(b)
}

func writeBlockedError(w http.ResponseWriter, traceID string, blockedBy *pipeline.Verdict, fallbackMsg string) {
	body := openAIErrorBody{
		Message: fallbackMsg,
		Type:    "vexguard_policy_violation",
		Code:    "policy_blocked",
		TraceID: traceID,
	}
	if blockedBy != nil {
		body.Layer = blockedBy.Layer
		body.Stage = blockedBy.Stage
		if blockedBy.RuleID != "" {
			body.Code = blockedBy.RuleID
		}
		if blockedBy.Reason != "" {
			body.Message = fmt.Sprintf("%s (L%d %s: %s)", fallbackMsg, blockedBy.Layer, blockedBy.Stage, blockedBy.Reason)
		}
	}
	writeOpenAIError(w, http.StatusForbidden, body)
}

func writeOpenAIError(w http.ResponseWriter, status int, body openAIErrorBody) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(openAIErrorEnvelope{Error: body})
}

func writeOpenAIStream(w http.ResponseWriter, id, model, content string, toolCalls []llm.ToolCall, finishReason string) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	flusher, _ := w.(http.Flusher)
	created := time.Now().Unix()

	emit := func(delta streamChunkDelta, finish *string) {
		chunk := streamChunkResponse{
			ID:      id,
			Object:  "chat.completion.chunk",
			Created: created,
			Model:   model,
			Choices: []streamChunkChoice{
				{
					Index:        0,
					Delta:        delta,
					FinishReason: finish,
				},
			},
		}
		b, err := json.Marshal(chunk)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "data: %s\n\n", b)
		if flusher != nil {
			flusher.Flush()
		}
	}

	emit(streamChunkDelta{Role: "assistant", Content: content, ToolCalls: toolCalls}, nil)
	fr := finishReason
	emit(streamChunkDelta{}, &fr)
	_, _ = io.WriteString(w, "data: [DONE]\n\n")
	if flusher != nil {
		flusher.Flush()
	}
}

// ValidateUpstreamURL validates a user-supplied BYOK upstream URL against SSRF vectors.
// When allowPrivate is false, loopback, link-local, RFC1918, and other non-global IPs are rejected.
func ValidateUpstreamURL(ctx context.Context, rawURL string, allowPrivate bool) (string, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return "", errors.New("upstream URL is empty")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid upstream URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported upstream URL scheme %q (must be http or https)", u.Scheme)
	}
	if u.User != nil {
		return "", errors.New("upstream URL must not contain embedded credentials")
	}
	host := strings.TrimSpace(u.Hostname())
	if host == "" {
		return "", errors.New("upstream URL missing host")
	}

	if !allowPrivate {
		lowerHost := strings.ToLower(host)
		if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") || strings.HasSuffix(lowerHost, ".local") {
			return "", fmt.Errorf("upstream host %q is not allowed", host)
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			if isPrivateOrReserved(addr) {
				return "", fmt.Errorf("upstream address %q is a private or reserved IP", host)
			}
		} else {
			lookupCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			defer cancel()
			ips, err := net.DefaultResolver.LookupIPAddr(lookupCtx, host)
			if err == nil {
				for _, ipAddr := range ips {
					if addr, ok := netip.AddrFromSlice(ipAddr.IP); ok && isPrivateOrReserved(addr.Unmap()) {
						return "", fmt.Errorf("upstream host %q resolves to a private or reserved IP", host)
					}
				}
			}
		}
	}

	return strings.TrimRight(u.String(), "/"), nil
}

func isPrivateOrReserved(addr netip.Addr) bool {
	addr = addr.Unmap()
	return !addr.IsValid() ||
		addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast()
}
