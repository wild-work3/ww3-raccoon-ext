package rx

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"strings"

	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
)

// Emitter 是流式事件出口（与 plugin.Emit 同形）。
type Emitter func(event string, payload any) error

// ParseStream 解析上游 OpenAI SSE，逐帧 emit 增量事件。
//
// 上游就是标准 OpenAI SSE，无需签名/加密；这里负责：
//   - 把 delta.reasoning_content → reasoning.delta
//   - 把 delta.content → text.delta
//   - 把 delta.tool_calls → tool_call.delta（index 用 float64，匹配 chat.Accumulator）
//   - 记录末帧 usage 与 finish_reason（由调用方统一收尾 emit）
//
// finish_reason / usage / completed 不在此处 emit，由 worker 统一发出。
func ParseStream(r io.Reader, emit Emitter, model string) (*chat.Usage, string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20)

	var usage *chat.Usage
	var finish string
	sawDone := false
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, ":") {
			continue
		}
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		traceFrame([]byte(payload)) // W3-59：上游原始 SSE 帧落盘（复盘看「上游到底回了什么」）
		if payload == "[DONE]" {
			sawDone = true
			break
		}
		var ch sseChunk
		if err := json.Unmarshal([]byte(payload), &ch); err != nil {
			// 非 JSON 帧（心跳/噪声）跳过。
			continue
		}
		if ch.Error != nil && ch.Error.Message != "" {
			kind := Classify(ch.Error.StatusCode(), ch.Error.Message)
			return nil, "", newErr(kind, ch.Error.StatusCode(), ch.Error.Message)
		}
		if len(ch.Usage) > 0 {
			var raw map[string]any
			if json.Unmarshal(ch.Usage, &raw) == nil && len(raw) > 0 {
				usage = usageOf(raw)
			}
		}
		for _, c := range ch.Choices {
			if text := reasoningTextOf(c.Delta.ReasoningContent, c.Delta.Reasoning, c.Delta.ReasoningDetails); text != "" {
				if err := emit("reasoning.delta", map[string]any{"content": text}); err != nil {
					return nil, "", err
				}
			}
			if c.Delta.Content != "" {
				if err := emit("text.delta", map[string]any{"content": c.Delta.Content}); err != nil {
					return nil, "", err
				}
			}
			for _, tc := range c.Delta.ToolCalls {
				fields := map[string]any{"index": float64(tc.Index)}
				if tc.ID != "" {
					fields["id"] = tc.ID
				}
				if tc.Type != "" {
					fields["type"] = tc.Type
				}
				if tc.Function.Name != "" {
					fields["name"] = tc.Function.Name
				}
				if tc.Function.Arguments != "" {
					fields["arguments_fragment"] = tc.Function.Arguments
				}
				if err := emit("tool_call.delta", fields); err != nil {
					return nil, "", err
				}
			}
			if c.FinishReason != "" {
				finish = c.FinishReason
			}
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, ErrIdleTimeout) {
			return nil, "", newErr(errkind.IdleTimeout, 0, "上游流空闲超时（无数据）")
		}
		return nil, "", newErr(errkind.Truncated, 0, "流读取中断: "+err.Error())
	}
	_ = sawDone
	return usage, finish, nil
}

type sseChunk struct {
	Error   *sseError   `json:"error"`
	Choices []sseChoice `json:"choices"`
	// Usage 保留原始对象（不解析成结构体）：上游的缓存计量藏在
	// prompt_tokens_details / cache_read_input_tokens 等**渠道族各异**的键里，
	// 用结构体接收未知键会被静默丢弃，面板缓存利用率恒为「—」。
	Usage json.RawMessage `json:"usage"`
}

type sseError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    any    `json:"code"`
	Status  int    `json:"status"`
}

// StatusCode 尽力从错误体推断 HTTP 状态。
func (e *sseError) StatusCode() int {
	if e == nil {
		return 0
	}
	if e.Status > 0 {
		return e.Status
	}
	if n, ok := e.Code.(float64); ok && n > 0 {
		return int(n)
	}
	return 0
}

type sseChoice struct {
	Delta struct {
		Content          string          `json:"content"`
		ReasoningContent string          `json:"reasoning_content"`
		Reasoning        string          `json:"reasoning"`
		ReasoningDetails []reasoningItem `json:"reasoning_details"` // OpenRouter 式结构化思考块
		ToolCalls        []sseTool       `json:"tool_calls"`
	} `json:"delta"`
	FinishReason string `json:"finish_reason"`
}

// reasoningItem 是 reasoning_details 数组条目：type=reasoning.text 带全文，type=reasoning.summary 带摘要。
type reasoningItem struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	Summary string `json:"summary"`
}

// reasoningTextOf：reasoning_content > reasoning > reasoning_details（text 全文优先于 summary 摘要，旧版 D-口径）。
func reasoningTextOf(rc, r string, details []reasoningItem) string {
	if rc != "" {
		return rc
	}
	if r != "" {
		return r
	}
	var full, summary strings.Builder
	for _, it := range details {
		switch it.Type {
		case "reasoning.text":
			full.WriteString(it.Text)
		case "reasoning.summary":
			summary.WriteString(it.Summary)
		}
	}
	if full.Len() > 0 {
		return full.String()
	}
	return summary.String()
}

type sseTool struct {
	Index    int    `json:"index"`
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

// usageOf 把上游原始 usage 对象转成协议用量（W3-34 统一口径）。
//
// 上游是 OpenAI 兼容形态，但**缓存字段渠道族各异**（prompt_tokens_details.cached_tokens /
// cache_read_input_tokens / cache_creation_input_tokens…），取数统一走 chat.CacheFromMap，
// 与 main/protocol 的优先级逐条一致。token 三维带 reported 标记：值来自上游同一对象，
// 明确 0 也是有效实报。
func usageOf(raw map[string]any) *chat.Usage {
	u := &chat.Usage{
		PromptTokens:     intOf(raw["prompt_tokens"]),
		CompletionTokens: intOf(raw["completion_tokens"]),
		TotalTokens:      intOf(raw["total_tokens"]),
	}
	// 上游没给 total 时本地相加——那是推导值，不能标成实报（W3-34）。
	derived := u.TotalTokens == 0 && (u.PromptTokens > 0 || u.CompletionTokens > 0)
	if derived {
		u.TotalTokens = u.PromptTokens + u.CompletionTokens
	}
	u.Cache = chat.CacheFromMap(raw)
	u.MarkReported()
	if derived {
		u.TotalReported = false
	}
	return u
}

// intOf 取数值字段（JSON 数字统一是 float64）；缺失/非数值按 0。
func intOf(v any) int {
	switch t := v.(type) {
	case float64:
		return int(t)
	case int:
		return t
	case int64:
		return int(t)
	case json.Number:
		if n, err := t.Int64(); err == nil {
			return int(n)
		}
	}
	return 0
}
