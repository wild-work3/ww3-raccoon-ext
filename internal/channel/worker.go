package channel

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/plugin"
	"wild-work3/raccoon-ext/internal/rx"
)

// generate 实现 chat.generate 流式对话。
func (d *Daemon) generate(ctx context.Context, raw Raw, emit plugin.Emit) (Raw, *Err) {
	var req chat.GenerateRequest
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "请求体解析失败: %v", err)
	}
	cfg := channelConfig(raw)
	cfg = mergeConfig(cfg, req)

	a, rerr := d.account(ctx, cfg, req.AccountUID)
	if rerr != nil {
		return nil, errf(rerr.Kind, scopeOfKind(rerr.Kind), "%s", rerr.Msg)
	}
	client := d.client(cfg)

	body, err := buildUpstreamBody(&req)
	if err != nil {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest, "构造上游请求失败: %v", err)
	}

	if Log != nil {
		Log.Infof("chat.generate uid=%s model=%s msgs=%d tools=%d",
			a.UID, req.Model, len(req.Messages), len(req.Tools))
		Log.Debugf("chat.generate 请求体摘要: roles=%s max_tokens=%v upstream_bytes=%d",
			roleSummary(req.Messages), derefInt(req.MaxTokens), len(body))
	}

	start := time.Now()
	rc, status, respBody, err := client.ChatStream(ctx, a, body)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := rx.AsError(err, errkind.Server)
		if Log != nil {
			Log.Errorf("chat.generate 失败 model=%s kind=%s 耗时=%dms: %s",
				req.Model, e.Kind, time.Since(start).Milliseconds(), e.Msg)
		}
		d.recordChat(cfg, a, req.Model, false, e.Kind, nil, 0, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "上游请求失败: %s", e.Msg)
	}
	if rc == nil {
		kind := rx.Classify(status, string(respBody))
		e := rx.AsError(errFromStatus(status, respBody), kind)
		if Log != nil {
			Log.Errorf("chat.generate 失败 model=%s status=%d kind=%s: %s",
				req.Model, status, kind, e.Msg)
		}
		d.recordChat(cfg, a, req.Model, false, kind, nil, 0, time.Since(start))
		return nil, errf(kind, scopeOfKind(kind), "上游返回 %d: %s", status, e.Msg)
	}
	defer rc.Close()

	usage, finish, perr := rx.ParseStream(rc, rx.Emitter(emit), req.Model)
	if perr != nil {
		if errors.Is(perr, context.Canceled) || ctx.Err() != nil {
			return nil, errf(errkind.Cancel, errkind.ScopeRequest, "请求已取消")
		}
		e := rx.AsError(perr, errkind.Server)
		if errors.Is(perr, rx.ErrIdleTimeout) {
			e = rx.AsError(perr, errkind.IdleTimeout)
		}
		if Log != nil {
			Log.Errorf("chat.generate 流中断 model=%s kind=%s 已收 token=%d 耗时=%dms: %s",
				req.Model, e.Kind, usageTotal(usage), time.Since(start).Milliseconds(), e.Msg)
		}
		d.recordChat(cfg, a, req.Model, false, e.Kind, usage, 0, time.Since(start))
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "流式读取失败: %s", e.Msg)
	}

	if finish == "" {
		finish = "stop"
	}
	_ = emit("finish_reason", map[string]any{"reason": finish})
	if usage == nil {
		usage = &chat.Usage{}
	}
	_ = emit("usage", usage)
	_ = emit("completed", map[string]any{})

	if Log != nil {
		Log.Infof("chat.generate 完成 model=%s tokens=%d/%d finish=%s 耗时=%dms",
			req.Model, usage.PromptTokens, usage.CompletionTokens, finish, time.Since(start).Milliseconds())
	}
	d.recordChat(cfg, a, req.Model, true, "", usage, 0, time.Since(start))
	return mustJSON(usage), nil
}

// buildUpstreamBody 构造上游 JSON 请求体：透传 OpenAI 字段，强制删除推理档位，
// 并按需注入 stream_options 以获得 usage。
func buildUpstreamBody(req *chat.GenerateRequest) ([]byte, error) {
	m := map[string]any{}
	if len(req.Extra) > 0 {
		if err := json.Unmarshal(req.Extra, &m); err != nil {
			return nil, err
		}
	}
	delete(m, "channel_config")
	delete(m, "account_uid")
	delete(m, "conversation_id")
	// forceUpstreamDeepThinking：上游默认即最深思考，下发任何档位都会削弱，故删除。
	delete(m, "reasoning_effort")
	delete(m, "thinking")
	m["model"] = req.Model
	m["messages"] = req.Messages
	m["stream"] = true
	if len(req.Tools) > 0 {
		m["tools"] = req.Tools
	}
	if req.ToolChoice != nil {
		m["tool_choice"] = req.ToolChoice
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if req.MaxTokens != nil {
		m["max_tokens"] = *req.MaxTokens
	}
	if _, ok := m["stream_options"]; !ok {
		m["stream_options"] = map[string]any{"include_usage": true}
	}
	return json.Marshal(m)
}

// errFromStatus 把上游非 200 响应转为可分类错误。
func errFromStatus(status int, body []byte) error {
	msg := string(body)
	var env struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Msg     string `json:"msg"`
	}
	if json.Unmarshal(body, &env) == nil {
		if env.Message != "" {
			msg = env.Message
		} else if env.Msg != "" {
			msg = env.Msg
		}
	}
	return &rx.Error{Kind: rx.Classify(status, msg), Status: status, Msg: msg}
}

// recordChat 记录一次对话统计（fail-open）。
func (d *Daemon) recordChat(cfg rx.Config, a *rx.Auth, model string, ok bool, kind errkind.Kind, usage *chat.Usage, firstTokenMs int, dtime time.Duration) {
	if d.stat == nil {
		return
	}
	rec := statRecord{
		Kind:  "chat",
		OK:    ok,
		Model: model,
		Time:  dtime,
	}
	if a != nil {
		rec.Account = a.UID
		rec.Region = a.RegionOf()
	}
	if kind != "" {
		rec.ErrKind = kind
	}
	rec.FirstTokenMs = firstTokenMs
	if usage != nil {
		rec.PromptTokens = usage.PromptTokens
		rec.CompletionTokens = usage.CompletionTokens
		rec.TotalTokens = usage.TotalTokens
		rec.PromptReported = usage.PromptReported
		rec.CompletionReported = usage.CompletionReported
		rec.TotalReported = usage.TotalReported
		if usage.Cache != nil {
			rec.CachedTokens = usage.Cache.Cached
			rec.CachedReported = usage.Cache.CachedReported
		}
		if rec.FirstTokenMs == 0 && usage.FirstTokenMs > 0 {
			rec.FirstTokenMs = int(usage.FirstTokenMs)
		}
	} else {
		rec.PromptTokens = -1
		rec.CompletionTokens = -1
		rec.TotalTokens = -1
	}
	d.appendStat(rec, cfg)
}
