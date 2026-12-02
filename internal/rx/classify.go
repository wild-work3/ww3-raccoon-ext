package rx

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// Error 是渠道层的结构化错误（替换旧的 provider.Error）。
type Error struct {
	Kind   errkind.Kind
	Status int
	Msg    string
}

func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	return e.Msg
}

// newErr 构造结构化错误。
func newErr(kind errkind.Kind, status int, msg string) *Error {
	return &Error{Kind: kind, Status: status, Msg: msg}
}

// AsError 提取 *Error，否则包装为 kind。
func AsError(err error, kind errkind.Kind) *Error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return e
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return newErr(errkind.Cancel, 0, err.Error())
	}
	return newErr(kind, 0, err.Error())
}

// hardMarkers 命中即视为余额/额度类硬失败。
var hardMarkers = []string{
	"insufficient", "not enough", "no enough", "balance", "quota",
	"credit", "点数不足", "积分不足", "余额不足", "额度不足", "欠费",
}

// Classify 把 HTTP 状态 + 响应文本映射为 errkind.Kind。
func Classify(status int, msg string) errkind.Kind {
	low := strings.ToLower(msg)

	if strings.Contains(low, "model_not_found") || strings.Contains(low, "model not found") {
		return errkind.BadParams
	}
	switch {
	case status == 401 || status == 403:
		return errkind.SessionDead
	case status == 402:
		return errkind.HardCredit
	case status == 429:
		return errkind.SoftRate
	}
	for _, m := range hardMarkers {
		if strings.Contains(low, m) {
			return errkind.HardCredit
		}
	}
	switch {
	case status == 404:
		return errkind.NotFound
	case status >= 500:
		return errkind.Server
	case status >= 400:
		switch {
		case containsAny(low, "message is bigger", "context length", "context_length_exceeded",
			"maximum context", "too many tokens", "prompt is too long", "too long", "max_tokens"):
			return errkind.PromptTooLong
		case containsAny(low, "content policy", "content filter", "content_filter",
			"sensitive", "unsafe", "违规", "敏感"):
			return errkind.ContentBlocked
		case containsAny(low, "invalid image", "image_url", "image format", "图片"):
			return errkind.ImageInvalid
		default:
			return errkind.BadParams
		}
	}
	return errkind.Server
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// kindOfNetErr 把底层网络错误归类。
func kindOfNetErr(err error) errkind.Kind {
	if err == nil {
		return errkind.Server
	}
	if errors.Is(err, context.Canceled) {
		return errkind.Cancel
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return errkind.IdleTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errkind.IdleTimeout
	}
	return errkind.Conn
}
