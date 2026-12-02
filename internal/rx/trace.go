package rx

// trace.go 上游 HTTP 请求/响应落盘（W3-59）。
//
// 目的：用户报「这个渠道答错了 / 上游 401 / 半天没出字」时，能直接看到发出去的
// 请求体、上游状态码与原始 SSE 帧，不用重现或抓包。
// 未开启（WW3_TRACE≠1）时 Trace 为 nil，所有方法退化为空操作。

import (
	"net/http"

	"github.com/wild-work3/ww3-protocol/cli"
)

// Trace 上游请求/响应落盘器（Serve 里按开关注入）。
var Trace *cli.Tracer

// traceReq 记一次上游请求（头信息由 Tracer 脱敏）。
func traceReq(url string, h http.Header, body []byte) {
	if Trace == nil {
		return
	}
	hs := make(map[string]string, len(h))
	for k, v := range h {
		if len(v) > 0 {
			hs[k] = v[0]
		}
	}
	Trace.Req("POST", url, hs, body)
}

// traceResp 记一次上游响应（非 2xx 的错误体尤其重要）。
func traceResp(status int, body []byte) {
	if Trace == nil {
		return
	}
	Trace.Resp(status, nil, body, nil)
}

// traceFrame 记一条上游 SSE 原始帧。
func traceFrame(payload []byte) {
	if Trace == nil || len(payload) == 0 {
		return
	}
	Trace.Frame("upstream.sse", payload)
}

// traceErr 记一次传输层错误。
func traceErr(scope string, err error) {
	if Trace == nil || err == nil {
		return
	}
	Trace.Error("transport", scope, err.Error(), nil)
}
