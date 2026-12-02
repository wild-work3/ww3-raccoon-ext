package channel

// logutil.go 日志摘要辅助（W3-59）：只产出事实骨架，正文归 trace。

import (
	"fmt"
	"strings"

	"github.com/wild-work3/ww3-protocol/chat"
)

// roleSummary 把消息列表压成 `system:1 user:3 tool:2`。
func roleSummary(msgs []chat.ChatMessage) string {
	if len(msgs) == 0 {
		return "-"
	}
	order := make([]string, 0, 4)
	cnt := map[string]int{}
	for _, m := range msgs {
		if cnt[m.Role] == 0 {
			order = append(order, m.Role)
		}
		cnt[m.Role]++
	}
	parts := make([]string, 0, len(order))
	for _, r := range order {
		parts = append(parts, fmt.Sprintf("%s:%d", r, cnt[r]))
	}
	return strings.Join(parts, " ")
}

// derefInt 取可选整数的可读形态。
func derefInt(p *int) any {
	if p == nil {
		return "-"
	}
	return *p
}

// usageTotal 取已收到的 token 数（流中断时用，nil 安全）。
func usageTotal(u *chat.Usage) int {
	if u == nil {
		return 0
	}
	return u.PromptTokens + u.CompletionTokens
}
