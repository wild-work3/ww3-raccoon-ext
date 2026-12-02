// Package rx 是小浣熊（raccoon）渠道的协议实现层：HTTP/SSE/登录/模型目录/积分。
//
// 仅依赖标准库与插件内 frozen 的 protocol 包。
package rx

import (
	"strings"

	"github.com/wild-work3/ww3-protocol/meta"
)

// 站点与端点（渠道事实，见 m00001）。
const (
	BaseURL = "https://xiaohuanxiong.com"
	LLMBase = BaseURL + "/api/web/llm/v2"

	EpChat              = "/chat/completions"
	EpModelCatalog      = "/model_catalog"
	EpPointsBalance     = "/api/web/points/v1/balance"
	EpPointsBills       = "/api/web/points/v1/bills"
	EpOfficeSettingInfo = "/api/web/office/v3/setting_info"

	// 认证/业务基址为站点根；web 版优先，404 回退 electron 版。
	EpAuthRefreshWeb = "/api/web/auth/v1/refresh"
	EpAuthRefresh    = "/api/electron/auth/v1/refresh"

	ChannelName = "raccoon"
	// DefaultRegion 是小浣熊的区域标识（单区域，固定为渠道名）。
	DefaultRegion    = "raccoon"
	DefaultModel     = "raccoon-8c4485"
	ClientAliasModel = "raccoon-chat-ml-5-5"
	AuthPrefix       = "raccoon"

	DefaultIdleTimeout = 90 * 1000 * 1000 * 1000 // 90s（纳秒，见 client.go）
)

// staticModel 是离线兜底的模型事实。
type staticModel struct {
	ID        string
	Name      string
	Context   int
	MaxTokens int
	Vision    bool
	Reasoning bool
}

// 静态兜底 8 条（上游 /model_catalog 不可用时的最后防线）。
var staticModels = []staticModel{
	{ID: "raccoon-8c4485", Name: "Raccoon-Work", Context: 1_000_000, MaxTokens: 100_000, Vision: true, Reasoning: true},
	{ID: "raccoon-19b265", Name: "Raccoon-Work-260817-A", Context: 1_000_000, MaxTokens: 100_000, Reasoning: true},
	{ID: "raccoon-405a1c", Name: "Raccoon-Work-260817-B", Context: 1_000_000, MaxTokens: 100_000},
	{ID: "sn-sensenova-6-8-flash-lite", Name: "SenseNova-6.8-Flash-Lite", Context: 256_000, MaxTokens: 63_999, Vision: true},
	{ID: "sn-glm-5-3", Name: "GLM-5-3", Context: 1_000_000, MaxTokens: 100_000, Vision: true, Reasoning: true},
	{ID: "sn-kimi-k3", Name: "Kimi-K3", Context: 1_000_000, MaxTokens: 100_000, Vision: true, Reasoning: true},
	{ID: "sn-glm-5-3-flash", Name: "GLM-5-3-Flash", Context: 1_000_000, MaxTokens: 100_000, Vision: true},
	{ID: "sn-deepseek-v4-1-flash", Name: "DeepSeek-V4.1-Flash", Context: 1_000_000, MaxTokens: 100_000, Vision: true, Reasoning: true},
}

// StaticModels 返回静态兜底模型（meta.ModelInfo）。
func StaticModels() []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(staticModels))
	for _, m := range staticModels {
		ctx := m.Context
		out = append(out, meta.ModelInfo{
			ID:      m.ID,
			Name:    m.Name,
			Context: &ctx,
			Capabilities: meta.Capabilities2{
				Tools:     true,
				Vision:    m.Vision,
				Reasoning: m.Reasoning,
			},
		})
	}
	return out
}

// knownStaticModel 判断 id 是否在静态兜底表内。
func knownStaticModel(id string) bool {
	for _, m := range staticModels {
		if m.ID == id {
			return true
		}
	}
	return false
}

// KnownModel 判断 id 是否属于内置已知模型（默认模型 / 客户端别名 / 静态表）。
func KnownModel(id string) bool {
	id = TrimModel(id)
	if id == "" {
		return false
	}
	if id == DefaultModel || id == ClientAliasModel {
		return true
	}
	return knownStaticModel(id)
}

// TrimModel 去掉渠道前缀（core 可能以 "raccoon/<id>" 形式下发）。
func TrimModel(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.LastIndex(s, "/"); i >= 0 {
		s = s[i+1:]
	}
	return strings.TrimSpace(s)
}

// PrefixModel 给模型 ID 加渠道前缀（models.list 展示用）。
func PrefixModel(id string) string {
	if id == "" {
		return id
	}
	if strings.HasPrefix(id, ChannelName+"/") {
		return id
	}
	return ChannelName + "/" + id
}
