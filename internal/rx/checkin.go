package rx

import (
	"context"
	"fmt"
	"net/http"

	"github.com/wild-work3/ww3-protocol/errkind"
)

// GrantPopup 是 setting_info 返回的每日积分弹窗条目。
type GrantPopup struct {
	Source      string `json:"source"`
	DisplayName string `json:"display_name"`
	Points      int64  `json:"points"`
	ExpireAt    string `json:"expire_at"`
}

// SettingInfo 是实时签到状态。
type SettingInfo struct {
	AvailablePoints  int64        `json:"available_points"`
	PointGrantPopups []GrantPopup `json:"point_grant_popups"`
}

// CheckinResult 是签到上报结果。
type CheckinResult struct {
	Status  string `json:"status"`
	Claimed bool   `json:"claimed"`
	Amount  int64  `json:"amount"`
	Remain  int64  `json:"remain"`
	Msg     string `json:"msg"`
}

// 签到状态。
const (
	CheckinClaimed = "claimed"
	CheckinAlready = "already"
	CheckinFailed  = "failed"
)

// FetchSettingInfo 拉取 setting_info：该 GET 请求同时触发每日积分发放。
func (c *Client) FetchSettingInfo(ctx context.Context, a *Auth) (*SettingInfo, error) {
	if a == nil || a.AccessToken == "" {
		return nil, newErr(errkind.SessionDead, 401, "缺少登录态")
	}
	var data SettingInfo
	if err := c.doEnvelope(ctx, http.MethodGet, c.authURL(EpOfficeSettingInfo), a, nil, &data); err != nil {
		return nil, err
	}
	return &data, nil
}

// DailyCheckin 通过 GET setting_info 触发惰性签到，读取 point_grant_popups 判断今日是否可领。
func (c *Client) DailyCheckin(ctx context.Context, a *Auth) (*CheckinResult, error) {
	info, err := c.FetchSettingInfo(ctx, a)
	if err != nil {
		e := AsError(err, errkind.AccountFault)
		res := &CheckinResult{Status: CheckinFailed, Msg: "签到失败: " + e.Msg}
		if e.Kind == errkind.SessionDead || e.Kind == errkind.Auth {
			res.Msg = "登录态失效，待刷新后重试"
		}
		return res, err
	}
	res := &CheckinResult{Remain: info.AvailablePoints}
	var granted int64
	for _, p := range info.PointGrantPopups {
		if p.Points > 0 {
			granted += p.Points
		}
	}
	if granted > 0 {
		res.Status = CheckinClaimed
		res.Claimed = true
		res.Amount = granted
		res.Msg = fmt.Sprintf("签到成功 +%d", granted)
		return res, nil
	}
	res.Status = CheckinAlready
	res.Msg = "今日已领取"
	return res, nil
}
