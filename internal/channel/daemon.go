// Package channel 是 raccoon-ext（小浣熊）渠道插件的实现：控制面 + 会话面同一份方法表。
//
// 运行形态（与 workbuddy-ext 一致，W3-65）：只有 `call`（stdin 一条 invoke → 事件 + result → 退出），
// core 一律用它，无常驻进程。
package channel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/chat"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
	"github.com/wild-work3/ww3-protocol/plugin"
	"github.com/wild-work3/ww3-protocol/stat"
	"wild-work3/raccoon-ext/internal/rx"
)

// PluginID 是插件 ID（模型命名空间前缀同为 raccoon）。
const PluginID = "raccoon"

// Log 是插件进程级日志器（main 里初始化；nil 时静默）。
var Log *cli.Logger

// Manifest 返回插件清单。
func Manifest() meta.Manifest {
	return meta.Manifest{
		ID:              PluginID,
		Name:            "小浣熊（raccoon）",
		DefaultChannels: []meta.DefaultChannel{{ID: PluginID, Name: "小浣熊", Config: map[string]any{}}},
		Version:         "1.0.2",
		Protocol:        meta.ProtocolRng{Min: 1, Max: 1},
		Execution: meta.Execution{
			Control:      plugin.ModeCall,
			Conversation: plugin.ModeCall,
			MaxWorkers:   4,
		},
		Capabilities: meta.Capabilities{
			Control: []string{
				"models.list", "config.schema", "config.get", "config.set",
				"auth.methods", "auth.begin", "auth.status", "auth.finish", "auth.cancel",
				"accounts.list", "accounts.resource_detail", "accounts.refresh", "accounts.checkin",
				"credits.get", "stats.get", "health.check", "ping",
			},
			Conversation: []string{"chat.generate"},
		},
		Icon:  "raccoon",
		Color: "#f5a623",
		Description: "小浣熊渠道：cdp_capture 浏览器取 Cookie 登录（cookie xhx_token），" +
			"OpenAI 兼容 SSE 透传，模型前缀 raccoon。",
	}
}

// Daemon 是控制面状态（凭据仓库 + 登录流程目录 + 统计）。
type Daemon struct {
	dataDir string
	store   *rx.Store
	login   *rx.LoginManager
	stat    *stat.Store
}

// NewDaemon 创建控制面（dataDir 由 core 通过 --data 注入）。
func NewDaemon(dataDir string) *Daemon {
	st := rx.NewStore(dataDir)
	cfg := rx.Config{}
	c := rx.NewClient(cfg)
	return &Daemon{
		dataDir: dataDir,
		store:   st,
		login:   rx.NewLoginManager(dataDir, st, c, Log),
		stat:    stat.OpenFor(dataDir, PluginID),
	}
}

// Serve 运行插件（唯一形态 call，W3-65）。
func Serve(ctx context.Context, dataDir string, in io.Reader, out io.Writer) error {
	r := registry(NewDaemon(dataDir))
	// W3-59：请求/响应落盘（WW3_TRACE=1 时生效），联调复盘看「core 发了什么 / 我们回了什么」。
	r.SetTrace(cli.Trace(dataDir, PluginID))
	rx.Trace = cli.Trace(dataDir, PluginID) // 上游 HTTP 请求/响应也落同一份 trace
	return r.ServeOnce(ctx, in, out)
}

// registry 组装完整方法表（控制面 + 会话面）。
func registry(d *Daemon) *plugin.Registry {
	r := plugin.New()
	r.Lifecycle(Manifest())

	r.Handle("config.schema", func(_ context.Context, _ Raw) (Raw, *Err) {
		return mustJSON(configSchema()), nil
	})
	r.Handle("config.get", func(_ context.Context, p Raw) (Raw, *Err) {
		cfg := d.loadConfig()
		if in := parseConfig(p); in.Region != "" || in.BaseURL != "" || in.Auth != "" {
			cfg = mergeOne(cfg, in)
		}
		return mustJSON(map[string]any{"config": cfg}), nil
	})
	r.Handle("config.set", func(_ context.Context, p Raw) (Raw, *Err) {
		in := parseConfig(p)
		cfg := mergeOne(d.loadConfig(), in)
		if err := d.saveConfig(cfg); err != nil {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "保存配置失败: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("auth.methods", func(_ context.Context, p Raw) (Raw, *Err) {
		return mustJSON(d.authMethods(p)), nil
	})
	r.Handle("auth.begin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.authBegin(ctx, p)
	})
	r.Handle("auth.status", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.authStatus(p)
	})
	r.Handle("auth.finish", func(_ context.Context, p Raw) (Raw, *Err) {
		return nil, errf(errkind.BadParams, errkind.ScopeRequest,
			"cdp_capture 登录无需回调提交，请使用 auth.status 轮询")
	})
	r.Handle("auth.cancel", func(_ context.Context, p Raw) (Raw, *Err) {
		var req authflow.CancelRequest
		_ = json.Unmarshal(p, &req)
		if req.FlowID == "" {
			return nil, errf(errkind.BadParams, errkind.ScopeRequest, "缺少 flow_id")
		}
		if err := d.login.Cancel(req.FlowID); err != nil {
			return nil, errf(errkind.NotFound, errkind.ScopeAccount, "登录流程不存在: %v", err)
		}
		return mustJSON(map[string]any{"ok": true}), nil
	})

	r.Handle("accounts.list", func(_ context.Context, _ Raw) (Raw, *Err) {
		return d.accountsList()
	})
	r.Handle("accounts.resource_detail", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.resourceDetail(ctx, p)
	})
	r.Handle("accounts.refresh", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountRefresh(ctx, p)
	})
	r.Handle("accounts.checkin", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.accountCheckin(ctx, p)
	})
	r.Handle("models.list", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.modelsList(ctx, p)
	})
	r.Handle("credits.get", func(ctx context.Context, p Raw) (Raw, *Err) {
		return d.creditsGet(ctx, p)
	})
	r.Handle("stats.get", func(_ context.Context, p Raw) (Raw, *Err) {
		return d.statsGet(p)
	})
	r.HandleStream("chat.generate", d.generate)
	return r
}

// ---------- 配置 ----------

func (d *Daemon) configPath() string {
	if d.dataDir == "" {
		return ""
	}
	return filepath.Join(d.dataDir, "config.json")
}

func (d *Daemon) loadConfig() rx.Config {
	p := d.configPath()
	if p == "" {
		return rx.Config{}
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return rx.Config{}
	}
	var cfg rx.Config
	_ = json.Unmarshal(b, &cfg)
	return cfg
}

func (d *Daemon) saveConfig(cfg rx.Config) error {
	p := d.configPath()
	if p == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

func mergeOne(base, in rx.Config) rx.Config {
	if in.Region != "" {
		base.Region = in.Region
	}
	if in.Proxy != "" {
		base.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		base.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		base.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		base.Auth = in.Auth
	}
	return base
}

// parseConfig 解析 core 下发的渠道配置。
func parseConfig(p Raw) rx.Config {
	var w struct {
		Config rx.Config `json:"config"`
	}
	if err := json.Unmarshal(p, &w); err == nil && (w.Config.Region != "" || w.Config.BaseURL != "" || w.Config.Timeout != 0) {
		return w.Config
	}
	var direct rx.Config
	_ = json.Unmarshal(p, &direct)
	return direct
}

// channelConfig 解析 chat.generate 参数里的 channel_config 字段。
func channelConfig(raw Raw) rx.Config {
	var w struct {
		ChannelConfig json.RawMessage `json:"channel_config"`
	}
	_ = json.Unmarshal(raw, &w)
	if len(w.ChannelConfig) == 0 {
		return rx.Config{}
	}
	return rx.ParseConfig(w.ChannelConfig)
}

// mergeConfig 用请求内嵌的渠道配置覆盖外层配置（非空字段优先）。
func mergeConfig(cfg rx.Config, req chat.GenerateRequest) rx.Config {
	in := rx.ParseConfig(req.ChannelConfig)
	if in.Region != "" {
		cfg.Region = in.Region
	}
	if in.Proxy != "" {
		cfg.Proxy = in.Proxy
	}
	if in.Timeout != 0 {
		cfg.Timeout = in.Timeout
	}
	if in.BaseURL != "" {
		cfg.BaseURL = in.BaseURL
	}
	if in.Auth != "" {
		cfg.Auth = in.Auth
	}
	return cfg
}

// uidOf 解析 params 里的账号选择。
func uidOf(p Raw) string {
	var w struct {
		UID string `json:"uid"`
	}
	_ = json.Unmarshal(p, &w)
	return w.UID
}

func configSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"region": map[string]any{
				"type":        "string",
				"title":       "区域",
				"description": "渠道区域（当前仅 raccoon）",
				"default":     rx.AuthPrefix,
			},
			"proxy": map[string]any{
				"type":        "string",
				"title":       "代理",
				"description": "HTTP(S) 代理，例如 http://127.0.0.1:7890",
			},
			"timeout": map[string]any{
				"type":        "integer",
				"title":       "超时（秒）",
				"default":     300,
				"description": "上游请求超时（秒）",
			},
			"base_url": map[string]any{
				"type":        "string",
				"title":       "上游基址",
				"description": "高级：覆盖上游基址（联调/自建反代用）",
			},
			"auth": map[string]any{
				"type":        "string",
				"title":       "指定凭据",
				"description": "指定使用某个凭据文件名（多账号时用）",
			},
		},
	}
}

// ---------- 登录 ----------

func (d *Daemon) authMethods(p Raw) authflow.MethodsResult {
	cfg := parseConfig(p)
	return authflow.MethodsResult{
		Region: cfg.Region,
		Methods: []authflow.Method{
			{
				ID:          "browser",
				Type:        authflow.TypeCDP,
				Label:       "浏览器登录",
				Description: "拉起独立浏览器窗口完成扫码/手机号/微信登录，插件读取 Cookie 换取凭据。",
				Region:      cfg.Region,
				Default:     true,
			},
		},
		Note: "登录窗口使用独立 profile，不影响本机其他浏览器登录态。",
	}
}

func (d *Daemon) authBegin(ctx context.Context, _ Raw) (Raw, *Err) {
	f, err := d.login.Begin(ctx)
	if err != nil {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "发起登录失败: %v", err)
	}
	return mustJSON(authflow.BeginResult{
		FlowID:     f.ID,
		Type:       authflow.TypeCDP,
		Method:     "browser",
		AuthURL:    f.AuthURL,
		State:      string(authflow.StateWaitingUser),
		Prompt:     "请在打开的浏览器窗口中完成登录（扫码/手机号/微信）",
		ExpiresAt:  time.Now().Add(rx.LoginTimeout).Format(time.RFC3339),
		NextPollMS: 2000,
	}), nil
}

// authStatus 总是返回 StatusResult（错误以 Error 字段承载，Go error 为 nil）。
func (d *Daemon) authStatus(p Raw) (Raw, *Err) {
	var req authflow.StatusRequest
	_ = json.Unmarshal(p, &req)
	if req.FlowID == "" {
		return mustJSON(authflow.StatusResult{
			State: authflow.StateFailed,
			Hint:  "缺少 flow_id",
			Error: &authflow.Error{Kind: string(errkind.BadParams), Message: "缺少 flow_id"},
		}), nil
	}
	f := d.login.Status(req.FlowID)
	res := authflow.StatusResult{
		State:      authflow.State(f.State),
		Hint:       f.Hint,
		NextPollMS: 2000,
	}
	if authflow.State(f.State).Terminal() {
		res.NextPollMS = 0
	}
	if f.State == string(authflow.StateSuccess) {
		res.Account = d.login.Account(f)
	}
	if f.ErrorKind != "" {
		res.Error = &authflow.Error{Kind: f.ErrorKind, Message: f.ErrorMsg}
	}
	return mustJSON(res), nil
}

// ---------- 账号 ----------

func (d *Daemon) accountsList() (Raw, *Err) {
	list, _ := d.store.List()
	out := make([]meta.AccountInfo, 0, len(list))
	for _, a := range list {
		uid := a.UID
		if uid == "" {
			uid = a.AuthFile
		}
		status := "ok"
		if a.Expired() {
			status = "expired"
		}
		out = append(out, meta.AccountInfo{
			UID:       uid,
			Nickname:  a.Nickname,
			Status:    status,
			LoginKind: string(authflow.TypeCDP),
			ExpiresAt: a.ExpiresAtText(),
			ChannelID: PluginID,
			Region:    a.RegionOf(),
			Prefixes:  []string{rx.AuthPrefix},
			AuthFile:  a.AuthFile,
		})
	}
	return mustJSON(map[string]any{"accounts": out}), nil
}

func (d *Daemon) resourceDetail(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	balance, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		e := rx.AsError(err, errkind.Server)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "获取资源失败: %s", e.Msg)
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	_ = balance
	// 契约（W3-17 / docs/WW3_FRONTEND_API.md §3.4）：额度明细返回**裸数组**，
	// 前端直接 map 渲染；余额由 accounts.list / credits.get 承载。
	return mustJSON(items), nil
}

func (d *Daemon) accountRefresh(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.pickAuth(cfg, uidOf(p))
	if aerr != nil {
		return nil, errf(aerr.Kind, scopeOfKind(aerr.Kind), "%s", aerr.Msg)
	}
	if a.RefreshToken == "" {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "凭据缺少 refreshToken，无法刷新")
	}
	c := d.client(cfg)
	if err := c.RefreshToken(ctx, a); err != nil {
		e := rx.AsError(err, errkind.SessionDead)
		return nil, errf(e.Kind, scopeOfKind(e.Kind), "刷新凭据失败: %s", e.Msg)
	}
	if _, err := d.store.Save(a); err != nil {
		return nil, errf(errkind.AccountFault, errkind.ScopeAccount, "写回凭据失败: %v", err)
	}
	msg := "已刷新"
	if bal, _, err := c.UserResourceDetail(ctx, a); err == nil {
		msg = fmt.Sprintf("已刷新，剩余 %d 积分", bal)
	}
	return mustJSON(map[string]any{"ok": true, "message": msg}), nil
}

func (d *Daemon) accountCheckin(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	uid := uidOf(p)
	list, _ := d.store.List()
	var targets []*rx.Auth
	for _, a := range list {
		if uid != "" && a.AuthFile != uid && a.UID != uid {
			continue
		}
		targets = append(targets, a)
	}
	if len(targets) == 0 {
		return nil, errf(errkind.Auth, errkind.ScopeAccount, "该渠道尚未登录，请先在面板完成登录")
	}
	var msgs []string
	failed := 0
	for _, a := range targets {
		c := d.client(cfg)
		if a.Expired() && a.RefreshToken != "" {
			if err := c.RefreshToken(ctx, a); err == nil {
				if _, serr := d.store.Save(a); serr != nil && Log != nil {
					Log.Errorf("签到前写回凭据失败: %v", serr)
				}
			}
		}
		res, err := c.DailyCheckin(ctx, a)
		if err != nil {
			failed++
			if res != nil && res.Msg != "" {
				msgs = append(msgs, res.Msg)
			} else {
				msgs = append(msgs, err.Error())
			}
			continue
		}
		if res != nil && res.Msg != "" {
			msgs = append(msgs, res.Msg)
		}
	}
	if failed == len(targets) {
		return nil, errf(errkind.Client, errkind.ScopeAccount, "签到失败: %s", strings.Join(msgs, "; "))
	}
	return mustJSON(map[string]any{"ok": true, "message": strings.Join(msgs, "; ")}), nil
}

// ---------- 模型 / 积分 / 统计 ----------

func (d *Daemon) modelsList(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, "")
	if aerr != nil {
		return mustJSON(map[string]any{"models": prefixModels(rx.StaticModels())}), nil
	}
	ms, err := d.client(cfg).FetchModels(ctx, a)
	if err != nil || len(ms) == 0 {
		ms = rx.StaticModels()
	}
	return mustJSON(map[string]any{"models": prefixModels(ms)}), nil
}

func prefixModels(ms []meta.ModelInfo) []meta.ModelInfo {
	out := make([]meta.ModelInfo, 0, len(ms))
	for _, m := range ms {
		m.ID = rx.PrefixModel(m.ID)
		out = append(out, m)
	}
	return out
}

func (d *Daemon) creditsGet(ctx context.Context, p Raw) (Raw, *Err) {
	cfg := parseConfig(p)
	a, aerr := d.account(ctx, cfg, uidOf(p))
	if aerr != nil {
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	balance, items, err := d.client(cfg).UserResourceDetail(ctx, a)
	if err != nil {
		if Log != nil {
			// 额度查询失败此前完全静默，排障时看不出发生过（trace 里有上游原始响应）。
			Log.Errorf("credits.get 失败 uid=%s: %v", a.UID, err)
		}
		return mustJSON(map[string]any{"balance": nil, "items": []meta.ResourceItem{}}), nil
	}
	if Log != nil {
		Log.Debugf("credits.get uid=%s balance=%v items=%d", a.UID, balance, len(items))
	}
	if items == nil {
		items = []meta.ResourceItem{}
	}
	return mustJSON(map[string]any{"balance": balance, "items": items, "unit": "credits"}), nil
}

func (d *Daemon) statsGet(p Raw) (Raw, *Err) {
	var q struct {
		Days int `json:"days"`
	}
	_ = json.Unmarshal(p, &q)
	days := q.Days
	if days <= 0 {
		days = 7
	}
	if d.stat == nil {
		return mustJSON(stat.Summary{Days: []stat.Day{}}), nil
	}
	return mustJSON(stat.Summarize(d.stat.Query(days))), nil
}

// ---------- 账号解析与统计写入 ----------

// account 选取可用账号，必要时用 refreshToken 续期。
func (d *Daemon) account(ctx context.Context, cfg rx.Config, uid string) (*rx.Auth, *rx.Error) {
	a, aerr := d.pickAuth(cfg, uid)
	if aerr != nil {
		return nil, aerr
	}
	if a.Expired() {
		if a.RefreshToken == "" {
			return nil, &rx.Error{Kind: errkind.SessionDead, Msg: "登录态已过期且无 refreshToken，请重新登录"}
		}
		if err := d.client(cfg).RefreshToken(ctx, a); err != nil {
			return nil, rx.AsError(err, errkind.SessionDead)
		}
		if _, serr := d.store.Save(a); serr != nil && Log != nil {
			Log.Errorf("保存刷新后的凭据失败: %v", serr)
		}
	}
	return a, nil
}

// pickAuth 按 uid / cfg.Auth / 列表顺序选取凭据。
func (d *Daemon) pickAuth(cfg rx.Config, uid string) (*rx.Auth, *rx.Error) {
	if uid == "" {
		uid = cfg.Auth
	}
	if uid != "" {
		if a, err := d.store.Load(uid); err == nil {
			return a, nil
		}
		if a, err := d.store.FindByUID(uid); err == nil {
			return a, nil
		}
		return nil, &rx.Error{Kind: errkind.Auth, Msg: fmt.Sprintf("未找到账号 %s，请先登录", uid)}
	}
	list, _ := d.store.List()
	var pick *rx.Auth
	for _, a := range list {
		if !a.Expired() {
			pick = a
			break
		}
	}
	if pick == nil && len(list) > 0 {
		pick = list[0]
	}
	if pick == nil {
		return nil, &rx.Error{Kind: errkind.Auth, Msg: "该渠道尚未登录，请先在面板完成登录"}
	}
	return pick, nil
}

// client 构造按配置定制的上游客户端。
func (d *Daemon) client(cfg rx.Config) *rx.Client {
	c := rx.NewClient(cfg)
	if d.dataDir != "" {
		c.SetCachePath(filepath.Join(d.dataDir, "cache", "raccoon-models.json"))
	}
	return c
}

// statRecord 是待写入统计的一条记录（会话面内部结构）。
type statRecord struct {
	Kind               string
	OK                 bool
	Model              string
	Account            string
	Region             string
	ErrKind            string
	PromptTokens       int
	CompletionTokens   int
	TotalTokens        int
	CachedTokens       int
	CachedReported     bool
	PromptReported     bool
	CompletionReported bool
	TotalReported      bool
	FirstTokenMs       int
	Time               time.Duration
}

// appendStat 把内部记录写入 stat.Store（fail-open；未上报 token 记 -1）。
func (d *Daemon) appendStat(rec statRecord, _ rx.Config) {
	if d.stat == nil {
		return
	}
	p, cp, t := rec.PromptTokens, rec.CompletionTokens, rec.TotalTokens
	if p == 0 && cp == 0 && t == 0 {
		p, cp, t = -1, -1, -1
	}
	d.stat.Append(stat.Record{
		Kind:               rec.Kind,
		Channel:            PluginID,
		Account:            rec.Account,
		Region:             rec.Region,
		Model:              rec.Model,
		ErrKind:            rec.ErrKind,
		OK:                 rec.OK,
		PromptTokens:       p,
		CompletionTokens:   cp,
		TotalTokens:        t,
		CachedTokens:       rec.CachedTokens,
		CachedReported:     rec.CachedReported,
		PromptReported:     rec.PromptReported,
		CompletionReported: rec.CompletionReported,
		TotalReported:      rec.TotalReported,
		TimeMs:             int(rec.Time.Milliseconds()),
		FirstTokenMs:       rec.FirstTokenMs,
	})
}
