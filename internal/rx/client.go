package rx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/wild-work3/ww3-protocol/errkind"
	"github.com/wild-work3/ww3-protocol/meta"
)

const userAgent = "raccoon-ext/1.0"

// Client 是 xiaohuanxiong 的协议客户端。
type Client struct {
	HTTP        *http.Client // 业务/短请求
	StreamHTTP  *http.Client // 流式对话（无总超时）
	IdleTimeout time.Duration

	Base     string // 站点根覆盖（空则 BaseURL）
	AuthBase string // 认证基址（空则同 Base）

	cfg Config

	liveMu  sync.Mutex
	liveIDs map[string]bool
	cache   string
	cacheOn bool
}

// NewClient 构造客户端。Header 超时硬下限 180s，流式无总超时。
func NewClient(cfg Config) *Client {
	header := cfg.TimeoutDur()
	if header < 180*time.Second {
		header = 180 * time.Second
	}
	return &Client{
		HTTP:        &http.Client{Timeout: 120 * time.Second, Transport: newTransport(cfg, header)},
		StreamHTTP:  &http.Client{Transport: newTransport(cfg, header)},
		IdleTimeout: 90 * time.Second,
		Base:        strings.TrimSpace(cfg.BaseURL),
		cfg:         cfg,
		liveIDs:     map[string]bool{},
	}
}

// SetCachePath 指定 live 模型 ID 的落盘缓存路径（可空）。
func (c *Client) SetCachePath(path string) {
	c.liveMu.Lock()
	c.cache = path
	c.liveMu.Unlock()
}

func newTransport(cfg Config, headerTimeout time.Duration) *http.Transport {
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 15 * time.Second}).DialContext,
		ForceAttemptHTTP2:     false,
		TLSNextProto:          map[string]func(string, *tls.Conn) http.RoundTripper{}, // 强制 HTTP/1.1
		TLSHandshakeTimeout:   10 * time.Second,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       30 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		ExpectContinueTimeout: time.Second,
	}
	if pu, err := parseProxy(cfg.Proxy); err == nil && pu != nil {
		tr.Proxy = http.ProxyURL(pu)
	}
	return tr
}

func parseProxy(p string) (*url.URL, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return nil, nil
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" {
		return nil, newErr(errkind.BadParams, 0, "代理地址非法: "+p)
	}
	return u, nil
}

func (c *Client) site() string {
	if s := strings.TrimSpace(c.Base); s != "" {
		return strings.TrimRight(s, "/")
	}
	return BaseURL
}

func (c *Client) llmBase() string { return c.site() + "/api/web/llm/v2" }

func (c *Client) authURL(ep string) string {
	base := c.site()
	if s := strings.TrimSpace(c.AuthBase); s != "" {
		base = strings.TrimRight(s, "/")
	}
	return base + ep
}

type apiEnvelope struct {
	Code int             `json:"code"`
	Msg  string          `json:"msg"`
	Data json.RawMessage `json:"data"`
}

// doEnvelope 发送请求并解包 {code,msg,data}。
func (c *Client) doEnvelope(ctx context.Context, method, fullURL string, a *Auth, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return newErr(errkind.BadParams, 0, "请求体编码失败: "+err.Error())
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return newErr(errkind.Client, 0, err.Error())
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if a != nil && a.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.AccessToken)
	}
	if Trace != nil { // W3-59：控制面请求（额度/签到/目录）也落盘
		var b []byte
		if body != nil {
			b, _ = json.Marshal(body)
		}
		traceReq(fullURL, req.Header, b)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		traceErr("upstream", err)
		return newErr(kindOfNetErr(err), 0, err.Error())
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	traceResp(resp.StatusCode, raw)
	if resp.StatusCode >= 300 {
		return newErr(Classify(resp.StatusCode, string(raw)), resp.StatusCode,
			fmt.Sprintf("upstream http %d: %s", resp.StatusCode, truncate(string(raw), 300)))
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return newErr(errkind.Server, resp.StatusCode, "响应解析失败: "+truncate(string(raw), 300))
	}
	if env.Code != 0 {
		return newErr(Classify(resp.StatusCode, env.Msg), resp.StatusCode,
			fmt.Sprintf("code=%d msg=%s", env.Code, env.Msg))
	}
	if out != nil && len(env.Data) > 0 {
		if err := json.Unmarshal(env.Data, out); err != nil {
			return newErr(errkind.Server, resp.StatusCode, "data 解析失败: "+err.Error())
		}
	}
	return nil
}

// RefreshToken 用凭据内的 refresh_token 刷新 access_token。
func (c *Client) RefreshToken(ctx context.Context, a *Auth) error {
	if a == nil {
		return newErr(errkind.Auth, 0, "凭据为空")
	}
	if strings.TrimSpace(a.RefreshToken) == "" {
		return newErr(errkind.Auth, 0, "缺少 refresh_token，请重新登录")
	}
	return c.refresh(ctx, a, a.RefreshToken)
}

// RefreshWithToken 用给定 refresh_token 换取全新凭据。
func (c *Client) RefreshWithToken(ctx context.Context, rt string) (*Auth, error) {
	rt = strings.TrimSpace(rt)
	if rt == "" {
		return nil, newErr(errkind.Auth, 0, "refresh_token 为空")
	}
	a := &Auth{RefreshToken: rt, Region: AuthPrefix}
	if err := c.refresh(ctx, a, rt); err != nil {
		return nil, err
	}
	return a, nil
}

func (c *Client) refresh(ctx context.Context, a *Auth, rt string) error {
	payload := map[string]any{"refresh_token": rt}
	var data struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
	}
	err := c.doEnvelope(ctx, http.MethodPost, c.authURL(EpAuthRefreshWeb), nil, payload, &data)
	if err != nil {
		if e := AsError(err, errkind.Auth); e != nil && e.Status == 404 {
			err = c.doEnvelope(ctx, http.MethodPost, c.authURL(EpAuthRefresh), nil, payload, &data)
		}
	}
	if err != nil {
		return err
	}
	if strings.TrimSpace(data.AccessToken) == "" {
		return newErr(errkind.Auth, 0, "刷新响应缺少 access_token")
	}
	a.AccessToken = data.AccessToken
	if strings.TrimSpace(data.RefreshToken) != "" {
		a.RefreshToken = data.RefreshToken
	}
	a.ExpiresAt = jwtExp(a.AccessToken)
	if a.UID == "" {
		a.UID = jwtClaim(a.AccessToken, "name")
	}
	if a.UID == "" {
		a.UID = jwtClaim(a.AccessToken, "sub")
	}
	return nil
}

// ChatStream 发起对话；模型合法性在本地校验，非法直接 400，不请求上游。
func (c *Client) ChatStream(ctx context.Context, a *Auth, rawBody []byte) (io.ReadCloser, int, []byte, error) {
	var m map[string]any
	if err := json.Unmarshal(rawBody, &m); err != nil {
		return nil, 400, nil, newErr(errkind.BadParams, 400, "请求体解析失败: "+err.Error())
	}
	model := TrimModel(strOf(m["model"]))
	if !c.KnownModelID(model) {
		_ = c.RefreshCatalog(ctx, a, 6*time.Second)
	}
	if model == "" || !c.KnownModelID(model) {
		return nil, 400, []byte(unknownModelBody(model)), newErr(errkind.BadParams, 400, "model_not_found: "+model)
	}
	m["model"] = model
	m["stream"] = true
	forceUpstreamDeepThinking(m)
	body, err := json.Marshal(m)
	if err != nil {
		return nil, 400, nil, newErr(errkind.BadParams, 400, "请求体编码失败: "+err.Error())
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.llmBase()+EpChat, bytes.NewReader(body))
	if err != nil {
		return nil, 0, nil, newErr(errkind.Client, 0, err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	req.Header.Set("User-Agent", userAgent)
	if a != nil && a.AccessToken != "" {
		req.Header.Set("Authorization", "Bearer "+a.AccessToken)
	}
	traceReq(c.llmBase()+EpChat, req.Header, body) // W3-59：上游请求体落盘
	resp, err := c.StreamHTTP.Do(req)
	if err != nil {
		traceErr("upstream", err)
		return nil, 0, nil, newErr(kindOfNetErr(err), 0, err.Error())
	}
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		traceResp(resp.StatusCode, raw)
		return nil, resp.StatusCode, raw, newErr(Classify(resp.StatusCode, string(raw)), resp.StatusCode, truncate(string(raw), 300))
	}
	traceResp(resp.StatusCode, nil)
	idle := c.IdleTimeout
	if idle <= 0 {
		idle = 90 * time.Second
	}
	return NewIdleReader(resp.Body, idle), resp.StatusCode, nil, nil
}

// forceUpstreamDeepThinking 删除 reasoning_effort：上游默认即最深思考。
func forceUpstreamDeepThinking(m map[string]any) {
	delete(m, "reasoning_effort")
	delete(m, "reasoning")
}

func unknownModelBody(model string) string {
	b, _ := json.Marshal(map[string]any{
		"error": map[string]any{
			"message": fmt.Sprintf("model_not_found: unknown model %q", model),
			"type":    "invalid_request_error",
			"code":    "model_not_found",
		},
	})
	return string(b)
}

// KnownModelID 判断模型是否在静态表或已知 live 目录内。
func (c *Client) KnownModelID(id string) bool {
	id = TrimModel(id)
	if id == "" {
		return false
	}
	if KnownModel(id) {
		return true
	}
	c.loadCacheOnce()
	c.liveMu.Lock()
	ok := c.liveIDs[id]
	c.liveMu.Unlock()
	return ok
}

func (c *Client) rememberLiveModels(ids []string) {
	c.liveMu.Lock()
	for _, id := range ids {
		if id != "" {
			c.liveIDs[id] = true
		}
	}
	path := c.cache
	all := make([]string, 0, len(c.liveIDs))
	for id := range c.liveIDs {
		all = append(all, id)
	}
	c.liveMu.Unlock()
	if path != "" {
		_ = writeJSON(path, map[string]any{"ts": time.Now().Unix(), "ids": all})
	}
}

type modelCache struct {
	TS  int64    `json:"ts"`
	IDs []string `json:"ids"`
}

func (c *Client) loadCacheOnce() {
	c.liveMu.Lock()
	if c.cacheOn || c.cache == "" {
		c.liveMu.Unlock()
		return
	}
	c.cacheOn = true
	path := c.cache
	c.liveMu.Unlock()
	var mc modelCache
	if err := readJSON(path, &mc); err != nil {
		return
	}
	if time.Since(time.Unix(mc.TS, 0)) > 24*time.Hour {
		return
	}
	c.liveMu.Lock()
	for _, id := range mc.IDs {
		c.liveIDs[id] = true
	}
	c.liveMu.Unlock()
}

// RefreshCatalog 拉取并记录 live 模型目录（best-effort）。
func (c *Client) RefreshCatalog(ctx context.Context, a *Auth, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 6 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	_, err := c.FetchModels(cctx, a)
	return err
}

// FetchModels 拉取 /model_catalog 并转换为 meta.ModelInfo。
func (c *Client) FetchModels(ctx context.Context, a *Auth) ([]meta.ModelInfo, error) {
	var data catalogData
	if err := c.doEnvelope(ctx, http.MethodGet, c.llmBase()+EpModelCatalog, a, nil, &data); err != nil {
		return nil, err
	}
	if len(data.Models) == 0 {
		return nil, newErr(errkind.Server, 0, "raccoon 模型目录为空")
	}
	ids := make([]string, 0, len(data.Models))
	out := make([]meta.ModelInfo, 0, len(data.Models))
	for _, m := range data.Models {
		mi := catalogToMeta(m)
		if mi.ID == "" {
			continue
		}
		ids = append(ids, mi.ID)
		out = append(out, mi)
	}
	c.rememberLiveModels(ids)
	return out, nil
}

type catalogModel struct {
	Name               string `json:"name"`
	ModelName          string `json:"model_name"`
	Description        string `json:"description"`
	DisplayDescription string `json:"display_description"`
	// BillingMultiplier 用指针承接：JSON 缺字段 = nil（目录没给倍率 → Pricing.Explicit=false，
	// 绝不把 0 当「免费」上报）；显式 0 才是上游声明的真零倍率。
	BillingMultiplier *float64 `json:"billing_multiplier"`
	Tags              []string `json:"tags"`
	Params            struct {
		ContextWindow int `json:"context_window"`
		MaxTokens     int `json:"max_tokens"`
	} `json:"params"`
}

type catalogData struct {
	DefaultModel string         `json:"default_model"`
	Models       []catalogModel `json:"models"`
}

func catalogToMeta(m catalogModel) meta.ModelInfo {
	id := strings.TrimSpace(m.ModelName)
	if id == "" {
		id = strings.TrimSpace(m.Name)
	}
	name := strings.TrimSpace(m.DisplayDescription)
	if name == "" {
		name = strings.TrimSpace(m.Description)
	}
	if name == "" {
		name = id
	}
	var ctx *int
	if m.Params.ContextWindow > 0 {
		v := m.Params.ContextWindow
		ctx = &v
	}
	// 倍率（W3-60）：直接取上游 billing_multiplier（旧版 FetchModelPricing 同口径）。
	// 显式给出 → Explicit=true（含 0 = 上游声明的真免费）；目录缺字段 → Explicit=false
	// （Rate 无意义，消费方必须显 unknown，不得臆造）。每轮取新变量地址，避免共享指针。
	var pricing *meta.Pricing
	if m.BillingMultiplier != nil {
		explicit := true
		pricing = &meta.Pricing{Rate: *m.BillingMultiplier, Explicit: &explicit}
	} else {
		explicit := false
		pricing = &meta.Pricing{Explicit: &explicit}
	}
	return meta.ModelInfo{
		ID:      id,
		Name:    name,
		Context: ctx,
		Pricing: pricing,
		Capabilities: meta.Capabilities2{
			Tools:     true,
			Vision:    hasTag(m.Tags, "vision"),
			Reasoning: hasTag(m.Tags, "reasoning"),
		},
	}
}

func hasTag(tags []string, want string) bool {
	for _, t := range tags {
		if strings.EqualFold(strings.TrimSpace(t), want) {
			return true
		}
	}
	return false
}

// --- 积分 / 资源 ---

const dailyItemName = "每日额度"

type pointsBalanceData struct {
	AvailablePoints int64 `json:"available_points"`
	DailyPoints     int64 `json:"daily_points"`
	MonthlyPoints   int64 `json:"monthly_points"`
	RewardPoints    int64 `json:"reward_points"`
	TopupPoints     int64 `json:"topup_points"`
	TopupFrozen     int64 `json:"topup_frozen"`
}

type pointsBill struct {
	BizType  string `json:"biz_type"`
	Points   int64  `json:"points"`
	GrantAt  string `json:"grant_at"`
	ExpireAt string `json:"expire_at"`
}

type dailyGrant struct {
	Points   int64
	ExpireAt string
}

// UserResourceDetail 返回 (可用积分, 资源项列表)。
func (c *Client) UserResourceDetail(ctx context.Context, a *Auth) (int64, []meta.ResourceItem, error) {
	var data pointsBalanceData
	if err := c.doEnvelope(ctx, http.MethodGet, c.authURL(EpPointsBalance), a, nil, &data); err != nil {
		return 0, nil, err
	}
	grants := c.fetchDailyGrants(ctx, a) // best-effort
	items := parsePointsBalance(data, grants)
	return data.AvailablePoints, items, nil
}

func parsePointsBalance(d pointsBalanceData, grants []dailyGrant) []meta.ResourceItem {
	var items []meta.ResourceItem
	if d.DailyPoints > 0 && len(grants) > 0 {
		items = append(items, withDailyExpiry(d.DailyPoints, grants)...)
	}
	if d.RewardPoints > 0 {
		items = append(items, meta.ResourceItem{Name: "奖励积分", Remain: pt(d.RewardPoints), Unit: "积分", Usable: true})
	}
	if d.TopupPoints > 0 {
		items = append(items, meta.ResourceItem{Name: "充值积分", Remain: pt(d.TopupPoints), Unit: "积分", Usable: d.TopupFrozen == 0})
	}
	if d.MonthlyPoints > 0 {
		items = append(items, meta.ResourceItem{Name: "月度积分", Remain: pt(d.MonthlyPoints), Unit: "积分", Usable: true})
	}
	return items
}

// withDailyExpiry 把每日额度按各笔 grant 拆成带过期时间的独立项。
func withDailyExpiry(total int64, grants []dailyGrant) []meta.ResourceItem {
	remaining := total
	var out []meta.ResourceItem
	for _, g := range grants {
		if remaining <= 0 {
			break
		}
		pts := g.Points
		if pts > remaining {
			pts = remaining
		}
		remaining -= pts
		out = append(out, meta.ResourceItem{
			Name:     dailyItemName,
			Remain:   pt(pts),
			Unit:     "积分",
			Usable:   true,
			ExpireAt: g.ExpireAt,
		})
	}
	return out
}

func (c *Client) fetchDailyGrants(ctx context.Context, a *Auth) []dailyGrant {
	u := c.authURL(EpPointsBills) + "?paging.limit=50&paging.offset=0"
	var data struct {
		Items []pointsBill `json:"items"`
	}
	if err := c.doEnvelope(ctx, http.MethodGet, u, a, nil, &data); err != nil {
		return nil
	}
	now := time.Now()
	var out []dailyGrant
	for _, b := range data.Items {
		if b.BizType != "daily_grant" || b.Points <= 0 || strings.TrimSpace(b.ExpireAt) == "" {
			continue
		}
		if t, ok := parseSiteTime(b.ExpireAt); ok && t.Before(now) {
			continue
		}
		out = append(out, dailyGrant{Points: b.Points, ExpireAt: b.ExpireAt})
	}
	// 按到期时间升序（先到期先消耗）。
	sortDailyGrants(out)
	return out
}

func pt(v int64) *float64 {
	f := float64(v)
	return &f
}

// --- JWT ---

// jwtClaims 解析不验签的 JWT payload。
func jwtClaims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(parts[1])
		if err != nil {
			return nil
		}
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil
	}
	return m
}

// jwtExp 取 exp（Unix 秒）。
func jwtExp(tok string) int64 {
	m := jwtClaims(tok)
	if m == nil {
		return 0
	}
	switch v := m["exp"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case json.Number:
		n, _ := v.Int64()
		return n
	}
	return 0
}

// jwtClaim 取字符串声明。
func jwtClaim(tok, key string) string {
	m := jwtClaims(tok)
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func strOf(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
