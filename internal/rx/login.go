package rx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"wild-work3/raccoon-ext/internal/cdp"
	"github.com/wild-work3/ww3-protocol/authflow"
	"github.com/wild-work3/ww3-protocol/cli"
	"github.com/wild-work3/ww3-protocol/errkind"
)

const (
	// WebLoginURL 是网页登录地址。切勿追加 loginModal=true，否则会 /work/home <-> /login 死循环。
	WebLoginURL = "https://xiaohuanxiong.com/login?product_code=work&redirect_url=https%3A%2F%2Fxiaohuanxiong.com%2Fwork%2Fhome"
	// LoginCookieName 是登录凭据 Cookie 名。
	LoginCookieName = "xhx_token"
	// LoginCookieDomain 是 Cookie 域名。
	LoginCookieDomain = "xiaohuanxiong.com"
	// LoginTimeout 是等待登录的上限。
	LoginTimeout = 10 * time.Minute
	// LoginWorkerCmd 是内部后台登录子命令名（由 auth.begin 拉起的独立进程）。
	LoginWorkerCmd = "login-worker"

	ownerTypeUsers = "users"
	loginPollEvery = 2 * time.Second
	flowGCAfter    = 15 * time.Minute
)

// LoginFlow 是落盘的登录流程状态（严禁写入任何 token）。
type LoginFlow struct {
	ID         string `json:"id"`
	CreatedAt  string `json:"created_at"`
	State      string `json:"state"`
	AuthURL    string `json:"auth_url"`
	Hint       string `json:"hint,omitempty"`
	ErrorKind  string `json:"error_kind,omitempty"`
	ErrorMsg   string `json:"error_msg,omitempty"`
	UID        string `json:"uid,omitempty"`
	Nickname   string `json:"nickname,omitempty"`
	Region     string `json:"region,omitempty"`
	AuthFile   string `json:"auth_file,omitempty"`
	ExpiresAt  int64  `json:"expires_at,omitempty"`
	ProfileDir string `json:"profile_dir,omitempty"`
}

// LoginManager 负责 CDP 登录流程的落盘与后台执行。
type LoginManager struct {
	dataDir string
	dir     string
	store   *Store
	client  *Client
	log     *cli.Logger
}

// NewLoginManager 创建登录管理器；流程文件落在 <data>/auths/flows/。
func NewLoginManager(dataDir string, store *Store, c *Client, log *cli.Logger) *LoginManager {
	return &LoginManager{
		dataDir: dataDir,
		dir:     filepath.Join(dataDir, cli.SubAuths, "flows"),
		store:   store,
		client:  c,
		log:     log,
	}
}

// Dir 返回流程文件目录。
func (m *LoginManager) Dir() string { return m.dir }

// Begin 新建流程并拉起后台 worker，立刻返回 waiting_user。
func (m *LoginManager) Begin(ctx context.Context) (*LoginFlow, error) {
	m.gc()
	f := &LoginFlow{
		ID:        newFlowID(),
		CreatedAt: time.Now().Format(time.RFC3339),
		State:     string(authflow.StateWaitingUser),
		AuthURL:   WebLoginURL,
		Hint:      "已打开浏览器，请完成扫码/手机号/微信登录",
	}
	if err := m.save(f); err != nil {
		return nil, err
	}
	if err := m.spawn(f.ID); err != nil {
		m.fail(f, errkind.Auth, "启动登录进程失败: "+err.Error())
		return f, err
	}
	return f, nil
}

// Status 读取流程状态。
func (m *LoginManager) Status(id string) *LoginFlow {
	f, err := m.load(id)
	if err != nil {
		return &LoginFlow{
			ID:        id,
			State:     string(authflow.StateExpired),
			Hint:      "登录流程不存在或已过期，请重新发起",
			ErrorKind: string(errkind.NotFound),
			ErrorMsg:  "登录流程不存在或已过期，请重新发起",
		}
	}
	if created, ok := parseSiteTime(f.CreatedAt); ok && !stateTerminal(f.State) && time.Since(created) > LoginTimeout {
		f.State = string(authflow.StateExpired)
		f.Hint = "登录超时（10 分钟），请重新发起"
		f.ErrorKind = string(errkind.Auth)
		f.ErrorMsg = f.Hint
	}
	return f
}

// Cancel 取消流程并请求 worker 退出（worker 轮询时发现 cancelled 会关闭浏览器）。
func (m *LoginManager) Cancel(id string) error {
	f, err := m.load(id)
	if err != nil {
		return err
	}
	if stateTerminal(f.State) {
		return nil
	}
	f.State = string(authflow.StateCancelled)
	f.Hint = "登录已取消"
	return m.save(f)
}

// Account 将流程中的事实转为 authflow.Account（不含任何 token）。
func (m *LoginManager) Account(f *LoginFlow) *authflow.Account {
	if f == nil || f.UID == "" {
		return nil
	}
	exp := ""
	if f.ExpiresAt > 0 {
		exp = time.Unix(f.ExpiresAt, 0).Format(time.RFC3339)
	}
	return &authflow.Account{
		UID:       f.UID,
		Nickname:  f.Nickname,
		Region:    f.Region,
		ExpiresAt: exp,
		LoginKind: string(authflow.TypeCDP),
		AuthFile:  f.AuthFile,
	}
}

// Run 是后台 worker 主体：拉起浏览器、轮询 Cookie、换取并落盘凭据。
func (m *LoginManager) Run(ctx context.Context, id string) error {
	f, err := m.load(id)
	if err != nil {
		return err
	}
	profile := filepath.Join(m.dir, id+"-profile")
	if err := os.MkdirAll(profile, 0o700); err != nil {
		m.fail(f, errkind.Auth, "创建浏览器配置目录失败: "+err.Error())
		return err
	}
	f.ProfileDir = profile
	_ = m.save(f)

	b, err := cdp.Launch(ctx, cdp.Options{ProfileDir: profile, StartURL: WebLoginURL})
	if err != nil {
		m.fail(f, errkind.Auth, "启动浏览器失败: "+err.Error())
		return err
	}
	defer func() { _ = b.Close() }()

	deadline := time.Now().Add(LoginTimeout)
	sawVisitor := false
	var lastToken string
	failures := 0
	for {
		if ctx.Err() != nil {
			m.fail(f, errkind.Cancel, "登录已取消")
			return ctx.Err()
		}
		if cur, err := m.load(id); err != nil || cur.State == string(authflow.StateCancelled) {
			m.log.Infof("raccoon login worker: 流程已取消，退出 flow=%s", id)
			return nil
		}
		if time.Now().After(deadline) {
			msg := "等待登录超时"
			if sawVisitor {
				msg = "等待登录超时：检测到访客凭据，但未检测到已登录的真实账号。请确认已在弹出的浏览器窗口中完成登录（扫码/手机号/微信）"
			}
			m.fail(f, errkind.Auth, msg)
			return errors.New(msg)
		}
		cookies, cerr := b.AllCookies(ctx, LoginCookieDomain)
		if cerr == nil {
			if tok := cookieValue(cookies, LoginCookieName); tok != "" {
				ot := jwtClaim(tok, "owner_type")
				if ot != "" && ot != ownerTypeUsers {
					sawVisitor = true
				} else {
					if tok != lastToken {
						lastToken = tok
						failures = 0
					}
					auth, rerr := m.client.RefreshWithToken(ctx, tok)
					if rerr == nil {
						if auth.UID == "" {
							auth.UID = jwtClaim(tok, "name")
						}
						if auth.UID == "" {
							auth.UID = jwtClaim(tok, "sub")
						}
						if auth.UID == "" {
							m.fail(f, errkind.Auth, "登录成功但无法解析账号 UID")
							return errors.New("无法解析账号 UID")
						}
						auth.Region = auth.RegionOf()
						if auth.Nickname == "" {
							auth.Nickname = jwtClaim(tok, "nickname")
						}
						name, serr := m.store.Save(auth)
						if serr != nil {
							m.fail(f, errkind.AccountFault, "保存凭据失败: "+serr.Error())
							return serr
						}
						f.State = string(authflow.StateSuccess)
						f.UID = auth.UID
						f.Nickname = auth.Nickname
						f.Region = auth.Region
						f.AuthFile = name
						f.ExpiresAt = auth.ExpiresAt
						f.Hint = "登录成功"
						f.ErrorKind = ""
						f.ErrorMsg = ""
						_ = m.save(f)
						m.log.Infof("raccoon login worker: 登录成功 uid=%s auth=%s", auth.UID, name)
						return nil
					}
					failures++
					e := AsError(rerr, errkind.Auth)
					if failures >= 3 {
						m.fail(f, e.Kind, "换取凭据失败: "+e.Msg)
						return rerr
					}
				}
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(loginPollEvery):
		}
	}
}

// save / load / drop / gc

func (m *LoginManager) file(id string) string {
	return filepath.Join(m.dir, sanitizeName(id)+".json")
}

func (m *LoginManager) save(f *LoginFlow) error {
	return writeJSON(m.file(f.ID), f)
}

func (m *LoginManager) load(id string) (*LoginFlow, error) {
	var f LoginFlow
	if err := readJSON(m.file(id), &f); err != nil {
		return nil, err
	}
	if f.ID == "" {
		f.ID = id
	}
	return &f, nil
}

func (m *LoginManager) fail(f *LoginFlow, kind errkind.Kind, msg string) {
	f.State = string(authflow.StateFailed)
	f.Hint = msg
	f.ErrorKind = string(kind)
	f.ErrorMsg = msg
	_ = m.save(f)
	m.log.Errorf("raccoon login worker: 登录失败 flow=%s kind=%s msg=%s", f.ID, kind, msg)
}

func (m *LoginManager) gc() {
	entries, err := os.ReadDir(m.dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		if time.Since(info.ModTime()) > flowGCAfter {
			_ = os.Remove(filepath.Join(m.dir, e.Name()))
		}
	}
}

// spawn 拉起后台 worker 进程，标准输出/错误重定向到日志文件，避免污染协议 stdout。
func (m *LoginManager) spawn(id string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(m.dir, 0o700); err != nil {
		return err
	}
	logPath := cli.LogPath(m.dataDir, "login-worker")
	if err := os.MkdirAll(filepath.Dir(logPath), 0o700); err != nil {
		return err
	}
	lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer lf.Close()
	cmd := exec.Command(exe, LoginWorkerCmd, "--data", m.dataDir, "--flow", id)
	cmd.Stdout = lf
	cmd.Stderr = lf
	cmd.Env = os.Environ()
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

// newFlowID 生成 16 字节随机十六进制 ID。
func newFlowID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("f%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func stateTerminal(s string) bool {
	switch authflow.State(s) {
	case authflow.StateSuccess, authflow.StateFailed, authflow.StateExpired, authflow.StateCancelled:
		return true
	}
	return false
}

func cookieValue(cookies []cdp.Cookie, name string) string {
	for _, c := range cookies {
		if c.Name == name && c.Value != "" {
			return c.Value
		}
	}
	return ""
}
