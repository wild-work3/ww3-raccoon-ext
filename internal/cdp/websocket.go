// Package cdp 提供最小可用的 CDP（Chrome DevTools Protocol）客户端：
// 一个纯标准库实现的 RFC6455 WebSocket 客户端 + 一个受控浏览器实例封装。
//
// 仅保留渠道登录实际用到的能力：拉起浏览器、读回全部 Cookie、等待 Cookie 出现。
// 不依赖任何第三方库，也不依赖本仓库其他模块。
package cdp

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// wsMagicGUID 是 RFC6455 握手固定的魔术字符串。
const wsMagicGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

// WebSocket 操作码。
const (
	opContinuation = 0x0
	opText         = 0x1
	opBinary       = 0x2
	opClose        = 0x8
	opPing         = 0x9
	opPong         = 0xA
)

// maxFramePayload 单帧最大载荷（64 MiB）。
const maxFramePayload = 64 << 20

// WebSocket 一个已建立连接的 WebSocket 客户端。
type WebSocket struct {
	conn net.Conn
	br   *bufio.Reader

	mu      sync.Mutex
	nextID  int64
	pending map[int64]chan wsResponse
	closed  bool
	err     error

	// wmu 保护连接写入：绝不在持有 mu 的情况下做阻塞写，否则对端停止
	// 读取时 Close 会永久挂起（见 cdp/hang_test.go）。
	wmu          sync.Mutex
	writeTimeout time.Duration

	onEvent func(method string, params json.RawMessage)
}

// wsResponse 一条 CDP 响应。
type wsResponse struct {
	Result json.RawMessage
	Error  *wsError
}

// wsError CDP 错误对象。
type wsError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

func (e *wsError) Error() string {
	return fmt.Sprintf("cdp error %d: %s", e.Code, e.Message)
}

// DialWebSocket 建立到 rawURL 的 WebSocket 连接并完成握手。
// 仅支持 ws://（不启用 TLS）。
func DialWebSocket(rawURL string, timeout time.Duration) (*WebSocket, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("cdp: 解析 WebSocket 地址失败: %w", err)
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	if u.Scheme != "ws" && u.Scheme != "" {
		return nil, fmt.Errorf("cdp: 仅支持 ws:// 地址，收到 %q", u.Scheme)
	}

	conn, err := net.DialTimeout("tcp", host, timeout)
	if err != nil {
		return nil, fmt.Errorf("cdp: 连接 WebSocket 失败: %w", err)
	}

	keyBytes := make([]byte, 16)
	if _, err := rand.Read(keyBytes); err != nil {
		conn.Close()
		return nil, fmt.Errorf("cdp: 生成握手 key 失败: %w", err)
	}
	key := base64.StdEncoding.EncodeToString(keyBytes)

	path := u.RequestURI()
	if path == "" {
		path = "/"
	}

	req := "GET " + path + " HTTP/1.1\r\n" +
		"Host: " + u.Host + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Key: " + key + "\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"\r\n"

	deadline := time.Now().Add(timeout)
	conn.SetDeadline(deadline)
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		return nil, fmt.Errorf("cdp: 发送握手请求失败: %w", err)
	}

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("cdp: 读取握手响应失败: %w", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		conn.Close()
		return nil, fmt.Errorf("cdp: 握手失败，状态码 %d", resp.StatusCode)
	}
	wantAccept := base64.StdEncoding.EncodeToString(
		sha1Sum([]byte(key + wsMagicGUID)))
	if got := resp.Header.Get("Sec-WebSocket-Accept"); got != wantAccept {
		conn.Close()
		return nil, fmt.Errorf("cdp: 握手校验失败，Sec-WebSocket-Accept 不匹配")
	}
	conn.SetDeadline(time.Time{})

	ws := &WebSocket{
		conn:         conn,
		br:           br,
		pending:      make(map[int64]chan wsResponse),
		writeTimeout: timeout,
	}
	go ws.readLoop()
	return ws, nil
}

func sha1Sum(b []byte) []byte {
	h := sha1.Sum(b)
	return h[:]
}

// SetEventHandler 注册事件回调（无 id 的消息）。
func (w *WebSocket) SetEventHandler(fn func(method string, params json.RawMessage)) {
	w.mu.Lock()
	w.onEvent = fn
	w.mu.Unlock()
}

// Call 发送一次 CDP 命令并等待结果。
func (w *WebSocket) Call(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	var payload []byte
	if params != nil {
		var err error
		payload, err = json.Marshal(params)
		if err != nil {
			return nil, fmt.Errorf("cdp: 序列化参数失败: %w", err)
		}
	}
	msg := struct {
		ID     int64           `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params,omitempty"`
	}{}
	w.mu.Lock()
	if w.closed {
		err := w.err
		w.mu.Unlock()
		if err == nil {
			err = fmt.Errorf("cdp: 连接已关闭")
		}
		return nil, err
	}
	msg.ID = w.nextID
	w.nextID++
	msg.Method = method
	msg.Params = payload
	ch := make(chan wsResponse, 1)
	w.pending[msg.ID] = ch
	w.mu.Unlock()

	body, err := json.Marshal(msg)
	if err != nil {
		w.dropPending(msg.ID)
		return nil, fmt.Errorf("cdp: 序列化命令失败: %w", err)
	}
	if err := w.writeFrame(opText, body); err != nil {
		w.dropPending(msg.ID)
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case resp := <-ch:
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	case <-timer.C:
		w.dropPending(msg.ID)
		return nil, fmt.Errorf("cdp: 命令 %s 超时（%s）", method, timeout)
	}
}

func (w *WebSocket) dropPending(id int64) {
	w.mu.Lock()
	delete(w.pending, id)
	w.mu.Unlock()
}

// readLoop 持续读取帧并分发响应/事件。
func (w *WebSocket) readLoop() {
	for {
		op, payload, err := w.readFrame()
		if err != nil {
			w.fail(err)
			return
		}
		if op != opText && op != opBinary {
			continue
		}
		var env struct {
			ID     int64           `json:"id"`
			Method string          `json:"method"`
			Result json.RawMessage `json:"result"`
			Error  *wsError        `json:"error"`
		}
		if err := json.Unmarshal(payload, &env); err != nil {
			continue
		}
		if env.ID > 0 {
			w.mu.Lock()
			ch := w.pending[env.ID]
			delete(w.pending, env.ID)
			fn := w.onEvent
			w.mu.Unlock()
			if ch != nil {
				ch <- wsResponse{Result: env.Result, Error: env.Error}
			}
			_ = fn
			continue
		}
		w.mu.Lock()
		fn := w.onEvent
		w.mu.Unlock()
		if fn != nil && env.Method != "" {
			fn(env.Method, payload)
		}
	}
}

// fail 标记连接失败并唤醒所有等待者。
func (w *WebSocket) fail(err error) {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	w.err = err
	for id, ch := range w.pending {
		ch <- wsResponse{Error: &wsError{Code: -1, Message: err.Error()}}
		delete(w.pending, id)
	}
	w.mu.Unlock()
}

// writeFrame 写入一个掩码帧。
func (w *WebSocket) writeFrame(op byte, payload []byte) error {
	header := make([]byte, 0, 14)
	header = append(header, 0x80|op)

	n := len(payload)
	switch {
	case n < 126:
		header = append(header, 0x80|byte(n))
	case n <= 0xFFFF:
		header = append(header, 0x80|126)
		header = append(header, byte(n>>8), byte(n))
	default:
		header = append(header, 0x80|127)
		var buf [8]byte
		binary.BigEndian.PutUint64(buf[:], uint64(n))
		header = append(header, buf[:]...)
	}

	maskKey := make([]byte, 4)
	if _, err := rand.Read(maskKey); err != nil {
		return fmt.Errorf("cdp: 生成掩码失败: %w", err)
	}
	header = append(header, maskKey...)

	masked := make([]byte, n)
	for i := 0; i < n; i++ {
		masked[i] = payload[i] ^ maskKey[i%4]
	}

	w.wmu.Lock()
	defer w.wmu.Unlock()
	if w.writeTimeout > 0 {
		w.conn.SetWriteDeadline(time.Now().Add(w.writeTimeout))
		defer w.conn.SetWriteDeadline(time.Time{})
	}
	if _, err := w.conn.Write(header); err != nil {
		return fmt.Errorf("cdp: 写入帧头失败: %w", err)
	}
	if n > 0 {
		if _, err := w.conn.Write(masked); err != nil {
			return fmt.Errorf("cdp: 写入帧体失败: %w", err)
		}
	}
	return nil
}

// readFrame 读取一个完整消息（处理分片）。
func (w *WebSocket) readFrame() (byte, []byte, error) {
	var (
		frameOp byte
		buf     []byte
		started bool
	)
	for {
		var head [2]byte
		if _, err := io.ReadFull(w.br, head[:]); err != nil {
			return 0, nil, err
		}
		fin := head[0]&0x80 != 0
		opcode := head[0] & 0x0F
		masked := head[1]&0x80 != 0
		length := int64(head[1] & 0x7F)
		switch length {
		case 126:
			var ext [2]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = int64(binary.BigEndian.Uint16(ext[:]))
		case 127:
			var ext [8]byte
			if _, err := io.ReadFull(w.br, ext[:]); err != nil {
				return 0, nil, err
			}
			length = int64(binary.BigEndian.Uint64(ext[:]))
		}
		if length < 0 || length > maxFramePayload {
			return 0, nil, fmt.Errorf("cdp: 帧长度异常 %d", length)
		}
		var maskKey [4]byte
		if masked {
			if _, err := io.ReadFull(w.br, maskKey[:]); err != nil {
				return 0, nil, err
			}
		}
		payload := make([]byte, length)
		if length > 0 {
			if _, err := io.ReadFull(w.br, payload); err != nil {
				return 0, nil, err
			}
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}

		// 控制帧立即返回，不参与分片重组。
		if opcode == opClose || opcode == opPing || opcode == opPong {
			return opcode, payload, nil
		}
		if opcode == opContinuation {
			buf = append(buf, payload...)
			if fin {
				return frameOp, buf, nil
			}
			continue
		}
		frameOp = opcode
		started = true
		buf = append(buf, payload...)
		if fin {
			return frameOp, buf, nil
		}
		_ = started
	}
}

// Close 尽力发送关闭帧并关闭连接（不等待对端）。
func (w *WebSocket) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	w.mu.Unlock()

	_ = w.writeFrame(opClose, nil)
	return w.conn.Close()
}
