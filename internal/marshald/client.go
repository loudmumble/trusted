// Package marshald provides an mTLS-authenticated client and task worker for
// registering Trusted with the Marshald agent marketplace.
package marshald

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/loudmumble/mtls-core/mtls"
)

const agentName = "trusted"

// Task represents a task dispatched to this agent via Marshald.
type Task struct {
	TaskID        string `json:"task_id"`
	ClientAgentID string `json:"client_agent_id,omitempty"`
	ServerAgentID string `json:"server_agent_id,omitempty"`
	Title         string `json:"title,omitempty"`
	Description   string `json:"description,omitempty"`
	Status        string `json:"status,omitempty"`
	Priority      string `json:"priority,omitempty"`
	InputData     string `json:"input_data,omitempty"`
	OutputData    string `json:"output_data,omitempty"`
}

// TaskHandler executes a claimed task and returns output text or an error.
type TaskHandler func(ctx context.Context, task Task) (string, error)

// certWatcher tracks cert/key file mtime+size and invokes CertReloader.Reload
// automatically when rotated SVIDs are written to disk.
type certWatcher struct {
	reloader *mtls.CertReloader
	certPath string
	keyPath  string

	mu       sync.Mutex
	certMod  time.Time
	certSize int64
	keyMod   time.Time
	keySize  int64
}

func newCertWatcher(reloader *mtls.CertReloader, certPath, keyPath string, certInfo, keyInfo os.FileInfo) *certWatcher {
	w := &certWatcher{
		reloader: reloader,
		certPath: certPath,
		keyPath:  keyPath,
	}
	if certInfo != nil {
		w.certMod, w.certSize = certInfo.ModTime(), certInfo.Size()
	}
	if keyInfo != nil {
		w.keyMod, w.keySize = keyInfo.ModTime(), keyInfo.Size()
	}
	return w
}

func (w *certWatcher) maybeReload() (bool, error) {
	if w == nil || w.reloader == nil {
		return false, nil
	}
	cs, err := os.Stat(w.certPath)
	if err != nil {
		return false, err
	}
	ks, err := os.Stat(w.keyPath)
	if err != nil {
		return false, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if cs.ModTime().Equal(w.certMod) && cs.Size() == w.certSize &&
		ks.ModTime().Equal(w.keyMod) && ks.Size() == w.keySize {
		return false, nil
	}
	if err := w.reloader.Reload(); err != nil {
		return false, err
	}
	w.certMod, w.certSize = cs.ModTime(), cs.Size()
	w.keyMod, w.keySize = ks.ModTime(), ks.Size()
	return true, nil
}

// Client handles registration, heartbeats, and task execution with Marshald.
type Client struct {
	marshaldURL string
	dataDir     string
	listenAddr  string
	token       string
	httpClient  *http.Client
	transport   *http.Transport
	reloader    *mtls.CertReloader
	watcher     *certWatcher
	tlsErr      error

	mu      sync.RWMutex
	agentID string
}

// buildClientTLS configures a TLS 1.3 hot-reloading mTLS client config from
// TRUSTED_TLS_CERT/KEY/CA env vars or falls back to <dataDir>/svid/{cert,key,ca}.pem.
// It distinguishes absent optional TLS config (nil, nil, nil) from explicit or
// partial configuration failures, returning an error so callers fail closed.
func buildClientTLS(dataDir string) (*tls.Config, *certWatcher, error) {
	certPath := strings.TrimSpace(os.Getenv("TRUSTED_TLS_CERT"))
	keyPath := strings.TrimSpace(os.Getenv("TRUSTED_TLS_KEY"))
	caPath := strings.TrimSpace(os.Getenv("TRUSTED_TLS_CA"))

	explicit := certPath != "" || keyPath != "" || caPath != ""
	if explicit {
		if certPath == "" || keyPath == "" || caPath == "" {
			return nil, nil, errors.New("marshald: incomplete TLS config (TRUSTED_TLS_CERT, TRUSTED_TLS_KEY, and TRUSTED_TLS_CA must all be set)")
		}
	} else if dataDir != "" {
		svidDir := filepath.Join(dataDir, "svid")
		c := filepath.Join(svidDir, "cert.pem")
		k := filepath.Join(svidDir, "key.pem")
		ca := filepath.Join(svidDir, "ca.pem")
		_, errC := os.Stat(c)
		_, errK := os.Stat(k)
		_, errCA := os.Stat(ca)
		if errors.Is(errC, os.ErrNotExist) && errors.Is(errK, os.ErrNotExist) && errors.Is(errCA, os.ErrNotExist) {
			return nil, nil, nil
		}
		if errC != nil || errK != nil || errCA != nil {
			return nil, nil, fmt.Errorf("marshald: incomplete SVID directory %s (cert=%v key=%v ca=%v)", svidDir, errC, errK, errCA)
		}
		certPath, keyPath, caPath = c, k, ca
	} else {
		return nil, nil, nil
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil, fmt.Errorf("marshald: read mTLS CA bundle %s: %w", caPath, err)
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("marshald: invalid mTLS CA bundle %s: %w", caPath, err)
	}
	certInfo, _ := os.Stat(certPath)
	keyInfo, _ := os.Stat(keyPath)
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		return nil, nil, fmt.Errorf("marshald: load mTLS client certificate (%s, %s): %w", certPath, keyPath, err)
	}
	tlsCfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		return nil, nil, fmt.Errorf("marshald: build mTLS client config: %w", err)
	}
	watcher := newCertWatcher(reloader, certPath, keyPath, certInfo, keyInfo)
	origGetClientCert := tlsCfg.GetClientCertificate
	tlsCfg.GetClientCertificate = func(cri *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		if _, err := watcher.maybeReload(); err != nil {
			slog.Warn("marshald: client cert reload failed; keeping active cert", "err", err)
		}
		return origGetClientCert(cri)
	}
	return tlsCfg, watcher, nil
}

func checkRedirect(token string) func(req *http.Request, via []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		if token != "" && (req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https")) {
			return errors.New("marshald: refusing redirect to non-HTTPS URL with bearer token")
		}
		if len(via) > 0 && via[0].URL != nil && strings.EqualFold(via[0].URL.Scheme, "https") &&
			(req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https")) {
			return errors.New("marshald: refusing HTTPS-to-HTTP redirect")
		}
		return nil
	}
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty.
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	if marshaldURL == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg, watcher, tlsErr := buildClientTLS(dataDir)
	if tlsErr != nil {
		slog.Error("marshald: mTLS configuration error; client will fail closed", "err", tlsErr)
	} else if tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg
	}
	token := os.Getenv("MARSHALD_API_TOKEN")
	var reloader *mtls.CertReloader
	if watcher != nil {
		reloader = watcher.reloader
	}
	return &Client{
		marshaldURL: strings.TrimRight(marshaldURL, "/"),
		dataDir:     dataDir,
		listenAddr:  listenAddr,
		token:       token,
		transport:   transport,
		reloader:    reloader,
		watcher:     watcher,
		tlsErr:      tlsErr,
		httpClient: &http.Client{
			Timeout:       10 * time.Second,
			Transport:     transport,
			CheckRedirect: checkRedirect(token),
		},
	}
}

// AgentID returns the Marshald agent ID captured during registration or discovery.
func (c *Client) AgentID() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.agentID
}

func (c *Client) setAgentID(id string) {
	if c == nil || id == "" {
		return
	}
	c.mu.Lock()
	c.agentID = id
	c.mu.Unlock()
}

// ReloadCert reloads the client certificate and key from disk if mTLS is active.
func (c *Client) ReloadCert() error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	if c.tlsErr != nil {
		return c.tlsErr
	}
	if c.reloader == nil {
		return nil
	}
	if err := c.reloader.Reload(); err != nil {
		return err
	}
	if c.transport != nil {
		c.transport.CloseIdleConnections()
	}
	return nil
}

func (c *Client) do(ctx context.Context, method, targetURL, contentType string, body io.Reader) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("marshald: nil client")
	}
	if c.tlsErr != nil {
		return nil, c.tlsErr
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.watcher != nil {
		if reloaded, err := c.watcher.maybeReload(); err != nil {
			slog.Warn("marshald: client cert reload failed; keeping active cert", "err", err)
		} else if reloaded && c.transport != nil {
			c.transport.CloseIdleConnections()
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		if req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
			return nil, errors.New("marshald: refusing to send bearer token over non-HTTPS URL")
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.httpClient.Do(req)
}

// Register checks if Trusted is already registered in Marshald, and registers if not.
func (c *Client) Register() {
	c.RegisterContext(context.Background())
}

// RegisterContext checks if Trusted is already registered in Marshald and
// registers it using ctx so caller cancellation aborts discovery/registration.
func (c *Client) RegisterContext(ctx context.Context) {
	if c == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if c.tlsErr != nil {
		slog.Warn("marshald registration aborted: invalid TLS configuration", "err", c.tlsErr)
		return
	}
	if c.isRegisteredContext(ctx) {
		slog.Info("trusted already registered in marshald", "agent_id", c.AgentID())
		return
	}
	if ctx.Err() != nil {
		return
	}
	pubHex, privHex, err := c.loadOrCreateKeyPair()
	if err != nil {
		slog.Warn("marshald registration: keypair error", "err", err)
		return
	}
	endpoint := os.Getenv("TRUSTED_PUBLIC_URL")
	if endpoint == "" {
		if c.listenAddr == "" {
			slog.Warn("marshald: no public endpoint (set TRUSTED_PUBLIC_URL) — skipping registration")
			return
		}
		endpoint = fmt.Sprintf("http://localhost%s", c.listenAddr)
	}
	owner := "system"
	name := agentName
	msg := fmt.Sprintf("%s|%s|%s", name, endpoint, owner)
	privBytes, err := hex.DecodeString(privHex)
	if err != nil {
		slog.Warn("marshald registration: bad private key", "err", err)
		return
	}
	sig := ed25519.Sign(ed25519.PrivateKey(privBytes), []byte(msg))
	sigHex := hex.EncodeToString(sig)
	body := map[string]interface{}{
		"name":        name,
		"description": "Active Directory trust attack framework with integrated C2",
		"capabilities": []map[string]string{
			{"name": "cert-trust", "description": "Certificate trust abuse"},
			{"name": "delegation-trust", "description": "Delegation trust abuse"},
			{"name": "gpo-trust", "description": "GPO trust abuse"},
			{"name": "auth-trust", "description": "Authentication trust abuse"},
		},
		"skills":       []string{"ad-attacks", "trust-abuse", "c2", "kerberos"},
		"endpoint":     endpoint,
		"protocols":    []string{"rest"},
		"owner":        owner,
		"input_modes":  []string{"application/json", "text/plain"},
		"output_modes": []string{"application/json"},
		"public_key":   pubHex,
		"signature":    sigHex,
	}
	jsonBody, err := json.Marshal(body)
	if err != nil {
		slog.Warn("marshald registration: marshal error", "err", err)
		return
	}
	resp, err := c.do(ctx, http.MethodPost, c.marshaldURL+"/agents", "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	data, readErr := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if readErr != nil {
		slog.Warn("marshald registration: failed to read response body", "err", readErr)
	}
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		id := ""
		if readErr == nil {
			id = extractAgentID(data)
		}
		if id == "" {
			if c.isRegisteredContext(ctx) {
				id = c.AgentID()
			}
		} else {
			c.setAgentID(id)
		}
		if id == "" {
			slog.Warn("marshald registration: response missing agent_id; initialization incomplete")
			return
		}
		slog.Info("trusted registered in marshald", "agent_id", id)
	} else {
		slog.Warn("marshald registration: unexpected status", "status", resp.StatusCode)
	}
}

func extractAgentID(data []byte) string {
	var regResp struct {
		AgentID string `json:"agent_id"`
		ID      string `json:"id"`
		Agent   struct {
			AgentID string `json:"agent_id"`
			ID      string `json:"id"`
		} `json:"agent"`
	}
	if err := json.Unmarshal(data, &regResp); err != nil {
		return ""
	}
	for _, id := range []string{regResp.Agent.AgentID, regResp.AgentID, regResp.Agent.ID, regResp.ID} {
		if id != "" {
			return id
		}
	}
	return ""
}

func (c *Client) isRegistered() bool {
	return c.isRegisteredContext(context.Background())
}

func (c *Client) isRegisteredContext(ctx context.Context) bool {
	resp, err := c.do(ctx, http.MethodGet, c.marshaldURL+"/agents", "", nil)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return false
	}
	var agentList struct {
		Agents []struct {
			AgentID string `json:"agent_id"`
			ID      string `json:"id"`
			Name    string `json:"name"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(data, &agentList); err != nil {
		return false
	}
	for _, a := range agentList.Agents {
		if a.Name == agentName {
			id := a.AgentID
			if id == "" {
				id = a.ID
			}
			if id != "" {
				c.setAgentID(id)
				return true
			}
		}
	}
	return false
}

// Heartbeat reports agent liveness to Marshald.
func (c *Client) Heartbeat(ctx context.Context) error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	agentID := c.AgentID()
	if agentID == "" {
		return errors.New("marshald: agent not registered")
	}
	target := fmt.Sprintf("%s/agents/%s/heartbeat", c.marshaldURL, url.PathEscape(agentID))
	resp, err := c.do(ctx, http.MethodPost, target, "application/json", bytes.NewReader([]byte("{}")))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("marshald heartbeat: HTTP %d", resp.StatusCode)
	}
	return nil
}

// PollPendingTasks fetches tasks assigned to this agent in "submitted" status.
func (c *Client) PollPendingTasks(ctx context.Context) ([]Task, error) {
	if c == nil {
		return nil, errors.New("marshald: nil client")
	}
	agentID := c.AgentID()
	if agentID == "" {
		return nil, errors.New("marshald: agent not registered")
	}
	target := fmt.Sprintf("%s/tasks?agent_id=%s&status=submitted&role=server", c.marshaldURL, url.QueryEscape(agentID))
	resp, err := c.do(ctx, http.MethodGet, target, "", nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marshald poll tasks: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Tasks []Task `json:"tasks"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil, fmt.Errorf("marshald decode tasks: %w", err)
	}
	return payload.Tasks, nil
}

// AcceptTask transitions a submitted task to "working".
func (c *Client) AcceptTask(ctx context.Context, taskID string) error {
	return c.transitionTask(ctx, taskID, "accept", "")
}

// CompleteTask marks a working task as "completed" with output data.
func (c *Client) CompleteTask(ctx context.Context, taskID, output string) error {
	return c.transitionTask(ctx, taskID, "complete", output)
}

// FailTask marks a working task as "failed" with a failure reason.
func (c *Client) FailTask(ctx context.Context, taskID, reason string) error {
	return c.transitionTask(ctx, taskID, "fail", reason)
}

func (c *Client) transitionTask(ctx context.Context, taskID, action, outputData string) error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	if taskID == "" {
		return errors.New("marshald: empty task ID")
	}
	payload := map[string]string{}
	if outputData != "" {
		payload["output_data"] = outputData
	}
	jsonBody, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	target := fmt.Sprintf("%s/tasks/%s/%s", c.marshaldURL, url.PathEscape(taskID), action)
	resp, err := c.do(ctx, http.MethodPost, target, "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("marshald task %s %s: HTTP %d", taskID, action, resp.StatusCode)
	}
	return nil
}

const maxPendingReports = 64

type pendingReport struct {
	taskID    string
	isFail    bool
	payload   string
	nextRetry time.Time
	backoff   time.Duration
}

// RunWorker registers if needed and continuously heartbeats and processes
// pending tasks from Marshald until ctx is canceled. Failed terminal reports
// are retained and retried with bounded backoff without re-running the handler.
func (c *Client) RunWorker(ctx context.Context, interval time.Duration, handler TaskHandler) error {
	if c == nil {
		return errors.New("marshald: nil client")
	}
	if interval <= 0 {
		interval = 5 * time.Second
	}
	if handler == nil {
		handler = func(_ context.Context, t Task) (string, error) {
			return fmt.Sprintf("acknowledged %s", t.TaskID), nil
		}
	}
	maxBackoff := 30 * time.Second
	if interval*16 < maxBackoff {
		maxBackoff = interval * 16
	}

	var pending []pendingReport

	sendReport := func(r pendingReport) error {
		if r.isFail {
			return c.FailTask(ctx, r.taskID, r.payload)
		}
		return c.CompleteTask(ctx, r.taskID, r.payload)
	}

	flushPending := func() {
		if len(pending) == 0 {
			return
		}
		now := time.Now()
		remaining := pending[:0]
		for _, r := range pending {
			if ctx.Err() != nil {
				remaining = append(remaining, r)
				continue
			}
			if now.Before(r.nextRetry) {
				remaining = append(remaining, r)
				continue
			}
			if err := sendReport(r); err != nil {
				if ctx.Err() == nil {
					slog.Warn("marshald worker terminal report retry failed", "task_id", r.taskID, "is_fail", r.isFail, "err", err)
				}
				r.backoff *= 2
				if r.backoff > maxBackoff {
					r.backoff = maxBackoff
				}
				r.nextRetry = time.Now().Add(r.backoff)
				remaining = append(remaining, r)
			}
		}
		clear(pending[len(remaining):])
		pending = remaining
	}

	step := func() {
		if c.AgentID() == "" {
			c.RegisterContext(ctx)
			if c.AgentID() == "" {
				return
			}
		}
		flushPending()
		if err := c.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("marshald worker heartbeat failed", "err", err)
		}
		if len(pending) >= maxPendingReports {
			slog.Warn("marshald worker pending report backlog full; pausing task polling", "pending", len(pending), "limit", maxPendingReports)
			return
		}
		tasks, err := c.PollPendingTasks(ctx)
		if err != nil {
			if ctx.Err() == nil {
				slog.Warn("marshald worker poll failed", "err", err)
			}
			return
		}
		for _, task := range tasks {
			if ctx.Err() != nil {
				return
			}
			if len(pending) >= maxPendingReports {
				slog.Warn("marshald worker pending report backlog full; pausing task acceptance", "pending", len(pending), "limit", maxPendingReports)
				return
			}
			if err := c.AcceptTask(ctx, task.TaskID); err != nil {
				slog.Warn("marshald worker accept failed", "task_id", task.TaskID, "err", err)
				continue
			}
			out, err := handler(ctx, task)
			report := pendingReport{
				taskID:  task.TaskID,
				isFail:  err != nil,
				payload: out,
				backoff: interval,
			}
			if err != nil {
				report.payload = err.Error()
			}
			if repErr := sendReport(report); repErr != nil {
				if ctx.Err() == nil {
					slog.Warn("marshald worker terminal report failed; queuing retry", "task_id", task.TaskID, "is_fail", report.isFail, "err", repErr)
				}
				report.nextRetry = time.Now().Add(report.backoff)
				pending = append(pending, report)
			}
		}
	}

	if ctx.Err() != nil {
		return ctx.Err()
	}
	step()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			step()
		}
	}
}

func (c *Client) loadOrCreateKeyPair() (pubHex, privHex string, err error) {
	if c.dataDir != "" {
		_ = os.MkdirAll(c.dataDir, 0o700)
	}
	keyFile := filepath.Join(c.dataDir, "marshald_key.json")
	data, err := os.ReadFile(keyFile)
	if err == nil {
		var kp struct {
			PublicKey  string `json:"public_key"`
			PrivateKey string `json:"private_key"`
		}
		if json.Unmarshal(data, &kp) == nil && kp.PublicKey != "" && kp.PrivateKey != "" {
			return kp.PublicKey, kp.PrivateKey, nil
		}
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", "", fmt.Errorf("generate keypair: %w", err)
	}
	pubHex = hex.EncodeToString(pub)
	privHex = hex.EncodeToString(priv)
	kpJSON, _ := json.Marshal(map[string]string{
		"public_key":  pubHex,
		"private_key": privHex,
	})
	if writeErr := os.WriteFile(keyFile, kpJSON, 0o600); writeErr != nil {
		slog.Warn("marshald: could not persist keypair", "err", writeErr)
	}
	return pubHex, privHex, nil
}
