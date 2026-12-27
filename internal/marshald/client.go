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

// Client handles registration, heartbeats, and task execution with Marshald.
type Client struct {
	marshaldURL string
	dataDir     string
	listenAddr  string
	token       string
	httpClient  *http.Client
	reloader    *mtls.CertReloader

	mu      sync.RWMutex
	agentID string
}

// buildClientTLS configures a TLS 1.3 hot-reloading mTLS client config from
// TRUSTED_TLS_CERT/KEY/CA env vars or falls back to <dataDir>/svid/{cert,key,ca}.pem.
func buildClientTLS(dataDir string) (*tls.Config, *mtls.CertReloader) {
	certPath := os.Getenv("TRUSTED_TLS_CERT")
	keyPath := os.Getenv("TRUSTED_TLS_KEY")
	caPath := os.Getenv("TRUSTED_TLS_CA")

	if (certPath == "" || keyPath == "" || caPath == "") && dataDir != "" {
		svidDir := filepath.Join(dataDir, "svid")
		if certPath == "" {
			certPath = filepath.Join(svidDir, "cert.pem")
		}
		if keyPath == "" {
			keyPath = filepath.Join(svidDir, "key.pem")
		}
		if caPath == "" {
			caPath = filepath.Join(svidDir, "ca.pem")
		}
	}
	if certPath == "" || keyPath == "" || caPath == "" {
		return nil, nil
	}

	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, nil
	}
	pool, err := mtls.LoadCertPool(caPEM)
	if err != nil {
		slog.Warn("marshald: invalid mTLS CA bundle", "path", caPath, "err", err)
		return nil, nil
	}
	reloader, err := mtls.NewCertReloader(certPath, keyPath)
	if err != nil {
		slog.Warn("marshald: failed to load mTLS client certificate", "cert", certPath, "err", err)
		return nil, nil
	}
	tlsCfg, err := mtls.DynamicClientConfig(reloader, pool, "")
	if err != nil {
		slog.Warn("marshald: failed to build mTLS client config", "err", err)
		return nil, nil
	}
	return tlsCfg, reloader
}

// NewClient creates a new Marshald client. Returns nil if marshaldURL is empty.
func NewClient(marshaldURL, dataDir, listenAddr string) *Client {
	if marshaldURL == "" {
		return nil
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	tlsCfg, reloader := buildClientTLS(dataDir)
	if tlsCfg != nil {
		transport.TLSClientConfig = tlsCfg
	}
	return &Client{
		marshaldURL: strings.TrimRight(marshaldURL, "/"),
		dataDir:     dataDir,
		listenAddr:  listenAddr,
		token:       os.Getenv("MARSHALD_API_TOKEN"),
		reloader:    reloader,
		httpClient: &http.Client{
			Timeout:   10 * time.Second,
			Transport: transport,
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
	if c == nil || c.reloader == nil {
		return nil
	}
	return c.reloader.Reload()
}

func (c *Client) do(ctx context.Context, method, targetURL, contentType string, body io.Reader) (*http.Response, error) {
	if c == nil {
		return nil, errors.New("marshald: nil client")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	return c.httpClient.Do(req)
}

// Register checks if Trusted is already registered in Marshald, and registers if not.
func (c *Client) Register() {
	if c == nil {
		return
	}
	if c.isRegistered() {
		slog.Info("trusted already registered in marshald", "agent_id", c.AgentID())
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
	resp, err := c.do(context.Background(), http.MethodPost, c.marshaldURL+"/agents", "application/json", bytes.NewReader(jsonBody))
	if err != nil {
		slog.Warn("marshald registration: request failed", "err", err)
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode == http.StatusCreated || resp.StatusCode == http.StatusOK {
		if id := extractAgentID(data); id != "" {
			c.setAgentID(id)
		}
		slog.Info("trusted registered in marshald", "agent_id", c.AgentID())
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
	resp, err := c.do(context.Background(), http.MethodGet, c.marshaldURL+"/agents", "", nil)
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
			c.setAgentID(id)
			return true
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

// RunWorker registers if needed and continuously heartbeats and processes
// pending tasks from Marshald until ctx is canceled.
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

	step := func() {
		if c.AgentID() == "" {
			c.Register()
			if c.AgentID() == "" {
				return
			}
		}
		if err := c.Heartbeat(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("marshald worker heartbeat failed", "err", err)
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
			if err := c.AcceptTask(ctx, task.TaskID); err != nil {
				slog.Warn("marshald worker accept failed", "task_id", task.TaskID, "err", err)
				continue
			}
			out, err := handler(ctx, task)
			if err != nil {
				if failErr := c.FailTask(ctx, task.TaskID, err.Error()); failErr != nil {
					slog.Warn("marshald worker fail report failed", "task_id", task.TaskID, "err", failErr)
				}
				continue
			}
			if compErr := c.CompleteTask(ctx, task.TaskID, out); compErr != nil {
				slog.Warn("marshald worker complete report failed", "task_id", task.TaskID, "err", compErr)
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
