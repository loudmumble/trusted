package marshald

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/loudmumble/mtls-core/certgen"
	"github.com/loudmumble/mtls-core/mtls"
)

// No TRUSTED_PUBLIC_URL + empty listenAddr => must NOT POST to /agents.
func TestRegisterSkipsWithoutEndpoint(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "")
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" && r.Method == http.MethodPost {
			posts++
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"agents":[]}`))
	}))
	defer srv.Close()
	t.Setenv("TRUSTED_PUBLIC_URL", "")
	c := NewClient(srv.URL, t.TempDir(), "")
	c.Register()
	if posts != 0 {
		t.Fatalf("expected 0 POSTs when no endpoint, got %d", posts)
	}
}

// TRUSTED_PUBLIC_URL set => must POST the real endpoint.
func TestRegisterWithEnvEndpoint(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "")
	var gotEndpoint string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" && r.Method == http.MethodPost {
			var body map[string]interface{}
			json.NewDecoder(r.Body).Decode(&body)
			gotEndpoint, _ = body["endpoint"].(string)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	t.Setenv("TRUSTED_PUBLIC_URL", "https://trusted.example.com:9443")
	c := NewClient(srv.URL, t.TempDir(), "")
	c.Register()
	if gotEndpoint != "https://trusted.example.com:9443" {
		t.Fatalf("expected endpoint https://trusted.example.com:9443, got %q", gotEndpoint)
	}
}

// No env, but listenAddr provided => localhost fallback still works.
func TestRegisterWithListenAddrFallback(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "")
	var gotEndpoint string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" && r.Method == http.MethodPost {
			var body map[string]interface{}
			json.NewDecoder(r.Body).Decode(&body)
			gotEndpoint, _ = body["endpoint"].(string)
		}
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	t.Setenv("TRUSTED_PUBLIC_URL", "")
	c := NewClient(srv.URL, t.TempDir(), ":9443")
	c.Register()
	if gotEndpoint != "http://localhost:9443" {
		t.Fatalf("expected endpoint http://localhost:9443, got %q", gotEndpoint)
	}
}

func writePEMFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestMTLSRegisterHeartbeatAndTaskLifecycle(t *testing.T) {
	ca, err := certgen.NewCA("fleet-test", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA: %v", err)
	}
	srvCert, srvKey, err := ca.Issue("marshald", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	spiffeURI, _ := url.Parse("spiffe://fleet/agent/trusted")
	cliCert, cliKey, err := ca.IssueURI("trusted", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, []*url.URL{spiffeURI}, time.Hour)
	if err != nil {
		t.Fatalf("issue client cert: %v", err)
	}

	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, ca.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	const wantToken = "secret-trusted-token"
	const assignedAgentID = "agent-trusted-001"

	var (
		mu              sync.Mutex
		registered      bool
		postAgentsCount int
		heartbeats      int
		accepted        []string
		completed       = map[string]string{}
		failed          = map[string]string{}
		pendingTasks    = []Task{
			{TaskID: "task-1", ServerAgentID: assignedAgentID, Title: "audit-trust", Status: "submitted", InputData: "corp.local"},
			{TaskID: "task-2", ServerAgentID: assignedAgentID, Title: "fail-me", Status: "submitted"},
		}
	)

	mux := http.NewServeMux()
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "TLS 1.3 required", http.StatusBadRequest)
			return
		}
		id, err := mtls.PeerIdentity(r.TLS)
		if err != nil || id.Name != "trusted" {
			http.Error(w, "invalid peer identity", http.StatusForbidden)
			return
		}
		if r.Header.Get("Authorization") != "Bearer "+wantToken {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})

	mux.HandleFunc("GET /agents", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		agents := []map[string]string{}
		if registered {
			agents = append(agents, map[string]string{"agent_id": assignedAgentID, "name": "trusted"})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"agents": agents})
	})
	mux.HandleFunc("POST /agents", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		postAgentsCount++
		registered = true
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"agent": map[string]string{"agent_id": assignedAgentID, "name": "trusted"},
		})
	})
	mux.HandleFunc("POST /agents/{id}/heartbeat", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") != assignedAgentID {
			http.Error(w, "wrong agent id", http.StatusNotFound)
			return
		}
		mu.Lock()
		heartbeats++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"message":"Heartbeat recorded"}`))
	})
	mux.HandleFunc("GET /tasks", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("agent_id") != assignedAgentID || r.URL.Query().Get("status") != "submitted" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		mu.Lock()
		tasks := append([]Task(nil), pendingTasks...)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{"tasks": tasks})
	})
	mux.HandleFunc("POST /tasks/{id}/accept", func(w http.ResponseWriter, r *http.Request) {
		tid := r.PathValue("id")
		mu.Lock()
		accepted = append(accepted, tid)
		remaining := pendingTasks[:0]
		for _, pt := range pendingTasks {
			if pt.TaskID != tid {
				remaining = append(remaining, pt)
			}
		}
		pendingTasks = remaining
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("POST /tasks/{id}/complete", func(w http.ResponseWriter, r *http.Request) {
		tid := r.PathValue("id")
		var body struct {
			OutputData string `json:"output_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		completed[tid] = body.OutputData
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	task2Failed := make(chan struct{}, 1)
	mux.HandleFunc("POST /tasks/{id}/fail", func(w http.ResponseWriter, r *http.Request) {
		tid := r.PathValue("id")
		var body struct {
			OutputData string `json:"output_data"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		failed[tid] = body.OutputData
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		if tid == "task-2" {
			select {
			case task2Failed <- struct{}{}:
			default:
			}
		}
	})

	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	dataDir := t.TempDir()
	svidDir := filepath.Join(dataDir, "svid")
	writePEMFile(t, filepath.Join(svidDir, "cert.pem"), cliCert)
	writePEMFile(t, filepath.Join(svidDir, "key.pem"), cliKey)
	writePEMFile(t, filepath.Join(svidDir, "ca.pem"), ca.CertPEM)

	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("TRUSTED_PUBLIC_URL", "https://127.0.0.1:9445")
	t.Setenv("MARSHALD_API_TOKEN", wantToken)

	c := NewClient(srv.URL, dataDir, ":9445")
	if c == nil {
		t.Fatal("NewClient returned nil")
	}
	c.Register()
	if got := c.AgentID(); got != assignedAgentID {
		t.Fatalf("expected agent_id %q after POST /agents, got %q", assignedAgentID, got)
	}

	t.Setenv("TRUSTED_TLS_CERT", filepath.Join(svidDir, "cert.pem"))
	t.Setenv("TRUSTED_TLS_KEY", filepath.Join(svidDir, "key.pem"))
	t.Setenv("TRUSTED_TLS_CA", filepath.Join(svidDir, "ca.pem"))

	c2 := NewClient(srv.URL, t.TempDir(), ":9445")
	c2.Register()
	if got := c2.AgentID(); got != assignedAgentID {
		t.Fatalf("expected agent_id %q from GET /agents, got %q", assignedAgentID, got)
	}
	mu.Lock()
	if postAgentsCount != 1 {
		mu.Unlock()
		t.Fatalf("expected exactly 1 POST /agents, got %d", postAgentsCount)
	}
	mu.Unlock()

	ctx := context.Background()
	if err := c.Heartbeat(ctx); err != nil {
		t.Fatalf("Heartbeat failed: %v", err)
	}

	tasks, err := c.PollPendingTasks(ctx)
	if err != nil {
		t.Fatalf("PollPendingTasks failed: %v", err)
	}
	if len(tasks) != 2 || tasks[0].TaskID != "task-1" {
		t.Fatalf("unexpected polled tasks: %+v", tasks)
	}

	if err := c.AcceptTask(ctx, "task-1"); err != nil {
		t.Fatalf("AcceptTask failed: %v", err)
	}
	if err := c.CompleteTask(ctx, "task-1", "audited"); err != nil {
		t.Fatalf("CompleteTask failed: %v", err)
	}

	wCtx, cancel := context.WithCancel(ctx)
	workerDone := make(chan error, 1)
	go func() {
		workerDone <- c.RunWorker(wCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			return "", errors.New("audit error")
		})
	}()
	select {
	case <-task2Failed:
		cancel()
	case <-time.After(3 * time.Second):
		cancel()
		t.Fatal("RunWorker did not report task-2 failure in time")
	}
	select {
	case <-workerDone:
	case <-time.After(3 * time.Second):
		t.Fatal("RunWorker did not exit after cancel")
	}

	mu.Lock()
	defer mu.Unlock()
	if heartbeats < 2 {
		t.Fatalf("expected >= 2 heartbeats, got %d", heartbeats)
	}
	if completed["task-1"] != "audited" {
		t.Fatalf("expected task-1 completed with 'audited', got %q", completed["task-1"])
	}
	if failed["task-2"] != "audit error" {
		t.Fatalf("expected task-2 failed with 'audit error', got %q", failed["task-2"])
	}
	if len(accepted) != 2 {
		t.Fatalf("expected 2 accepted tasks, got %v", accepted)
	}
}

func TestMTLSRejectsRogueCA(t *testing.T) {
	goodCA, err := certgen.NewCA("fleet-good", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA good: %v", err)
	}
	rogueCA, err := certgen.NewCA("fleet-rogue", 24*time.Hour)
	if err != nil {
		t.Fatalf("NewCA rogue: %v", err)
	}

	srvCert, srvKey, err := goodCA.Issue("marshald", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatalf("issue server cert: %v", err)
	}
	rogueCliCert, rogueCliKey, err := rogueCA.Issue("trusted", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatalf("issue rogue client cert: %v", err)
	}

	srvTLS, err := mtls.ServerConfig(srvCert, srvKey, goodCA.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig: %v", err)
	}

	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = srvTLS
	srv.StartTLS()
	defer srv.Close()

	dir := t.TempDir()
	writePEMFile(t, filepath.Join(dir, "cert.pem"), rogueCliCert)
	writePEMFile(t, filepath.Join(dir, "key.pem"), rogueCliKey)
	writePEMFile(t, filepath.Join(dir, "ca.pem"), goodCA.CertPEM)

	t.Setenv("TRUSTED_TLS_CERT", filepath.Join(dir, "cert.pem"))
	t.Setenv("TRUSTED_TLS_KEY", filepath.Join(dir, "key.pem"))
	t.Setenv("TRUSTED_TLS_CA", filepath.Join(dir, "ca.pem"))

	c := NewClient(srv.URL, dir, ":9445")
	c.setAgentID("agent-rogue")

	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected rogue client CA to be rejected during mTLS handshake, got nil error")
	}
	if _, err := c.PollPendingTasks(context.Background()); err == nil {
		t.Fatal("expected PollPendingTasks with rogue client CA to fail, got nil error")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected server handler not to be invoked on rejected mTLS handshake, got %d hits", hits.Load())
	}

	// Use goodCA.Pool() for client auth so ONLY client-side server cert verification fails.
	rogueSrvCert, rogueSrvKey, err := rogueCA.Issue("marshald", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatalf("issue rogue server cert: %v", err)
	}
	rogueSrvTLS, err := mtls.ServerConfig(rogueSrvCert, rogueSrvKey, goodCA.Pool())
	if err != nil {
		t.Fatalf("mtls.ServerConfig rogue: %v", err)
	}
	rogueSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	rogueSrv.TLS = rogueSrvTLS
	rogueSrv.StartTLS()
	defer rogueSrv.Close()

	goodCliCert, goodCliKey, err := goodCA.Issue("trusted", []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatalf("issue good client cert: %v", err)
	}
	goodDir := t.TempDir()
	writePEMFile(t, filepath.Join(goodDir, "cert.pem"), goodCliCert)
	writePEMFile(t, filepath.Join(goodDir, "key.pem"), goodCliKey)
	writePEMFile(t, filepath.Join(goodDir, "ca.pem"), goodCA.CertPEM)
	t.Setenv("TRUSTED_TLS_CERT", filepath.Join(goodDir, "cert.pem"))
	t.Setenv("TRUSTED_TLS_KEY", filepath.Join(goodDir, "key.pem"))
	t.Setenv("TRUSTED_TLS_CA", filepath.Join(goodDir, "ca.pem"))

	cGood := NewClient(rogueSrv.URL, goodDir, ":9445")
	cGood.setAgentID("agent-good")
	if err := cGood.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected client to reject server signed by rogue CA, got nil error")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 handler hits for rogue server CA, got %d", hits.Load())
	}
}

func TestFailClosedExplicitTLSConfig(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "/nonexistent/cert.pem")
	t.Setenv("TRUSTED_TLS_KEY", "/nonexistent/key.pem")
	t.Setenv("TRUSTED_TLS_CA", "/nonexistent/ca.pem")
	t.Setenv("MARSHALD_API_TOKEN", "")

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := NewClient(srv.URL, t.TempDir(), ":9445")
	c.setAgentID("agent-1")
	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected unusable explicit TLS config to fail closed")
	}
	if err := c.ReloadCert(); err == nil {
		t.Fatal("expected ReloadCert to return TLS config error")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 server hits when TLS config failed closed, got %d", hits.Load())
	}
}

func TestRefusesBearerOverCleartextHTTPAndDowngradeRedirect(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "secret-token")

	var hits atomic.Int32
	plainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer plainSrv.Close()

	c := NewClient(plainSrv.URL, t.TempDir(), ":9445")
	c.setAgentID("agent-1")
	if err := c.Heartbeat(context.Background()); err == nil {
		t.Fatal("expected bearer token over plain HTTP to be rejected")
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 hits on plain HTTP server, got %d", hits.Load())
	}

	cr := checkRedirect("secret-token")
	origReq, _ := http.NewRequest(http.MethodGet, "https://marshald.example/agents", nil)
	nextReq, _ := http.NewRequest(http.MethodGet, "http://marshald.example/agents", nil)
	if err := cr(nextReq, []*http.Request{origReq}); err == nil {
		t.Fatal("expected HTTPS-to-HTTP redirect to be rejected")
	}
}

func TestRunWorkerRetriesFailedTerminalReportWithoutRerunningHandler(t *testing.T) {
	t.Setenv("TRUSTED_TLS_CERT", "")
	t.Setenv("TRUSTED_TLS_KEY", "")
	t.Setenv("TRUSTED_TLS_CA", "")
	t.Setenv("MARSHALD_API_TOKEN", "")

	var (
		mu              sync.Mutex
		pendingTasks    = []Task{{TaskID: "task-retry-1", Title: "audit", Status: "submitted"}}
		completeCalls   int
		completedOutput string
		handlerCalls    atomic.Int32
	)
	doneCh := make(chan struct{}, 1)
	retrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/agents/agent-1/heartbeat":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && r.URL.Path == "/tasks":
			mu.Lock()
			tasks := append([]Task(nil), pendingTasks...)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{"tasks": tasks})
		case r.Method == http.MethodPost && r.URL.Path == "/tasks/task-retry-1/accept":
			mu.Lock()
			pendingTasks = nil
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/tasks/task-retry-1/complete":
			var body struct {
				OutputData string `json:"output_data"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			completeCalls++
			call := completeCalls
			if call >= 2 {
				completedOutput = body.OutputData
			}
			mu.Unlock()
			if call == 1 {
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
				return
			}
			w.WriteHeader(http.StatusOK)
			select {
			case doneCh <- struct{}{}:
			default:
			}
		}
	}))
	defer retrySrv.Close()

	cRetry := NewClient(retrySrv.URL, t.TempDir(), ":9445")
	cRetry.setAgentID("agent-1")
	wCtx, wCancel := context.WithCancel(context.Background())
	wDone := make(chan error, 1)
	go func() {
		wDone <- cRetry.RunWorker(wCtx, 15*time.Millisecond, func(_ context.Context, task Task) (string, error) {
			handlerCalls.Add(1)
			return "audited-after-retry", nil
		})
	}()
	select {
	case <-doneCh:
		wCancel()
	case <-time.After(3 * time.Second):
		wCancel()
		t.Fatal("timed out waiting for retried CompleteTask")
	}
	<-wDone

	if handlerCalls.Load() != 1 {
		t.Fatalf("expected handler called once, got %d", handlerCalls.Load())
	}
	mu.Lock()
	defer mu.Unlock()
	if completeCalls < 2 || completedOutput != "audited-after-retry" {
		t.Fatalf("expected retried complete with preserved output, calls=%d out=%q", completeCalls, completedOutput)
	}
}
