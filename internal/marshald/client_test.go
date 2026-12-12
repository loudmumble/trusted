package marshald

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// No TRUSTED_PUBLIC_URL + empty listenAddr => must NOT POST to /agents.
func TestRegisterSkipsWithoutEndpoint(t *testing.T) {
	posts := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/agents" && r.Method == http.MethodPost {
			posts++
		}
		w.WriteHeader(http.StatusOK)
		w.Write([]byte(`{"agents":[]}`))
	}))
	defer srv.Close()
	os.Unsetenv("TRUSTED_PUBLIC_URL")
	c := NewClient(srv.URL, t.TempDir(), "")
	c.Register()
	if posts != 0 {
		t.Fatalf("expected 0 POSTs when no endpoint, got %d", posts)
	}
}

// TRUSTED_PUBLIC_URL set => must POST the real endpoint.
func TestRegisterWithEnvEndpoint(t *testing.T) {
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
	os.Setenv("TRUSTED_PUBLIC_URL", "https://trusted.example.com:9443")
	defer os.Unsetenv("TRUSTED_PUBLIC_URL")
	c := NewClient(srv.URL, t.TempDir(), "")
	c.Register()
	if gotEndpoint != "https://trusted.example.com:9443" {
		t.Fatalf("expected endpoint https://trusted.example.com:9443, got %q", gotEndpoint)
	}
}

// No env, but listenAddr provided => localhost fallback still works.
func TestRegisterWithListenAddrFallback(t *testing.T) {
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
	os.Unsetenv("TRUSTED_PUBLIC_URL")
	c := NewClient(srv.URL, t.TempDir(), ":9443")
	c.Register()
	if gotEndpoint != "http://localhost:9443" {
		t.Fatalf("expected endpoint http://localhost:9443, got %q", gotEndpoint)
	}
}
