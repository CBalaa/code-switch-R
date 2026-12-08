package services

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tidwall/gjson"
)

func TestModelsCatalogCodexAppServer(t *testing.T) {
	binary := os.Getenv("CODE_SWITCH_TEST_CODEX_BINARY")
	if binary == "" {
		t.Skip("set CODE_SWITCH_TEST_CODEX_BINARY to verify the real Codex model/list protocol")
	}
	for _, stalled := range []bool{false, true} {
		t.Run(fmt.Sprintf("stalled=%t", stalled), func(t *testing.T) {
			var unexpected atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method != http.MethodGet || request.URL.Path != "/v1/models" {
					unexpected.Add(1)
					writer.WriteHeader(http.StatusBadRequest)
					return
				}
				models := make([]map[string]string, 0, 12)
				for index := 1; index <= 12; index++ {
					models = append(models, map[string]string{"id": fmt.Sprintf("catalog-test-%02d", index)})
				}
				_ = json.NewEncoder(writer).Encode(map[string]any{"object": "list", "data": models})
			}))
			defer upstream.Close()
			providers := []Provider{{ID: 1, Name: "catalog", APIURL: upstream.URL, APIKey: "fixture-upstream-key", Enabled: true}}
			pool := &ProviderPool{Platform: "openai-responses", Name: "Codex Integration", Mode: ProviderPoolModeManaged, Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true}}}
			if stalled {
				slow := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					<-request.Context().Done()
				}))
				defer slow.Close()
				providers = append(providers, Provider{ID: 2, Name: "stalled", APIURL: slow.URL, APIKey: "fixture-slow-key", Enabled: true})
				pool.Members = append(pool.Members, ProviderPoolMember{ProviderID: 2, Enabled: true})
			}
			_, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
			relayServer := httptest.NewServer(router)
			defer relayServer.Close()
			verifyCodexModelList(t, binary, relayServer.URL, key, 12)
			if unexpected.Load() != 0 {
				t.Fatal("model discovery unexpectedly made an inference request")
			}
		})
	}
}

func verifyCodexModelList(t *testing.T, binary, baseURL, relayKey string, expected int) {
	t.Helper()
	codexHome := t.TempDir()
	config := fmt.Sprintf(`model_provider = "catalog_test"
model = "catalog-test-01"
[model_providers.catalog_test]
name = "Code Switch Catalog Test"
base_url = %q
model_catalog_url = %q
env_key = "CODE_SWITCH_MODELS_TEST_KEY"
wire_api = "responses"
requires_openai_auth = false
`, baseURL+"/v1", baseURL+"/v1/models")
	if err := os.WriteFile(filepath.Join(codexHome, "config.toml"), []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "app-server", "--stdio")
	command.Dir = codexHome
	for _, setting := range os.Environ() {
		name, _, _ := strings.Cut(setting, "=")
		switch strings.ToUpper(name) {
		case "CODEX_HOME", "OPENAI_API_KEY", "OPENAI_BASE_URL", "CODE_SWITCH_MODELS_TEST_KEY", "CODE_SWITCH_LIVE_MODELS_API_KEY", "NO_PROXY", "RUST_LOG":
			continue
		}
		command.Env = append(command.Env, setting)
	}
	command.Env = append(command.Env, "CODEX_HOME="+codexHome, "CODE_SWITCH_MODELS_TEST_KEY="+relayKey,
		"NO_PROXY=localhost,127.0.0.1,::1", "no_proxy=localhost,127.0.0.1,::1", "RUST_LOG=warn")
	stderr, err := os.OpenFile(filepath.Join(codexHome, "stderr.log"), os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	command.Stderr = stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		cancel()
		_ = stdin.Close()
		_ = command.Wait()
		if t.Failed() {
			logs, _ := os.ReadFile(filepath.Join(codexHome, "stderr.log"))
			t.Logf("Codex diagnostics: %s", strings.ReplaceAll(string(logs), relayKey, "[relay-key]"))
		}
	}()
	messages := make(chan []byte, 32)
	go func() {
		defer close(messages)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 4096), 4<<20)
		for scanner.Scan() {
			select {
			case messages <- append([]byte(nil), scanner.Bytes()...):
			case <-ctx.Done():
				return
			}
		}
	}()
	send := func(message any) {
		t.Helper()
		if err := json.NewEncoder(stdin).Encode(message); err != nil {
			t.Fatal(err)
		}
	}
	await := func(id int) []byte {
		t.Helper()
		for {
			select {
			case <-ctx.Done():
				t.Fatalf("Codex did not answer request %d: %v", id, ctx.Err())
			case message, open := <-messages:
				if !open {
					t.Fatalf("Codex exited before answering request %d", id)
				}
				if gjson.GetBytes(message, "id").Int() == int64(id) {
					if gjson.GetBytes(message, "error").Exists() {
						t.Fatalf("Codex request %d failed: %s", id, message)
					}
					return message
				}
			}
		}
	}
	send(map[string]any{"id": 1, "method": "initialize", "params": map[string]any{
		"clientInfo":   map[string]string{"name": "code_switch_catalog_test", "version": "1.0.0"},
		"capabilities": map[string]bool{"experimentalApi": true},
	}})
	_ = await(1)
	send(map[string]any{"method": "initialized"})
	for id := 2; id <= 3; id++ {
		started := time.Now()
		send(map[string]any{"id": id, "method": "model/list", "params": map[string]any{
			"includeHidden": id == 3, "limit": 100, "modelProvider": "catalog_test",
		}})
		response := await(id)
		models := gjson.GetBytes(response, "result.data").Array()
		if len(models) != expected {
			t.Fatalf("Codex model/list returned %d models, want %d: %s", len(models), expected, response)
		}
		t.Logf("real Codex model/list: %d models in %s", len(models), time.Since(started))
	}
}
