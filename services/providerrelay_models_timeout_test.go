package services

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestModelsHandlerManagedPoolReturnsPartialBeforeCodexDeadline(t *testing.T) {
	fast := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if got := request.URL.Query().Get("client_version"); got != "0.174.0" {
			t.Errorf("client_version = %q, want 0.174.0", got)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"object":"list","data":[{"id":"vendor/fast","object":"model"}]}`))
	}))
	defer fast.Close()
	slowCancelled := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
		close(slowCancelled)
	}))
	defer slow.Close()

	providers := []Provider{
		{ID: 1, Name: "fast", APIURL: fast.URL, APIKey: "fast-key", Enabled: true, ModelMapping: map[string]string{"public-fast": "vendor/fast"}},
		{ID: 2, Name: "slow", APIURL: slow.URL, APIKey: "slow-key", Enabled: true},
	}
	pool := &ProviderPool{
		Platform: "openai-responses", Name: "Partial Models", Mode: ProviderPoolModeManaged,
		AutoBlacklistEnabled: true, AutoBlacklistThreshold: 1, AutoBlacklistDurationMinutes: 10,
		Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true}, {ProviderID: 2, Enabled: true}},
	}
	relay, router, key, poolID := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	request := httptest.NewRequest(http.MethodGet, "/models?client_version=0.174.0", nil).WithContext(ctx)
	request.Header.Set("Authorization", "Bearer "+key)
	response := httptest.NewRecorder()
	done := make(chan struct{})
	started := time.Now()
	go func() {
		router.ServeHTTP(response, request)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		cancel()
		<-done
		t.Fatal("a slow models provider blocked the healthy provider past the discovery budget")
	}
	t.Logf("models discovery with a stalled upstream completed in %s", time.Since(started))
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"slug":"public-fast"`) {
		t.Fatalf("partial models response = %d %s", response.Code, response.Body.String())
	}
	if statuses := relay.ListProviderBlacklistStatus("openai-responses", poolID); len(statuses) != 0 {
		t.Fatalf("models discovery timeout must not blacklist an inference provider: %+v", statuses)
	}
	select {
	case <-slowCancelled:
	case <-time.After(time.Second):
		t.Fatal("the stalled upstream was not cancelled after discovery finished")
	}
}

func TestModelsHandlerStalledProviderReturnsGatewayTimeout(t *testing.T) {
	for _, route := range []string{"/models", "/v1/models"} {
		for _, stallBody := range []bool{false, true} {
			t.Run(route+"/body="+map[bool]string{false: "false", true: "true"}[stallBody], func(t *testing.T) {
				upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
					if stallBody {
						writer.Header().Set("Content-Type", "application/json")
						_, _ = writer.Write([]byte(`{"data":[`))
						writer.(http.Flusher).Flush()
					}
					<-request.Context().Done()
				}))
				defer upstream.Close()
				providerID := int64(1)
				providers := []Provider{{ID: providerID, Name: "stalled", APIURL: upstream.URL, APIKey: "private-upstream-key", Enabled: true}}
				pool := &ProviderPool{
					Platform: "openai-responses", Name: "Stalled Models", Mode: ProviderPoolModeManual,
					ManualProviderID: &providerID, Members: []ProviderPoolMember{{ProviderID: providerID, Enabled: true}},
				}
				_, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
				ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
				defer cancel()
				request := httptest.NewRequest(http.MethodGet, route, nil).WithContext(ctx)
				request.Header.Set("Authorization", "Bearer "+key)
				response := httptest.NewRecorder()
				started := time.Now()
				router.ServeHTTP(response, request)
				t.Logf("stalled models discovery completed in %s", time.Since(started))
				if response.Code != http.StatusGatewayTimeout || !strings.Contains(response.Body.String(), `"code":"models_timeout"`) {
					t.Fatalf("stalled models response = %d %s", response.Code, response.Body.String())
				}
				if ctx.Err() != nil {
					t.Fatal("models discovery waited until the client deadline")
				}
				if strings.Contains(response.Body.String(), "private-upstream-key") {
					t.Fatal("models timeout exposed the upstream credential")
				}
			})
		}
	}
}

func TestModelsHandlerFallbackSharesDiscoveryBudget(t *testing.T) {
	for _, stallFallback := range []bool{false, true} {
		t.Run(map[bool]string{false: "fast-fallback", true: "stalled-fallback"}[stallFallback], func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if !stallFallback && request.Header.Get("Authorization") == "Bearer fallback-key" {
					writer.Header().Set("Content-Type", "application/json")
					_, _ = writer.Write([]byte(`{"object":"list","data":[{"id":"fallback-model","object":"model"}]}`))
					return
				}
				<-request.Context().Done()
			}))
			defer upstream.Close()
			providers := []Provider{{ID: 1, Name: "slow-primary", APIURL: upstream.URL, APIKey: "primary-key", Enabled: true, MaxConcurrency: 1}}
			pool := &ProviderPool{
				Platform: "openai-responses", Name: "Primary Models", Mode: ProviderPoolModeManaged,
				AutoBlacklistEnabled: true, AutoBlacklistThreshold: 1, AutoBlacklistDurationMinutes: 10,
				Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true}},
			}
			relay, router, key, poolID := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
			providers[0].Name = "fallback"
			providers[0].APIKey = "fallback-key"
			if err := relay.providerService.SaveProviders("openai-chat", providers); err != nil {
				t.Fatal(err)
			}
			providerID := int64(1)
			fallbackID, err := relay.poolService.SavePool(&ProviderPool{
				Platform: "openai-chat", Name: "Fallback Models", Mode: ProviderPoolModeManual,
				ManualProviderID: &providerID, Members: []ProviderPoolMember{{ProviderID: providerID, Enabled: true}},
			})
			if err != nil {
				t.Fatal(err)
			}
			match, err := relay.codexRelayKeys.ValidateKeyMatch(key)
			if err != nil || match == nil {
				t.Fatalf("validate relay key: %v", err)
			}
			if err := relay.codexRelayKeys.SetPoolBinding(match.ID, "openai-chat", fallbackID); err != nil {
				t.Fatal(err)
			}

			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			request := httptest.NewRequest(http.MethodGet, "/models?client_version=0.174.0", nil).WithContext(ctx)
			request.Header.Set("Authorization", "Bearer "+key)
			response := httptest.NewRecorder()
			started := time.Now()
			router.ServeHTTP(response, request)
			t.Logf("models discovery across bound platforms completed in %s", time.Since(started))
			if ctx.Err() != nil {
				t.Fatal("platform fallback exhausted the client deadline instead of the shared discovery budget")
			}
			if stallFallback {
				if response.Code != http.StatusGatewayTimeout || !strings.Contains(response.Body.String(), `"code":"models_timeout"`) {
					t.Fatalf("exhausted models budget response = %d %s", response.Code, response.Body.String())
				}
			} else if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"slug":"fallback-model"`) {
				t.Fatalf("fallback models response = %d %s", response.Code, response.Body.String())
			}
			if statuses := relay.ListProviderBlacklistStatus("openai-responses", poolID); len(statuses) != 0 {
				t.Fatalf("discovery budget must not blacklist the primary inference provider: %+v", statuses)
			}
		})
	}
}

func TestModelsManagedCollectionDoesNotWaitForUncooperativeTransport(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	relay := &ProviderRelayService{httpClient: &http.Client{Transport: roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		if request.URL.Host == "slow.test" {
			<-release
			return nil, errors.New("slow transport released")
		}
		return &http.Response{
			StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(strings.NewReader(`{"object":"list","data":[{"id":"fast-model","object":"model"}]}`)),
		}, nil
	})}}
	providers := []Provider{
		{ID: 1, Name: "slow", APIURL: "https://slow.test", APIKey: "slow-key"},
		{ID: 2, Name: "fast", APIURL: "https://fast.test", APIKey: "fast-key"},
	}
	request := httptest.NewRequest(http.MethodGet, "/models", nil)
	ctx, cancel := context.WithTimeout(request.Context(), 4*time.Second)
	defer cancel()
	request = request.WithContext(ctx)
	response := httptest.NewRecorder()
	ginContext, _ := gin.CreateTestContext(response)
	ginContext.Request = request
	done := make(chan []modelsFetchResult, 1)
	go func() {
		done <- relay.fetchManagedModelsFromProviders(ginContext, providers, "ModelsTest")
	}()
	select {
	case results := <-done:
		if !errors.Is(results[0].err, errModelsFetchTimeout) || len(results[1].entries) != 1 || results[1].entries[0].id != "fast-model" {
			t.Fatalf("bounded aggregation results = %+v", results)
		}
	case <-ctx.Done():
		t.Fatal("models aggregation waited for a transport that ignored cancellation")
	}
}

func TestModelsFetchRejectsOversizedResponse(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = io.CopyN(writer, strings.NewReader(strings.Repeat(" ", maxModelsResponseBodySize+1)), maxModelsResponseBodySize+1)
	}))
	defer upstream.Close()
	relay := &ProviderRelayService{httpClient: upstream.Client()}
	response, err := relay.fetchModelsFromProvider(context.Background(), http.Header{}, "", Provider{APIURL: upstream.URL, APIKey: "key"}, "ModelsTest")
	if response != nil || err == nil || !strings.Contains(err.Error(), "exceeds size limit") {
		t.Fatalf("oversized models response = %+v, error = %v", response, err)
	}
}
