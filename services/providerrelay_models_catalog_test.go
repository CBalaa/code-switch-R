package services

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/tidwall/gjson"
)

func requestModelsCatalog(router http.Handler, key, path, etag string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header.Set("Authorization", "Bearer "+key)
	if etag != "" {
		request.Header.Set("If-None-Match", etag)
	}
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	return response
}

func TestModelsCatalogNegotiationAndConditionalRequests(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		if request.Header.Get("If-None-Match") != "" {
			t.Error("downstream ETag must not be sent upstream")
		}
		writer.Header().Set("ETag", `"unrelated-upstream-etag"`)
		_, _ = writer.Write([]byte(`{"object":"list","data":[{"id":"vendor/model","object":"model","owned_by":"vendor"}]}`))
	}))
	defer upstream.Close()
	providerID := int64(1)
	providers := []Provider{{ID: providerID, Name: "catalog", APIURL: upstream.URL, APIKey: "upstream-key", Enabled: true, ModelMapping: map[string]string{"public-model": "vendor/model"}}}
	pool := &ProviderPool{Platform: "openai-responses", Name: "Catalog", Mode: ProviderPoolModeManual, ManualProviderID: &providerID, Members: []ProviderPoolMember{{ProviderID: providerID, Enabled: true}}}
	_, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
	for _, path := range []string{"/models", "/v1/models"} {
		ordinary := requestModelsCatalog(router, key, path, "")
		if ordinary.Code != http.StatusOK || gjson.GetBytes(ordinary.Body.Bytes(), "data.0.id").String() != "public-model" || gjson.GetBytes(ordinary.Body.Bytes(), "models").Exists() {
			t.Fatalf("ordinary models changed: %d %s", ordinary.Code, ordinary.Body.String())
		}
		for _, negotiation := range []string{"client_version=0.174.0", "format=codex"} {
			catalog := requestModelsCatalog(router, key, path+"?"+negotiation, "")
			if catalog.Code != http.StatusOK || gjson.GetBytes(catalog.Body.Bytes(), "models.0.slug").String() != "public-model" || gjson.GetBytes(catalog.Body.Bytes(), "data").Exists() {
				t.Fatalf("Codex catalog = %d %s", catalog.Code, catalog.Body.String())
			}
			if gjson.GetBytes(catalog.Body.Bytes(), "models.0.display_name").String() != "public-model" {
				t.Fatal("mapped model display name still exposes the upstream name")
			}
			if gjson.GetBytes(catalog.Body.Bytes(), "models.0.context_window").Exists() || len(gjson.GetBytes(catalog.Body.Bytes(), "models.0.supported_reasoning_levels").Array()) != 0 {
				t.Fatal("adapter invented model context or reasoning capabilities")
			}
			if gjson.GetBytes(catalog.Body.Bytes(), "models.0.base_instructions").String() != modelsCatalogInstructions {
				t.Fatal("adapter did not supply its documented neutral instruction template")
			}
			etag := catalog.Header().Get("ETag")
			if etag == "" || etag == `"unrelated-upstream-etag"` {
				t.Fatal("catalog must have its own body-specific ETag")
			}
			conditional := requestModelsCatalog(router, key, path+"?"+negotiation, `"other", W/`+etag)
			if conditional.Code != http.StatusNotModified || conditional.Body.Len() != 0 {
				t.Fatalf("conditional catalog = %d %s", conditional.Code, conditional.Body.String())
			}
		}
	}
	if hits.Load() != 4 {
		t.Fatalf("upstream requests = %d, want 2 ordinary and 2 negotiated cache misses", hits.Load())
	}
}

func TestModelsCatalogNativeMetadataAndManagedMerge(t *testing.T) {
	native := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"models":[{"slug":"vendor/model","display_name":"vendor/model","context_window":32768,"default_reasoning_level":"high","supported_reasoning_levels":[{"effort":"high","description":"Verified upstream setting"}],"input_modalities":["text","image"],"model_messages":{"instructions_template":"Upstream-owned instructions."}},{"slug":"blocked"}]}`))
	}))
	defer native.Close()
	ordinary := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		_, _ = writer.Write([]byte(`{"data":[{"id":"public-model"},{"id":"other"}]}`))
	}))
	defer ordinary.Close()
	providers := []Provider{
		{ID: 1, Name: "native", APIURL: native.URL, APIKey: "native-key", Enabled: true, ModelMapping: map[string]string{"public-model": "vendor/model"}},
		{ID: 2, Name: "ordinary", APIURL: ordinary.URL, APIKey: "ordinary-key", Enabled: true},
	}
	pool := &ProviderPool{Platform: "openai-responses", Name: "Mixed Catalogs", Mode: ProviderPoolModeManaged, Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true, Level: 1}, {ProviderID: 2, Enabled: true, Level: 2}}}
	_, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
	response := requestModelsCatalog(router, key, "/models?client_version=0.174.0", "")
	if response.Code != http.StatusOK {
		t.Fatalf("catalog = %d %s", response.Code, response.Body.String())
	}
	models := gjson.GetBytes(response.Body.Bytes(), "models").Array()
	if len(models) != 2 || models[0].Get("slug").String() != "public-model" || models[1].Get("slug").String() != "other" {
		t.Fatalf("catalog merge/filter/order = %s", response.Body.String())
	}
	if models[0].Get("context_window").Int() != 32768 || models[0].Get("default_reasoning_level").String() != "high" ||
		models[0].Get("model_messages.instructions_template").String() != "Upstream-owned instructions." || len(models[0].Get("input_modalities").Array()) != 2 {
		t.Fatal("adapter replaced upstream capabilities or instructions")
	}
}

func TestModelsCatalogLocalFallbackAndAuthenticationErrors(t *testing.T) {
	for _, status := range []int{http.StatusNotFound, http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests, http.StatusInternalServerError} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				writer.WriteHeader(status)
				_, _ = writer.Write([]byte(`{"error":"directory unavailable"}`))
			}))
			defer upstream.Close()
			providerID := int64(1)
			providers := []Provider{{ID: providerID, Name: "fallback", APIURL: upstream.URL, APIKey: "key", Enabled: true, SupportedModels: map[string]bool{"known-model": true, "vendor/model": true, "vendor-*": true, "disabled-model": false, "wildcard-*": true}, ModelMapping: map[string]string{"public-model": "vendor/model", "public-*": "vendor-*"}}}
			pool := &ProviderPool{Platform: "openai-responses", Name: "Local Catalog", Mode: ProviderPoolModeManual, ManualProviderID: &providerID, Members: []ProviderPoolMember{{ProviderID: providerID, Enabled: true}}}
			_, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
			response := requestModelsCatalog(router, key, "/models?format=codex", "")
			if status == http.StatusUnauthorized || status == http.StatusForbidden || status == http.StatusTooManyRequests {
				if response.Code != status {
					t.Fatalf("authentication/rate limit error masked by fallback: %d %s", response.Code, response.Body.String())
				}
				return
			}
			models := gjson.GetBytes(response.Body.Bytes(), "models").Array()
			if response.Code != http.StatusOK || len(models) != 2 || models[0].Get("slug").String() != "known-model" || models[1].Get("slug").String() != "public-model" {
				t.Fatalf("local fallback = %d %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestModelsCatalogCacheDoesNotBypassUpdatedPermissions(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		_, _ = writer.Write([]byte(`{"data":[{"id":"vendor/model"}]}`))
	}))
	defer upstream.Close()
	providers := []Provider{{ID: 1, Name: "cached", APIURL: upstream.URL, APIKey: "upstream-key", Enabled: true, ModelMapping: map[string]string{"first-name": "vendor/model"}}}
	pool := &ProviderPool{Platform: "openai-responses", Name: "Cached Permissions", Mode: ProviderPoolModeManaged, AutoBlacklistEnabled: true, AutoBlacklistThreshold: 2, Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true}}}
	relay, router, key, poolID := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
	path := "/models?format=codex"
	first := requestModelsCatalog(router, key, path, "")
	if first.Code != http.StatusOK {
		t.Fatalf("initial catalog = %d %s", first.Code, first.Body.String())
	}
	relay.recordProviderFailure("openai-responses", poolID, pool, providers[0], "inference failed once")
	second := requestModelsCatalog(router, key, path, "")
	if second.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("fresh cache failed: %d, upstream hits %d", second.Code, hits.Load())
	}
	relay.poolPenaltyMu.Lock()
	penalty := relay.poolPenalties[penaltyKey("", "openai-responses", poolID, providers[0].ID)]
	retainedFailure := penalty != nil && penalty.FailureCount == 1
	relay.poolPenaltyMu.Unlock()
	if !retainedFailure {
		t.Fatal("cache hit cleared inference failure state")
	}
	providers[0].ModelMapping = map[string]string{"new-name": "vendor/model"}
	providers[0].normalizeRuntimeDefaults()
	if err := relay.providerService.SaveProviders("openai-responses", providers); err != nil {
		t.Fatal(err)
	}
	updated := requestModelsCatalog(router, key, path, "")
	if updated.Code != http.StatusOK || gjson.GetBytes(updated.Body.Bytes(), "models.0.slug").String() != "new-name" || hits.Load() != 2 {
		t.Fatalf("mapping change reused an outdated catalog: %d %s", updated.Code, updated.Body.String())
	}
	relay.recordProviderFailure("openai-responses", poolID, pool, providers[0], "inference failure")
	relay.recordProviderFailure("openai-responses", poolID, pool, providers[0], "inference failure again")
	blacklisted := requestModelsCatalog(router, key, path, "")
	if blacklisted.Code == http.StatusOK {
		t.Fatal("catalog cache bypassed the provider blacklist")
	}
	match, err := relay.codexRelayKeys.ValidateKeyMatch(key)
	if err != nil || match == nil {
		t.Fatalf("key lookup: %v", err)
	}
	if _, err := relay.codexRelayKeys.CreateKey("retained-test-key"); err != nil {
		t.Fatal(err)
	}
	if err := relay.codexRelayKeys.DeleteKey(match.ID); err != nil {
		t.Fatal(err)
	}
	revoked := requestModelsCatalog(router, key, path, "")
	if revoked.Code != http.StatusUnauthorized {
		t.Fatalf("revoked key accessed cached catalog: %d", revoked.Code)
	}
}

func TestModelsCatalogCacheStaleRefreshAndSingleflight(t *testing.T) {
	var hits atomic.Int32
	started := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		attempt := hits.Add(1)
		if attempt > 1 {
			started <- struct{}{}
			select {
			case <-release:
			case <-request.Context().Done():
				return
			}
		}
		_, _ = fmt.Fprintf(writer, `{"data":[{"id":"model-%d"}]}`, attempt)
	}))
	defer upstream.Close()
	relay := &ProviderRelayService{httpClient: upstream.Client()}
	provider := Provider{ID: 1, APIURL: upstream.URL, APIKey: "key"}
	query := "client_version=0.174.0"
	initial, err := relay.fetchModelsFromProvider(context.Background(), http.Header{}, query, provider, "CatalogTest")
	if err != nil {
		t.Fatal(err)
	}
	cacheKey := modelsCatalogCacheKey(context.Background(), http.Header{}, query, provider)
	relay.modelsCatalogCache.set(cacheKey, initial, time.Now().Add(-2*modelsCatalogCacheTTL))
	for attempt := 0; attempt < 5; attempt++ {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		response, err := relay.fetchModelsFromProvider(ctx, http.Header{}, query, provider, "CatalogTest")
		cancel()
		if err != nil || response == nil || !strings.Contains(string(response.body), "model-1") {
			t.Fatalf("stale cache blocked or discarded usable data: %v", err)
		}
	}
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("stale catalog did not schedule background refresh")
	}
	if hits.Load() != 2 {
		t.Fatalf("parallel refresh was not coalesced: %d upstream requests", hits.Load())
	}
	releaseOnce.Do(func() { close(release) })
	deadline := time.Now().Add(time.Second)
	for {
		response, fresh := relay.modelsCatalogCache.get(cacheKey, time.Now())
		if fresh && strings.Contains(string(response.body), "model-2") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("background refresh did not replace the stale catalog")
		}
		time.Sleep(time.Millisecond)
	}
	if _, fresh := relay.modelsCatalogCache.get(cacheKey, time.Now().Add(modelsCatalogCacheStaleTTL)); fresh {
		t.Fatal("expired catalog was considered fresh")
	}
}

func TestModelsCatalogCacheIdentityAndBounds(t *testing.T) {
	provider := Provider{ID: 1, APIURL: "https://example.test/v1", APIKey: "private-key"}
	ctx := context.WithValue(context.Background(), modelsCatalogRelayKeyContextKey{}, "relay-key-a")
	base := modelsCatalogCacheKey(ctx, http.Header{}, "format=codex", provider)
	otherKeyContext := context.WithValue(context.Background(), modelsCatalogRelayKeyContextKey{}, "relay-key-b")
	if base == modelsCatalogCacheKey(otherKeyContext, http.Header{}, "format=codex", provider) ||
		base == modelsCatalogCacheKey(ctx, http.Header{}, "client_version=0.174.0", provider) ||
		base == modelsCatalogCacheKey(withProviderPoolContext(ctx, &ProviderPool{ID: "another-pool"}, "another-user"), http.Header{}, "format=codex", provider) {
		t.Fatal("catalog cache is not isolated by key, version, user, and pool")
	}
	provider.APIKey = "rotated-key"
	if base == modelsCatalogCacheKey(ctx, http.Header{}, "format=codex", provider) {
		t.Fatal("credential rotation did not invalidate catalog cache")
	}
	cache := &modelsCatalogCache{}
	for index := 0; index <= modelsCatalogCacheMaxEntries; index++ {
		cache.set(fmt.Sprint(index), &modelsProviderResponse{body: []byte(`{"data":[]}`)}, time.Now().Add(time.Duration(index)*time.Second))
	}
	if len(cache.entries) != modelsCatalogCacheMaxEntries {
		t.Fatalf("cache entries = %d", len(cache.entries))
	}
	if _, exists := cache.entries["0"]; exists {
		t.Fatal("cache did not evict the oldest entry")
	}
}

func TestModelsCatalogResponseSizeLimit(t *testing.T) {
	response := httptest.NewRecorder()
	ginContext, _ := gin.CreateTestContext(response)
	ginContext.Request = httptest.NewRequest(http.MethodGet, "/models?format=codex", nil)
	writeRequestedModelsBody(ginContext, []byte(strings.Repeat(" ", maxModelsCatalogBodySize+1)), true)
	if response.Code != http.StatusBadGateway || !json.Valid(response.Body.Bytes()) || !strings.Contains(response.Body.String(), "models_catalog_too_large") {
		t.Fatalf("oversized catalog response = %d %s", response.Code, response.Body.String())
	}
}

func TestModelsCatalogRejectsInvalidMetadata(t *testing.T) {
	for _, entry := range []string{
		`{"slug":"model","supported_reasoning_levels":[{"effort":"high"}]}`,
		`{"slug":"model","context_window":"unknown"}`,
		`{"slug":"model","shell_type":"unsupported-shell"}`,
		`{"slug":"model","visibility":"public"}`,
		`{"slug":"model","truncation_policy":{"mode":"bytes"}}`,
		`{"slug":"model","input_modalities":["video"]}`,
	} {
		if _, err := parseRequestedModelsList([]byte(`{"models":[`+entry+`]}`), true); err == nil {
			t.Fatalf("invalid catalog metadata was accepted: %s", entry)
		}
	}
}

func TestModelsCatalogBoundsMetadataExpansion(t *testing.T) {
	entries := make([]map[string]string, 0, 3000)
	for index := 0; index < 3000; index++ {
		entries = append(entries, map[string]string{"id": fmt.Sprintf("model-%04d", index)})
	}
	body, err := json.Marshal(map[string]any{"data": entries})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseRequestedModelsList(body, true); err == nil {
		t.Fatal("small upstream lists must not expand into an oversized Codex catalog")
	}
}

func TestModelsCatalogCacheCannotBypassAccountSchedule(t *testing.T) {
	var hits atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		hits.Add(1)
		_, _ = writer.Write([]byte(`{"data":[{"id":"scheduled-model"}]}`))
	}))
	defer upstream.Close()
	pool := accountScheduleHTTPPool("openai-responses", upstream.URL, accountScheduleHTTPEvening())
	relay, router, key, _ := setupProviderPoolHTTPTest(t, "openai-responses", nil, pool)
	_, relay.scheduleNow = accountScheduleHTTPClock(18, 0, 0)
	open := requestModelsCatalog(router, key, "/models?format=codex", "")
	if open.Code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("open account catalog = %d %s", open.Code, open.Body.String())
	}
	_, relay.scheduleNow = accountScheduleHTTPClock(17, 59, 59)
	closed := requestModelsCatalog(router, key, "/models?format=codex", "")
	assertAccountScheduleHTTPClosed(t, closed)
	if hits.Load() != 1 {
		t.Fatal("closed account pool contacted the upstream instead of rejecting the cached request")
	}
}

func TestModelsCatalogSlowConfiguredProviderUsesLocalFallback(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		<-request.Context().Done()
	}))
	defer upstream.Close()
	providers := []Provider{{ID: 1, Name: "slow-configured", APIURL: upstream.URL, APIKey: "key", Enabled: true, ModelMapping: map[string]string{"public-model": "vendor/model"}}}
	pool := &ProviderPool{Platform: "openai-responses", Name: "Slow Configured Catalog", Mode: ProviderPoolModeManaged, AutoBlacklistEnabled: true, AutoBlacklistThreshold: 1, Members: []ProviderPoolMember{{ProviderID: 1, Enabled: true}}}
	relay, router, key, poolID := setupProviderPoolHTTPTest(t, "openai-responses", providers, pool)
	response := requestModelsCatalog(router, key, "/models?format=codex", "")
	if response.Code != http.StatusOK || gjson.GetBytes(response.Body.Bytes(), "models.0.slug").String() != "public-model" {
		t.Fatalf("slow configured provider lost its local fallback: %d %s", response.Code, response.Body.String())
	}
	if statuses := relay.ListProviderBlacklistStatus("openai-responses", poolID); len(statuses) != 0 {
		t.Fatalf("local model catalog fallback blacklisted an inference provider: %+v", statuses)
	}
}
