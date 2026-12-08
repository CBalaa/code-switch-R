package services

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

const (
	modelsCatalogCacheTTL        = time.Minute
	modelsCatalogCacheStaleTTL   = 5 * time.Minute
	modelsCatalogCacheMaxEntries = 32
)

type modelsCatalogCacheEntry struct {
	response  *modelsProviderResponse
	updatedAt time.Time
}

type modelsCatalogRelayKeyContextKey struct{}

type modelsCatalogCache struct {
	mu      sync.Mutex
	entries map[string]modelsCatalogCacheEntry
	refresh singleflight.Group
}

func (cache *modelsCatalogCache) get(key string, now time.Time) (*modelsProviderResponse, bool) {
	cache.mu.Lock()
	defer cache.mu.Unlock()
	entry, exists := cache.entries[key]
	if !exists {
		return nil, false
	}
	if now.Sub(entry.updatedAt) >= modelsCatalogCacheStaleTTL {
		delete(cache.entries, key)
		return nil, false
	}
	response := cloneModelsCatalogResponse(entry.response)
	response.discoveryOnly = true
	return response, now.Sub(entry.updatedAt) < modelsCatalogCacheTTL
}

func (cache *modelsCatalogCache) set(key string, response *modelsProviderResponse, now time.Time) {
	if len(response.body) > maxModelsCatalogBodySize {
		return
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()
	if cache.entries == nil {
		cache.entries = make(map[string]modelsCatalogCacheEntry)
	}
	if _, exists := cache.entries[key]; !exists && len(cache.entries) >= modelsCatalogCacheMaxEntries {
		var oldestKey string
		var oldestTime time.Time
		for candidate, entry := range cache.entries {
			if oldestKey == "" || entry.updatedAt.Before(oldestTime) {
				oldestKey, oldestTime = candidate, entry.updatedAt
			}
		}
		delete(cache.entries, oldestKey)
	}
	cache.entries[key] = modelsCatalogCacheEntry{response: cloneModelsCatalogResponse(response), updatedAt: now}
}

func cloneModelsCatalogResponse(response *modelsProviderResponse) *modelsProviderResponse {
	if response == nil {
		return nil
	}
	cloned := *response
	cloned.header = response.header.Clone()
	cloned.body = append([]byte(nil), response.body...)
	return &cloned
}

func modelsCatalogCacheKey(ctx context.Context, headers http.Header, rawQuery string, provider Provider) string {
	query, _ := url.ParseQuery(rawQuery)
	identity, _ := json.Marshal(struct {
		User     string
		RelayKey any
		Pool     *ProviderPool
		Provider Provider
		Query    string
		Headers  http.Header
	}{providerPoolUserFromContext(ctx), ctx.Value(modelsCatalogRelayKeyContextKey{}), providerPoolFromContext(ctx), provider, query.Encode(), headers})
	return fmt.Sprintf("%x", sha256.Sum256(identity))
}

func (prs *ProviderRelayService) fetchModelsCatalog(
	ctx context.Context,
	inboundHeaders http.Header,
	rawQuery string,
	provider Provider,
	logPrefix string,
) (*modelsProviderResponse, error) {
	if ctx.Err() != nil {
		return nil, modelsFetchContextError(ctx, ctx.Err())
	}
	if err := prs.checkCurrentAccountPoolSchedule(ctx); err != nil {
		return nil, err
	}
	headers := cloneHeaders(inboundHeaders)
	removeInboundAuthHeaders(headers)
	removeHopByHopHeaders(headers)
	deleteHeaderCaseInsensitive(headers, "If-None-Match")
	deleteHeaderCaseInsensitive(headers, "If-Modified-Since")
	deleteHeaderCaseInsensitive(headers, "Accept-Encoding")
	key := modelsCatalogCacheKey(ctx, headers, rawQuery, provider)
	cached, fresh := prs.modelsCatalogCache.get(key, time.Now())
	if fresh {
		return cached, nil
	}
	refresh := prs.modelsCatalogCache.refresh.DoChan(key, func() (any, error) {
		if response, fresh := prs.modelsCatalogCache.get(key, time.Now()); fresh {
			return response, nil
		}
		fetchContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), modelsProviderTimeout)
		defer cancel()
		response, err := prs.requestModelsFromProvider(fetchContext, headers, rawQuery, provider, logPrefix)
		valid := false
		if err == nil && response != nil && response.statusCode >= http.StatusOK && response.statusCode < http.StatusMultipleChoices {
			entries, parseErr := parseRequestedModelsList(response.body, true)
			valid = parseErr == nil && len(entries) > 0
		}
		if !valid && cached == nil && !isAccountPoolScheduleClosed(err) && modelsCatalogAllowsLocalFallback(response) {
			if fallback := localModelsCatalog(provider); fallback != nil {
				response, err, valid = fallback, nil, true
			}
		}
		if valid {
			prs.modelsCatalogCache.set(key, response, time.Now())
		}
		return response, err
	})
	if cached != nil {
		return cached, nil
	}
	select {
	case <-ctx.Done():
		return nil, modelsFetchContextError(ctx, ctx.Err())
	case result := <-refresh:
		if result.Err != nil {
			return nil, result.Err
		}
		response, _ := result.Val.(*modelsProviderResponse)
		return cloneModelsCatalogResponse(response), nil
	}
}

func modelsCatalogAllowsLocalFallback(response *modelsProviderResponse) bool {
	if response == nil {
		return true
	}
	return response.statusCode >= http.StatusInternalServerError || response.statusCode == http.StatusNotFound ||
		response.statusCode == http.StatusMethodNotAllowed || response.statusCode >= http.StatusOK && response.statusCode < http.StatusMultipleChoices
}
