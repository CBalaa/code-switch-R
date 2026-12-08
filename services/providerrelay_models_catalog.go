package services

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/gin-gonic/gin"
)

const maxModelsCatalogBodySize = 1 << 20

const modelsCatalogInstructions = "You are a coding assistant. Follow the user's instructions and use the available tools to complete the task."

func isModelsCatalogQuery(rawQuery string) bool {
	query, err := url.ParseQuery(rawQuery)
	return err == nil && (query.Get("format") == "codex" || strings.TrimSpace(query.Get("client_version")) != "")
}

func parseRequestedModelsList(body []byte, catalog bool) ([]modelsListEntry, error) {
	if !catalog {
		return parseModelsList(body)
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(body, &envelope); err != nil {
		return nil, fmt.Errorf("invalid model catalog JSON: %w", err)
	}
	var entries []modelsListEntry
	if rawModels, exists := envelope["models"]; exists {
		if bytes.Equal(bytes.TrimSpace(rawModels), []byte("null")) {
			return nil, errors.New("model catalog models is not an array")
		}
		var models []json.RawMessage
		if err := json.Unmarshal(rawModels, &models); err != nil {
			return nil, fmt.Errorf("invalid model catalog array: %w", err)
		}
		for _, body := range models {
			var model struct {
				Slug string `json:"slug"`
			}
			if err := json.Unmarshal(body, &model); err != nil || strings.TrimSpace(model.Slug) == "" {
				return nil, errors.New("model catalog entry is missing a valid slug")
			}
			entries = append(entries, modelsListEntry{id: strings.TrimSpace(model.Slug), body: body, codex: true})
		}
	} else {
		var err error
		entries, err = parseModelsList(body)
		if err != nil {
			return nil, err
		}
	}
	completed := make([]modelsListEntry, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	catalogSize := len(`{"models":[]}`)
	for _, entry := range entries {
		if seen[entry.id] {
			continue
		}
		body, err := completeModelsCatalogEntry(entry)
		if err != nil {
			return nil, err
		}
		catalogSize += len(body)
		if len(completed) > 0 {
			catalogSize++
		}
		if catalogSize > maxModelsCatalogBodySize {
			return nil, errors.New("model catalog exceeds size limit")
		}
		entry.body, entry.codex = body, true
		completed = append(completed, entry)
		seen[entry.id] = true
	}
	return completed, nil
}

func completeModelsCatalogEntry(entry modelsListEntry) ([]byte, error) {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(entry.body, &fields); err != nil || fields == nil {
		return nil, errors.New("model catalog entry is not an object")
	}
	defaults := map[string]any{
		"display_name":                         entry.id,
		"description":                          "Model routed through Code Switch.",
		"supported_reasoning_levels":           []any{},
		"shell_type":                           "unified_exec",
		"visibility":                           "list",
		"supported_in_api":                     true,
		"priority":                             50,
		"support_verbosity":                    false,
		"supports_reasoning_summary_parameter": false,
		"experimental_supported_tools":         []string{},
		"input_modalities":                     []string{"text"},
		"truncation_policy":                    map[string]any{"mode": "bytes", "limit": 10000},
	}
	if !entry.codex {
		allowed := map[string]bool{
			"default_reasoning_level": true, "default_verbosity": true,
			"apply_patch_tool_type": true, "web_search_tool_type": true,
			"context_window": true, "max_context_window": true, "auto_compact_token_limit": true,
			"supports_image_detail_original": true, "supports_search_tool": true,
			"model_messages": true, "base_instructions": true,
		}
		for name := range fields {
			if _, exists := defaults[name]; !exists && !allowed[name] {
				delete(fields, name)
			}
		}
	}
	for name, value := range defaults {
		if raw, exists := fields[name]; !exists || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			fields[name], _ = json.Marshal(value)
		}
	}
	fields["slug"], _ = json.Marshal(entry.id)
	delete(fields, "id")
	var instructions struct {
		BaseInstructions *string `json:"base_instructions"`
		ModelMessages    *struct {
			InstructionsTemplate *string `json:"instructions_template"`
		} `json:"model_messages"`
	}
	body, err := json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(body, &instructions); err != nil {
		return nil, fmt.Errorf("invalid model catalog instructions: %w", err)
	}
	if instructions.BaseInstructions == nil && (instructions.ModelMessages == nil || instructions.ModelMessages.InstructionsTemplate == nil) {
		fields["base_instructions"], _ = json.Marshal(modelsCatalogInstructions)
	}
	body, err = json.Marshal(fields)
	if err != nil {
		return nil, err
	}
	if err := validateModelsCatalogEntry(body); err != nil {
		return nil, err
	}
	return body, nil
}

func validateModelsCatalogEntry(body []byte) error {
	var metadata struct {
		DisplayName              string  `json:"display_name"`
		Description              *string `json:"description"`
		DefaultReasoningLevel    *string `json:"default_reasoning_level"`
		SupportedReasoningLevels []struct {
			Effort      *string `json:"effort"`
			Description *string `json:"description"`
		} `json:"supported_reasoning_levels"`
		ShellType                         string   `json:"shell_type"`
		Visibility                        string   `json:"visibility"`
		SupportedInAPI                    bool     `json:"supported_in_api"`
		Priority                          int32    `json:"priority"`
		SupportVerbosity                  bool     `json:"support_verbosity"`
		SupportsReasoningSummaryParameter bool     `json:"supports_reasoning_summary_parameter"`
		ContextWindow                     *int64   `json:"context_window"`
		MaxContextWindow                  *int64   `json:"max_context_window"`
		AutoCompactTokenLimit             *int64   `json:"auto_compact_token_limit"`
		ExperimentalSupportedTools        []string `json:"experimental_supported_tools"`
		InputModalities                   []string `json:"input_modalities"`
		TruncationPolicy                  struct {
			Mode  string `json:"mode"`
			Limit *int64 `json:"limit"`
		} `json:"truncation_policy"`
	}
	if err := json.Unmarshal(body, &metadata); err != nil {
		return fmt.Errorf("invalid model catalog metadata: %w", err)
	}
	if metadata.ShellType != "unified_exec" && metadata.ShellType != "disabled" && metadata.ShellType != "default" && metadata.ShellType != "local" && metadata.ShellType != "shell_command" {
		return errors.New("invalid model catalog shell type")
	}
	if metadata.Visibility != "list" && metadata.Visibility != "hide" && metadata.Visibility != "none" {
		return errors.New("invalid model catalog visibility")
	}
	if metadata.TruncationPolicy.Limit == nil || (metadata.TruncationPolicy.Mode != "bytes" && metadata.TruncationPolicy.Mode != "tokens") {
		return errors.New("invalid model catalog truncation policy")
	}
	for _, level := range metadata.SupportedReasoningLevels {
		if level.Effort == nil || level.Description == nil {
			return errors.New("invalid model catalog reasoning level")
		}
	}
	for _, modality := range metadata.InputModalities {
		if modality != "text" && modality != "image" && modality != "audio" {
			return errors.New("invalid model catalog input modality")
		}
	}
	return nil
}

func filterModelsCatalogEntries(entries []modelsListEntry, provider Provider) []modelsListEntry {
	filtered := make([]modelsListEntry, 0, len(entries))
	for _, entry := range entries {
		if provider.IsModelSupported(entry.id) {
			filtered = append(filtered, entry)
		}
	}
	return filtered
}

func prepareModelsFetchResult(result *modelsFetchResult, catalog bool) {
	if result.err != nil || result.response == nil || result.response.statusCode < http.StatusOK || result.response.statusCode >= http.StatusMultipleChoices {
		return
	}
	entries, err := parseRequestedModelsList(result.response.body, catalog)
	if err == nil {
		entries, err = mapModelsListForProvider(entries, result.provider)
	}
	if err == nil && catalog {
		entries = filterModelsCatalogEntries(entries, result.provider)
	}
	result.entries, result.err = entries, err
}

func marshalRequestedModelsList(entries []modelsListEntry, catalog bool) ([]byte, error) {
	if !catalog {
		return marshalModelsList(entries)
	}
	models := make([]json.RawMessage, 0, len(entries))
	seen := make(map[string]bool, len(entries))
	catalogSize := len(`{"models":[]}`)
	for _, entry := range entries {
		if !seen[entry.id] {
			catalogSize += len(entry.body)
			if len(models) > 0 {
				catalogSize++
			}
			if catalogSize > maxModelsCatalogBodySize {
				return nil, errors.New("model catalog exceeds size limit")
			}
			models = append(models, entry.body)
			seen[entry.id] = true
		}
	}
	return json.Marshal(struct {
		Models []json.RawMessage `json:"models"`
	}{Models: models})
}

func localModelsCatalog(provider Provider) *modelsProviderResponse {
	modelIDs := make(map[string]bool)
	for modelID, enabled := range provider.SupportedModels {
		if enabled && strings.TrimSpace(modelID) != "" && !strings.Contains(modelID, "*") {
			modelIDs[strings.TrimSpace(modelID)] = true
		}
	}
	for external, internal := range provider.ModelMapping {
		if strings.TrimSpace(external) != "" && strings.TrimSpace(internal) != "" &&
			!strings.Contains(external, "*") && !strings.Contains(internal, "*") {
			modelIDs[strings.TrimSpace(internal)] = true
		}
	}
	if len(modelIDs) == 0 {
		return nil
	}
	ordered := make([]string, 0, len(modelIDs))
	for modelID := range modelIDs {
		ordered = append(ordered, modelID)
	}
	sort.Strings(ordered)
	entries := make([]modelsListEntry, 0, len(ordered))
	for _, modelID := range ordered {
		body, _ := json.Marshal(map[string]string{"id": modelID})
		entries = append(entries, modelsListEntry{id: modelID, body: body})
	}
	body, _ := marshalModelsList(entries)
	return &modelsProviderResponse{
		statusCode: http.StatusOK, contentType: "application/json", header: make(http.Header),
		body: body, discoveryOnly: true,
	}
}

func writeRequestedModelsBody(c *gin.Context, body []byte, catalog bool) {
	if !catalog {
		c.Data(http.StatusOK, "application/json", body)
		return
	}
	if len(body) > maxModelsCatalogBodySize {
		c.JSON(http.StatusBadGateway, gin.H{"error": gin.H{
			"type": "upstream_error", "code": "models_catalog_too_large", "message": "model catalog exceeds the Codex discovery size limit",
		}})
		return
	}
	etag := fmt.Sprintf(`"%x"`, sha256.Sum256(body))
	c.Header("ETag", etag)
	c.Header("Cache-Control", "private, no-cache")
	for _, candidate := range strings.Split(c.GetHeader("If-None-Match"), ",") {
		candidate = strings.TrimSpace(candidate)
		if candidate == "*" || strings.TrimPrefix(candidate, "W/") == etag {
			c.Status(http.StatusNotModified)
			return
		}
	}
	c.Data(http.StatusOK, "application/json", body)
}
