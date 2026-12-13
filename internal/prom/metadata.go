package prom

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/guettli/labelgate/internal/upstream"
)

// Metadata (type, help text, unit) belongs to a metric name, not to a
// series, so the backend cannot filter it by label. For a restricted user
// labelgate asks the backend for the metric names the user can see (label
// values of __name__, with the user's matcher) and returns only the
// metadata of those metrics.

// metadataPath is the Prometheus metadata route, below Prefix.
const metadataPath = "/api/v1/metadata"

// maxMetadataBytes limits the upstream responses labelgate reads into
// memory to filter them.
const maxMetadataBytes = 64 << 20

// seriesSuffixes are the series names a metric family of each type may
// have besides its own name: histogram http_request_duration_seconds has
// the series http_request_duration_seconds_bucket, OpenMetrics counter foo
// has foo_total. A suffix only counts for a type that has it, so a visible
// gauge foo_count does not reveal an unrelated metric foo.
var seriesSuffixes = map[string][]string{
	"counter":        {"_total", "_created"},
	"histogram":      {"_bucket", "_count", "_sum", "_created"},
	"gaugehistogram": {"_bucket", "_gcount", "_gsum", "_created"},
	"summary":        {"_count", "_sum", "_created"},
	"info":           {"_info"},
}

// metadataLookback is the time range searched for the metric names a user
// can see. Backends keep metadata of active targets only, so an hour is
// enough, and it is cheaper than searching all retention.
const metadataLookback = time.Hour

type metadataEntry struct {
	Type string `json:"type"`
	Help string `json:"help"`
	Unit string `json:"unit"`
}

func (h *Handler) serveMetadata(w http.ResponseWriter, r *http.Request) {
	a, ok := h.access(r)
	if !ok {
		apiError(w, http.StatusForbidden, "forbidden")
		return
	}
	q := r.URL.Query()
	params := url.Values{}
	for _, name := range []string{"metric", "limit", "limit_per_metric"} {
		switch v := q[name]; len(v) {
		case 0:
		case 1:
			params.Set(name, v[0])
		default:
			apiError(w, http.StatusBadRequest, "parameter "+name+" given more than once")
			return
		}
	}
	if h.restrictedByTenant(a) && len(a.Values) == 0 {
		apiError(w, http.StatusForbidden, "forbidden")
		return
	}
	// Metadata is kept per tenant, so a user restricted by tenant gets the
	// tenants' metadata as it is.
	if a.Admin || h.restrictedByTenant(a) {
		r.URL.Path = metadataPath
		r.URL.RawPath = ""
		r.URL.RawQuery = params.Encode()
		r.Body = http.NoBody
		r.ContentLength = 0
		h.proxy.ServeHTTP(w, upstream.WithHeaders(r, h.headersFor(a)))
		return
	}
	limit, err := optionalInt(params.Get("limit"))
	if err != nil {
		apiError(w, http.StatusBadRequest, "limit: "+err.Error())
		return
	}
	matcher, err := a.Matcher(h.label)
	if err != nil {
		apiError(w, http.StatusForbidden, "forbidden")
		return
	}

	var names struct {
		Data []string `json:"data"`
	}
	// Only a start: with end=now, Mimir 3.2 sometimes answers with no
	// names for recent data.
	sel := url.Values{
		"match[]": {"{" + matcher.String() + "}"},
		"start":   {strconv.FormatInt(time.Now().Add(-metadataLookback).Unix(), 10)},
	}
	if err := h.get(r, "/api/v1/label/__name__/values", sel, &names); err != nil {
		slog.ErrorContext(r.Context(), "metadata: metric names", "error", err)
		apiError(w, http.StatusBadGateway, "upstream error")
		return
	}
	// The limit applies to the filtered result, so it is not sent.
	upstreamParams := url.Values{}
	for _, name := range []string{"metric", "limit_per_metric"} {
		if v := params.Get(name); v != "" {
			upstreamParams.Set(name, v)
		}
	}
	var md struct {
		Data     map[string][]metadataEntry `json:"data"`
		Warnings []string                   `json:"warnings,omitempty"`
		Infos    []string                   `json:"infos,omitempty"`
	}
	if err := h.get(r, metadataPath, upstreamParams, &md); err != nil {
		slog.ErrorContext(r.Context(), "metadata", "error", err)
		apiError(w, http.StatusBadGateway, "upstream error")
		return
	}

	out := filterMetadata(md.Data, names.Data, limit)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(struct {
		Status   string                     `json:"status"`
		Data     map[string][]metadataEntry `json:"data"`
		Warnings []string                   `json:"warnings,omitempty"`
		Infos    []string                   `json:"infos,omitempty"`
	}{"success", out, md.Warnings, md.Infos})
}

// filterMetadata keeps the metadata entries of the metric families that
// have a series among visible: the family name itself, or a series name
// that the entry's type has (see seriesSuffixes). Like Prometheus, it
// returns at most limit families, none for limit 0 and all for a negative
// limit. Families are taken in name order.
func filterMetadata(md map[string][]metadataEntry, visible []string, limit int) map[string][]metadataEntry {
	seen := make(map[string]bool, len(visible))
	for _, n := range visible {
		seen[n] = true
	}
	kept := map[string][]metadataEntry{}
	for family, entries := range md {
		for _, e := range entries {
			if entryVisible(family, e.Type, seen) {
				kept[family] = append(kept[family], e)
			}
		}
	}
	families := make([]string, 0, len(kept))
	for f := range kept {
		families = append(families, f)
	}
	slices.Sort(families)
	if limit >= 0 && len(families) > limit {
		for _, f := range families[limit:] {
			delete(kept, f)
		}
	}
	return kept
}

func entryVisible(family, typ string, seen map[string]bool) bool {
	if seen[family] {
		return true
	}
	for _, s := range seriesSuffixes[typ] {
		if seen[family+s] {
			return true
		}
	}
	return false
}

// get sends a GET request with the upstream's headers and decodes a
// successful JSON response into v.
func (h *Handler) get(r *http.Request, path string, params url.Values, v any) error {
	res, err := h.proxy.Get(r.Context(), path, params, h.headers())
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(res.Body, maxMetadataBytes+1))
	if err != nil {
		return err
	}
	if len(body) > maxMetadataBytes {
		return fmt.Errorf("upstream %s: response larger than %d bytes", path, maxMetadataBytes)
	}
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("upstream %s: status %d: %s", path, res.StatusCode, strings.TrimSpace(string(body[:min(len(body), 200)])))
	}
	if err := json.Unmarshal(body, v); err != nil {
		return fmt.Errorf("upstream %s: %w", path, err)
	}
	return nil
}

// optionalInt parses s; empty means no limit (-1), as in Prometheus.
func optionalInt(s string) (int, error) {
	if s == "" {
		return -1, nil
	}
	return strconv.Atoi(s)
}
