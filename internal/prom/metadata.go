package prom

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"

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

// familySuffixes are the suffixes a series name may add to its metric
// family name: http_request_duration_seconds is the family of
// http_request_duration_seconds_bucket, OpenMetrics counter foo the family
// of foo_total.
var familySuffixes = []string{"", "_total", "_created", "_bucket", "_count", "_sum", "_gcount", "_gsum", "_info"}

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
	if a.Admin {
		r.URL.Path = metadataPath
		r.URL.RawPath = ""
		r.URL.RawQuery = params.Encode()
		h.proxy.ServeHTTP(w, upstream.WithHeaders(r, h.headers()))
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
	sel := url.Values{"match[]": {"{" + matcher.String() + "}"}}
	if err := h.get(r, "/api/v1/label/__name__/values", sel, &names); err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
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
		Data map[string][]metadataEntry `json:"data"`
	}
	if err := h.get(r, metadataPath, upstreamParams, &md); err != nil {
		apiError(w, http.StatusBadGateway, err.Error())
		return
	}

	out := filterMetadata(md.Data, names.Data, limit)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": out})
}

// filterMetadata keeps the metric families that have a series among
// visible, and at most limit of them (all if limit <= 0), by name.
func filterMetadata(md map[string][]metadataEntry, visible []string, limit int) map[string][]metadataEntry {
	seen := make(map[string]bool, len(visible))
	for _, n := range visible {
		seen[n] = true
	}
	families := make([]string, 0, len(md))
	for family := range md {
		for _, s := range familySuffixes {
			if seen[family+s] {
				families = append(families, family)
				break
			}
		}
	}
	slices.Sort(families)
	if limit > 0 && len(families) > limit {
		families = families[:limit]
	}
	out := make(map[string][]metadataEntry, len(families))
	for _, f := range families {
		out[f] = md[f]
	}
	return out
}

// get sends a GET request with the upstream's headers and decodes a
// successful JSON response into v.
func (h *Handler) get(r *http.Request, path string, params url.Values, v any) error {
	req, err := http.NewRequestWithContext(r.Context(), http.MethodGet, "http://upstream"+path+"?"+params.Encode(), nil)
	if err != nil {
		return err
	}
	rec := httptest.NewRecorder()
	h.proxy.ServeHTTP(rec, upstream.WithHeaders(req, h.headers()))
	res := rec.Result()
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

func optionalInt(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	return strconv.Atoi(s)
}
