package edge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeSDK(t testing.TB, path, content string, mtime time.Time) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, mtime, mtime); err != nil {
		t.Fatal(err)
	}
}

func sri(content string) string {
	sum := sha512.Sum384([]byte(content))
	return "sha384-" + base64.StdEncoding.EncodeToString(sum[:])
}

func sdkSource(version int) string {
	return "/* sdk v" + strconv.Itoa(version) + " */\n" +
		strings.Repeat("(function(){window.__dm=window.__dm||{};})();\n", 400)
}

func getSDK(a *SDKAsset, method string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "https://edge.checkoutdoorman.com/_dm/v1/sdk.js", nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	a.ServeHTTP(rec, req)
	return rec
}

func TestSDKServing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sdk.js")
	source := sdkSource(1)
	writeSDK(t, path, source, time.Now().Add(-time.Hour))
	asset := NewSDKAsset(path)
	if changed, err := asset.Reload(); err != nil || !changed {
		t.Fatalf("Reload: changed=%v err=%v", changed, err)
	}
	wantETag := `"` + sri(source) + `"`
	if asset.Integrity() != sri(source) {
		t.Fatalf("Integrity = %q, want %q", asset.Integrity(), sri(source))
	}

	checkHeaders := func(t *testing.T, h http.Header) {
		t.Helper()
		for name, want := range map[string]string{
			"ETag":                         wantETag,
			"Cache-Control":                "public, max-age=3600, stale-while-revalidate=86400",
			"Access-Control-Allow-Origin":  "*",
			"Timing-Allow-Origin":          "*",
			"Vary":                         "Accept-Encoding",
			"Cross-Origin-Resource-Policy": "cross-origin",
		} {
			if got := h.Get(name); got != want {
				t.Errorf("%s = %q, want %q", name, got, want)
			}
		}
	}

	t.Run("identity", func(t *testing.T) {
		rec := getSDK(asset, http.MethodGet)
		if rec.Code != 200 || rec.Body.String() != source {
			t.Fatalf("status %d, %d body bytes", rec.Code, rec.Body.Len())
		}
		checkHeaders(t, rec.Header())
		if rec.Header().Get("Content-Encoding") != "" {
			t.Fatal("identity response is marked as encoded")
		}
		if got := rec.Header().Get("Content-Type"); got != "text/javascript; charset=utf-8" {
			t.Fatalf("Content-Type = %q", got)
		}
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(len(source)) {
			t.Fatalf("Content-Length = %q", got)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatal("missing nosniff")
		}
	})

	t.Run("gzip", func(t *testing.T) {
		rec := getSDK(asset, http.MethodGet, "Accept-Encoding", "br;q=1.0, gzip;q=0.8, *;q=0.1")
		if rec.Code != 200 || rec.Header().Get("Content-Encoding") != "gzip" {
			t.Fatalf("status %d, encoding %q", rec.Code, rec.Header().Get("Content-Encoding"))
		}
		checkHeaders(t, rec.Header())
		if got := rec.Header().Get("Content-Length"); got != strconv.Itoa(rec.Body.Len()) {
			t.Fatalf("Content-Length = %q for %d bytes", got, rec.Body.Len())
		}
		if rec.Body.Len() >= len(source)/4 {
			t.Fatalf("gzip body is %d bytes for %d of source", rec.Body.Len(), len(source))
		}
		zr, err := gzip.NewReader(bytes.NewReader(rec.Body.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		plain, err := io.ReadAll(zr)
		if err != nil || string(plain) != source {
			t.Fatalf("gzip body does not decode to the source: %v", err)
		}
		// The integrity value covers the decoded content, which is what a
		// browser checks.
		if sri(string(plain)) != strings.Trim(rec.Header().Get("ETag"), `"`) {
			t.Fatal("ETag is not the SRI hash of the decoded content")
		}
	})

	t.Run("gzip refused", func(t *testing.T) {
		for _, ae := range []string{"gzip;q=0", "identity", "br", ""} {
			if rec := getSDK(asset, http.MethodGet, "Accept-Encoding", ae); rec.Header().Get("Content-Encoding") != "" {
				t.Errorf("Accept-Encoding %q got an encoded response", ae)
			}
		}
	})

	t.Run("conditional", func(t *testing.T) {
		for _, inm := range []string{wantETag, "W/" + wantETag, `"other", ` + wantETag, "*"} {
			rec := getSDK(asset, http.MethodGet, "If-None-Match", inm, "Accept-Encoding", "gzip")
			if rec.Code != http.StatusNotModified || rec.Body.Len() != 0 {
				t.Errorf("If-None-Match %q: status %d, %d body bytes", inm, rec.Code, rec.Body.Len())
			}
			checkHeaders(t, rec.Header())
		}
		if rec := getSDK(asset, http.MethodGet, "If-None-Match", `"sha384-stale"`); rec.Code != 200 {
			t.Errorf("stale validator: status %d", rec.Code)
		}
	})

	t.Run("HEAD and other methods", func(t *testing.T) {
		rec := getSDK(asset, http.MethodHead)
		if rec.Code != 200 || rec.Body.Len() != 0 || rec.Header().Get("Content-Length") != strconv.Itoa(len(source)) {
			t.Fatalf("HEAD: status %d, body %d, length %q", rec.Code, rec.Body.Len(), rec.Header().Get("Content-Length"))
		}
		if rec := getSDK(asset, http.MethodPost); rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("POST: status %d, Allow %q", rec.Code, rec.Header().Get("Allow"))
		}
	})
}

func TestSDKReloadsOnChange(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sdk.js")
	asset := NewSDKAsset(path)

	// No bundle yet: the endpoint says so and must not be cached.
	if _, err := asset.Reload(); err == nil {
		t.Fatal("Reload of a missing file must fail")
	}
	if rec := getSDK(asset, http.MethodGet); rec.Code != http.StatusServiceUnavailable || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing bundle: status %d, Cache-Control %q", rec.Code, rec.Header().Get("Cache-Control"))
	}

	t0 := time.Now().Add(-time.Hour).Truncate(time.Second)
	writeSDK(t, path, sdkSource(1), t0)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go asset.Watch(ctx, 5*time.Millisecond, t.Logf)

	waitFor := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for asset.Integrity() != want {
			if time.Now().After(deadline) {
				t.Fatalf("Integrity = %q, want %q", asset.Integrity(), want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	waitFor(sri(sdkSource(1)))

	// Unchanged file: nothing is re-read.
	if changed, err := asset.Reload(); err != nil || changed {
		t.Fatalf("Reload of an unchanged file: changed=%v err=%v", changed, err)
	}

	// A new build replaces the file; only the modification time tells.
	writeSDK(t, path, sdkSource(2), t0.Add(time.Minute))
	waitFor(sri(sdkSource(2)))
	if rec := getSDK(asset, http.MethodGet); rec.Body.String() != sdkSource(2) {
		t.Fatal("the new bundle is not being served")
	}
	// The validator of the old build no longer matches.
	if rec := getSDK(asset, http.MethodGet, "If-None-Match", `"`+sri(sdkSource(1))+`"`); rec.Code != 200 {
		t.Fatalf("old validator: status %d", rec.Code)
	}

	// A broken deploy keeps the last good bundle in service.
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if rec := getSDK(asset, http.MethodGet); rec.Code != 200 || rec.Body.String() != sdkSource(2) {
		t.Fatalf("after the file vanished: status %d", rec.Code)
	}
	writeSDK(t, path, "", t0.Add(2*time.Minute))
	time.Sleep(30 * time.Millisecond)
	if asset.Integrity() != sri(sdkSource(2)) {
		t.Fatal("an empty file replaced the bundle")
	}
}

// discardWriter is the cheapest possible ResponseWriter, so the measurement
// below is the handler and not the recorder.
type discardWriter struct {
	h      http.Header
	status int
	n      int
}

func (w *discardWriter) Header() http.Header         { return w.h }
func (w *discardWriter) WriteHeader(status int)      { w.status = status }
func (w *discardWriter) Write(b []byte) (int, error) { w.n += len(b); return len(b), nil }

func TestSDKServingCost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sdk.js")
	writeSDK(t, path, sdkSource(1), time.Now().Add(-time.Hour))
	asset := NewSDKAsset(path)
	if _, err := asset.Reload(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "https://edge.checkoutdoorman.com/_dm/v1/sdk.js", nil)
	req.Header.Set("Accept-Encoding", "gzip, deflate, br")
	w := &discardWriter{h: make(http.Header, 16)}

	serve := func() {
		clear(w.h)
		asset.ServeHTTP(w, req)
	}
	serve()
	if w.status != 200 || w.n == 0 {
		t.Fatalf("status %d, %d bytes", w.status, w.n)
	}
	if allocs := testing.AllocsPerRun(500, serve); allocs != 0 {
		t.Fatalf("serving the bundle allocates %.1f times per request", allocs)
	}
	if raceEnabled || testing.Short() {
		t.Skip("timing is only meaningful without the race detector")
	}
	const rounds = 20000
	start := time.Now()
	for i := 0; i < rounds; i++ {
		serve()
	}
	per := time.Since(start) / rounds
	t.Logf("sdk.js from memory: %v per request", per)
	if per > 50*time.Microsecond {
		t.Fatalf("serving takes %v, budget is 50µs", per)
	}
}
