package edge

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// maxSDKBytes rejects anything that is clearly not the browser SDK bundle.
const maxSDKBytes = 4 << 20

// SDKAsset serves the browser SDK bundle from memory.
//
// The file is read once, hashed and gzip-compressed; requests are answered
// from those prepared buffers and header values without touching the disk.
// Watch re-reads the file when its modification time or size changes and
// swaps the new version in atomically.
type SDKAsset struct {
	path string
	cur  atomic.Pointer[sdkBundle]
}

type sdkBundle struct {
	raw, gz []byte
	// etag is the quoted entity tag "sha384-<base64>": the same text a page
	// puts into the integrity attribute of its script tag.
	etag    string
	modTime time.Time
	size    int64

	// Header values prepared once so a request only stores slice headers.
	hETag, hRawLen, hGzLen, hLastMod []string
}

var (
	sdkContentType  = []string{"text/javascript; charset=utf-8"}
	sdkCacheControl = []string{"public, max-age=3600, stale-while-revalidate=86400"}
	sdkAnyOrigin    = []string{"*"}
	sdkVary         = []string{"Accept-Encoding"}
	sdkGzip         = []string{"gzip"}
	sdkNoSniff      = []string{"nosniff"}
	sdkCrossOrigin  = []string{"cross-origin"}
)

// NewSDKAsset prepares an asset for path. The file is loaded by Reload.
func NewSDKAsset(path string) *SDKAsset { return &SDKAsset{path: path} }

// Reload loads the file when it is new or has changed on disk.
func (a *SDKAsset) Reload() (changed bool, err error) {
	st, err := os.Stat(a.path)
	if err != nil {
		return false, err
	}
	if cur := a.cur.Load(); cur != nil && cur.modTime.Equal(st.ModTime()) && cur.size == st.Size() {
		return false, nil
	}
	if st.Size() == 0 || st.Size() > maxSDKBytes {
		return false, fmt.Errorf("sdk: %s is %d bytes, expected 1..%d", a.path, st.Size(), maxSDKBytes)
	}
	raw, err := os.ReadFile(a.path)
	if err != nil {
		return false, err
	}
	if int64(len(raw)) != st.Size() {
		return false, errors.New("sdk: file changed while it was being read")
	}

	var gz bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	if err != nil {
		return false, err
	}
	if _, err := zw.Write(raw); err != nil {
		return false, err
	}
	if err := zw.Close(); err != nil {
		return false, err
	}

	sum := sha512.Sum384(raw)
	etag := `"sha384-` + base64.StdEncoding.EncodeToString(sum[:]) + `"`
	a.cur.Store(&sdkBundle{
		raw:      raw,
		gz:       gz.Bytes(),
		etag:     etag,
		modTime:  st.ModTime(),
		size:     st.Size(),
		hETag:    []string{etag},
		hRawLen:  []string{strconv.Itoa(len(raw))},
		hGzLen:   []string{strconv.Itoa(gz.Len())},
		hLastMod: []string{st.ModTime().UTC().Format(http.TimeFormat)},
	})
	return true, nil
}

// Integrity returns the Subresource Integrity value of the loaded bundle
// ("sha384-..."), or "" when none is loaded.
func (a *SDKAsset) Integrity() string {
	cur := a.cur.Load()
	if cur == nil {
		return ""
	}
	return strings.Trim(cur.etag, `"`)
}

// Watch reloads the file whenever it changes until ctx is done. A file that
// disappears or cannot be read keeps the last good version in service.
func (a *SDKAsset) Watch(ctx context.Context, every time.Duration, logf func(format string, args ...any)) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	var lastErr string
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			changed, err := a.Reload()
			switch {
			case err != nil:
				if msg := err.Error(); msg != lastErr {
					lastErr = msg
					logf("sdk: reload failed: %v", err)
				}
			case changed:
				lastErr = ""
				logf("sdk: loaded %s (%s)", a.path, a.Integrity())
			}
		}
	}
}

// ServeHTTP answers GET and HEAD for the bundle.
func (a *SDKAsset) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	cur := a.cur.Load()
	if cur == nil {
		h.Set("Cache-Control", "no-store")
		h.Set("Retry-After", "5")
		http.Error(w, "sdk bundle is not available", http.StatusServiceUnavailable)
		return
	}

	h["Etag"] = cur.hETag
	h["Cache-Control"] = sdkCacheControl
	h["Access-Control-Allow-Origin"] = sdkAnyOrigin
	h["Timing-Allow-Origin"] = sdkAnyOrigin
	h["Cross-Origin-Resource-Policy"] = sdkCrossOrigin
	h["Vary"] = sdkVary
	h["Last-Modified"] = cur.hLastMod

	if etagMatches(r.Header["If-None-Match"], cur.etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	h["Content-Type"] = sdkContentType
	h["X-Content-Type-Options"] = sdkNoSniff
	body := cur.raw
	if acceptsGzip(r.Header["Accept-Encoding"]) {
		body = cur.gz
		h["Content-Encoding"] = sdkGzip
		h["Content-Length"] = cur.hGzLen
	} else {
		h["Content-Length"] = cur.hRawLen
	}
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(body)
}

// etagMatches implements the weak comparison of If-None-Match.
func etagMatches(values []string, etag string) bool {
	for _, v := range values {
		for len(v) > 0 {
			var item string
			if i := strings.IndexByte(v, ','); i >= 0 {
				item, v = v[:i], v[i+1:]
			} else {
				item, v = v, ""
			}
			item = strings.TrimSpace(item)
			item = strings.TrimPrefix(item, "W/")
			if item == "*" || item == etag {
				return true
			}
		}
	}
	return false
}

// acceptsGzip reports whether Accept-Encoding lists gzip with a non-zero
// quality.
func acceptsGzip(values []string) bool {
	for _, v := range values {
		for len(v) > 0 {
			var item string
			if i := strings.IndexByte(v, ','); i >= 0 {
				item, v = v[:i], v[i+1:]
			} else {
				item, v = v, ""
			}
			item = strings.TrimSpace(item)
			coding, params, _ := strings.Cut(item, ";")
			coding = strings.TrimSpace(coding)
			if !strings.EqualFold(coding, "gzip") && !strings.EqualFold(coding, "x-gzip") {
				continue
			}
			if q, ok := strings.CutPrefix(strings.TrimSpace(params), "q="); ok {
				if f, err := strconv.ParseFloat(strings.TrimSpace(q), 64); err == nil && f <= 0 {
					return false
				}
			}
			return true
		}
	}
	return false
}
