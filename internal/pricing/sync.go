package pricing

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Options configures one cache refresh. Empty fields use the defaults.
type Options struct {
	Path   string
	URL    string
	Client *http.Client
	MaxAge time.Duration
	Now    func() time.Time
}

// Result describes a completed refresh.
type Result struct {
	Updated     bool
	NotModified bool
	StatusCode  int
	Models      int
	Catalog     Catalog
}

// NeedsRefresh reports whether path is missing, unreadable, or older than
// maxAge. A zero maxAge uses RefreshInterval.
func NeedsRefresh(path string, now time.Time, maxAge time.Duration) bool {
	if maxAge <= 0 {
		maxAge = RefreshInterval
	}
	info, err := os.Stat(path)
	if err != nil {
		return true
	}
	return now.Sub(info.ModTime()) >= maxAge
}

// Refresh downloads the remote catalog once. It validates a complete body
// before replacing the local cache, sends If-None-Match when a validator is
// available, and never blocks the proxy request path.
func Refresh(ctx context.Context, opts Options) (Result, error) {
	opts, err := resolveOptions(opts)
	if err != nil {
		return Result{}, err
	}
	cacheExists := false
	cacheValid := false
	if _, statErr := os.Stat(opts.Path); statErr == nil {
		cacheExists = true
		if _, loadErr := Load(opts.Path); loadErr == nil {
			cacheValid = true
		}
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, opts.URL, nil)
	if err != nil {
		return Result{}, fmt.Errorf("build pricing request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	// An explicitly empty User-Agent suppresses Go's default client identity.
	// No identifying or telemetry headers are added to this request.
	req.Header["User-Agent"] = []string{""}
	if cacheValid {
		if etag := readETag(opts.Path); etag != "" {
			req.Header.Set("If-None-Match", etag)
		}
	}

	resp, err := opts.Client.Do(req)
	if err != nil {
		return Result{StatusCode: 0}, fmt.Errorf("fetch pricing cache: %w", err)
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		if !cacheExists || !cacheValid {
			return Result{StatusCode: resp.StatusCode, NotModified: true},
				errors.New("pricing server returned 304 without a valid local cache")
		}
		now := opts.Now()
		if err := os.Chtimes(opts.Path, now, now); err != nil {
			return Result{StatusCode: resp.StatusCode, NotModified: true},
				fmt.Errorf("mark pricing cache fresh: %w", err)
		}
		catalog, err := Load(opts.Path)
		if err != nil {
			return Result{StatusCode: resp.StatusCode, NotModified: true},
				fmt.Errorf("reload pricing cache: %w", err)
		}
		return Result{
			StatusCode:  resp.StatusCode,
			NotModified: true,
			Models:      modelCount(catalog),
			Catalog:     catalog,
		}, nil
	case http.StatusOK:
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxCatalogBytes+1))
		if err != nil {
			return Result{StatusCode: resp.StatusCode}, fmt.Errorf("read pricing cache: %w", err)
		}
		if len(data) > maxCatalogBytes {
			return Result{StatusCode: resp.StatusCode},
				fmt.Errorf("pricing cache exceeds %d bytes", maxCatalogBytes)
		}
		catalog, err := Parse(data)
		if err != nil {
			return Result{StatusCode: resp.StatusCode}, fmt.Errorf("validate downloaded pricing cache: %w", err)
		}
		if err := writeFileAtomic(opts.Path, data, 0o600); err != nil {
			return Result{StatusCode: resp.StatusCode}, fmt.Errorf("replace pricing cache: %w", err)
		}
		// The validator is an optimization only. Failing to persist it must
		// not turn a successful, already-committed cache update into an error.
		writeETag(opts.Path, resp.Header.Get("ETag"))
		return Result{
			StatusCode: resp.StatusCode,
			Updated:    true,
			Models:     modelCount(catalog),
			Catalog:    catalog,
		}, nil
	default:
		return Result{StatusCode: resp.StatusCode},
			fmt.Errorf("fetch pricing cache: unexpected HTTP %d", resp.StatusCode)
	}
}

// RefreshIfStaleAsync checks freshness synchronously, then starts a detached
// goroutine for the network refresh. It returns immediately. A corrupt cache
// is treated as stale even if its timestamp is recent. done may be nil.
func RefreshIfStaleAsync(opts Options, done func(Result, error)) bool {
	resolved, err := resolveOptions(opts)
	if err != nil {
		if done != nil {
			go done(Result{}, err)
		}
		return false
	}
	stale := NeedsRefresh(resolved.Path, resolved.Now(), resolved.MaxAge)
	if !stale {
		if _, loadErr := Load(resolved.Path); loadErr != nil {
			stale = true
		}
	}
	if !stale {
		return false
	}
	go func() {
		// Enforce the background bound even when a caller supplied a client
		// with no Timeout of its own.
		ctx, cancel := context.WithTimeout(context.Background(), DefaultTimeout)
		defer cancel()
		result, refreshErr := Refresh(ctx, resolved)
		if done != nil {
			done(result, refreshErr)
		}
	}()
	return true
}

func resolveOptions(opts Options) (Options, error) {
	if opts.Path == "" {
		path, err := DefaultCachePath()
		if err != nil {
			return opts, err
		}
		opts.Path = path
	}
	if opts.URL == "" {
		opts.URL = DefaultRemoteURL
	}
	if opts.MaxAge <= 0 {
		opts.MaxAge = RefreshInterval
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: DefaultTimeout}
	}
	return opts, nil
}

func readETag(cachePath string) string {
	data, err := os.ReadFile(ETagPath(cachePath))
	if err != nil {
		return ""
	}
	etag := strings.TrimSpace(string(data))
	if etag == "" || strings.ContainsAny(etag, "\r\n") {
		return ""
	}
	return etag
}

func writeETag(cachePath, etag string) {
	etag = strings.TrimSpace(etag)
	if etag == "" {
		_ = os.Remove(ETagPath(cachePath))
		return
	}
	_ = writeFileAtomic(ETagPath(cachePath), []byte(etag+"\n"), 0o600)
}

func modelCount(catalog Catalog) int {
	count := 0
	for _, models := range catalog.Providers {
		count += len(models)
	}
	return count
}

// writeFileAtomic writes data through a same-directory temporary file and
// rename so readers never observe a partial catalog.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".pricing-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
