package s3_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	njs3 "github.com/jayanthkumarak/nightjar/internal/s3"
)

type fakeS3 struct {
	mu        sync.Mutex
	headCode  int
	creates   int
	puts      map[string][]byte
	putPaths  []string
	alwaysErr string // error code returned by CreateBucket
}

func (f *fakeS3) handler(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPut:
		// CreateBucket is PUT /bucket; PutObject is PUT /bucket/key...
		parts := strings.SplitN(strings.TrimPrefix(r.URL.Path, "/"), "/", 2)
		if len(parts) == 1 || parts[1] == "" {
			f.creates++
			if f.alwaysErr != "" {
				w.WriteHeader(http.StatusConflict)
				_, _ = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>`+f.alwaysErr+`</Code><Message>conflict</Message></Error>`)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if f.puts == nil {
			f.puts = map[string][]byte{}
		}
		f.puts[r.URL.Path] = body
		f.putPaths = append(f.putPaths, r.Method+" "+r.URL.Path)
		w.Header().Set("ETag", `"abc123"`)
		w.WriteHeader(http.StatusOK)
	case r.Method == http.MethodHead:
		if f.headCode != 0 {
			w.WriteHeader(f.headCode)
			return
		}
		w.WriteHeader(http.StatusOK)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func newTestClient(t *testing.T, srv *httptest.Server, bucket string) *njs3.Client {
	t.Helper()
	c, err := njs3.NewClient(context.Background(), njs3.Config{
		Bucket:    bucket,
		Endpoint:  srv.URL,
		Region:    "us-east-1",
		AccessKey: "testkey",
		SecretKey: "testsecret",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewClientRequiresBucket(t *testing.T) {
	if _, err := njs3.NewClient(context.Background(), njs3.Config{}); err == nil {
		t.Fatal("expected error for missing bucket")
	}
	if _, err := njs3.NewClient(context.Background(), njs3.Config{Bucket: "b", AccessKey: "only-one"}); err == nil {
		t.Fatal("expected error for partial credentials")
	}
}

func TestPutUsesPathStyleAddressing(t *testing.T) {
	fake := &fakeS3{headCode: http.StatusOK}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	c := newTestClient(t, srv, "nj-archive")
	key := "archive/raw/date=2026-12-17/hour=18/ING1.ndjson.zst"
	if err := c.Put(context.Background(), key, []byte("zstd-bytes")); err != nil {
		t.Fatal(err)
	}
	wantPath := "/nj-archive/" + key
	if got := fake.puts[wantPath]; string(got) != "zstd-bytes" {
		t.Fatalf("puts = %v, want path %q with body", fake.puts, wantPath)
	}
	if len(fake.putPaths) != 1 || !strings.HasPrefix(fake.putPaths[0], "PUT /nj-archive/archive/raw/") {
		t.Fatalf("put paths = %v (path-style /bucket/key expected)", fake.putPaths)
	}
	if c.Bucket() != "nj-archive" {
		t.Fatalf("Bucket() = %q", c.Bucket())
	}
}

func TestEnsureBucketCreatesWhenMissing(t *testing.T) {
	fake := &fakeS3{headCode: http.StatusNotFound}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	c := newTestClient(t, srv, "new-bucket")
	if err := c.EnsureBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.creates != 1 {
		t.Fatalf("creates = %d, want 1", fake.creates)
	}
}

func TestEnsureBucketExistsIsNoop(t *testing.T) {
	fake := &fakeS3{headCode: http.StatusOK}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	c := newTestClient(t, srv, "existing-bucket")
	if err := c.EnsureBucket(context.Background()); err != nil {
		t.Fatal(err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if fake.creates != 0 {
		t.Fatalf("creates = %d, want 0", fake.creates)
	}
}

func TestEnsureBucketToleratesAlreadyOwned(t *testing.T) {
	fake := &fakeS3{headCode: http.StatusNotFound, alwaysErr: "BucketAlreadyOwnedByYou"}
	srv := httptest.NewServer(http.HandlerFunc(fake.handler))
	defer srv.Close()
	c := newTestClient(t, srv, "owned-bucket")
	if err := c.EnsureBucket(context.Background()); err != nil {
		t.Fatalf("EnsureBucket should tolerate BucketAlreadyOwnedByYou: %v", err)
	}
}
