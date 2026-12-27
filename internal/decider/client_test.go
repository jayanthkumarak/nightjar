package decider

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func TestHTTPClientCacheRetryAndBudgetBreaker(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		var req wireRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		answers := make(map[string]any, len(req.Questions))
		for name, q := range req.Questions {
			switch q.Type {
			case "noul":
				answers[name] = map[string]any{"type": "noul", "noul": 0.91}
			case "choice":
				answers[name] = map[string]any{
					"type": "choice", "choice": "exfiltration", "confidence": 0.9,
					"probabilities": map[string]float64{"exfiltration": 0.9, "benign": 0.1},
				}
			case "score":
				answers[name] = map[string]any{
					"type": "score", "score": 3.8, "confidence": 0.9,
					"probabilities": map[string]float64{"0": 0.02, "1": 0.02, "2": 0.03, "3": 0.03, "4": 0.90},
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model":   req.Model,
			"answers": answers,
			"usage":   map[string]any{"input_tokens": 200, "output_tokens": 0},
		})
	}))
	defer srv.Close()

	client := NewHTTPClient(HTTPConfig{
		BaseURL: srv.URL,
		APIKey:  "test-key",
		Store:   st,
		Budget:  BudgetPolicy{MaxCallsPerHour: 1, MaxCallsPerDay: 10, MaxUSDPerDay: 1.0},
	})

	slice1 := hunt.EvidenceSlice{SessionKey: "s1", Content: "curl evil", ContentHash: "hash1"}
	resp1, err := client.Score(ctx, slice1, nil)
	if err != nil {
		t.Fatalf("Score #1 failed: %v", err)
	}
	if resp1.Noul("malicious") != 0.91 || resp1.Cached {
		t.Fatalf("unexpected resp1: %+v", resp1)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected 1 retry + 1 success (2 calls), got %d", calls.Load())
	}

	// Same slice hits SQLite cache without hitting network or budget!
	resp2, err := client.Score(ctx, slice1, nil)
	if err != nil || !resp2.Cached {
		t.Fatalf("expected cached response, got %+v err=%v", resp2, err)
	}
	if calls.Load() != 2 {
		t.Fatalf("cache hit should not call network; calls=%d", calls.Load())
	}

	// New uncached slice must trip the hourly budget breaker cleanly.
	slice2 := hunt.EvidenceSlice{SessionKey: "s2", Content: "second session", ContentHash: "hash2"}
	_, err = client.Score(ctx, slice2, nil)
	if !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("expected ErrBudgetExceeded, got %v", err)
	}
}
