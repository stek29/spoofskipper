// SPDX-License-Identifier: GPL-3.0-or-later

package subs

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func init() { retryDelay = time.Millisecond }

func TestFetchRetriesTransportFailures(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) < fetchAttempts {
			// Drop the connection before any response: a transport failure.
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Write([]byte("body"))
	}))
	defer server.Close()
	body, _, err := (Fetcher{}).Fetch(context.Background(), server.URL, nil)
	if err != nil || body != "body" || calls.Load() != fetchAttempts {
		t.Fatalf("body %q err %v after %d calls", body, err, calls.Load())
	}

	calls.Store(-100) // every attempt fails
	if _, _, err := (Fetcher{}).Fetch(context.Background(), server.URL, nil); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("exhausted retries: %v", err)
	}
}

func TestFetchDoesNotRetryResponses(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, "boom", http.StatusInternalServerError)
	}))
	defer server.Close()
	if _, _, err := (Fetcher{}).Fetch(context.Background(), server.URL, nil); !errors.Is(err, ErrHTTPStatus) || calls.Load() != 1 {
		t.Fatalf("status retried: %v after %d calls", err, calls.Load())
	}
}
