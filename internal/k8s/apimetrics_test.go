package k8s

import (
	"context"
	"fmt"
	"net/http"
	"sync"
	"testing"
	"time"
)

// certMetrics is an apiserver /metrics page with the client certificate
// histogram as the apiserver writes it (le in Go's %g: 2.592e+06).
func certMetrics(started string, within30d, within90d, total int) string {
	return fmt.Sprintf(`# TYPE apiserver_client_certificate_expiration_seconds histogram
apiserver_client_certificate_expiration_seconds_bucket{le="0"} 0
apiserver_client_certificate_expiration_seconds_bucket{le="86400"} 0
apiserver_client_certificate_expiration_seconds_bucket{le="604800"} 0
apiserver_client_certificate_expiration_seconds_bucket{le="2.592e+06"} %d
apiserver_client_certificate_expiration_seconds_bucket{le="7.776e+06"} %d
apiserver_client_certificate_expiration_seconds_bucket{le="3.1104e+07"} %d
apiserver_client_certificate_expiration_seconds_bucket{le="+Inf"} %d
apiserver_client_certificate_expiration_seconds_sum 1.4668011604829465e+13
apiserver_client_certificate_expiration_seconds_count %d
# TYPE process_start_time_seconds gauge
process_start_time_seconds %s
`, within30d, within90d, total, total, total, started)
}

func TestAPIMetricsClientCerts(t *testing.T) {
	f := newFakeAPI(t)
	c := f.client(t, Options{})
	scrape := func(page string) *APIMetrics {
		t.Helper()
		f.setRaw("/metrics", http.StatusOK, page)
		c.cacheMu.Lock()
		if c.apiMetrics != nil {
			c.apiMetrics.At = c.apiMetrics.At.Add(-time.Hour) // past apiMetricsTTL
		}
		c.cacheMu.Unlock()
		s := &Snapshot{}
		var mu sync.Mutex
		c.fetchAPIMetrics(context.Background(), s, &mu, func(what string, fn func() error) {
			if err := fn(); err != nil {
				t.Fatalf("%s: %v", what, err)
			}
		})
		if s.APIMetrics == nil {
			t.Fatal("no metrics")
		}
		return s.APIMetrics
	}

	m := scrape(certMetrics("1.79665487608e+09", 0, 432, 514627))
	h := m.ClientCerts
	if h == nil || len(h.Le) != 7 || h.Le[3] != 2592000 || h.New != nil {
		t.Fatalf("first scrape: %+v", h)
	}
	if want := time.Unix(1796654876, 80000000); m.Started.Sub(want).Abs() > time.Millisecond {
		t.Errorf("started %s, want %s", m.Started, want)
	}
	if i := h.Bucket(90 * 24 * time.Hour); i != 4 || h.Count[i] != 432 {
		t.Errorf("90d bucket: %d %v", i, h.Count)
	}
	if i := h.Bucket(45 * 24 * time.Hour); i != 3 {
		t.Errorf("45d falls back to the 30d bound: %d", i)
	}
	if i := h.Tightest(h.Count); i != 4 {
		t.Errorf("tightest non-empty bucket: %d", i)
	}

	// the same apiserver process: growth since the previous scrape
	h = scrape(certMetrics("1.79665487608e+09", 5, 450, 515000)).ClientCerts
	if h.New == nil || h.New[3] != 5 || h.New[4] != 18 || h.New[0] != 0 {
		t.Fatalf("growth: %+v", h.New)
	}
	// another (or a restarted) apiserver answered: no growth to compute
	if h = scrape(certMetrics("1.8e+09", 5, 460, 600000)).ClientCerts; h.New != nil {
		t.Errorf("another process must not be diffed: %+v", h.New)
	}
	// counters that went down were reset
	if h = scrape(certMetrics("1.8e+09", 0, 10, 20)).ClientCerts; h.New != nil {
		t.Errorf("reset counters must not be diffed: %+v", h.New)
	}
	// an apiserver without the histogram
	if m = scrape("process_start_time_seconds 1.8e+09\n"); m.ClientCerts != nil {
		t.Errorf("no histogram: %+v", m.ClientCerts)
	}
}
