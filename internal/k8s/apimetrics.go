package k8s

import (
	"bufio"
	"context"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// APIMetrics is what khealth reads from the answering apiserver's /metrics:
// API Priority & Fairness rejections (429s), the object count per resource
// in storage and the client certificate expiry histogram. The page is 10 MB
// and more, so it is read at most every apiMetricsTTL and streamed: only
// those families are kept.
type APIMetrics struct {
	At       time.Time
	Rejected map[string]float64 // "priority_level|reason" -> rejected requests since the apiserver started
	// RejectedNew is the growth since the previous scrape (nil on the first
	// scrape: nothing to compare with yet)
	RejectedNew map[string]float64
	Since       time.Duration      // window RejectedNew covers
	Objects     map[string]float64 // resource -> objects in storage
	// ClientCerts is how long the client certificate of each request the
	// apiserver authenticated had left (the histogram the
	// KubeClientCertificateExpiration alert reads); nil when not exported.
	ClientCerts *CertExpiryHistogram
	Started     time.Time // the apiserver process start (process_start_time_seconds)
}

// CertExpiryHistogram is apiserver_client_certificate_expiration_seconds:
// requests counted by the time their client certificate had left, since
// the apiserver started.
type CertExpiryHistogram struct {
	Le    []float64 // bucket upper bounds in seconds, ascending (+Inf last)
	Count []float64 // cumulative: requests whose certificate had at most Le[i] left
	// New is the growth per bucket since the previous scrape of the same
	// apiserver process; nil on the first scrape, or when another apiserver
	// (behind a load balancer) or a restarted one answered
	New []float64
}

// Bucket is the index of the largest bound not above d, or -1.
func (h *CertExpiryHistogram) Bucket(d time.Duration) int {
	i := -1
	for j, le := range h.Le {
		if le <= d.Seconds() {
			i = j
		}
	}
	return i
}

// Tightest is the index of the smallest bound whose count is above zero,
// or -1.
func (h *CertExpiryHistogram) Tightest(counts []float64) int {
	for i, n := range counts {
		if n > 0 {
			return i
		}
	}
	return -1
}

// certExpiryHistogram builds the histogram from its le -> count lines, and
// its growth since prev when the same apiserver process answered both.
func certExpiryHistogram(buckets map[float64]float64, prev *APIMetrics, started time.Time) *CertExpiryHistogram {
	if len(buckets) == 0 {
		return nil
	}
	h := &CertExpiryHistogram{}
	for le := range buckets {
		h.Le = append(h.Le, le)
	}
	sort.Float64s(h.Le)
	for _, le := range h.Le {
		h.Count = append(h.Count, buckets[le])
	}
	if prev == nil || prev.ClientCerts == nil || len(prev.ClientCerts.Le) != len(h.Le) || !prev.Started.Equal(started) {
		return h
	}
	p := prev.ClientCerts
	h.New = make([]float64, len(h.Le))
	for i := range h.Le {
		if p.Le[i] != h.Le[i] || h.Count[i] < p.Count[i] {
			h.New = nil // another histogram, or the counters were reset
			return h
		}
		h.New[i] = h.Count[i] - p.Count[i]
	}
	return h
}

const apiMetricsTTL = 15 * time.Minute

// fetchAPIMetrics fills s.APIMetrics from the cache or a new scrape.
func (c *Client) fetchAPIMetrics(ctx context.Context, s *Snapshot, mu *sync.Mutex, optional func(string, func() error)) {
	c.cacheMu.Lock()
	cached := c.apiMetrics
	c.cacheMu.Unlock()
	if cached != nil && time.Since(cached.At) < apiMetricsTTL {
		s.APIMetrics = cached
		return
	}
	optional("apiserver /metrics", func() error {
		rc, err := c.CS.CoreV1().RESTClient().Get().AbsPath("/metrics").Stream(ctx)
		if err != nil {
			return err
		}
		defer rc.Close()
		m := &APIMetrics{At: time.Now(), Rejected: map[string]float64{}, Objects: map[string]float64{}}
		certBuckets := map[float64]float64{}
		sc := bufio.NewScanner(rc)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		for sc.Scan() {
			l := sc.Text()
			switch {
			case strings.HasPrefix(l, "apiserver_flowcontrol_rejected_requests_total{"):
				if v, ok := metricValue(l); ok {
					m.Rejected[label(l, "priority_level")+"|"+label(l, "reason")] += v
				}
			case strings.HasPrefix(l, "apiserver_storage_objects{"):
				if v, ok := metricValue(l); ok {
					m.Objects[label(l, "resource")] = v
				}
			case strings.HasPrefix(l, "apiserver_client_certificate_expiration_seconds_bucket{"):
				// le is written as 604800, 2.592e+06, +Inf
				le, err := strconv.ParseFloat(label(l, "le"), 64)
				if v, ok := metricValue(l); ok && err == nil {
					certBuckets[le] += v
				}
			case strings.HasPrefix(l, "process_start_time_seconds "):
				if v, ok := metricValue(l); ok && v > 0 {
					sec, frac := math.Modf(v)
					m.Started = time.Unix(int64(sec), int64(frac*1e9))
				}
			}
		}
		if err := sc.Err(); err != nil {
			return err
		}
		m.ClientCerts = certExpiryHistogram(certBuckets, cached, m.Started)
		if cached != nil {
			m.RejectedNew, m.Since = map[string]float64{}, m.At.Sub(cached.At)
			for k, v := range m.Rejected {
				if d := v - cached.Rejected[k]; d > 0 {
					m.RejectedNew[k] = d
				}
			}
		}
		c.cacheMu.Lock()
		c.apiMetrics = m
		c.cacheMu.Unlock()
		mu.Lock()
		s.APIMetrics = m
		mu.Unlock()
		return nil
	})
}

func metricValue(l string) (float64, bool) {
	i := strings.LastIndexByte(l, ' ')
	if i < 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(l[i+1:], 64)
	return v, err == nil
}

// label returns one label's value from a Prometheus text line.
func label(l, name string) string {
	i := strings.Index(l, name+`="`)
	if i < 0 {
		return ""
	}
	rest := l[i+len(name)+2:]
	if j := strings.IndexByte(rest, '"'); j >= 0 {
		return rest[:j]
	}
	return ""
}
