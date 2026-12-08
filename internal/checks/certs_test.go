package checks

import (
	"math"
	"strings"
	"testing"
	"time"

	"github.com/zlmitchell/khealth-tui/internal/config"
	"github.com/zlmitchell/khealth-tui/internal/k8s"
	"github.com/zlmitchell/khealth-tui/internal/nodeinfo"
)

func TestIsCACert(t *testing.T) {
	for p, want := range map[string]bool{
		"/etc/kubernetes/pki/ca.crt":                                        true,
		"/etc/kubernetes/pki/front-proxy-ca.crt":                            true,
		"/etc/kubernetes/pki/etcd/ca.crt":                                   true,
		"/etc/ssl/etcd/ssl/ca.pem":                                          true,
		"/var/lib/rancher/rke2/server/tls/client-ca.nochain.crt":            true,
		"/var/lib/rancher/rke2/server/tls/etcd/peer-ca.crt":                 true,
		"/var/lib/rancher/rke2/server/tls/serving-kube-apiserver.crt":       false,
		"/var/lib/rancher/rke2/server/tls/etcd/server-client.crt":           false,
		"/etc/kubernetes/admin.conf":                                        false,
		"/var/lib/kubelet/pki/kubelet-client-current.pem":                   false,
		"/var/lib/rancher/rke2/server/tls/client-rke2-cloud-controller.crt": false,
	} {
		if isCACert(p) != want {
			t.Errorf("isCACert(%s) = %v", p, !want)
		}
	}
}

func servedInput(now time.Time, dist string, sc ...k8s.ServedCert) Input {
	return Input{Snap: &k8s.Snapshot{Distribution: dist, ServedCerts: sc}, Cfg: config.Default(), Now: now, Nodes: map[string]*nodeinfo.Info{}}
}

// Without SSH the served certificate is the only view of a node's
// certificates; an endpoint that did not answer is no finding.
func TestServedCertExpiryWithoutSSH(t *testing.T) {
	now := time.Now()
	in := servedInput(now, "rke2",
		k8s.ServedCert{Node: "w-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.5:10250", NotAfter: now.Add(20 * 24 * time.Hour)},
		k8s.ServedCert{Node: "cp-1", Component: k8s.ComponentAPIServer, Addr: "10.0.0.1:6443", NotAfter: now.Add(-2 * time.Hour)},
		k8s.ServedCert{Node: "cp-1", Component: k8s.ComponentSupervisor, Addr: "10.0.0.1:9345", NotAfter: now.Add(3 * 24 * time.Hour)},
		k8s.ServedCert{Node: "cp-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.1:10250", NotAfter: now.Add(200 * 24 * time.Hour)},
		k8s.ServedCert{Node: "w-2", Component: k8s.ComponentKubelet, Addr: "10.0.0.6:10250", Err: "dial tcp 10.0.0.6:10250: i/o timeout"},
	)
	fs := Evaluate(in)
	if f := findingWith(fs, SevWarn, "node", "kubelet's serving certificate (10.0.0.5:10250) expires in 2"); f == nil || f.Object != "w-1" || !strings.Contains(f.Hint, "restart rke2") {
		t.Errorf("20 days left on a worker's kubelet: %+v", f)
	}
	if f := findingWith(fs, SevCrit, "node", "apiserver's serving certificate (10.0.0.1:6443) expired 2h"); f == nil || f.Object != "cp-1" {
		t.Errorf("expired apiserver certificate: %+v", f)
	}
	if f := findingWith(fs, SevCrit, "node", "supervisor's certificate (10.0.0.1:9345) expires in 3d"); f == nil {
		t.Errorf("3 days left is critical: %+v", fs)
	}
	for _, f := range fs {
		if f.Object == "w-2" || strings.Contains(f.Message, "10.0.0.1:10250") {
			t.Errorf("no finding for an unanswered endpoint or a far expiry: %+v", f)
		}
	}
}

// With SSH the same certificate already has its file finding; a served one
// older than the file on disk is a renewal the process has not loaded.
func TestServedCertAgainstFiles(t *testing.T) {
	now := time.Now().Truncate(time.Second)
	soon, renewed := now.Add(10*24*time.Hour), now.Add(365*24*time.Hour)
	in := servedInput(now, "rke2",
		k8s.ServedCert{Node: "cp-1", Component: k8s.ComponentAPIServer, Addr: "10.0.0.1:6443", NotAfter: soon.Add(300 * time.Millisecond)},
		k8s.ServedCert{Node: "w-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.5:10250", NotAfter: soon},
	)
	in.Nodes["cp-1"] = &nodeinfo.Info{Dist: "rke2", ControlPlane: true, Certs: []nodeinfo.Cert{{Path: "/var/lib/rancher/rke2/server/tls/serving-kube-apiserver.crt", NotAfter: soon}}}
	in.Nodes["w-1"] = &nodeinfo.Info{Dist: "rke2", Certs: []nodeinfo.Cert{{Path: "/var/lib/rancher/rke2/agent/serving-kubelet.crt", NotAfter: renewed}}}
	fs := Evaluate(in)
	var apiserver int
	for _, f := range fs {
		if f.Object == "cp-1" && strings.Contains(f.Message, "serving-kube-apiserver") || strings.Contains(f.Message, "10.0.0.1:6443") {
			apiserver++
		}
	}
	if apiserver != 1 {
		t.Errorf("the served apiserver certificate is the file's: one finding, got %d: %+v", apiserver, fs)
	}
	f := findingWith(fs, SevWarn, "node", "kubelet's serving certificate (10.0.0.5:10250)")
	if f == nil || !strings.Contains(f.Message, "serving-kubelet.crt on disk was renewed") || !strings.Contains(f.Hint, "systemctl restart rke2-agent") {
		t.Errorf("a renewal not loaded names the file and the restart: %+v", f)
	}
}

func TestServedKubeletHintUpstream(t *testing.T) {
	now := time.Now()
	fs := Evaluate(servedInput(now, "kubeadm",
		k8s.ServedCert{Node: "w-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.5:10250", Issuer: "CN=w-1-ca@1730000000", NotAfter: now.Add(5 * 24 * time.Hour)},
		k8s.ServedCert{Node: "w-2", Component: k8s.ComponentKubelet, Addr: "10.0.0.6:10250", Issuer: "CN=kubernetes", NotAfter: now.Add(5 * 24 * time.Hour)},
	))
	if f := findingWith(fs, SevCrit, "node", "10.0.0.5:10250"); f == nil || !strings.Contains(f.Hint, "self-signed") {
		t.Errorf("self-signed kubelet certificate: %+v", f)
	}
	if f := findingWith(fs, SevCrit, "node", "10.0.0.6:10250"); f == nil || !strings.Contains(f.Hint, "certificate approve") {
		t.Errorf("serverTLSBootstrap kubelet certificate: %+v", f)
	}
}

// The apiserver's client certificate histogram: a copied kubeconfig with an
// old certificate (an Argo CD cluster secret) shows up only here.
func TestClientCertMetric(t *testing.T) {
	now := time.Now()
	le := []float64{0, 86400, 604800, 2592000, 7776000, 31104000, math.Inf(1)}
	in := func(count, growth []float64, warn time.Duration) Input {
		i := servedInput(now, "rke2")
		i.Cfg.Thresholds.CertExpiryWarn = warn
		m := &k8s.APIMetrics{At: now, Started: now.Add(-50 * time.Hour), ClientCerts: &k8s.CertExpiryHistogram{Le: le, Count: count, New: growth}}
		if growth != nil {
			m.Since = 15 * time.Minute
		}
		i.Snap.APIMetrics = m
		return i
	}
	get := func(i Input) *Finding {
		for _, f := range Evaluate(i) {
			if f.Object == "client-certificates" {
				return &f
			}
		}
		return nil
	}
	month := 30 * 24 * time.Hour

	// only certificates with more than 30d left: nothing at the default
	// threshold, a warning when it is 90d
	far := []float64{0, 0, 0, 0, 432, 9000, 9500}
	if f := get(in(far, nil, month)); f != nil {
		t.Errorf("61 days left is not within 30d: %+v", f)
	}
	f := get(in(far, nil, 90*24*time.Hour))
	if f == nil || f.Severity != SevWarn || !strings.Contains(f.Message, "432 requests since the apiserver started 2d") || !strings.Contains(f.Message, "within 90d of expiry") || !strings.Contains(f.Hint, "X509SHA256") || !strings.Contains(f.Hint, "/etc/rancher/rke2/rke2.yaml") {
		t.Errorf("first scrape, 90d threshold: %+v", f)
	}

	// a certificate with at most 7d left is critical, and the message
	// names the closest bucket
	near := []float64{0, 0, 3, 40, 432, 9000, 9500}
	if f := get(in(near, nil, month)); f == nil || f.Severity != SevCrit || !strings.Contains(f.Message, "40 requests") || !strings.Contains(f.Message, "the closest with at most 7d left") {
		t.Errorf("first scrape, 7d: %+v", f)
	}
	// later scrapes: still in use -> severity from the recent requests
	if f := get(in(near, []float64{0, 0, 0, 6, 6, 50, 60}, month)); f == nil || f.Severity != SevWarn || !strings.Contains(f.Message, "6 of them in the last 15m") {
		t.Errorf("recent use within 30d only: %+v", f)
	}
	// not used since the previous scrape: info, the client may be fixed
	if f := get(in(near, []float64{0, 0, 0, 0, 0, 50, 60}, month)); f == nil || f.Severity != SevInfo || !strings.Contains(f.Message, "none in the last 15m") {
		t.Errorf("no recent use: %+v", f)
	}
	if f := get(in([]float64{2, 2, 2, 2, 2, 2, 2}, nil, month)); f == nil || f.Severity != SevCrit || !strings.Contains(f.Message, "some already expired") {
		t.Errorf("le=0 bucket: %+v", f)
	}
}

// The kubeconfig-embedded client certificates kubeadm writes are reported
// like any certificate file, with the kubeadm renewal.
func TestKubeadmKubeconfigCert(t *testing.T) {
	now := time.Now()
	in := servedInput(now, "kubeadm")
	in.Nodes["cp-1"] = &nodeinfo.Info{Dist: "kubeadm", ControlPlane: true, Certs: []nodeinfo.Cert{{Path: "/etc/kubernetes/controller-manager.conf", NotAfter: now.Add(-time.Hour)}}}
	if f := findingWith(Evaluate(in), SevCrit, "node", "certificate expired: /etc/kubernetes/controller-manager.conf"); f == nil || !strings.Contains(f.Hint, "kubeadm certs renew") {
		t.Errorf("expired controller-manager.conf: %+v", f)
	}
}
