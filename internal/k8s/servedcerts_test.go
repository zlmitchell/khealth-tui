package k8s

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

func TestReadServedCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	want := srv.Certificate().NotAfter
	sc := ReadServedCert(context.Background(), srv.Listener.Addr().String(), 2*time.Second)
	if sc.Err != "" || !sc.NotAfter.Equal(want) {
		t.Fatalf("got %+v, want notAfter %s", sc, want)
	}
	if sc.Issuer == "" || sc.At.IsZero() {
		t.Errorf("issuer and probe time: %+v", sc)
	}
}

// A server that insists on a client certificate (etcd, a hardened
// supervisor) still shows its own before it ends the handshake.
func TestReadServedCertClientCertRequired(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	srv.StartTLS()
	defer srv.Close()
	sc := ReadServedCert(context.Background(), srv.Listener.Addr().String(), 2*time.Second)
	if !sc.NotAfter.Equal(srv.Certificate().NotAfter) {
		t.Fatalf("certificate not read: %+v", sc)
	}
}

func TestReadServedCertNoAnswer(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	sc := ReadServedCert(context.Background(), addr, time.Second)
	if sc.Err == "" || !sc.NotAfter.IsZero() {
		t.Fatalf("a closed port must report an error: %+v", sc)
	}
	// plain TCP that is not TLS: an error, not a hang
	plain := httptest.NewServer(http.NotFoundHandler())
	defer plain.Close()
	if sc := ReadServedCert(context.Background(), plain.Listener.Addr().String(), time.Second); sc.Err == "" {
		t.Fatalf("plain HTTP must report an error: %+v", sc)
	}
}

func TestServedCertTargets(t *testing.T) {
	node := func(name, ip, version string, cp bool, kport int32) corev1.Node {
		n := corev1.Node{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: map[string]string{}}}
		if cp {
			n.Labels["node-role.kubernetes.io/control-plane"] = "true"
		}
		if ip != "" {
			n.Status.Addresses = []corev1.NodeAddress{{Type: corev1.NodeHostName, Address: name}, {Type: corev1.NodeInternalIP, Address: ip}}
		}
		n.Status.NodeInfo.KubeletVersion = version
		n.Status.DaemonEndpoints.KubeletEndpoint.Port = kport
		return n
	}
	s := &Snapshot{
		Nodes: []corev1.Node{
			node("cp-1", "10.0.0.1", "v1.34.3+rke2r3", true, 10250),
			node("w-1", "fd00::5", "v1.34.3+rke2r3", false, 0),
			node("k3s-1", "10.0.0.9", "v1.34.3+k3s1", true, 10250),
			node("no-ip", "", "v1.34.3", false, 10250),
		},
		Services: []corev1.Service{{ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "kubernetes"},
			Spec: corev1.ServiceSpec{Ports: []corev1.ServicePort{{Name: "https", Port: 443, TargetPort: intstr.FromInt32(6444)}}}}},
	}
	var got []string
	for _, tg := range servedCertTargets(s) {
		got = append(got, tg.node+" "+tg.component+" "+tg.addr)
	}
	want := []string{
		"cp-1 kubelet 10.0.0.1:10250", "cp-1 kube-apiserver 10.0.0.1:6444", "cp-1 supervisor 10.0.0.1:9345",
		"w-1 kubelet [fd00::5]:10250",
		"k3s-1 kubelet 10.0.0.9:10250", "k3s-1 kube-apiserver 10.0.0.9:6444",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("targets:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Answers - failures too - are cached per address for ConfigzTTL, so a node
// that does not answer costs one timeout per TTL rather than one per
// refresh; ResetDenied (R) forgets them.
func TestServedCertsCache(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, st http.ConnState) {
		if st == http.StateNew {
			hits.Add(1)
		}
	}
	srv.StartTLS()
	defer srv.Close()
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	dead := l.Addr().String()
	l.Close()

	c := &Client{Opts: Options{ConfigzTTL: time.Minute}}
	targets := []servedTarget{{"n1", ComponentKubelet, srv.Listener.Addr().String()}, {"n2", ComponentKubelet, dead}}
	first := c.servedCerts(context.Background(), targets)
	if first[0].Err != "" || first[0].Node != "n1" || first[0].Component != ComponentKubelet || first[1].Err == "" || first[1].Node != "n2" {
		t.Fatalf("first round: %+v", first)
	}
	again := c.servedCerts(context.Background(), targets)
	if hits.Load() != 1 || !again[0].NotAfter.Equal(first[0].NotAfter) || again[1].Err != first[1].Err {
		t.Fatalf("second round must come from the cache (%d handshakes): %+v", hits.Load(), again)
	}
	c.ResetDenied()
	c.servedCerts(context.Background(), targets)
	if hits.Load() != 2 {
		t.Fatalf("R must probe again: %d handshakes", hits.Load())
	}
}
