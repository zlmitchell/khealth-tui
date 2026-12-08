package k8s

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
)

// Served certificates: the leaf certificate a node's kubelet - and on a
// control-plane node the apiserver and the rke2 supervisor - presents in a
// TLS handshake, read by connecting to it from where khealth runs. That is
// the certificate clients see, so it covers what the on-disk scan (the SSH
// config tier) cannot: nodes khealth has no SSH to, and a certificate
// renewed on disk that the running process has not loaded.
//
// etcd is left out on purpose: it requires a client certificate, so every
// handshake would leave a "rejected connection" line in the etcd log; its
// certificates are read from disk over SSH instead.

// ServedCert is the leaf certificate one endpoint presented, or why the
// handshake failed.
type ServedCert struct {
	Node      string
	Component string // ComponentKubelet, ComponentAPIServer or ComponentSupervisor
	Addr      string // host:port dialed
	Subject   string `json:",omitempty"`
	Issuer    string `json:",omitempty"`
	NotAfter  time.Time
	Err       string    `json:",omitempty"` // dial or handshake failure; NotAfter is zero
	At        time.Time // when the handshake ran (served from the cache since)
}

// Served components.
const (
	ComponentKubelet    = "kubelet"
	ComponentAPIServer  = "kube-apiserver"
	ComponentSupervisor = "supervisor" // rke2's :9345 join/certificate server
)

// servedDialTimeout bounds one handshake: a node that does not answer costs
// this once per ConfigzTTL, as the failure is cached like an answer.
const servedDialTimeout = 3 * time.Second

type servedEntry struct {
	cert ServedCert
	at   time.Time
}

type servedTarget struct{ node, component, addr string }

// servedCertTargets lists the endpoints to read: every node's kubelet, and
// on control-plane nodes the apiserver (the port the kubernetes Service
// forwards to) and, on rke2, the supervisor. k3s serves its supervisor on
// the apiserver port, so there one handshake covers both.
func servedCertTargets(s *Snapshot) []servedTarget {
	apiPort := 6443
	for i := range s.Services {
		svc := &s.Services[i]
		if svc.Namespace != "default" || svc.Name != "kubernetes" {
			continue
		}
		for _, p := range svc.Spec.Ports {
			if v := p.TargetPort.IntValue(); v > 0 {
				apiPort = v
				break
			}
		}
	}
	var out []servedTarget
	for i := range s.Nodes {
		n := &s.Nodes[i]
		host := nodeIP(n)
		if host == "" {
			continue
		}
		kp := int(n.Status.DaemonEndpoints.KubeletEndpoint.Port)
		if kp <= 0 {
			kp = 10250
		}
		out = append(out, servedTarget{n.Name, ComponentKubelet, net.JoinHostPort(host, strconv.Itoa(kp))})
		if !IsControlPlane(n) {
			continue
		}
		out = append(out, servedTarget{n.Name, ComponentAPIServer, net.JoinHostPort(host, strconv.Itoa(apiPort))})
		if strings.Contains(n.Status.NodeInfo.KubeletVersion, "+rke2") {
			out = append(out, servedTarget{n.Name, ComponentSupervisor, net.JoinHostPort(host, "9345")})
		}
	}
	return out
}

// nodeIP is the address to dial: the InternalIP, else the ExternalIP. The
// hostname is not used: it rarely resolves from where khealth runs, and a
// lookup that fails slowly would hold up the refresh.
func nodeIP(n *corev1.Node) string {
	for _, t := range []corev1.NodeAddressType{corev1.NodeInternalIP, corev1.NodeExternalIP} {
		for _, a := range n.Status.Addresses {
			if a.Type == t && a.Address != "" {
				return a.Address
			}
		}
	}
	return ""
}

// servedCerts reads every target's certificate, at most 8 handshakes at a
// time, each answer (failures included) cached per address for ConfigzTTL.
func (c *Client) servedCerts(ctx context.Context, targets []servedTarget) []ServedCert {
	out := make([]ServedCert, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, t := range targets {
		key := t.component + "|" + t.addr
		c.cacheMu.Lock()
		e, ok := c.served[key]
		c.cacheMu.Unlock()
		if ok && c.Opts.ConfigzTTL > 0 && time.Since(e.at) < c.Opts.ConfigzTTL {
			out[i] = e.cert
			out[i].Node = t.node // the address may have moved to another node
			continue
		}
		wg.Add(1)
		go func(i int, t servedTarget, key string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			sc := ReadServedCert(ctx, t.addr, servedDialTimeout)
			sc.Node, sc.Component = t.node, t.component
			out[i] = sc
			c.cacheMu.Lock()
			if c.served == nil {
				c.served = map[string]servedEntry{}
			}
			c.served[key] = servedEntry{cert: sc, at: sc.At}
			c.cacheMu.Unlock()
		}(i, t, key)
	}
	wg.Wait()
	return out
}

// ReadServedCert connects to addr and returns the leaf certificate the
// server presents. Nothing is verified - the point is to read the
// certificate, expired or not - and no request is sent after the
// handshake.
func ReadServedCert(ctx context.Context, addr string, timeout time.Duration) ServedCert {
	sc := ServedCert{Addr: addr, At: time.Now()}
	var leaf *x509.Certificate
	d := tls.Dialer{
		NetDialer: &net.Dialer{Timeout: timeout},
		Config: &tls.Config{
			InsecureSkipVerify: true, //nolint:gosec // reading the certificate, not trusting the peer
			// captured here rather than from the connection state, so a server
			// that ends the handshake afterwards (one that requires a client
			// certificate) still yields its certificate
			VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
				if len(raw) > 0 {
					leaf, _ = x509.ParseCertificate(raw[0])
				}
				return nil
			},
		},
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := d.DialContext(cctx, "tcp", addr)
	if conn != nil {
		conn.Close()
	}
	if leaf == nil {
		if err == nil {
			err = errors.New("no certificate presented")
		}
		sc.Err = err.Error()
		return sc
	}
	sc.NotAfter = leaf.NotAfter
	sc.Subject = leaf.Subject.String()
	sc.Issuer = leaf.Issuer.String()
	return sc
}
