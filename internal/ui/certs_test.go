package ui

import (
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/x/ansi"

	"github.com/zlmitchell/khealth-tui/internal/k8s"
)

// Every node shows its certificates: the files read over SSH, and what its
// endpoints serve - the only source for a node without SSH.
func TestNodeCertificates(t *testing.T) {
	a := testApp()
	now := time.Now()
	a.snap.ServedCerts = []k8s.ServedCert{
		{Node: "w-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.5:10250", NotAfter: now.Add(15*24*time.Hour + time.Hour)},
		{Node: "cp-1", Component: k8s.ComponentKubelet, Addr: "10.0.0.1:10250", Err: "dial tcp 10.0.0.1:10250: i/o timeout"},
	}
	_, lines := a.nodeDetail("w-1")
	w1 := ansi.Strip(strings.Join(lines, "\n"))
	if !strings.Contains(w1, "Certificates") || !lineWith(w1, "kubelet 10.0.0.5:10250", "served", "15d") {
		t.Errorf("node without SSH lacks its served certificate:\n%s", w1)
	}
	_, lines = a.nodeDetail("cp-1")
	cp1 := ansi.Strip(strings.Join(lines, "\n"))
	if !lineWith(cp1, "client-admin.crt", "file", "EXPIRED") || !lineWith(cp1, "kubelet 10.0.0.1:10250", "no answer: dial tcp") {
		t.Errorf("node with SSH: files and the unanswered endpoint:\n%s", cp1)
	}

	c := a.nodesContent()
	if !strings.Contains(ansi.Strip(strings.Join(c.header, "\n")), "CERT") {
		t.Errorf("Nodes tab has no CERT column: %q", c.header)
	}
	for _, r := range c.rows {
		txt := ansi.Strip(r.text)
		want := map[string]string{"cp-1": "EXPIRED", "w-1": "15d"}[r.id]
		if !strings.Contains(txt, want) {
			t.Errorf("Nodes row %s lacks %q: %s", r.id, want, txt)
		}
	}
}

// lineWith reports whether one line of s contains every part.
func lineWith(s string, parts ...string) bool {
	for _, l := range strings.Split(s, "\n") {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			return true
		}
	}
	return false
}
