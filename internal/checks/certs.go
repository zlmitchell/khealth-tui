package checks

import (
	"fmt"
	"path"
	"strings"
	"time"

	"github.com/zlmitchell/khealth-tui/internal/distro"
	"github.com/zlmitchell/khealth-tui/internal/k8s"
	"github.com/zlmitchell/khealth-tui/internal/nodeinfo"
	"github.com/zlmitchell/khealth-tui/internal/strutil"
)

// isCACert reports whether a certificate file is a CA by its name: ca.crt,
// ca.pem, front-proxy-ca.crt, server-ca.crt, rke2's client-ca.nochain.crt.
func isCACert(p string) bool {
	b := path.Base(p)
	return strings.HasPrefix(b, "ca.") || strings.Contains(b, "-ca.")
}

// servedFiles are the files a served component loads its certificate
// from, by distribution family: a newer one on disk means the running
// process has not picked up a renewal.
var servedFiles = map[string][]string{
	k8s.ComponentKubelet:   {"serving-kubelet.crt", "kubelet.crt", "kubelet-server-current.pem"},
	k8s.ComponentAPIServer: {"serving-kube-apiserver.crt", "apiserver.crt"},
}

// sameInstant is true for two expiries within a second (openssl prints
// whole seconds).
func sameInstant(a, b time.Time) bool {
	d := a.Sub(b)
	return d > -time.Second && d < time.Second
}

// evalServedCerts reports the certificates the kubelets, apiservers and
// rke2 supervisors present (k8s.ServedCert) that expire within
// thresholds.cert_expiry_warn. A node whose certificate files were read
// over SSH already has a finding for the same certificate (same expiry),
// so only what the files do not show is reported: nodes without SSH, and a
// process still serving an older certificate than the one on disk. An
// endpoint that did not answer is no finding: khealth may simply run
// outside the node network.
func evalServedCerts(in Input, add func(Severity, string, string, string, string)) {
	thr := in.Cfg.Thresholds
	for _, sc := range in.Snap.ServedCerts {
		if sc.Err != "" || sc.NotAfter.IsZero() {
			continue
		}
		left := sc.NotAfter.Sub(in.Now)
		if left >= thr.CertExpiryWarn {
			continue
		}
		ni := in.Nodes[sc.Node]
		if ni != nil && ni.Err != nil {
			ni = nil
		}
		var renewed *nodeinfo.Cert
		if ni != nil {
			dup := false
			for i := range ni.Certs {
				c := &ni.Certs[i]
				if sameInstant(c.NotAfter, sc.NotAfter) {
					dup = true
					break
				}
				// k3s serves its supervisor's certificate on the apiserver
				// port: serving-kube-apiserver.crt is the internal apiserver's
				if sc.Component == k8s.ComponentAPIServer && ni.Dist == "k3s" {
					continue
				}
				for _, f := range servedFiles[sc.Component] {
					if path.Base(c.Path) == f && c.NotAfter.After(sc.NotAfter) && (renewed == nil || c.NotAfter.After(renewed.NotAfter)) {
						renewed = c
					}
				}
			}
			if dup {
				continue
			}
		}
		what := map[string]string{
			k8s.ComponentKubelet:    "the kubelet's serving certificate",
			k8s.ComponentAPIServer:  "the apiserver's serving certificate",
			k8s.ComponentSupervisor: "the rke2 supervisor's certificate",
		}[sc.Component]
		if what == "" {
			what = sc.Component + "'s certificate"
		}
		what += " (" + sc.Addr + ")"
		var msg string
		sev := SevWarn
		switch {
		case left <= 0:
			msg, sev = fmt.Sprintf("%s expired %s ago", what, strutil.HumanDur(-left)), SevCrit
		case left < 7*24*time.Hour:
			msg, sev = fmt.Sprintf("%s expires in %s", what, strutil.HumanDur(left)), SevCrit
		default:
			msg = fmt.Sprintf("%s expires in %dd", what, int(left.Hours()/24))
		}
		hint := servedRenewHint(in, sc, ni)
		if renewed != nil {
			msg += fmt.Sprintf(": %s on disk was renewed (expires %s) but is not loaded", renewed.Path, renewed.NotAfter.Format("2006-01-02"))
			hint = servedRestartHint(in, sc, ni)
		}
		add(sev, "node", sc.Node, msg, hint)
	}
}

// servedVocab is the node's distribution wording, else the cluster's.
func servedVocab(in Input, ni *nodeinfo.Info) distro.Vocab {
	if ni != nil && ni.Dist != "" && ni.Dist != "unknown" {
		return distro.For(ni.Dist)
	}
	return distro.For(in.Snap.Distribution)
}

func servedRenewHint(in Input, sc k8s.ServedCert, ni *nodeinfo.Info) string {
	nv := servedVocab(in, ni)
	if sc.Component == k8s.ComponentKubelet && !distro.IsRancher(nv.Name) {
		// upstream kubelets serve a self-signed certificate (issuer
		// <host>-ca@<time>) unless serverTLSBootstrap has them request one
		// from the cluster CA
		if strings.Contains(sc.Issuer, "-ca@") {
			return "the kubelet's self-signed serving certificate is never renewed: delete /var/lib/kubelet/pki/kubelet.crt and kubelet.key and restart the kubelet to generate a new one, or set serverTLSBootstrap: true so it rotates through kubelet-serving CSRs"
		}
		return "serverTLSBootstrap rotates it through a kubelet-serving CSR that must be approved: kubectl get csr, then kubectl certificate approve"
	}
	return nv.CertRenew
}

func servedRestartHint(in Input, sc k8s.ServedCert, ni *nodeinfo.Info) string {
	nv := servedVocab(in, ni)
	restart := nv.RestartAgent
	if ni == nil || ni.ControlPlane {
		restart = nv.RestartServer
	}
	switch {
	case sc.Component == k8s.ComponentAPIServer && !distro.IsRancher(nv.Name):
		return "restart kube-apiserver so it loads the renewed certificate (crictl stopp its pod, or move its manifest out of " + nv.Manifests + " and back)"
	case restart != "":
		return restart + " so the running " + sc.Component + " loads the renewed certificate"
	}
	return "restart " + sc.Component + " so it loads the renewed certificate"
}
