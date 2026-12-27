package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/gate"
)

// Where a forgotten public museum is likely to be found.
var commonPorts = []string{"80", "443", "3000", "3002", "8080", "8443", "10000"}

type selftester struct {
	cfg    gate.Config
	ports  []string
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// publicLookup asks public DNS servers, because a machine on a private network
// such as Tailscale may get a private address for the same name.
func publicLookup(ctx context.Context, host string) (ips []netip.Addr, err error) {
	for _, server := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, server)
		}}
		if ips, err = r.LookupNetIP(ctx, "ip", strings.TrimSuffix(host, ".")+"."); err == nil {
			return ips, nil
		}
	}
	return nil, err
}

func (s selftester) addresses(ctx context.Context, host string) ([]netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{ip}, nil
	}
	if host == "localhost" {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	return s.lookup(ctx, host)
}

type answer struct {
	status int
	body   string
}

func (a answer) isGate() bool { return a.status == 404 && a.body == `{"error":"not found"}` }

// ask sends one request to a base URL, at the given address if there is one.
func ask(ctx context.Context, base *url.URL, path string, ip netip.Addr, checkCert bool) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	t := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: !checkCert}, DisableKeepAlives: true}
	if ip.IsValid() {
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			_, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}
	}
	r, err := http.NewRequestWithContext(ctx, "GET", strings.TrimSuffix(base.String(), "/")+path, nil)
	if err != nil {
		return answer{}, err
	}
	r.Header.Set("User-Agent", "albumgate-selftest")
	r.Header.Set("X-Auth-Access-Token", "SELFTEST00") // no such link
	res, err := t.RoundTrip(r)                        // does not follow redirects
	if err != nil {
		return answer{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	return answer{res.StatusCode, strings.TrimSpace(string(body))}, err
}

const (
	infoPath   = "/public-collection/info"
	markerPath = "/public-collection/albumgate-selftest" // albumgate and museum refuse it differently
)

// museumAt reports whether museum's link API answers without albumgate, and
// whether anything answered at all.
func museumAt(ctx context.Context, base *url.URL, ip netip.Addr) (found, answered bool) {
	a, err := ask(ctx, base, infoPath, ip, false)
	if err != nil {
		return false, false
	}
	if a.status != 401 || !strings.Contains(a.body, `"invalid token"`) {
		return false, true
	}
	marker, err := ask(ctx, base, markerPath, ip, false)
	return err != nil || !marker.isGate(), true
}

type target struct {
	base *url.URL
	ip   netip.Addr
}

func onPorts(host string, ports []string, ips []netip.Addr) (all []target) {
	for _, ip := range ips {
		for _, port := range ports {
			for _, scheme := range []string{"http", "https"} {
				for _, path := range []string{"", "/api"} {
					all = append(all, target{&url.URL{Scheme: scheme, Host: net.JoinHostPort(host, port), Path: path}, ip})
				}
			}
		}
	}
	return all
}

// probeTargets reads a --probe value: a full address, or a host to try common ports on.
func (s selftester) probeTargets(ctx context.Context, probe string) ([]target, error) {
	if !strings.Contains(probe, "://") {
		if probe == "" || strings.ContainsAny(probe, "/:") && !isAddr(probe) {
			return nil, errors.New("give a host name, an IP address, or a full address such as https://museum.example.com")
		}
		ips, err := s.addresses(ctx, probe)
		return onPorts(probe, s.ports, ips), err
	}
	u, err := url.Parse(probe)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Hostname() == "" {
		return nil, errors.New("the address must start with http:// or https:// and a host")
	}
	ips, err := s.addresses(ctx, u.Hostname())
	var all []target
	for _, ip := range ips {
		base := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimSuffix(u.Path, "/")}
		all = append(all, target{base, ip}, target{base.JoinPath("api"), ip})
	}
	return all, err
}

func isAddr(s string) bool { _, err := netip.ParseAddr(s); return err == nil }

func (s selftester) run(ctx context.Context, probes []string, out io.Writer) error {
	failed := false
	say := func(result, format string, args ...any) {
		failed = failed || result == "FAIL"
		fmt.Fprintf(out, "%-5s "+format+"\n", append([]any{result}, args...)...)
	}

	// Inside: can albumgate reach Ente?
	if a, err := ask(ctx, s.cfg.MuseumURL, "/ping", netip.Addr{}, true); err != nil || a.status != 200 {
		say("FAIL", "museum does not answer at %s; check ALBUMGATE_MUSEUM_URL", s.cfg.MuseumURL)
	} else {
		say("ok", "museum answers at %s", s.cfg.MuseumURL)
	}
	if a, err := ask(ctx, s.cfg.WebURL, "/", netip.Addr{}, true); err != nil || a.status != 200 {
		say("FAIL", "the albums web app does not answer at %s; check ALBUMGATE_WEB_URL", s.cfg.WebURL)
	} else {
		say("ok", "the albums web app answers at %s", s.cfg.WebURL)
	}

	// Outside: does the public address lead here?
	public := s.cfg.PublicURL
	ips, err := s.addresses(ctx, public.Hostname())
	if err != nil {
		say("FAIL", "public DNS does not know %s: %v", public.Hostname(), err)
	}
	api := public.JoinPath("api")
	reached := 0
	for _, ip := range ips {
		a, err := ask(ctx, api, markerPath, ip, true)
		switch {
		case err != nil:
			say("note", "%s at %s could not be reached from here, so it was not checked: %v", public, ip, err)
			continue
		case !a.isGate():
			say("FAIL", "%s at %s does not lead to albumgate (status %d)", api, ip, a.status)
		default:
			say("ok", "%s at %s leads to albumgate", public, ip)
		}
		reached++
	}
	if len(ips) > 0 && reached == 0 {
		say("FAIL", "%s could not be reached; if it works from mobile data, your router may not let you test it from home", public)
	}
	if s.cfg.AllowUnregistered {
		say("note", "ALBUMGATE_UNREGISTERED_LINKS is \"allow\": links you have not added are open to anyone")
	}

	// Around: is museum public some other way?
	ports := append([]string{cmp.Or(public.Port(), map[string]string{"http": "80", "https": "443"}[public.Scheme])}, s.ports...)
	targets := onPorts(public.Hostname(), ports, ips)
	for _, probe := range probes {
		more, err := s.probeTargets(ctx, probe)
		if err != nil {
			say("FAIL", "cannot check --probe %q: %v", probe, err)
		}
		targets = append(targets, more...)
	}
	found, answered := make([]bool, len(targets)), make([]bool, len(targets))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 32)
	for i, t := range targets {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			found[i], answered[i] = museumAt(ctx, t.base, t.ip)
		})
	}
	wg.Wait()
	bypass, open := false, 0
	seen := map[string]bool{}
	for i, t := range targets {
		if answered[i] {
			open++
		}
		if key := t.base.String() + t.ip.String(); found[i] && !seen[key] {
			seen[key], bypass = true, true
			say("FAIL", "bypass: museum answers at %s (%s) without albumgate", t.base, t.ip)
		}
	}
	if !bypass && open > 0 {
		say("ok", "no way around albumgate found (%d addresses tried, %d answered)", len(targets), open)
	}
	if failed {
		return errors.New("selftest failed")
	}
	fmt.Fprintln(out, "\nThis finds common mistakes; it is not proof. Also try your museum address from mobile data.")
	return nil
}
