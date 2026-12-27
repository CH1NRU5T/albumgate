// albumgate: access control for self-hosted Ente share links.
package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/CH1NRU5T/albumgate/internal/gate"
	"github.com/CH1NRU5T/albumgate/internal/store"
)

const usage = `usage:
  albumgate serve
  albumgate healthcheck
  albumgate selftest [--probe HOST|URL]...
  albumgate link add [URL] [--label NAME] [--allow EMAIL|*@DOMAIN]... [--expires YYYY-MM-DD]
  albumgate link list
  albumgate link allow ID EMAIL|*@DOMAIN...
  albumgate link deny ID EMAIL|*@DOMAIN...
  albumgate link enable|disable ID
  albumgate link expire ID YYYY-MM-DD|never

Without a URL, "link add" asks for it, which keeps the album key out of your shell history.`

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout, os.Getenv); err != nil {
		fmt.Fprintln(os.Stderr, "albumgate:", err)
		os.Exit(1)
	}
}

func run(args []string, in io.Reader, out io.Writer, getenv func(string) string) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "serve":
		return serve(getenv)
	case "healthcheck":
		return healthcheck(getenv)
	case "selftest":
		return selftest(args[1:], out, getenv)
	case "link":
		s, err := store.Open(dataDir(getenv))
		if err != nil {
			return err
		}
		defer s.Close()
		return link(s, args[1:], in, out)
	}
	return errors.New(usage)
}

func serve(getenv func(string) string) error {
	c, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	s, err := store.Open(dataDir(getenv))
	if err != nil {
		return err
	}
	defer s.Close()
	// No read or write timeout: they would cut long uploads and downloads.
	srv := &http.Server{Addr: c.listen, Handler: gate.New(c.gate, s), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 64 << 10, IdleTimeout: 2 * time.Minute}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		srv.Shutdown(grace)
		close(stopped)
	}()
	log.Printf("albumgate for %s listening on %s", c.gate.PublicURL, c.listen)
	l, err := net.Listen("tcp", c.listen)
	if err != nil {
		return err
	}
	if err := srv.Serve(&limitListener{Listener: l, slots: make(chan struct{}, maxConns)}); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-stopped
	return nil
}

// Each connection takes about 50 KB, and the install files allow 128 MB in all.
const maxConns = 1200

// limitListener makes connections beyond its slots wait.
type limitListener struct {
	net.Listener
	slots chan struct{}
}

type limitConn struct {
	net.Conn
	free func()
}

func (c limitConn) Close() error { defer c.free(); return c.Conn.Close() }

func (l *limitListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.slots <- struct{}{}
	return limitConn{c, sync.OnceFunc(func() { <-l.slots })}, nil
}

func healthcheck(getenv func(string) string) error {
	listen := getenv("ALBUMGATE_LISTEN")
	if listen == "" {
		listen = ":8000"
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		return err
	}
	client := http.Client{Timeout: 5 * time.Second}
	res, err := client.Get("http://127.0.0.1:" + port + "/healthz")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return errors.New(res.Status)
	}
	return nil
}

func selftest(args []string, out io.Writer, getenv func(string) string) error {
	var probes []string
	fs := flag.NewFlagSet("selftest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Func("probe", "", func(v string) error { probes = append(probes, v); return nil })
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return errors.New(usage)
	}
	c, err := loadConfig(getenv)
	if err != nil {
		return err
	}
	return selftester{c.gate, commonPorts, publicLookup}.run(context.Background(), probes, out)
}

func link(s *store.Store, args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch cmd, rest := args[0], args[1:]; {
	case cmd == "add":
		return linkAdd(s, rest, in, out)
	case cmd == "list" && len(rest) == 0:
		return linkList(s, out)
	case (cmd == "enable" || cmd == "disable") && len(rest) == 1:
		id, err := linkID(rest[0])
		if err != nil {
			return err
		}
		if err := s.SetEnabled(id, cmd == "enable"); err != nil {
			return fmt.Errorf("link %d: %w", id, err)
		}
		fmt.Fprintf(out, "Link %d %sd.\n", id, cmd)
		return nil
	case cmd == "expire" && len(rest) == 2:
		id, err := linkID(rest[0])
		if err != nil {
			return err
		}
		until, err := gate.ParseExpiry(strings.TrimPrefix(rest[1], "never"))
		if err != nil {
			return err
		}
		if err := s.SetExpiry(id, until); err != nil {
			return fmt.Errorf("link %d: %w", id, err)
		}
		fmt.Fprintf(out, "Link %d: last day is %s.\n", id, rest[1])
		return nil
	case (cmd == "allow" || cmd == "deny") && len(rest) >= 2:
		id, err := linkID(rest[0])
		if err != nil {
			return err
		}
		for _, rule := range rest[1:] {
			if err := changeRule(s, cmd, id, rule, out); err != nil {
				return err
			}
		}
		return nil
	}
	return errors.New(usage)
}

func linkID(s string) (int64, error) {
	id, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%q is not a link ID; see \"albumgate link list\"", s)
	}
	return id, nil
}

func changeRule(s *store.Store, cmd string, id int64, rule string, out io.Writer) error {
	if cmd == "allow" {
		if err := s.Allow(id, rule); err != nil {
			return fmt.Errorf("link %d: %w", id, err)
		}
		fmt.Fprintf(out, "Link %d: allowed %s.\n", id, rule)
		return nil
	}
	err := s.Deny(id, rule)
	domain, domErr := coveringRule(s, id, rule)
	if domErr != nil {
		return domErr
	}
	if err != nil {
		if domain != "" {
			return fmt.Errorf("link %d: %s is still allowed by the rule %s", id, rule, domain)
		}
		return fmt.Errorf("link %d: %s: %w", id, rule, err)
	}
	fmt.Fprintf(out, "Link %d: removed %s.\n", id, rule)
	if domain != "" {
		fmt.Fprintf(out, "Warning: %s is still allowed by the rule %s.\n", rule, domain)
	}
	return nil
}

// coveringRule finds a domain rule that still lets the email in.
func coveringRule(s *store.Store, id int64, email string) (string, error) {
	links, err := s.Links()
	if err != nil {
		return "", err
	}
	_, domain, _ := strings.Cut(strings.ToLower(strings.TrimSpace(email)), "@")
	for _, l := range links {
		if l.ID == id && slices.Contains(l.Allow, "*@"+domain) {
			return "*@" + domain, nil
		}
	}
	return "", nil
}

func linkAdd(s *store.Store, args []string, in io.Reader, out io.Writer) error {
	var raw, label, expires string
	var allow []string
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		raw, args = args[0], args[1:]
	}
	fs := flag.NewFlagSet("link add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&label, "label", "Untitled", "")
	fs.StringVar(&expires, "expires", "", "")
	fs.Func("allow", "", func(v string) error {
		allow = append(allow, strings.Split(v, ",")...)
		return nil
	})
	if err := fs.Parse(args); err != nil || fs.NArg() > 0 {
		return errors.New(usage)
	}
	if raw == "" {
		fmt.Fprint(out, "Paste the share link: ")
		raw, _ = bufio.NewReader(in).ReadString('\n')
	}
	token, err := gate.ShareToken(raw)
	if err != nil {
		return err
	}
	until, err := gate.ParseExpiry(expires)
	if err != nil {
		return err
	}
	id, err := s.AddLink(token, label, until, allow)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Link %d added. The part after # is the album key; it was ignored and never stored.\n", id)
	if len(allow) == 0 {
		fmt.Fprintf(out, "Nobody can open it yet. Next: albumgate link allow %d EMAIL\n", id)
	}
	return nil
}

func linkList(s *store.Store, out io.Writer) error {
	links, err := s.Links()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tLABEL\tSTATE\tEXPIRES\tALLOWED")
	for _, l := range links {
		state, expires := "on", "never"
		if !l.Enabled {
			state = "off"
		}
		if !l.Expires.IsZero() {
			expires = gate.LastDay(l.Expires)
			if !time.Now().Before(l.Expires) {
				state = "expired"
			}
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\n", l.ID, l.Label, state, expires, strings.Join(l.Allow, ", "))
	}
	return w.Flush()
}
