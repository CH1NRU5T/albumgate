package mailer

import (
	"bufio"
	"net"
	"net/mail"
	"strings"
	"testing"
	"time"
)

// fakeSMTP accepts one message and returns the commands and data it received.
func fakeSMTP(t *testing.T) (port string, got chan string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		say := func(s string) { c.Write([]byte(s + "\r\n")) }
		say("220 test")
		var all strings.Builder
		in := bufio.NewScanner(c)
		data := false
		for in.Scan() {
			line := in.Text()
			all.WriteString(line + "\n")
			switch {
			case data && line == ".":
				data = false
				say("250 ok")
			case data:
			case strings.HasPrefix(line, "DATA"):
				data = true
				say("354 go")
			case strings.HasPrefix(line, "QUIT"):
				say("221 bye")
				got <- all.String()
				return
			default:
				say("250 ok")
			}
		}
	}()
	_, port, _ = net.SplitHostPort(l.Addr().String())
	return port, got
}

func TestSendCode(t *testing.T) {
	port, got := fakeSMTP(t)
	m := Mailer{Host: "127.0.0.1", Port: port, From: "Album <gate@x.com>", Site: "photos.example.com"}
	if err := m.SendCode("ann@y.com", "012345"); err != nil {
		t.Fatal(err)
	}
	all := <-got
	if !strings.Contains(all, "MAIL FROM:<gate@x.com>") || !strings.Contains(all, "RCPT TO:<ann@y.com>") {
		t.Fatalf("envelope: %s", all)
	}
	_, data, _ := strings.Cut(all, "DATA\n")
	msg, err := mail.ReadMessage(strings.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"Date", "Message-Id", "From", "To"} {
		if msg.Header.Get(h) == "" {
			t.Errorf("no %s header", h)
		}
	}
	if !strings.Contains(msg.Header.Get("Subject"), "012345") || !strings.Contains(data, "photos.example.com") {
		t.Errorf("message: %s", data)
	}
}

// A password must never cross the network in clear text.
func TestNoPasswordWithoutTLS(t *testing.T) {
	port, _ := fakeSMTP(t)
	m := Mailer{Host: "127.0.0.1", Port: port, User: "u", Password: "hunter2", From: "gate@x.com"}
	err := m.SendCode("ann@y.com", "012345")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("err = %v", err)
	}
}

func TestSilentServerTimesOut(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	defer l.Close()
	_, port, _ := net.SplitHostPort(l.Addr().String())
	m := Mailer{Host: "127.0.0.1", Port: port, From: "gate@x.com", timeout: 100 * time.Millisecond}
	if err := m.SendCode("ann@y.com", "1"); err == nil {
		t.Fatal("no error")
	}
}
