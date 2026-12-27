// Package mailer sends sign-in codes over SMTP.
package mailer

import (
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/smtp"
	"time"
)

type Mailer struct {
	Host, Port     string
	User, Password string // optional
	From           string // address, or "Name <address>"
	Site           string // shown in the message
	timeout        time.Duration
}

func (m Mailer) SendCode(to, code string) error {
	from, err := mail.ParseAddress(m.From)
	if err != nil {
		return fmt.Errorf("sender address: %w", err)
	}
	if m.timeout == 0 {
		m.timeout = 30 * time.Second
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(m.Host, m.Port), m.timeout)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(m.timeout))

	tlsConfig := &tls.Config{ServerName: m.Host}
	secure := m.Port == "465" // TLS from the first byte; other ports upgrade
	if secure {
		conn = tls.Client(conn, tlsConfig)
	}
	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		return err
	}
	if ok, _ := c.Extension("STARTTLS"); ok && !secure {
		if err := c.StartTLS(tlsConfig); err != nil {
			return err
		}
		secure = true
	}
	if m.User != "" {
		if !secure {
			return errors.New("the SMTP server does not offer TLS, so the password was not sent")
		}
		if err := c.Auth(smtp.PlainAuth("", m.User, m.Password, m.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "From: %s\r\nTo: <%s>\r\nSubject: %s is your sign-in code\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"+
		"Your sign-in code for %s is:\r\n\r\n    %s\r\n\r\nIt works for 10 minutes. If you did not ask for it, ignore this email.\r\n",
		from, to, code, time.Now().Format(time.RFC1123Z), rand.Text(), m.Host, m.Site, code)
	if err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
