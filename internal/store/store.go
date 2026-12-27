// Package store keeps links, their allow lists and sessions in SQLite. Every
// lookup reads the database, so changes apply to the next request.
package store

import (
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"
)

var (
	ErrNotFound  = errors.New("not found")
	ErrDuplicate = errors.New("this link is already registered")
)

const schema = `
CREATE TABLE IF NOT EXISTS links (
	id INTEGER PRIMARY KEY,
	token_hash BLOB NOT NULL UNIQUE,
	label TEXT NOT NULL,
	enabled INTEGER NOT NULL DEFAULT 1,
	expires_at INTEGER NOT NULL, -- unix seconds, 0 for never
	created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS link_rules (
	link_id INTEGER NOT NULL REFERENCES links(id) ON DELETE CASCADE,
	value TEXT NOT NULL, -- "ann@x.com" or "*@x.com"
	PRIMARY KEY (link_id, value)
);
CREATE TABLE IF NOT EXISTS sessions (
	id_hash BLOB PRIMARY KEY,
	email TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	expires_at INTEGER NOT NULL
);`

type Store struct{ db *sql.DB }

type Link struct {
	ID      int64
	Label   string
	Enabled bool
	Expires time.Time // zero for never
	Allow   []string
}

func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "albumgate.db")
	// SQLite gives its side files the mode of the main file.
	f, err := os.OpenFile(path, os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	f.Close()
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	return &Store{db}, nil
}

func (s *Store) Close() error { return s.db.Close() }

func hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// NormalizeEmail returns the lower-case form of a plain address.
func NormalizeEmail(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	a, err := mail.ParseAddress(s)
	if err != nil || a.Address != s || len(s) > 254 {
		return "", errors.New("not an email address")
	}
	return s, nil
}

func normalizeRule(s string) (string, error) {
	s = strings.TrimSpace(s)
	if domain, ok := strings.CutPrefix(s, "*@"); ok {
		e, err := NormalizeEmail("x@" + domain)
		if err != nil {
			return "", fmt.Errorf("%q is not a valid domain rule", s)
		}
		return "*" + strings.TrimPrefix(e, "x"), nil
	}
	e, err := NormalizeEmail(s)
	if err != nil || strings.HasPrefix(e, "*") {
		return "", fmt.Errorf("%q is not an email address or *@domain", s)
	}
	return e, nil
}

func domainRule(email string) string { return "*" + email[strings.LastIndex(email, "@"):] }

func (s *Store) AddLink(token, label string, expires time.Time, allow []string) (int64, error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var exp int64
	if !expires.IsZero() {
		exp = expires.Unix()
	}
	res, err := tx.Exec(`INSERT INTO links (token_hash, label, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		hash(token), label, exp, time.Now().Unix())
	if e := (*sqlite.Error)(nil); errors.As(err, &e) && e.Code() == sqlite3.SQLITE_CONSTRAINT_UNIQUE {
		return 0, ErrDuplicate
	}
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	for _, rule := range allow {
		if rule, err = normalizeRule(rule); err != nil {
			return 0, err
		}
		if _, err := tx.Exec(`INSERT OR IGNORE INTO link_rules VALUES (?, ?)`, id, rule); err != nil {
			return 0, err
		}
	}
	return id, tx.Commit()
}

// changed turns an update that touched no row into ErrNotFound.
func changed(res sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return ErrNotFound
}

func (s *Store) Allow(id int64, rule string) error {
	rule, err := normalizeRule(rule)
	if err != nil {
		return err
	}
	return changed(s.db.Exec(`INSERT INTO link_rules SELECT id, ? FROM links WHERE id = ?
		ON CONFLICT DO UPDATE SET value = excluded.value`, rule, id))
}

func (s *Store) Deny(id int64, rule string) error {
	rule, err := normalizeRule(rule)
	if err != nil {
		return err
	}
	return changed(s.db.Exec(`DELETE FROM link_rules WHERE link_id = ? AND value = ?`, id, rule))
}

func (s *Store) SetEnabled(id int64, enabled bool) error {
	return changed(s.db.Exec(`UPDATE links SET enabled = ? WHERE id = ?`, enabled, id))
}

func (s *Store) Links() ([]Link, error) {
	rows, err := s.db.Query(`SELECT id, label, enabled, expires_at, coalesce(value, '')
		FROM links LEFT JOIN link_rules ON link_id = id ORDER BY id, value`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var links []Link
	for rows.Next() {
		var l Link
		var exp int64
		var rule string
		if err := rows.Scan(&l.ID, &l.Label, &l.Enabled, &exp, &rule); err != nil {
			return nil, err
		}
		if len(links) == 0 || links[len(links)-1].ID != l.ID {
			if exp != 0 {
				l.Expires = time.Unix(exp, 0)
			}
			links = append(links, l)
		}
		if rule != "" {
			last := &links[len(links)-1]
			last.Allow = append(last.Allow, rule)
		}
	}
	return links, rows.Err()
}

func (s *Store) exists(query string, args ...any) (ok bool, err error) {
	err = s.db.QueryRow(`SELECT EXISTS(`+query+`)`, args...).Scan(&ok)
	return ok, err
}

// Registered reports whether the token belongs to a known link, in any state.
func (s *Store) Registered(token string) (bool, error) {
	return s.exists(`SELECT 1 FROM links WHERE token_hash = ?`, hash(token))
}

const activeRule = `SELECT 1 FROM links JOIN link_rules ON link_id = id
	WHERE enabled AND (expires_at = 0 OR expires_at > ?) AND value IN (?, ?)`

// Allowed reports whether a signed-in email may open the link right now.
func (s *Store) Allowed(token, email string) (bool, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return false, nil
	}
	return s.exists(activeRule+` AND token_hash = ?`, time.Now().Unix(), email, domainRule(email), hash(token))
}

// KnownEmail reports whether the email may open any link right now.
func (s *Store) KnownEmail(email string) (bool, error) {
	email, err := NormalizeEmail(email)
	if err != nil {
		return false, nil
	}
	return s.exists(activeRule, time.Now().Unix(), email, domainRule(email))
}

func (s *Store) CreateSession(email string, ttl time.Duration) (string, error) {
	now := time.Now()
	if _, err := s.db.Exec(`DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		return "", err
	}
	id := rand.Text() + rand.Text()
	_, err := s.db.Exec(`INSERT INTO sessions VALUES (?, ?, ?, ?)`, hash(id), email, now.Unix(), now.Add(ttl).Unix())
	return id, err
}

// SessionEmail returns the email of a live session, or "".
func (s *Store) SessionEmail(id string) (string, error) {
	var email string
	err := s.db.QueryRow(`SELECT email FROM sessions WHERE id_hash = ? AND expires_at > ?`, hash(id), time.Now().Unix()).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return email, err
}

func (s *Store) DeleteSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id_hash = ?`, hash(id))
	return err
}
