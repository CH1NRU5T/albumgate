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
	"unicode"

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
);
CREATE TABLE IF NOT EXISTS passkeys (
	id BLOB PRIMARY KEY,
	email TEXT NOT NULL,
	handle BLOB NOT NULL, -- random, the same for all passkeys of an email
	data BLOB NOT NULL,
	created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS passkeys_email ON passkeys (email);
CREATE INDEX IF NOT EXISTS passkeys_handle ON passkeys (handle);
CREATE TABLE IF NOT EXISTS access_log (
	at INTEGER NOT NULL,
	link_id INTEGER, -- null for a sign-in or an unknown link
	email TEXT NOT NULL,
	action TEXT NOT NULL,
	ip TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS access_log_at ON access_log (at);`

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
	db.SetMaxOpenConns(4) // each one takes memory, and a flood would open hundreds
	db.SetMaxIdleConns(4)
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

// NormalizeEmail returns the lower-case form of a plain address. Only ASCII is
// accepted: other letters can look like, or turn into, someone else's address.
func NormalizeEmail(s string) (string, error) {
	if strings.ContainsFunc(s, func(c rune) bool { return c > unicode.MaxASCII }) {
		return "", errors.New("not an email address")
	}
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
	res, err := tx.Exec(`INSERT INTO links (token_hash, label, expires_at, created_at) VALUES (?, ?, ?, ?)`,
		hash(token), label, unix(expires), time.Now().Unix())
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

// SetExpiry changes when a link closes; the zero time means never.
func (s *Store) SetExpiry(id int64, expires time.Time) error {
	return changed(s.db.Exec(`UPDATE links SET expires_at = ? WHERE id = ?`, unix(expires), id))
}

func unix(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.Unix()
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

// KnownEmail reports whether the email may open any link right now, and whether
// some link lists the address itself and not just its domain.
func (s *Store) KnownEmail(email string) (known, listed bool, err error) {
	if email, err = NormalizeEmail(email); err != nil {
		return false, false, nil
	}
	now := time.Now().Unix()
	if known, err = s.exists(activeRule, now, email, domainRule(email)); err != nil {
		return false, false, err
	}
	listed, err = s.exists(activeRule, now, email, email)
	return known, listed, err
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
	return s.one(`SELECT email FROM sessions WHERE id_hash = ? AND expires_at > ?`, hash(id), time.Now().Unix())
}

// RecentSession is SessionEmail for sessions no older than maxAge.
func (s *Store) RecentSession(id string, maxAge time.Duration) (string, error) {
	now := time.Now()
	return s.one(`SELECT email FROM sessions WHERE id_hash = ? AND expires_at > ? AND created_at >= ?`,
		hash(id), now.Unix(), now.Add(-maxAge).Unix())
}

// one returns a single text value, or "" when there is no row.
func (s *Store) one(query string, args ...any) (v string, err error) {
	err = s.db.QueryRow(query, args...).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (s *Store) DeleteSession(id string) error {
	_, err := s.db.Exec(`DELETE FROM sessions WHERE id_hash = ?`, hash(id))
	return err
}

// Passkeys returns the passkeys of an email and the handle to register more under.
func (s *Store) Passkeys(email string) (handle []byte, data [][]byte, err error) {
	rows, err := s.db.Query(`SELECT handle, data FROM passkeys WHERE email = ? ORDER BY created_at`, email)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var d []byte
		if err := rows.Scan(&handle, &d); err != nil {
			return nil, nil, err
		}
		data = append(data, d)
	}
	if handle == nil {
		handle = make([]byte, 32)
		rand.Read(handle)
	}
	return handle, data, rows.Err()
}

func (s *Store) AddPasskey(email string, handle, id, data []byte) error {
	_, err := s.db.Exec(`INSERT INTO passkeys VALUES (?, ?, ?, ?, ?)`, id, email, handle, data, time.Now().Unix())
	return err
}

func (s *Store) UpdatePasskey(id, data []byte) error {
	return changed(s.db.Exec(`UPDATE passkeys SET data = ? WHERE id = ?`, data, id))
}

// PasskeyOwner returns the email behind a handle, or "".
func (s *Store) PasskeyOwner(handle []byte) (string, error) {
	return s.one(`SELECT email FROM passkeys WHERE handle = ? LIMIT 1`, handle)
}

func (s *Store) DeletePasskeys(email string) error {
	_, err := s.db.Exec(`DELETE FROM passkeys WHERE email = ?`, email)
	return err
}

type LogEntry struct {
	At                      time.Time
	Link, Email, Action, IP string // Link is the label, "" when there is none
}

// Log records an event and drops entries older than keep. A repeat within five
// minutes is skipped, so that reloading a page does not fill the log.
func (s *Store) Log(token, email, action, ip string, keep time.Duration) error {
	now := time.Now()
	if _, err := s.db.Exec(`DELETE FROM access_log WHERE at <= ?`, now.Add(-keep).Unix()); err != nil || keep <= 0 {
		return err
	}
	_, err := s.db.Exec(`WITH new(at, link_id, email, action, ip) AS (SELECT ?, (SELECT id FROM links WHERE token_hash = ?), ?, ?, ?)
		INSERT INTO access_log SELECT * FROM new WHERE NOT EXISTS (SELECT 1 FROM access_log l
			WHERE l.at > new.at - 300 AND l.link_id IS new.link_id AND l.email = new.email AND l.action = new.action AND l.ip = new.ip)`,
		now.Unix(), hash(token), email, action, ip)
	return err
}

// LogEntries returns the newest entries first.
func (s *Store) LogEntries(limit int) ([]LogEntry, error) {
	rows, err := s.db.Query(`SELECT at, coalesce(label, ''), email, action, ip FROM access_log
		LEFT JOIN links ON id = link_id ORDER BY at DESC, access_log.rowid DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var all []LogEntry
	for rows.Next() {
		var e LogEntry
		var at int64
		if err := rows.Scan(&at, &e.Link, &e.Email, &e.Action, &e.IP); err != nil {
			return nil, err
		}
		e.At = time.Unix(at, 0).UTC()
		all = append(all, e)
	}
	return all, rows.Err()
}
