package store

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestSetExpiry(t *testing.T) {
	s, _ := open(t)
	id := add(t, s, "TOKENAAAAA", time.Now().Add(-time.Hour), "ann@x.com")
	must(t, s.SetExpiry(id, time.Time{}))
	if !allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("an expired link cannot be revived")
	}
	must(t, s.SetExpiry(id, time.Now().Add(-time.Second)))
	if allowed(t, s, "TOKENAAAAA", "ann@x.com") {
		t.Fatal("still open after expiry")
	}
	if err := s.SetExpiry(99, time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing link: %v", err)
	}
}

func TestRecentSession(t *testing.T) {
	s, _ := open(t)
	id, err := s.CreateSession("ann@x.com", time.Hour)
	must(t, err)
	if got, _ := s.RecentSession(id, time.Minute); got != "ann@x.com" {
		t.Fatalf("got %q", got)
	}
	if got, _ := s.RecentSession(id, -time.Second); got != "" {
		t.Fatal("old sign-in counted as recent")
	}
}

func TestLog(t *testing.T) {
	s, _ := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com")
	const keep = time.Hour
	must(t, s.Log("TOKENAAAAA", "ann@x.com", "open", "203.0.113.9", keep))
	must(t, s.Log("TOKENAAAAA", "ann@x.com", "open", "203.0.113.9", keep)) // a reload
	must(t, s.Log("TOKENAAAAA", "bob@x.com", "refused", "203.0.113.9", keep))
	must(t, s.Log("UNKNOWN123", "bob@x.com", "refused", "203.0.113.9", keep))
	must(t, s.Log("", "ann@x.com", "sign_in", "203.0.113.9", keep))
	got, err := s.LogEntries(10)
	must(t, err)
	if len(got) != 4 {
		t.Fatalf("%d entries: %+v", len(got), got)
	}
	if got[0].Action != "sign_in" || got[0].Link != "" || got[1].Link != "" || got[2].Link != "Trip" || got[3].Email != "ann@x.com" ||
		got[3].IP != "203.0.113.9" || time.Since(got[3].At) > time.Minute {
		t.Fatalf("%+v", got)
	}
	if got, _ := s.LogEntries(2); len(got) != 2 {
		t.Fatalf("limit ignored: %d", len(got))
	}
	// Old entries go when a new one is written.
	_, err = s.db.Exec(`UPDATE access_log SET at = at - 7200`)
	must(t, err)
	must(t, s.Log("TOKENAAAAA", "ann@x.com", "open", "203.0.113.9", keep))
	if got, _ := s.LogEntries(10); len(got) != 1 {
		t.Fatalf("retention: %d entries", len(got))
	}
	must(t, s.Log("TOKENAAAAA", "new@x.com", "open", "203.0.113.9", 0))
	if got, _ := s.LogEntries(10); len(got) != 0 {
		t.Fatalf("turning the log off kept %d entries", len(got))
	}
}

func TestPasskeys(t *testing.T) {
	s, _ := open(t)
	handle, keys, err := s.Passkeys("ann@x.com")
	must(t, err)
	if len(handle) != 32 || len(keys) != 0 {
		t.Fatalf("%x %d", handle, len(keys))
	}
	must(t, s.AddPasskey("ann@x.com", handle, []byte("id1"), []byte("data1")))
	again, keys, err := s.Passkeys("ann@x.com")
	must(t, err)
	if !bytes.Equal(again, handle) || len(keys) != 1 || string(keys[0]) != "data1" {
		t.Fatalf("%x %q", again, keys)
	}
	must(t, s.UpdatePasskey([]byte("id1"), []byte("data2")))
	if email, _ := s.PasskeyOwner(handle); email != "ann@x.com" {
		t.Fatalf("owner %q", email)
	}
	if email, err := s.PasskeyOwner([]byte("nobody")); email != "" || err != nil {
		t.Fatalf("%q %v", email, err)
	}
	if err := s.AddPasskey("eve@x.com", []byte("h"), []byte("id1"), []byte("x")); err == nil {
		t.Fatal("eve took over ann's passkey")
	}
	other, _, _ := s.Passkeys("bob@x.com")
	if bytes.Equal(other, handle) {
		t.Fatal("shared handle")
	}
	must(t, s.DeletePasskeys("ann@x.com"))
	if email, _ := s.PasskeyOwner(handle); email != "" {
		t.Fatal("passkey survived removal")
	}
}

// The Kelvin sign lower-cases to a plain k, so another mailbox at a sign-in
// provider could pass for ann's.
func TestLookalikeEmails(t *testing.T) {
	for _, s := range []string{"\u212Aim@x.com", "kim@\u212A.com", "ann@x\u3002com", "\u0430nn@x.com"} {
		if got, err := NormalizeEmail(s); err == nil {
			t.Errorf("%q became %q", s, got)
		}
	}
}

func TestListedEmail(t *testing.T) {
	s, _ := open(t)
	add(t, s, "TOKENAAAAA", time.Time{}, "ann@x.com", "*@x.com")
	for email, want := range map[string][2]bool{"ann@x.com": {true, true}, "bob@x.com": {true, false}, "ann@y.com": {}} {
		if known, listed, err := s.KnownEmail(email); err != nil || known != want[0] || listed != want[1] {
			t.Errorf("%s: %v %v %v", email, known, listed, err)
		}
	}
}
