package store

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Tests for dueSecrets itself: Sweep's state guard would hide a wrong or
// repeated candidate.

type candidate struct {
	id                       string
	answer, oneTime, hasFile bool
	expires                  int64
}

func selectDue(tb testing.TB, s *SQLite, now time.Time) []candidate {
	tb.Helper()
	rows, err := s.db.Query(dueSecrets, ms(now), ms(now.Add(-UploadWindow)))
	if err != nil {
		tb.Fatal(err)
	}
	defer rows.Close()
	var list []candidate
	for rows.Next() {
		var c candidate
		if err := rows.Scan(&c.id, &c.answer, &c.oneTime, &c.hasFile, &c.expires); err != nil {
			tb.Fatal(err)
		}
		list = append(list, c)
	}
	if err := rows.Err(); err != nil {
		tb.Fatal(err)
	}
	return list
}

func TestDueSecrets(t *testing.T) {
	s, _ := openStore(t)
	const hour = int64(3_600_000) // the upload window in ms
	now := ms(t0)
	want := map[string]candidate{}
	add := func(state string, age, left int64, due bool) {
		t.Helper()
		n := len(want)
		c := candidate{fmt.Sprintf("%s age=%d left=%d", state, age, left), n%2 == 0, n%3 == 0, state == "pending", now + left}
		var ephPub []byte
		if c.answer {
			ephPub = []byte("eph")
		}
		if _, err := s.db.Exec(`INSERT INTO secrets (id, state, verifier_hash, key_verifier_hash, status_hash,
			eph_pub, one_time, has_file, created_at, expires_at) VALUES (?, ?, x'00', x'00', x'00', ?, ?, ?, ?, ?)`,
			c.id, state, ephPub, c.oneTime, c.hasFile, now-age, c.expires); err != nil {
			t.Fatal(err)
		}
		if due {
			want[c.id] = c
		}
	}
	for _, age := range []int64{hour - 1, hour, hour + 1} {
		for _, left := range []int64{-1, 0, 1} {
			add("available", age, left, left <= 0)
			add("pending", age, left, left <= 0 || age >= hour)
			for _, state := range []string{"opened", "burned", "expired"} {
				add(state, age, left, false)
			}
		}
	}

	for _, got := range selectDue(t, s, t0) {
		if w, ok := want[got.id]; !ok || got != w {
			t.Errorf("got %+v, want %+v (due and not yet seen: %v)", got, w, ok)
		}
		delete(want, got.id)
	}
	for id := range want {
		t.Errorf("missing %s", id)
	}
}

// fillSecrets adds total secrets, due of them due at t0: nine in ten expired,
// the rest stalled uploads. Of the others, half are tombstones and half live,
// with one live secret in 50 still uploading.
func fillSecrets(tb testing.TB, s *SQLite, total, due int) {
	tb.Helper()
	if _, err := s.db.Exec(`WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i + 1 FROM n WHERE i + 1 < ?1),
		kinds AS (SELECT i, CASE WHEN i < ?2 THEN iif(i % 10 = 0, 'stalled', 'due')
			WHEN i % 2 = 0 THEN 'tombstone' WHEN i % 100 = 1 THEN 'uploading' ELSE 'live' END AS kind FROM n)
		INSERT INTO secrets (id, state, meta, verifier_hash, key_verifier_hash, status_hash, one_time, has_file, created_at, expires_at)
		SELECT printf('%022d', i),
			CASE kind WHEN 'tombstone' THEN 'expired' WHEN 'due' THEN 'available' WHEN 'live' THEN 'available' ELSE 'pending' END,
			zeroblob(200), zeroblob(32), zeroblob(32), zeroblob(32), 1, kind IN ('stalled', 'uploading'),
			?3 - iif(kind IN ('live', 'uploading'), 60000, 7200000),
			?3 + iif(kind IN ('due', 'tombstone'), -1, 1) * (1 + i % 80000000)
		FROM kinds`, total, due, ms(t0)); err != nil {
		tb.Fatal(err)
	}
}

// Finding due secrets must not read every secret, with or without statistics.
func TestDueSecretsUsesIndexes(t *testing.T) {
	s, _ := openStore(t)
	fillSecrets(t, s, 5000, 10)
	check := func(name string) {
		t.Helper()
		rows, err := s.db.Query("EXPLAIN QUERY PLAN "+dueSecrets, ms(t0), ms(t0.Add(-UploadWindow)))
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var plan strings.Builder
		for rows.Next() {
			var id, parent, unused int
			var detail string
			if err := rows.Scan(&id, &parent, &unused, &detail); err != nil {
				t.Fatal(err)
			}
			plan.WriteString(detail + "\n")
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		p := plan.String()
		if strings.Contains(p, "SCAN") || !strings.Contains(p, "secrets_live_expires_at") || !strings.Contains(p, "secrets_pending_created_at") {
			t.Errorf("%s: plan does not use both partial indexes:\n%s", name, p)
		}
		rows.Close() // frees the one connection
		var id, parent, unused int
		var detail string
		if err := s.db.QueryRow("EXPLAIN QUERY PLAN "+dueSince, "x", ms(t0), UploadWindow.Milliseconds()).Scan(&id, &parent, &unused, &detail); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(detail, "SEARCH") || !strings.Contains(detail, "(id=?)") {
			t.Errorf("%s: dueSince plan = %s", name, detail)
		}
	}
	check("without statistics")
	if _, err := s.db.Exec("ANALYZE"); err != nil {
		t.Fatal(err)
	}
	check("with statistics")
}

func BenchmarkDueSecrets(b *testing.B) {
	const total = 250_000
	for _, due := range []int{100, 50_000} {
		b.Run(fmt.Sprintf("due=%d", due), func(b *testing.B) {
			s, _ := openStore(b)
			fillSecrets(b, s, total, due)
			for b.Loop() {
				if n := len(selectDue(b, s, t0)); n != due {
					b.Fatalf("selected %d, want %d", n, due)
				}
			}
		})
	}
}
