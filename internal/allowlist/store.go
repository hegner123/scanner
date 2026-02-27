package allowlist

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	_ "modernc.org/sqlite"
)

// Store manages the allowlist SQLite database and an in-memory lookup map.
type Store struct {
	db      *sql.DB
	mu      sync.RWMutex
	allowed map[string]bool
}

const schema = `CREATE TABLE IF NOT EXISTS allowed (
    path     TEXT PRIMARY KEY,
    name     TEXT NOT NULL,
    note     TEXT NOT NULL DEFAULT '',
    added_at TEXT NOT NULL DEFAULT (datetime('now'))
);`

// Open opens (or creates) the allowlist database at dbPath and loads entries
// into an in-memory map for fast Contains lookups.
func Open(dbPath string) (*Store, error) {
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create allowlist dir: %w", err)
	}

	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open allowlist db: %w", err)
	}

	if _, err := db.Exec(schema); err != nil {
		closeErr := db.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("schema migration: %w (also close: %v)", err, closeErr)
		}
		return nil, fmt.Errorf("schema migration: %w", err)
	}

	s := &Store{db: db}
	if err := s.reload(); err != nil {
		closeErr := db.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("load allowlist: %w (also close: %v)", err, closeErr)
		}
		return nil, fmt.Errorf("load allowlist: %w", err)
	}

	return s, nil
}

// Add inserts or replaces an entry in the allowlist.
func (s *Store) Add(path, name, note string) error {
	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO allowed (path, name, note) VALUES (?, ?, ?)`,
		path, name, note,
	)
	if err != nil {
		return fmt.Errorf("allowlist add: %w", err)
	}
	return s.reload()
}

// Remove deletes an entry from the allowlist.
func (s *Store) Remove(path string) error {
	_, err := s.db.Exec(`DELETE FROM allowed WHERE path = ?`, path)
	if err != nil {
		return fmt.Errorf("allowlist remove: %w", err)
	}
	return s.reload()
}

// List returns all allowlist entries ordered by path.
func (s *Store) List() ([]Entry, error) {
	rows, err := s.db.Query(`SELECT path, name, note, added_at FROM allowed ORDER BY path`)
	if err != nil {
		return nil, fmt.Errorf("allowlist list: %w", err)
	}
	defer rows.Close()

	var entries []Entry
	for rows.Next() {
		var e Entry
		if err := rows.Scan(&e.Path, &e.Name, &e.Note, &e.AddedAt); err != nil {
			return nil, fmt.Errorf("allowlist scan row: %w", err)
		}
		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// Contains returns true if the given path is in the allowlist.
// Uses the in-memory map for fast lookups during scanning.
func (s *Store) Contains(path string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.allowed[path]
}

// AllowedPaths returns a copy of the in-memory allowed path set.
func (s *Store) AllowedPaths() map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cp := make(map[string]bool, len(s.allowed))
	for k, v := range s.allowed {
		cp[k] = v
	}
	return cp
}

// Close closes the underlying database connection.
func (s *Store) Close() error {
	return s.db.Close()
}

// reload reads all paths from the database into the in-memory map.
func (s *Store) reload() error {
	rows, err := s.db.Query(`SELECT path FROM allowed`)
	if err != nil {
		return err
	}
	defer rows.Close()

	m := make(map[string]bool)
	for rows.Next() {
		var p string
		if err := rows.Scan(&p); err != nil {
			return err
		}
		m[p] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}

	s.mu.Lock()
	s.allowed = m
	s.mu.Unlock()
	return nil
}
