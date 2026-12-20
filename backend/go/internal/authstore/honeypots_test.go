package authstore

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestHoneypotsMigration(t *testing.T) {
	dir, e := filepath.Abs("../../../../database/migrations")
	if e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(t.TempDir(), "app.sqlite")
	for i := 0; i < 2; i++ {
		applied, e := Migrate(context.Background(), file, dir)
		if e != nil || i == 1 && len(applied) > 0 {
			t.Fatal(applied, e)
		}
	}
	db, e := sql.Open("sqlite", file)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	b, e := os.ReadFile(filepath.Join(dir, "014_add_honeypots.sql"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = db.Exec(string(b)); e != nil {
		t.Fatal(e)
	}
	var n int
	e = db.QueryRow("SELECT count(*) FROM navigation_modules m JOIN navigation_categories c ON m.category_id=c.id WHERE c.name='Sécurité' AND m.module_key='honeypots' AND m.route='/honeypots'").Scan(&n)
	if e != nil || n != 1 {
		t.Fatal(n, e)
	}
}
