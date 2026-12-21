package main

import (
	"database/sql"
	"fmt"
	"net/http"
)

func handler(db *sql.DB, r *http.Request) {
	id := r.URL.Query().Get("id")
	// ruleid: go-sqli-string-building
	db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", id))
	// ruleid: go-sqli-string-building
	db.ExecContext(r.Context(), "DELETE FROM t WHERE id = "+id)
	// ok: go-sqli-string-building
	db.Query("SELECT * FROM users WHERE id = $1", id)
	// ok: go-sqli-string-building
	fmt.Println(fmt.Sprintf("id %s", id))
}
