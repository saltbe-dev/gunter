// Command vulnapp is a deliberately vulnerable web app for Gunter's tests.
// Do not deploy it.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
)

type app struct {
	db       *DB
	mu       sync.Mutex
	sessions map[string]string
}

func (a *app) currentUser(r *http.Request) string {
	c, err := r.Cookie("session")
	if err != nil {
		return ""
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.sessions[c.Value]
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// cors reflects any Origin and allows credentials.
func cors(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if o := r.Header.Get("Origin"); o != "" {
			w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
		next.ServeHTTP(w, r)
	})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	user, pass := r.FormValue("user"), r.FormValue("password")
	rows, err := a.db.Query("SELECT name FROM users WHERE name = ? AND password = ?", user, pass)
	if err != nil || len(rows) == 0 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	b := make([]byte, 16)
	rand.Read(b)
	sid := hex.EncodeToString(b)
	a.mu.Lock()
	a.sessions[sid] = user
	a.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: sid, Path: "/"})
	writeJSON(w, map[string]string{"user": user})
}

func (a *app) products(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := a.db.Query("SELECT id, name, price FROM products WHERE name = '" + name + "'")
	if err != nil {
		http.Error(w, "SQL syntax error: "+err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, rows)
}

func (a *app) order(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == "" {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	id := r.PathValue("id")
	rows, err := a.db.Query("SELECT id, owner, item, total FROM orders WHERE id = ?", id)
	if err != nil || len(rows) == 0 {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	writeJSON(w, rows[0])
}

func (a *app) profile(w http.ResponseWriter, r *http.Request) {
	user := a.currentUser(r)
	if user == "" {
		http.Error(w, "login required", http.StatusUnauthorized)
		return
	}
	a.db.Update("users", "name", user, "email", r.FormValue("email"))
	writeJSON(w, map[string]string{"ok": "updated"})
}

func (a *app) fetch(w http.ResponseWriter, r *http.Request) {
	resp, err := http.Get(r.URL.Query().Get("url"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	io.Copy(w, io.LimitReader(resp.Body, 1<<16))
}

func main() {
	listen := flag.String("listen", "127.0.0.1:0", "address")
	flag.Parse()
	a := &app{db: newDB(), sessions: map[string]string{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /login", a.login)
	mux.HandleFunc("GET /api/products", a.products)
	mux.HandleFunc("GET /api/orders/{id}", a.order)
	mux.HandleFunc("POST /api/profile", a.profile)
	mux.HandleFunc("GET /api/fetch", a.fetch)
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "vulnapp") })
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "vulnapp listening on http://%s\n", ln.Addr())
	http.Serve(ln, cors(mux))
}
