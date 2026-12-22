package scan

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/saltbe-dev/gunter/internal/detect"
	"github.com/saltbe-dev/gunter/internal/findings"
)

// rule is a regular-expression check over source files.
type rule struct {
	ID        string
	Checklist string
	Title     string
	Severity  string
	Langs     []string // empty: every source language
	Re        *regexp.Regexp
	// Window, if > 0, is the number of following lines that must NOT match
	// Unless for the finding to count (for "X without Y" rules).
	Window      int
	Unless      *regexp.Regexp
	What, Why   string
	Fix         map[string]string // by language; "" = default
	NeedsReview bool
	Reliability bool
}

func (r *rule) applies(l string) bool {
	if l == "" || l == "env" {
		return false
	}
	if len(r.Langs) == 0 {
		return true
	}
	for _, x := range r.Langs {
		if x == l {
			return true
		}
	}
	return false
}

func (r *rule) fix(l string) string {
	if f, ok := r.Fix[l]; ok {
		return f
	}
	return r.Fix[""]
}

var rules = []*rule{
	{
		ID: "sql-concatenation", Checklist: "GA-04", Title: "SQL query built from strings", Severity: "high",
		Re:   regexp.MustCompile(`"\s*(?i:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^"\n]*"\s*\+|'\s*(?i:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^'\n]*'\s*\+|\b(Sprintf|format)\(\s*["'](?i:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*%[sdv]|` + "`" + `\s*(?i:SELECT|INSERT|UPDATE|DELETE)\b[^` + "`" + `]*\$\{|\bf["'](?i:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*\{|["'](?i:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*["']\s*%\s*[\w(]|["'](?i:SELECT|INSERT|UPDATE|DELETE)\b[^"'\n]*["']\.format\(`),
		What: "A SQL statement is built by joining strings with values.",
		Why:  "If any of those values comes from a user, they can change the query and read or alter the database.",
		Fix: map[string]string{
			"go": "rows, err := db.Query(\"SELECT id, name FROM products WHERE name = ?\", name) // or $1 for PostgreSQL",
			"js": "const rows = await db.query('SELECT id, name FROM products WHERE name = $1', [name]);",
			"py": "cur.execute(\"SELECT id, name FROM products WHERE name = %s\", (name,))",
			"":   "Use parameterised queries (placeholders) and pass values separately; allow-list identifiers such as column names.",
		},
	},
	{
		ID: "cors-wildcard", Checklist: "GA-18", Title: "CORS allows any origin", Severity: "medium",
		Re:   regexp.MustCompile(`(?i)Access-Control-Allow-Origin["']?\s*[,:]\s*["']\*["']|allow_origins\s*=\s*\[\s*["']\*["']|origin\s*:\s*["']\*["']|AllowAllOrigins\s*:\s*true|CORS_ORIGIN_ALLOW_ALL\s*=\s*True`),
		What: "CORS is configured to accept requests from any website.",
		Why:  "Any site the user visits can read responses from this API if they are not otherwise protected.",
		Fix: map[string]string{
			"go": "if allowed[r.Header.Get(\"Origin\")] { w.Header().Set(\"Access-Control-Allow-Origin\", r.Header.Get(\"Origin\")); w.Header().Add(\"Vary\", \"Origin\") }",
			"js": "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
			"py": "CORS(app, origins=[\"https://app.example.com\"], supports_credentials=True)",
			"":   "Allow only an explicit list of trusted origins.",
		},
	},
	{
		ID: "cors-reflected-origin", Checklist: "GA-18", Title: "CORS reflects the request origin", Severity: "high",
		Re:   regexp.MustCompile(`(?i)Access-Control-Allow-Origin["']?\s*,\s*[^)\n]*(Header\.Get\(\s*"Origin"\s*\)|headers\.origin|headers\[["']origin["']\]|request\.headers\.get\(["']Origin["']\))|origin\s*:\s*true\b`),
		What: "The API copies the request's Origin into Access-Control-Allow-Origin.",
		Why:  "Every website is then trusted, and with credentials it can act as the logged-in user and read the answers.",
		Fix: map[string]string{
			"go": "var allowed = map[string]bool{\"https://app.example.com\": true}\nif o := r.Header.Get(\"Origin\"); allowed[o] {\n\tw.Header().Set(\"Access-Control-Allow-Origin\", o)\n\tw.Header().Set(\"Access-Control-Allow-Credentials\", \"true\")\n\tw.Header().Add(\"Vary\", \"Origin\")\n}",
			"js": "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
			"":   "Compare the Origin with an allow-list before echoing it; never reflect it blindly.",
		},
	},
	{
		ID: "cookie-flags-js", Checklist: "GA-17", Title: "Cookie set without security flags", Severity: "medium", Langs: []string{"js"},
		Re: regexp.MustCompile(`\b(res|response|reply)\.(cookie|setCookie)\(`), Window: 4, Unless: regexp.MustCompile(`(?i)httpOnly\s*:\s*true`),
		What: "A cookie is set without HttpOnly (and probably without Secure and SameSite).",
		Why:  "Scripts injected into the page can read it, and it may travel over plain HTTP or with cross-site requests.",
		Fix:  map[string]string{"": "res.cookie('session', id, { httpOnly: true, secure: true, sameSite: 'lax', maxAge: 8 * 3600 * 1000 });"},
	},
	{
		ID: "tls-verify-disabled", Checklist: "GA-15", Title: "TLS certificate checks disabled", Severity: "high",
		Re:   regexp.MustCompile(`InsecureSkipVerify\s*:\s*true|verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0`),
		What: "Outbound HTTPS does not check certificates.",
		Why:  "Anyone on the network path can impersonate the server and read or change the traffic.",
		Fix:  map[string]string{"": "Remove the option; trust a private CA explicitly if needed (RootCAs / ca / verify=\"/path/ca.pem\")."},
	},
	{
		ID: "debug-mode", Checklist: "GA-01", Title: "Debug mode enabled", Severity: "medium",
		Re:   regexp.MustCompile(`(?m)^\s*DEBUG\s*=\s*True\b|\.run\([^)]*debug\s*=\s*True|app\.debug\s*=\s*True|gin\.SetMode\(gin\.DebugMode\)`),
		What: "The app is configured to run in debug mode.",
		Why:  "Debug pages show stack traces, settings and sometimes a console that runs code.",
		Fix:  map[string]string{"": "Read the flag from the environment and keep it off in production: DEBUG = os.environ.get(\"DEBUG\") == \"1\""},
	},
	{
		ID: "weak-password-hash", Checklist: "GA-07", Title: "Password hashed with a fast hash", Severity: "high",
		Re:   regexp.MustCompile(`(?i)(md5|sha1|sha256)[\w.]*\(\s*[^)\n]*pass(word|wd)?|pass(word|wd)?[^\n=]*=\s*[^\n]*\b(md5|sha1|sha256)\w*\(`),
		What: "A password seems to be hashed with MD5 or SHA (no work factor).",
		Why:  "Leaked hashes of this kind are cracked quickly with ordinary hardware.",
		Fix: map[string]string{
			"go": "hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost) // golang.org/x/crypto/bcrypt",
			"js": "const hash = await bcrypt.hash(password, 12);",
			"py": "from argon2 import PasswordHasher; hash = PasswordHasher().hash(password)",
			"":   "Use bcrypt, scrypt or Argon2id with a per-password salt.",
		},
		NeedsReview: true,
	},
	{
		ID: "eval-call", Checklist: "GA-03", Title: "Dynamic code execution", Severity: "medium", Langs: []string{"js", "py", "php", "rb"},
		Re:          regexp.MustCompile(`(?m)(^|[^.\w])(eval|exec)\s*\(\s*[a-zA-Z_]`),
		What:        "Code is evaluated from a variable.",
		Why:         "If the variable can be influenced by a user, they can run code on the server or in the browser.",
		Fix:         map[string]string{"": "Remove eval/exec; parse data with JSON.parse / json.loads or use an explicit dispatch table."},
		NeedsReview: true,
	},
	{
		ID: "jwt-none", Checklist: "GA-13", Title: "JWT accepted without a fixed algorithm", Severity: "high",
		Re:   regexp.MustCompile(`(?i)algorithms?\s*[:=]\s*\[?\s*["']none["']|verify_signature["']?\s*:\s*False|jwt\.decode\([^)\n]*verify\s*=\s*False`),
		What: "JWT signatures are not checked, or the 'none' algorithm is accepted.",
		Why:  "Anyone can forge a token and log in as any user.",
		Fix:  map[string]string{"": "Verify every token with a fixed algorithm: jwt.decode(token, key, algorithms=[\"HS256\"])"},
	},
	{
		ID: "xss-sink", Checklist: "GA-02", Title: "HTML inserted without escaping", Severity: "medium", Langs: []string{"js", "html", "go", "py"},
		Re:          regexp.MustCompile(`\.innerHTML\s*=\s*[^"'\s;]|dangerouslySetInnerHTML|v-html=|document\.write\(|template\.HTML\(\s*[a-zA-Z_]|\|\s*safe\b|mark_safe\(`),
		What:        "Content is written into the page as HTML.",
		Why:         "If it contains user input, an attacker can run scripts in other users' browsers.",
		Fix:         map[string]string{"": "Render as text (textContent, the framework's normal escaping); sanitize with a vetted library only when HTML is required."},
		NeedsReview: true,
	},
	{
		ID: "ssrf-user-url", Checklist: "GA-16", Title: "Server fetches a URL from the request", Severity: "high",
		Re:   regexp.MustCompile(`http\.Get\(\s*r\.(URL\.Query\(\)\.Get|FormValue|PostFormValue)\(|requests\.(get|post)\(\s*request\.(args|form|json)|fetch\(\s*req\.(query|body|params)\.|axios\.(get|post)\(\s*req\.(query|body|params)\.`),
		What: "The server requests a URL that comes straight from the client.",
		Why:  "Attackers can make the server reach internal services or cloud metadata (169.254.169.254).",
		Fix:  map[string]string{"": "Parse the URL, allow only known hosts, resolve the name and refuse private, loopback and link-local addresses, and do not follow redirects."},
	},
	{
		ID: "sql-error-leak", Checklist: "GA-15", Title: "Database errors returned to the client", Severity: "low", Langs: []string{"go"},
		Re:   regexp.MustCompile(`http\.Error\([^)\n]*err\.Error\(\)`),
		What: "Internal error messages are sent in HTTP responses.",
		Why:  "They reveal queries, paths and versions that help an attacker.",
		Fix:  map[string]string{"": "log.Printf(\"query failed: %v\", err); http.Error(w, \"internal error\", http.StatusInternalServerError)"},
	},
	{
		ID: "no-http-timeout", Checklist: "GA-09", Title: "HTTP server without timeouts", Severity: "low", Langs: []string{"go"}, Reliability: true,
		Re:   regexp.MustCompile(`http\.(ListenAndServe|Serve)\(`),
		What: "The HTTP server runs without read or write timeouts.",
		Why:  "Slow clients can hold connections open and exhaust the server (reliability).",
		Fix:  map[string]string{"": "srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 60 * time.Second}"},
	},
}

// runRules applies the regex rules to one file.
func runRules(f File, out *[]findings.Finding) {
	l := lang(f.Rel)
	lines := strings.Split(string(f.Data), "\n")
	for _, r := range rules {
		if !r.applies(l) {
			continue
		}
		for _, loc := range r.Re.FindAllIndex(f.Data, -1) {
			n := lineOf(f.Data, loc[0])
			if r.Window > 0 {
				end := n + r.Window
				if end > len(lines) {
					end = len(lines)
				}
				if r.Unless.MatchString(strings.Join(lines[n-1:end], "\n")) {
					continue
				}
			}
			text := lineText(f.Data, n)
			if isComment(text) {
				continue
			}
			*out = append(*out, findings.Finding{
				ID:        findings.Fingerprint(r.ID, f.Rel, text),
				Checklist: r.Checklist, Rule: r.ID, Title: r.Title, Severity: r.Severity,
				Reliability: r.Reliability, Source: findings.SourceStatic,
				File: f.Rel, Line: n,
				What: r.What, Why: r.Why,
				Evidence:    fmt.Sprintf("%s:%d: %s", f.Rel, n, excerpt(text)),
				Fix:         r.fix(l),
				NeedsReview: r.NeedsReview,
			})
		}
	}
}

func isComment(s string) bool {
	return strings.HasPrefix(s, "//") || strings.HasPrefix(s, "#") || strings.HasPrefix(s, "*") || strings.HasPrefix(s, "/*")
}

// excerpt is a safe, short version of a source line: secrets redacted.
func excerpt(s string) string {
	red, _ := detect.Redact(s)
	if len(red) > 200 {
		red = red[:200] + "…"
	}
	return red
}
