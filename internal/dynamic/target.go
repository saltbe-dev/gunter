// Package dynamic runs Gunter's dynamic tests (Phase 4) against targets the
// user controls, and nothing else:
//
//   - localhost (by name or loopback IP literal);
//   - the session's own containers, as declared by Brine;
//   - domains the user verified with a DNS TXT record or a file under
//     /.well-known/.
//
// Any other host gets passive checks only: a plain GET of the given URL,
// no payloads, no forged headers. Production targets are read-only; tests
// that write run only on local or staging targets, each after an explicit
// approval. Every request goes through a guard that locks the scope, pins
// the addresses resolved when the target was authorized, refuses redirects
// out of scope and enforces Gunter's own rate limit.
package dynamic

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
)

// Authorization levels.
const (
	AuthLocal      = "localhost"
	AuthContainer  = "session-container"
	AuthVerified   = "verified-domain"
	AuthUnverified = "unverified" // passive checks only
)

// Environments.
const (
	EnvLocal      = "local"
	EnvStaging    = "staging"
	EnvProduction = "production"
)

// Target is an authorized target.
type Target struct {
	URL  *url.URL
	Host string
	Auth string
	Env  string
	// Addrs are the only addresses the guard will dial.
	Addrs []netip.Addr
	// How explains the authorization (shown in reports).
	How string
}

// Active reports whether active (payload) tests may run.
func (t *Target) Active() bool { return t.Auth != AuthUnverified }

// Writes reports whether write tests may run at all (still per approval).
func (t *Target) Writes() bool { return t.Active() && t.Env != EnvProduction }

// Container is a session container Brine declares.
type Container struct {
	Name string `json:"name"`
	Addr string `json:"addr"` // a private IP
}

// Verifier checks domain ownership. Its functions can be replaced in tests.
type Verifier struct {
	Dir       string // where tokens are kept ($GUNTER_HOME/verify)
	LookupTXT func(ctx context.Context, name string) ([]string, error)
	FetchFile func(ctx context.Context, url string) ([]byte, error)
	LookupIP  func(ctx context.Context, host string) ([]netip.Addr, error)
}

var domainRe = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// TXTName is where the DNS token goes.
func TXTName(domain string) string { return "_gunter-verify." + domain }

// verifyPrefix starts every verification value (the rest is random).
const verifyPrefix = "gunter-verify="

// WellKnownPath is where the file token goes.
const WellKnownPath = "/.well-known/gunter-verify.txt"

type tokenFile struct {
	Domain  string    `json:"domain"`
	Token   string    `json:"token"`
	Created time.Time `json:"created"`
}

func (v *Verifier) tokenPath(domain string) string {
	return filepath.Join(v.Dir, strings.ToLower(domain)+".json")
}

// Token returns (creating it once) the verification token for domain.
func (v *Verifier) Token(domain string) (string, error) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	if !domainRe.MatchString(domain) {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	if b, err := fsutil.ReadFileLimit(v.tokenPath(domain), 4096); err == nil {
		var t tokenFile
		if json.Unmarshal(b, &t) == nil && t.Token != "" {
			return t.Token, nil
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	t := tokenFile{Domain: domain, Token: verifyPrefix + hex.EncodeToString(raw), Created: time.Now().UTC()}
	b, _ := json.Marshal(t)
	return t.Token, fsutil.WriteFileAtomic(v.tokenPath(domain), b)
}

// existingToken returns the token if one was created.
func (v *Verifier) existingToken(domain string) string {
	b, err := fsutil.ReadFileLimit(v.tokenPath(domain), 4096)
	if err != nil {
		return ""
	}
	var t tokenFile
	if json.Unmarshal(b, &t) != nil {
		return ""
	}
	return t.Token
}

// Verify checks host: a DNS TXT record on the host or a parent domain the
// user verified, or the well-known file on this exact host (HTTPS).
func (v *Verifier) Verify(ctx context.Context, host string) (bool, string) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	labels := strings.Split(host, ".")
	for i := 0; i+1 < len(labels); i++ {
		d := strings.Join(labels[i:], ".")
		tok := v.existingToken(d)
		if tok == "" || v.LookupTXT == nil {
			continue
		}
		txts, err := v.LookupTXT(ctx, TXTName(d))
		if err != nil {
			continue
		}
		for _, t := range txts {
			if strings.TrimSpace(t) == tok {
				return true, "DNS TXT " + TXTName(d)
			}
		}
	}
	if tok := v.existingToken(host); tok != "" && v.FetchFile != nil {
		if b, err := v.FetchFile(ctx, "https://"+host+WellKnownPath); err == nil && strings.TrimSpace(string(b)) == tok {
			return true, "https://" + host + WellKnownPath
		}
	}
	return false, ""
}

// DefaultVerifier uses the system resolver and HTTPS without redirects.
func DefaultVerifier(dir string) *Verifier {
	r := net.DefaultResolver
	return &Verifier{
		Dir:       dir,
		LookupTXT: r.LookupTXT,
		FetchFile: func(ctx context.Context, u string) ([]byte, error) {
			c := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			if err != nil {
				return nil, err
			}
			resp, err := c.Do(req)
			if err != nil {
				return nil, err
			}
			defer resp.Body.Close()
			if resp.StatusCode != 200 {
				return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return io.ReadAll(io.LimitReader(resp.Body, 4096))
		},
		LookupIP: func(ctx context.Context, host string) ([]netip.Addr, error) {
			return r.LookupNetIP(ctx, "ip", host)
		},
	}
}

// Authorize decides what may be done against rawURL.
func Authorize(ctx context.Context, rawURL, env string, containers []Container, v *Verifier) (*Target, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return nil, errors.New("target must be an http(s) URL without credentials")
	}
	host := strings.ToLower(u.Hostname())
	t := &Target{URL: u, Host: host}
	switch env {
	case "", EnvLocal, EnvStaging, EnvProduction:
	default:
		return nil, fmt.Errorf("unknown environment %q", env)
	}
	// localhost: the name itself or a loopback literal. A domain that merely
	// resolves to 127.0.0.1 is NOT local (DNS can say anything).
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil && ip.IsLoopback() {
		t.Auth, t.Addrs, t.How = AuthLocal, []netip.Addr{ip}, "loopback address"
	} else if host == "localhost" {
		t.Auth, t.Addrs, t.How = AuthLocal, []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("::1")}, "localhost"
	}
	if t.Auth == AuthLocal {
		if env == "" {
			env = EnvLocal
		}
		t.Env = env
		return t, nil
	}
	for _, c := range containers {
		if !strings.EqualFold(c.Name, host) && c.Addr != host {
			continue
		}
		ip, err := netip.ParseAddr(c.Addr)
		if err != nil || !(ip.IsPrivate() || ip.IsLoopback()) {
			return nil, fmt.Errorf("container %s: address must be a private IP", c.Name)
		}
		if env == "" {
			env = EnvLocal
		}
		t.Auth, t.Env, t.Addrs, t.How = AuthContainer, env, []netip.Addr{ip}, "session container "+c.Name+" (declared by Brine)"
		return t, nil
	}
	if env == "" {
		env = EnvProduction // unknown remote targets are treated as production
	}
	t.Env = env
	if v == nil || v.LookupIP == nil {
		return nil, errors.New("no resolver")
	}
	addrs, err := v.LookupIP(ctx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("cannot resolve %s", host)
	}
	t.Addrs = addrs
	if ok, how := v.Verify(ctx, host); ok {
		t.Auth, t.How = AuthVerified, "verified by "+how
		// A verified name still must not point at this machine or the
		// cloud metadata service through DNS tricks.
		for _, a := range addrs {
			if a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified() {
				return nil, fmt.Errorf("%s resolves to %s: refusing", host, a)
			}
		}
		return t, nil
	}
	t.Auth, t.How = AuthUnverified, "not verified: passive checks only"
	return t, nil
}
