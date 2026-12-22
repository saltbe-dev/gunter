package dynamic

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// PlanFormat is the format of a dynamic test plan.
const PlanFormat = "gunter-dynamic/1"

// Plan says what to test. Passwords of test accounts come from environment
// variables, never from the file.
type Plan struct {
	Format string `json:"format"`
	Target string `json:"target"`
	Env    string `json:"env,omitempty"` // local, staging, production
	// Categories to run (default: all that apply).
	Categories []string    `json:"categories,omitempty"`
	Auth       *Auth       `json:"auth,omitempty"`
	Endpoints  []Endpoint  `json:"endpoints,omitempty"`
	Objects    []Object    `json:"objects,omitempty"`
	Writes     []Endpoint  `json:"writes,omitempty"`
	SSRF       []Endpoint  `json:"ssrf,omitempty"`
	BruteForce *BruteForce `json:"brute_force,omitempty"`
	// Rate is requests per second (default 5, at most 20).
	Rate float64 `json:"rate,omitempty"`
	// Budget is the maximum number of requests (default 300).
	Budget int `json:"budget,omitempty"`
}

// Auth describes how to log in test accounts.
type Auth struct {
	Login Endpoint `json:"login"`
	Users []User   `json:"users"`
}

// User is a test account. Password is read from PasswordEnv.
type User struct {
	Name        string `json:"name"`
	Username    string `json:"username"`
	PasswordEnv string `json:"password_env"`
}

// Endpoint is one request template. Form and Params values may contain
// {username} and {password} for logins.
type Endpoint struct {
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Params map[string]string `json:"params,omitempty"` // query parameters
	Form   map[string]string `json:"form,omitempty"`
	// Param names the parameter that carries a URL (SSRF tests).
	Param string `json:"param,omitempty"`
	// As is the user to send it as.
	As string `json:"as,omitempty"`
}

// Object is a resource owned by one test user (IDOR tests).
type Object struct {
	Path  string `json:"path"`
	Owner string `json:"owner"`
}

// BruteForce configures the login brute-force test.
type BruteForce struct {
	User     string `json:"user"` // test user name (from auth.users)
	Attempts int    `json:"attempts,omitempty"`
}

// ParsePlan reads and checks a plan.
func ParsePlan(b []byte) (*Plan, error) {
	var p Plan
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	if p.Format != PlanFormat {
		return nil, fmt.Errorf("plan: format must be %q", PlanFormat)
	}
	if p.Target == "" {
		return nil, errors.New("plan: target is required")
	}
	if p.Rate > 20 {
		p.Rate = 20
	}
	for _, c := range p.Categories {
		if _, ok := categoryByName(c); !ok {
			return nil, fmt.Errorf("plan: unknown category %q", c)
		}
	}
	check := func(e Endpoint, what string) error {
		if !strings.HasPrefix(e.Path, "/") || strings.Contains(e.Path, "://") {
			return fmt.Errorf("plan: %s path must start with / (same origin as the target)", what)
		}
		switch e.Method {
		case "", "GET", "POST", "PUT", "PATCH", "DELETE":
		default:
			return fmt.Errorf("plan: %s: unsupported method %s", what, e.Method)
		}
		return nil
	}
	for _, e := range p.Endpoints {
		if err := check(e, "endpoint"); err != nil {
			return nil, err
		}
	}
	for _, e := range p.Writes {
		if err := check(e, "write"); err != nil {
			return nil, err
		}
	}
	for _, e := range p.SSRF {
		if err := check(e, "ssrf"); err != nil {
			return nil, err
		}
		if e.Param == "" {
			return nil, errors.New("plan: ssrf entries need param")
		}
	}
	for _, o := range p.Objects {
		if !strings.HasPrefix(o.Path, "/") {
			return nil, errors.New("plan: object paths must start with /")
		}
	}
	if p.Auth != nil {
		if err := check(p.Auth.Login, "login"); err != nil {
			return nil, err
		}
		for _, u := range p.Auth.Users {
			if u.Name == "" || u.PasswordEnv == "" {
				return nil, errors.New("plan: users need name and password_env")
			}
		}
	}
	return &p, nil
}
