package main

// A tiny in-memory SQL engine, just enough for the test app:
//   SELECT col, col FROM table [WHERE cond] where cond is built from
//   col = value, value = value, AND, OR and parentheses; values are 'strings',
//   integers or ? placeholders. Syntax errors are returned like a real
//   database does, which is what error-based SQL injection relies on.

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

type row map[string]string

type DB struct {
	mu     sync.Mutex
	tables map[string][]row
}

type token struct {
	kind string // ident, str, num, op, kw, param
	val  string
}

func tokenize(q string) ([]token, error) {
	var out []token
	i := 0
	for i < len(q) {
		c := q[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n':
			i++
		case c == '\'':
			j := i + 1
			var sb strings.Builder
			for {
				if j >= len(q) {
					return nil, fmt.Errorf("unterminated string literal near %q", q[i:])
				}
				if q[j] == '\'' {
					if j+1 < len(q) && q[j+1] == '\'' {
						sb.WriteByte('\'')
						j += 2
						continue
					}
					break
				}
				sb.WriteByte(q[j])
				j++
			}
			out = append(out, token{"str", sb.String()})
			i = j + 1
		case c == '-' && i+1 < len(q) && q[i+1] == '-':
			i = len(q) // comment to end of line
		case c == '=' || c == '(' || c == ')' || c == ',' || c == '*':
			out = append(out, token{"op", string(c)})
			i++
		case c == '?':
			out = append(out, token{"param", "?"})
			i++
		case unicode.IsDigit(rune(c)):
			j := i
			for j < len(q) && unicode.IsDigit(rune(q[j])) {
				j++
			}
			out = append(out, token{"num", q[i:j]})
			i = j
		case unicode.IsLetter(rune(c)) || c == '_':
			j := i
			for j < len(q) && (unicode.IsLetter(rune(q[j])) || unicode.IsDigit(rune(q[j])) || q[j] == '_') {
				j++
			}
			w := q[i:j]
			switch strings.ToUpper(w) {
			case "SELECT", "FROM", "WHERE", "AND", "OR":
				out = append(out, token{"kw", strings.ToUpper(w)})
			default:
				out = append(out, token{"ident", w})
			}
			i = j
		default:
			return nil, fmt.Errorf("syntax error near %q", q[i:])
		}
	}
	return out, nil
}

type parser struct {
	toks []token
	pos  int
	args []string
	argi int
}

func (p *parser) peek() token {
	if p.pos < len(p.toks) {
		return p.toks[p.pos]
	}
	return token{}
}
func (p *parser) next() token { t := p.peek(); p.pos++; return t }

// cond evaluates lazily against a row.
type cond func(r row) bool

func (p *parser) value() (func(row) string, error) {
	t := p.next()
	switch t.kind {
	case "str", "num":
		v := t.val
		return func(row) string { return v }, nil
	case "param":
		if p.argi >= len(p.args) {
			return nil, errors.New("not enough arguments")
		}
		v := p.args[p.argi]
		p.argi++
		return func(row) string { return v }, nil
	case "ident":
		c := t.val
		return func(r row) string { return r[c] }, nil
	}
	return nil, fmt.Errorf("syntax error near %q", t.val)
}

func (p *parser) primary() (cond, error) {
	if p.peek().val == "(" {
		p.next()
		c, err := p.or()
		if err != nil {
			return nil, err
		}
		if p.next().val != ")" {
			return nil, errors.New("syntax error: missing )")
		}
		return c, nil
	}
	l, err := p.value()
	if err != nil {
		return nil, err
	}
	if p.next().val != "=" {
		return nil, errors.New("syntax error: expected =")
	}
	r, err := p.value()
	if err != nil {
		return nil, err
	}
	return func(x row) bool { return l(x) == r(x) }, nil
}

func (p *parser) and() (cond, error) {
	c, err := p.primary()
	if err != nil {
		return nil, err
	}
	for p.peek().val == "AND" {
		p.next()
		d, err := p.primary()
		if err != nil {
			return nil, err
		}
		a := c
		c = func(r row) bool { return a(r) && d(r) }
	}
	return c, nil
}

func (p *parser) or() (cond, error) {
	c, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.peek().val == "OR" {
		p.next()
		d, err := p.and()
		if err != nil {
			return nil, err
		}
		a := c
		c = func(r row) bool { return a(r) || d(r) }
	}
	return c, nil
}

// Query runs a SELECT. Placeholders (?) take args safely.
func (db *DB) Query(q string, args ...any) ([]row, error) {
	toks, err := tokenize(q)
	if err != nil {
		return nil, err
	}
	sargs := make([]string, len(args))
	for i, a := range args {
		sargs[i] = fmt.Sprint(a)
	}
	p := &parser{toks: toks, args: sargs}
	if p.next().val != "SELECT" {
		return nil, errors.New("only SELECT is supported")
	}
	var cols []string
	for {
		t := p.next()
		if t.kind != "ident" && t.val != "*" {
			return nil, fmt.Errorf("syntax error near %q", t.val)
		}
		cols = append(cols, t.val)
		if p.peek().val != "," {
			break
		}
		p.next()
	}
	if p.next().val != "FROM" {
		return nil, errors.New("syntax error: expected FROM")
	}
	table := p.next().val
	c := cond(func(row) bool { return true })
	if p.peek().val == "WHERE" {
		p.next()
		if c, err = p.or(); err != nil {
			return nil, err
		}
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("syntax error near %q", p.peek().val)
	}
	db.mu.Lock()
	defer db.mu.Unlock()
	rows, ok := db.tables[table]
	if !ok {
		return nil, fmt.Errorf("no such table: %s", table)
	}
	var out []row
	for _, r := range rows {
		if c(r) {
			o := row{}
			for _, col := range cols {
				if col == "*" {
					for k, v := range r {
						o[k] = v
					}
				} else {
					o[col] = r[col]
				}
			}
			out = append(out, o)
		}
	}
	return out, nil
}

// Update sets one column of the rows of table where key column equals val.
func (db *DB) Update(table, keyCol, keyVal, col, val string) {
	db.mu.Lock()
	defer db.mu.Unlock()
	for _, r := range db.tables[table] {
		if r[keyCol] == keyVal {
			r[col] = val
		}
	}
}

func newDB() *DB {
	db := &DB{tables: map[string][]row{}}
	add := func(t string, rows ...row) { db.tables[t] = append(db.tables[t], rows...) }
	add("users", row{"id": "1", "name": "alice", "password": "alice123", "email": "alice@example.test"},
		row{"id": "2", "name": "bob", "password": "hunter2", "email": "bob@example.test"})
	add("products", row{"id": "1", "name": "apple", "price": "3"}, row{"id": "2", "name": "pear", "price": "4"},
		row{"id": "3", "name": "secret-prototype", "price": "999"})
	for i := 1; i <= 4; i++ {
		owner := "alice"
		if i%2 == 0 {
			owner = "bob"
		}
		add("orders", row{"id": strconv.Itoa(i), "owner": owner, "item": "item-" + strconv.Itoa(i), "total": strconv.Itoa(10 * i)})
	}
	return db
}
