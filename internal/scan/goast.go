package scan

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strconv"
	"strings"

	"github.com/saltbe-dev/gunter/internal/findings"
)

// Go AST checks: things a line regex cannot see.

var (
	sqlLit      = regexp.MustCompile(`(?i)^\s*(SELECT|UPDATE|DELETE)\b`)
	ownerInSQL  = regexp.MustCompile(`(?i)\b(owner|user|tenant|account|org|customer)(_?id)?\s*=`)
	userIdent   = regexp.MustCompile(`(?i)(user|owner|tenant|account|session|principal|uid|me)`)
	idParamName = regexp.MustCompile(`(?i)(^|_)(id|[a-z]+_?id)$`)
)

func goChecks(f File, out *[]findings.Finding) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, f.Rel, f.Data, parser.SkipObjectResolution)
	if err != nil {
		return
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CompositeLit:
			cookieLit(fset, f, x, out)
		case *ast.FuncDecl:
			if x.Body != nil {
				idorCheck(fset, f, x, out)
			}
		}
		return true
	})
}

func isSel(e ast.Expr, pkg, name string) bool {
	s, ok := e.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	id, ok := s.X.(*ast.Ident)
	return ok && id.Name == pkg && s.Sel.Name == name
}

// cookieLit flags http.Cookie literals that miss HttpOnly, Secure or SameSite.
func cookieLit(fset *token.FileSet, f File, cl *ast.CompositeLit, out *[]findings.Finding) {
	if !isSel(cl.Type, "http", "Cookie") {
		return
	}
	set := map[string]string{}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		k, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		set[k.Name] = exprString(kv.Value)
	}
	var missing []string
	if set["HttpOnly"] != "true" {
		missing = append(missing, "HttpOnly")
	}
	if set["Secure"] != "true" {
		missing = append(missing, "Secure")
	}
	if v, ok := set["SameSite"]; !ok || strings.Contains(v, "SameSiteNoneMode") || strings.Contains(v, "SameSiteDefaultMode") {
		missing = append(missing, "SameSite")
	}
	if len(missing) == 0 {
		return
	}
	pos := fset.Position(cl.Pos())
	name := strings.Trim(set["Name"], `"`)
	sev := "medium"
	if regexp.MustCompile(`(?i)sess|auth|token|sid|jwt|login`).MatchString(name) {
		sev = "high"
	}
	*out = append(*out, findings.Finding{
		ID:        findings.Fingerprint("cookie-flags", f.Rel, name, strings.Join(missing, ",")),
		Checklist: "GA-17", Rule: "cookie-flags", Title: "Cookie without " + strings.Join(missing, ", "),
		Severity: sev, Source: findings.SourceStatic, File: f.Rel, Line: pos.Line,
		What:     fmt.Sprintf("Cookie %q is set without %s.", name, strings.Join(missing, ", ")),
		Why:      "Without these flags the cookie can be read by injected scripts, sent over plain HTTP or attached to cross-site requests.",
		Evidence: fmt.Sprintf("%s:%d: %s", f.Rel, pos.Line, excerpt(lineText(f.Data, pos.Line))),
		Fix:      fmt.Sprintf("http.SetCookie(w, &http.Cookie{Name: %q, Value: v, Path: \"/\", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode, MaxAge: 8 * 3600})", name),
	})
}

func exprString(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.BasicLit:
		return x.Value
	case *ast.SelectorExpr:
		return exprString(x.X) + "." + x.Sel.Name
	}
	return "?"
}

// requestParam reports whether call reads a request parameter, and its key.
func requestParam(call *ast.CallExpr) (string, bool) {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || len(call.Args) != 1 {
		return "", false
	}
	switch sel.Sel.Name {
	case "PathValue", "FormValue", "PostFormValue", "Param", "Query", "Get", "Params", "DefaultQuery":
	default:
		return "", false
	}
	lit, ok := call.Args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	key, _ := strconv.Unquote(lit.Value)
	if sel.Sel.Name == "Get" {
		// r.URL.Query().Get("id"); not arbitrary .Get calls
		inner, ok := sel.X.(*ast.CallExpr)
		if !ok {
			return "", false
		}
		if s2, ok := inner.Fun.(*ast.SelectorExpr); !ok || s2.Sel.Name != "Query" {
			return "", false
		}
	}
	return key, true
}

// idorCheck flags handlers that look an object up by an id from the request
// with a query that has no owner/user condition. Heuristic: needs review.
func idorCheck(fset *token.FileSet, f File, fn *ast.FuncDecl, out *[]findings.Finding) {
	ids := map[string]string{} // variable -> request key
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		as, ok := n.(*ast.AssignStmt)
		if !ok {
			return true
		}
		for i, rhs := range as.Rhs {
			call, ok := rhs.(*ast.CallExpr)
			if !ok || i >= len(as.Lhs) {
				continue
			}
			if key, ok := requestParam(call); ok && idParamName.MatchString(key) {
				if id, ok := as.Lhs[i].(*ast.Ident); ok {
					ids[id.Name] = key
				}
			}
		}
		return true
	})
	if len(ids) == 0 {
		return
	}
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		var sql string
		usesID, usesUser := "", false
		for _, a := range call.Args {
			switch x := a.(type) {
			case *ast.BasicLit:
				if s, err := strconv.Unquote(x.Value); err == nil && sqlLit.MatchString(s) {
					sql = s
				}
			case *ast.Ident:
				if k, ok := ids[x.Name]; ok {
					usesID = k
				} else if userIdent.MatchString(x.Name) {
					usesUser = true
				}
			case *ast.CallExpr:
				if k, ok := requestParam(x); ok && idParamName.MatchString(k) {
					usesID = k
				}
				if userIdent.MatchString(exprString(x.Fun)) {
					usesUser = true
				}
			case *ast.SelectorExpr:
				if userIdent.MatchString(exprString(x)) {
					usesUser = true
				}
			}
		}
		if sql == "" || usesID == "" || usesUser || ownerInSQL.MatchString(sql) {
			return true
		}
		pos := fset.Position(call.Pos())
		*out = append(*out, findings.Finding{
			ID:        findings.Fingerprint("idor-lookup", f.Rel, fn.Name.Name, usesID),
			Checklist: "GA-06", Rule: "idor-lookup", Title: "Object loaded by id without an owner check",
			Severity: "high", Source: findings.SourceStatic, File: f.Rel, Line: pos.Line, NeedsReview: true,
			What:     fmt.Sprintf("%s loads a record by the request parameter %q with a query that does not restrict it to the current user.", fn.Name.Name, usesID),
			Why:      "Any user who changes the id can read or change other users' data (IDOR).",
			Evidence: fmt.Sprintf("%s:%d: %s", f.Rel, pos.Line, excerpt(lineText(f.Data, pos.Line))),
			Fix:      "Scope the lookup to the user and answer 404 otherwise:\nrows, err := db.Query(\"SELECT ... FROM orders WHERE id = ? AND owner = ?\", id, user)\nif len(rows) == 0 { http.Error(w, \"not found\", http.StatusNotFound); return }",
		})
		return true
	})
}
