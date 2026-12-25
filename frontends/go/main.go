// variantry-go-facts: reads Go source files and prints Variantry call facts as JSON lines.
//
// A call fact is the language-neutral record the detector language matches on:
// the qualified callee (import path resolved, receivers typed by the call or
// literal that created them), keyword-like fields (struct literal fields),
// positional arguments classified as constant / formatted / dynamic and
// tainted / not, and the methods later called on the value it was bound to.
//
// Usage: variantry-go-facts file.go [file.go...]   ("-" reads one file from stdin)
package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os"
	"strconv"
	"strings"
)

type Value struct {
	Const     any    `json:"const,omitempty"`
	IsConst   bool   `json:"is_const,omitempty"`
	Name      string `json:"name,omitempty"`
	Formatted bool   `json:"formatted,omitempty"`
	Tainted   bool   `json:"tainted,omitempty"`
}

type Fact struct {
	File       string           `json:"file"`
	Line       int              `json:"line"`
	Callee     string           `json:"callee"`
	Method     string           `json:"method,omitempty"`
	Kwargs     map[string]Value `json:"kwargs,omitempty"`
	Args       []Value          `json:"args"`
	Spread     bool             `json:"spread,omitempty"`
	BoundTo    string           `json:"bound_to,omitempty"`
	LaterCalls []string         `json:"later_calls,omitempty"`
	Snippet    string           `json:"snippet"`
	Func       string           `json:"func,omitempty"`     // enclosing function (pkg.Func or pkg.Type.Method)
	Handler    []string         `json:"handler,omitempty"`  // functions passed as arguments (handlers, callbacks)
}

// Def is a function definition record: {"def": "...", "file", "line", "exported"}.
type Def struct {
	Def      string `json:"def"`
	File     string `json:"file"`
	Line     int    `json:"line"`
	Exported bool   `json:"exported,omitempty"`
	Main     bool   `json:"main_pkg,omitempty"`
}

var sourceCalls = map[string]bool{
	"os.Getenv": true, "os.LookupEnv": true, "io.ReadAll": true, "bufio.NewReader().ReadString": true,
}

type fileCtx struct {
	fset    *token.FileSet
	src     []byte
	imports map[string]string // local name -> import path
	name    string
	facts   []*Fact
	lines   []string
	consts  map[string]any // current scope: names bound once to a literal (plus file-level consts)
	fileC   map[string]any
	pkg     string
	curFunc string
	defs    []Def
}

func (c *fileCtx) qualify(e ast.Expr, types map[string]string) (string, string) {
	switch x := e.(type) {
	case *ast.Ident:
		if t, ok := types[x.Name]; ok {
			return t, ""
		}
		return x.Name, ""
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := c.imports[id.Name]; ok {
				return p + "." + x.Sel.Name, ""
			}
			if t, ok := types[id.Name]; ok {
				return t + "." + x.Sel.Name, x.Sel.Name
			}
			return id.Name + "." + x.Sel.Name, x.Sel.Name
		}
		if call, ok := x.X.(*ast.CallExpr); ok { // chained: f().m()
			inner, _ := c.qualify(call.Fun, types)
			return inner + "()." + x.Sel.Name, x.Sel.Name
		}
		inner, _ := c.qualify(x.X, types)
		return inner + "." + x.Sel.Name, x.Sel.Name
	case *ast.StarExpr:
		return c.qualify(x.X, types)
	case *ast.UnaryExpr:
		return c.qualify(x.X, types)
	case *ast.CompositeLit:
		t, _ := c.qualify(x.Type, types)
		return t + "{}", ""
	}
	return "", ""
}

func identsIn(e ast.Node) []string {
	var out []string
	ast.Inspect(e, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok {
			out = append(out, id.Name)
		}
		return true
	})
	return out
}

func (c *fileCtx) hasSource(e ast.Node, types map[string]string) bool {
	found := false
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			q, _ := c.qualify(x.Fun, types)
			if sourceCalls[q] || strings.HasSuffix(q, ".FormValue") || strings.HasSuffix(q, ".PostFormValue") ||
				strings.HasSuffix(q, ".Query().Get") || strings.HasSuffix(q, "URL.Query().Get") {
				found = true
			}
		case *ast.SelectorExpr:
			q, _ := c.qualify(x, types)
			if q == "os.Args" {
				found = true
			}
		}
		return !found
	})
	return found
}

func isStringy(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.BasicLit:
		return x.Kind == token.STRING
	case *ast.BinaryExpr:
		return isStringy(x.X) || isStringy(x.Y)
	}
	return false
}

func constOf(e ast.Expr) (any, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		switch x.Kind {
		case token.STRING:
			s, err := strconv.Unquote(x.Value)
			if err == nil {
				return s, true
			}
		case token.INT:
			if i, err := strconv.ParseInt(x.Value, 0, 64); err == nil {
				return i, true
			}
		case token.FLOAT:
			if f, err := strconv.ParseFloat(x.Value, 64); err == nil {
				return f, true
			}
		}
	case *ast.Ident:
		switch x.Name {
		case "true":
			return true, true
		case "false":
			return false, true
		case "nil":
			return nil, true
		}
	case *ast.ParenExpr:
		return constOf(x.X)
	}
	return nil, false
}

func (c *fileCtx) value(e ast.Expr, tainted map[string]bool, types map[string]string) Value {
	if v, ok := constOf(e); ok {
		return Value{Const: v, IsConst: true}
	}
	if id, ok := e.(*ast.Ident); ok && !tainted[id.Name] {
		if v, ok := c.consts[id.Name]; ok {
			return Value{Const: v, IsConst: true}
		}
	}
	v := Value{}
	for _, id := range identsIn(e) {
		if tainted[id] {
			v.Tainted = true
		}
	}
	if c.hasSource(e, types) {
		v.Tainted = true
	}
	switch x := e.(type) {
	case *ast.BinaryExpr:
		if x.Op == token.ADD && isStringy(x) {
			_, lc := constOf(x.X)
			_, rc := constOf(x.Y)
			v.Formatted = !(lc && rc)
		}
	case *ast.CallExpr:
		q, _ := c.qualify(x.Fun, types)
		if (q == "fmt.Sprintf" || q == "strings.Join") && len(x.Args) > 1 {
			v.Formatted = true
		}
	case *ast.SelectorExpr, *ast.Ident:
		q, _ := c.qualify(x, types)
		v.Name = q
	}
	return v
}

func (c *fileCtx) snippet(p token.Pos) (int, string) {
	pos := c.fset.Position(p)
	if c.lines == nil {
		c.lines = strings.Split(string(c.src), "\n")
	}
	lines := c.lines
	s := ""
	if pos.Line-1 < len(lines) {
		s = strings.TrimSpace(lines[pos.Line-1])
		if len(s) > 160 {
			s = s[:160]
		}
	}
	return pos.Line, s
}

// analyse one function body (or file-level var block): taint, types, facts.
func (c *fileCtx) scope(params []*ast.Field, body ast.Node) {
	tainted := map[string]bool{}
	types := map[string]string{}
	for _, fl := range params {
		t, _ := c.qualify(fl.Type, types)
		for _, n := range fl.Names {
			tainted[n.Name] = true
			if t != "" && strings.Contains(t, ".") {
				types[n.Name] = t // declared parameter type, e.g. database/sql.DB
			}
		}
	}
	type bind struct {
		name string
		val  ast.Expr
	}
	var binds []bind
	ast.Inspect(body, func(n ast.Node) bool {
		if _, ok := n.(*ast.FuncLit); ok && n != body {
			return true // closures share the scope (conservative)
		}
		switch x := n.(type) {
		case *ast.AssignStmt:
			for i, l := range x.Lhs {
				id, ok := l.(*ast.Ident)
				if !ok || id.Name == "_" {
					continue
				}
				var r ast.Expr
				if len(x.Rhs) == len(x.Lhs) {
					r = x.Rhs[i]
				} else if len(x.Rhs) == 1 {
					r = x.Rhs[0]
				}
				if r != nil {
					binds = append(binds, bind{id.Name, r})
				}
			}
		case *ast.ValueSpec:
			for i, id := range x.Names {
				if i < len(x.Values) {
					binds = append(binds, bind{id.Name, x.Values[i]})
				} else if x.Type != nil {
					t, _ := c.qualify(x.Type, types)
					types[id.Name] = t
				}
			}
		case *ast.RangeStmt:
			for _, k := range []ast.Expr{x.Key, x.Value} {
				if id, ok := k.(*ast.Ident); ok {
					binds = append(binds, bind{id.Name, x.X})
				}
			}
		}
		return true
	})
	for _, b := range binds {
		switch r := b.val.(type) {
		case *ast.CallExpr:
			q, _ := c.qualify(r.Fun, types)
			if q != "" {
				types[b.name] = q + "()"
			}
		case *ast.CompositeLit, *ast.UnaryExpr:
			q, _ := c.qualify(r, types)
			if strings.HasSuffix(q, "{}") {
				types[b.name] = strings.TrimSuffix(q, "{}")
			}
		}
	}
	for changed := true; changed; {
		changed = false
		for _, b := range binds {
			if tainted[b.name] {
				continue
			}
			hit := c.hasSource(b.val, types)
			for _, id := range identsIn(b.val) {
				if tainted[id] {
					hit = true
				}
			}
			if hit {
				tainted[b.name] = true
				changed = true
			}
		}
	}
	// constant propagation
	count := map[string]int{}
	for _, b := range binds {
		count[b.name]++
	}
	c.consts = map[string]any{}
	for k, v := range c.fileC {
		c.consts[k] = v
	}
	for _, b := range binds {
		if v, ok := constOf(b.val); ok && count[b.name] == 1 && !tainted[b.name] {
			c.consts[b.name] = v
		} else {
			delete(c.consts, b.name)
		}
	}
	// later method calls per bound variable
	later := map[string][]string{}
	ast.Inspect(body, func(n ast.Node) bool {
		if call, ok := n.(*ast.CallExpr); ok {
			if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					later[id.Name] = append(later[id.Name], "."+sel.Sel.Name)
				}
			}
		}
		return true
	})
	boundOf := map[ast.Expr]string{}
	for _, b := range binds {
		boundOf[b.val] = b.name
		if u, ok := b.val.(*ast.UnaryExpr); ok {
			boundOf[u.X] = b.name
		}
	}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.CallExpr:
			q, m := c.qualify(x.Fun, types)
			if q == "" {
				return true
			}
			f := &Fact{File: c.name, Callee: q, Method: m, Spread: x.Ellipsis.IsValid(), Args: []Value{}, Func: c.curFunc}
			if !strings.Contains(q, ".") && q != "" { // same-package function call
				f.Callee = c.pkg + "." + q
			}
			for _, a := range x.Args { // functions handed to a router, server or goroutine
				switch h := a.(type) {
				case *ast.Ident:
					if h.Name != "nil" && h.Name != "true" && h.Name != "false" {
						f.Handler = append(f.Handler, c.pkg+"."+h.Name)
					}
				case *ast.FuncLit:
					f.Handler = append(f.Handler, c.curFunc)
				case *ast.SelectorExpr:
					if id, ok := h.X.(*ast.Ident); ok {
						if _, imp := c.imports[id.Name]; !imp {
							f.Handler = append(f.Handler, c.pkg+".*."+h.Sel.Name)
						}
					}
				}
			}
			for _, a := range x.Args {
				f.Args = append(f.Args, c.value(a, tainted, types))
			}
			f.Line, f.Snippet = c.snippet(x.Pos())
			if v, ok := boundOf[x]; ok {
				f.BoundTo, f.LaterCalls = v, later[v]
			}
			c.facts = append(c.facts, f)
		case *ast.CompositeLit:
			q, _ := c.qualify(x, types)
			if q == "{}" || q == "" {
				return true
			}
			f := &Fact{File: c.name, Callee: q, Kwargs: map[string]Value{}, Args: []Value{}, Func: c.curFunc}
			for _, el := range x.Elts {
				if kv, ok := el.(*ast.KeyValueExpr); ok {
					if k, ok := kv.Key.(*ast.Ident); ok {
						f.Kwargs[k.Name] = c.value(kv.Value, tainted, types)
					}
				}
			}
			f.Line, f.Snippet = c.snippet(x.Pos())
			if v, ok := boundOf[x]; ok {
				f.BoundTo, f.LaterCalls = v, later[v]
			}
			c.facts = append(c.facts, f)
		}
		return true
	})
}

func run(name string, src []byte, out *json.Encoder) error {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, name, src, parser.SkipObjectResolution)
	if err != nil {
		return err
	}
	c := &fileCtx{fset: fset, src: src, imports: map[string]string{}, name: name, pkg: f.Name.Name}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		local := p[strings.LastIndex(p, "/")+1:]
		if im.Name != nil {
			local = im.Name.Name
		}
		c.imports[local] = p
	}
	c.fileC = map[string]any{}
	for _, d := range f.Decls {
		if g, ok := d.(*ast.GenDecl); ok && g.Tok == token.CONST {
			for _, sp := range g.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok {
					for i, n := range vs.Names {
						if i < len(vs.Values) {
							if v, ok := constOf(vs.Values[i]); ok {
								c.fileC[n.Name] = v
							}
						}
					}
				}
			}
		}
	}
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			params := append([]*ast.Field{}, x.Type.Params.List...)
			name := c.pkg + "." + x.Name.Name
			if x.Recv != nil && len(x.Recv.List) > 0 {
				t := x.Recv.List[0].Type
				if st, ok := t.(*ast.StarExpr); ok {
					t = st.X
				}
				if ix, ok := t.(*ast.IndexExpr); ok {
					t = ix.X
				}
				if id, ok := t.(*ast.Ident); ok {
					name = c.pkg + "." + id.Name + "." + x.Name.Name
				}
			}
			c.curFunc = name
			line, _ := c.snippet(x.Pos())
			c.defs = append(c.defs, Def{Def: name, File: c.name, Line: line, Exported: x.Name.IsExported(), Main: c.pkg == "main"})
			if x.Body != nil {
				c.scope(params, x.Body)
			}
		case *ast.GenDecl:
			c.curFunc = c.pkg + ".<init>"
			c.scope(nil, x)
		}
	}
	for _, d := range c.defs {
		if err := out.Encode(d); err != nil {
			return err
		}
	}
	for _, fact := range c.facts {
		if err := out.Encode(fact); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	out := json.NewEncoder(os.Stdout)
	rc := 0
	for _, p := range os.Args[1:] {
		var src []byte
		var err error
		if p == "-" {
			src, err = io.ReadAll(os.Stdin)
		} else {
			src, err = os.ReadFile(p)
		}
		if err == nil {
			err = run(p, src, out)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "%s: %v\n", p, err)
			rc = 1
		}
	}
	os.Exit(rc)
}
