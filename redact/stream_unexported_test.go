package redact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"strings"
	"testing"
)

// TestNoExportedNameReachesTheChunkStream keeps the chunk stream internal until
// its stages read the original bytes: no exported function, method, type or
// variable may mention it in a signature, field or value.
func TestNoExportedNameReachesTheChunkStream(t *testing.T) {
	t.Parallel()
	fset := token.NewFileSet()
	packages, err := parser.ParseDir(fset, ".", func(info fs.FileInfo) bool {
		return !strings.HasSuffix(info.Name(), "_test.go")
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, pkg := range packages {
		for name, file := range pkg.Files {
			for _, decl := range file.Decls {
				if exportedMentions(decl, "chunkStream") {
					t.Errorf("%s: an exported declaration mentions chunkStream", name)
				}
			}
		}
	}
}

func exportedMentions(decl ast.Decl, name string) bool {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		return d.Name.IsExported() && !onUnexportedReceiver(d) && mentions(d.Type, name)
	case *ast.GenDecl:
		for _, spec := range d.Specs {
			if exportedSpecMentions(spec, name) {
				return true
			}
		}
	}
	return false
}

func onUnexportedReceiver(d *ast.FuncDecl) bool {
	if d.Recv == nil || len(d.Recv.List) == 0 {
		return false
	}
	return !ast.IsExported(receiverName(d.Recv.List[0].Type))
}

func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

func exportedSpecMentions(spec ast.Spec, name string) bool {
	switch s := spec.(type) {
	case *ast.TypeSpec:
		return s.Name.IsExported() && mentions(s.Type, name)
	case *ast.ValueSpec:
		for _, id := range s.Names {
			if id.IsExported() && (mentions(s.Type, name) || mentionsAny(s.Values, name)) {
				return true
			}
		}
	}
	return false
}

func mentionsAny(exprs []ast.Expr, name string) bool {
	for _, expr := range exprs {
		if mentions(expr, name) {
			return true
		}
	}
	return false
}

func mentions(node ast.Node, name string) bool {
	if node == nil {
		return false
	}
	found := false
	ast.Inspect(node, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && id.Name == name {
			found = true
		}
		return !found
	})
	return found
}
