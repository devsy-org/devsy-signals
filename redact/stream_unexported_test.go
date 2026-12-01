package redact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	streamFile = "stream.go"
	otherFile  = "other.go"
)

// streamOwned names what only stream.go may mention. A reference elsewhere in
// non-test code, whatever its shape (a variable, a function value, an
// interface result, a type parameter constraint), could hand the stream out.
var streamOwned = map[string]bool{
	"chunkStream": true, "newCheckedStream": true, "openStream": true, "errStreamValues": true,
}

// boundaryViolations checks the non-test sources of the package, by file name,
// and keeps the chunk stream internal: no other file mentions its names, and
// stream.go declares nothing exported except methods on the stream itself.
func boundaryViolations(t *testing.T, sources map[string]string) []string {
	t.Helper()
	var found []string
	for name, source := range sources {
		file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
		if err != nil {
			t.Fatal(err)
		}
		if name == streamFile {
			found = append(found, exportedInOwner(name, file)...)
			continue
		}
		found = append(found, mentionsOwned(name, file)...)
	}
	return found
}

func mentionsOwned(name string, file *ast.File) []string {
	var found []string
	ast.Inspect(file, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && streamOwned[id.Name] {
			found = append(found, name+": mentions "+id.Name)
		}
		return true
	})
	return found
}

func exportedInOwner(name string, file *ast.File) []string {
	var found []string
	for _, decl := range file.Decls {
		for _, declared := range exportedNames(decl) {
			found = append(found, name+": declares "+declared)
		}
	}
	return found
}

func exportedNames(decl ast.Decl) []string {
	switch d := decl.(type) {
	case *ast.FuncDecl:
		if d.Name.IsExported() && !onStreamReceiver(d) {
			return []string{d.Name.Name}
		}
	case *ast.GenDecl:
		return exportedSpecNames(d)
	}
	return nil
}

func exportedSpecNames(decl *ast.GenDecl) []string {
	var names []string
	for _, spec := range decl.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			names = appendExported(names, s.Name)
		case *ast.ValueSpec:
			for _, id := range s.Names {
				names = appendExported(names, id)
			}
		}
	}
	return names
}

func appendExported(names []string, id *ast.Ident) []string {
	if id.IsExported() {
		return append(names, id.Name)
	}
	return names
}

func onStreamReceiver(d *ast.FuncDecl) bool {
	if d.Recv == nil || len(d.Recv.List) != 1 {
		return false
	}
	expr := d.Recv.List[0].Type
	if star, ok := expr.(*ast.StarExpr); ok {
		expr = star.X
	}
	id, ok := expr.(*ast.Ident)
	return ok && id.Name == "chunkStream"
}

func packageSources(t *testing.T) map[string]string {
	t.Helper()
	paths, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	sources := make(map[string]string)
	for _, path := range paths {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		data, err := fs.ReadFile(os.DirFS("."), path)
		if err != nil {
			t.Fatal(err)
		}
		sources[path] = string(data)
	}
	return sources
}

// TestNoExportedNameReachesTheChunkStream keeps the chunk stream internal until
// its stages read the original bytes.
func TestNoExportedNameReachesTheChunkStream(t *testing.T) {
	t.Parallel()
	if found := boundaryViolations(t, packageSources(t)); len(found) != 0 {
		t.Fatalf("the chunk stream is reachable: %v", found)
	}
}

func TestStreamBoundaryCheckCatchesEveryShapeOfExposure(t *testing.T) {
	t.Parallel()
	const header = "package redact\n"
	type mutant struct{ name, file, body string }
	mutants := []mutant{
		{"alias", otherFile, "type Open = chunkStream"},
		{"variable", otherFile, "var Open = openStream(nil)"},
		{"function value", otherFile, "var Factory = newCheckedStream"},
		{
			"interface result", otherFile,
			"func Open() interface{ Flush() string } { return openStream(nil) }",
		},
		{"constraint", otherFile, "type Box[T interface{ *chunkStream }] struct{}"},
		{"result", otherFile, "func Open() *chunkStream { return nil }"},
		{"embedded", otherFile, "type Box struct{ chunkStream }"},
		{"error value", otherFile, "var Err = errStreamValues"},
		{"exported function in owner", streamFile, "func Open() any { return openStream(nil) }"},
		{"exported var in owner", streamFile, "var Open = 1"},
		{"exported type in owner", streamFile, "type Open struct{}"},
		{"method on another type", streamFile, "func (r *Redactor) Open() {}"},
	}
	for _, m := range mutants {
		sources := map[string]string{m.file: header + m.body}
		if found := boundaryViolations(t, sources); len(found) == 0 {
			t.Errorf("%s: the boundary check passed an exposure", m.name)
		}
	}
	allowed := map[string]string{
		streamFile: header + "type chunkStream struct{}\n" +
			"func (s *chunkStream) Flush() string { return \"\" }\n" +
			"func openStream() *chunkStream { return nil }",
		otherFile: header + "func Public() string { return \"\" }",
	}
	if found := boundaryViolations(t, allowed); len(found) != 0 {
		t.Errorf("the boundary check refused a private stream: %v", found)
	}
}
