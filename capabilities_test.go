package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

const containerTypesImport = "github.com/moby/moby/api/types/container"

// stringSliceLiteral returns the string elements of a []string{...}
// composite literal, or ok=false if expr is not a literal slice of
// string literals.
func stringSliceLiteral(expr ast.Expr) (values []string, ok bool) {
	lit, ok := expr.(*ast.CompositeLit)
	if !ok {
		return nil, false
	}
	arr, ok := lit.Type.(*ast.ArrayType)
	if !ok || arr.Len != nil {
		return nil, false
	}
	ident, ok := arr.Elt.(*ast.Ident)
	if !ok || ident.Name != "string" {
		return nil, false
	}
	for _, elt := range lit.Elts {
		basic, ok := elt.(*ast.BasicLit)
		if !ok || basic.Kind != token.STRING {
			return nil, false
		}
		v, err := strconv.Unquote(basic.Value)
		if err != nil {
			return nil, false
		}
		values = append(values, v)
	}
	return values, true
}

// inspectContainerHostConfigs inspects a Go source file's AST for every
// container.HostConfig / container.Config literal and field mutation.
func inspectContainerHostConfigs(t *testing.T, name string, source any) (hostConfigs, capAddGiven int, violations []string) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, source, 0)
	if err != nil {
		t.Fatal(err)
	}
	containerNames := map[string]bool{}
	dotContainer := false
	for _, imp := range file.Imports {
		importPath, _ := strconv.Unquote(imp.Path.Value)
		if importPath != containerTypesImport {
			continue
		}
		if imp.Name != nil {
			switch imp.Name.Name {
			case "_":
			case ".":
				dotContainer = true
			default:
				containerNames[imp.Name.Name] = true
			}
		} else {
			containerNames[path.Base(importPath)] = true
		}
	}
	if len(containerNames) == 0 && !dotContainer {
		return 0, 0, nil
	}

	isContainerType := func(expr ast.Expr, typeName string) bool {
		switch typ := expr.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := typ.X.(*ast.Ident); ok && containerNames[pkg.Name] && typ.Sel.Name == typeName {
				return true
			}
		case *ast.Ident:
			if dotContainer && typ.Name == typeName {
				return true
			}
		}
		return false
	}

	ast.Inspect(file, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CompositeLit:
			if isContainerType(node.Type, "HostConfig") {
				hostConfigs++
				hasCapDropAll := false
				for _, elt := range node.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						violations = append(violations, name+": unkeyed container.HostConfig literal")
						continue
					}
					key, ok := kv.Key.(*ast.Ident)
					if !ok {
						continue
					}
					switch key.Name {
					case "Privileged":
						violations = append(violations, name+": HostConfig sets Privileged")
					case "PortBindings":
						violations = append(violations, name+": HostConfig sets PortBindings")
					case "PublishAllPorts":
						violations = append(violations, name+": HostConfig sets PublishAllPorts")
					case "CapDrop":
						vals, ok := stringSliceLiteral(kv.Value)
						if ok {
							for _, v := range vals {
								if v == "ALL" {
									hasCapDropAll = true
								}
							}
						}
					case "CapAdd":
						capAddGiven++
						vals, ok := stringSliceLiteral(kv.Value)
						if !ok || len(vals) != 1 || vals[0] != "NET_ADMIN" {
							violations = append(violations, name+": HostConfig CapAdd must be exactly []string{\"NET_ADMIN\"}")
						}
					}
				}
				if !hasCapDropAll {
					violations = append(violations, name+": HostConfig does not include CapDrop with \"ALL\"")
				}
			} else if isContainerType(node.Type, "Config") {
				for _, elt := range node.Elts {
					kv, ok := elt.(*ast.KeyValueExpr)
					if !ok {
						continue
					}
					if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "ExposedPorts" {
						violations = append(violations, name+": container.Config sets ExposedPorts")
					}
				}
			}
		case *ast.SelectorExpr:
			switch node.Sel.Name {
			case "Privileged", "PortBindings", "PublishAllPorts", "ExposedPorts":
				violations = append(violations, name+": references "+node.Sel.Name)
			}
		case *ast.AssignStmt:
			for _, lhs := range node.Lhs {
				if sel, ok := lhs.(*ast.SelectorExpr); ok {
					if sel.Sel.Name == "CapAdd" || sel.Sel.Name == "CapDrop" {
						violations = append(violations, name+": mutates "+sel.Sel.Name+" outside a HostConfig literal")
					}
				}
			}
		}
		return true
	})
	return hostConfigs, capAddGiven, violations
}

// No container the app creates is privileged or publishes a port, every
// container drops ALL capabilities, and the one capability any is given
// is NET_ADMIN: a gatekeeper's and the Backstop helper's, over their
// own rulesets. A workstation has no capability.
func TestNoContainerIsGivenMoreThanNetAdmin(t *testing.T) {
	files, hostConfigs, given := 0, 0, 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if name := d.Name(); path != "." && (strings.HasPrefix(name, ".") || name == "build" || name == "integration") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		source, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		files++
		slash := filepath.ToSlash(path)
		hc, add, violations := inspectContainerHostConfigs(t, slash, source)
		hostConfigs += hc
		given += add
		for _, v := range violations {
			t.Error(v)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if files < 40 {
		t.Fatalf("read %d files: the test would prove little", files)
	}
	if hostConfigs < 4 {
		t.Fatalf("found %d HostConfig literals, want at least 4 (gatekeeper, workstation, Backstop helper, runOnce)", hostConfigs)
	}
	if given != 2 {
		t.Errorf("%d containers are given a capability, want two: a gatekeeper and the Backstop helper", given)
	}

	// Self-test: the AST guard catches missing CapDrop, Privileged,
	// extra capabilities, published ports, aliased imports, and
	// post-literal mutation.
	cases := []struct {
		name   string
		source string
		want   string
	}{
		{
			name: "missing CapDrop ALL",
			source: `package p
import ctr "github.com/moby/moby/api/types/container"
var _ = &ctr.HostConfig{ReadonlyRootfs: true}`,
			want: `does not include CapDrop with "ALL"`,
		},
		{
			name: "Privileged container",
			source: `package p
import "github.com/moby/moby/api/types/container"
var _ = &container.HostConfig{CapDrop: []string{"ALL"}, Privileged: true}`,
			want: "Privileged",
		},
		{
			name: "extra capability",
			source: `package p
import "github.com/moby/moby/api/types/container"
var _ = &container.HostConfig{CapDrop: []string{"ALL"}, CapAdd: []string{"NET_ADMIN", "SYS_ADMIN"}}`,
			want: "CapAdd",
		},
		{
			name: "PortBindings",
			source: `package p
import "github.com/moby/moby/api/types/container"
var _ = &container.HostConfig{CapDrop: []string{"ALL"}, PortBindings: nil}`,
			want: "PortBindings",
		},
		{
			name: "PublishAllPorts",
			source: `package p
import "github.com/moby/moby/api/types/container"
var _ = &container.HostConfig{CapDrop: []string{"ALL"}, PublishAllPorts: true}`,
			want: "PublishAllPorts",
		},
		{
			name: "ExposedPorts",
			source: `package p
import "github.com/moby/moby/api/types/container"
var _ = &container.Config{ExposedPorts: nil}`,
			want: "ExposedPorts",
		},
		{
			name: "post-literal CapAdd mutation",
			source: `package p
import "github.com/moby/moby/api/types/container"
func f() {
	hc := &container.HostConfig{CapDrop: []string{"ALL"}}
	hc.CapAdd = []string{"NET_RAW"}
}`,
			want: "mutates CapAdd",
		},
	}
	for _, tc := range cases {
		_, _, violations := inspectContainerHostConfigs(t, tc.name+".go", tc.source)
		got := strings.Join(violations, "; ")
		if !strings.Contains(got, tc.want) {
			t.Errorf("self-test %s: got %q, want substring %q", tc.name, got, tc.want)
		}
	}
}
