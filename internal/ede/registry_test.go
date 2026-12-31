package ede

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"codeberg.org/miekg/dns"
)

// nonCodeIdentifiers are dns-fork identifiers sharing the ExtendedError
// prefix that are not info-code constants (the code→name map).
const nonCodeIdentifier = "ExtendedErrorToString"

const (
	privateFallbackName        = "EDEZJDNSFallback"
	privateValidationLimitName = "EDEZJDNSValidationLimit"
)

func TestExterrLiteral(t *testing.T) {
	want := "0,1,2,3,6,7,8,9,10,11,12,15,18,22,23,26,27,30,65280,65281"
	if got := Exterr(); got != want {
		t.Fatalf("Exterr() = %q, want %q — update the literal when the registry legitimately changes", got, want)
	}
}

func TestRegistryWellFormed(t *testing.T) {
	for i, e := range Emissions {
		if e.Name == "" || e.Desc == "" {
			t.Errorf("Emissions[%d] (code %d): empty Name or Desc", i, e.Code)
		}
		if i > 0 && Emissions[i-1].Code >= e.Code {
			t.Errorf("Emissions codes must be strictly ascending (the advertised exterr order is stable): %d then %d", Emissions[i-1].Code, e.Code)
		}
	}
}

func TestDesc(t *testing.T) {
	for _, e := range Emissions {
		if got := Desc(e.Code); got != e.Desc {
			t.Errorf("Desc(%d) = %q, want the registry entry %q", e.Code, got, e.Desc)
		}
	}
	if got := Desc(dns.ExtendedErrorForgedAnswer); got != "" {
		t.Errorf("Desc(ForgedAnswer) = %q, want \"\" — unregistered codes carry no description", got)
	}
}

// TestRegistryMatchesEmissionSites pins the registry to the codebase: every
// dns.ExtendedError* identifier (and the two ZJDNS-private constant names)
// referenced in production sources must be registered, and every registry
// entry must be referenced somewhere.  The RFC 9606 exterr advertisement
// derives from this table, so both drift directions must fail — a new
// emission site without a registry entry (the stale-list bug this test
// replaces), and a registered code nothing emits (advertising capability
// the codebase lacks, e.g. ForgedAnswer(4)).
func TestRegistryMatchesEmissionSites(t *testing.T) {
	root := filepath.Join("..", "..")
	skipDirs := map[string]bool{".git": true, ".patched": true, "third_party": true, "docs": true}
	// identifier -> first file referencing it (for the failure message)
	found := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if skipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		name := d.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		if rel, rerr := filepath.Rel(root, path); rerr == nil && rel == filepath.Join("internal", "ede", "registry.go") {
			return nil
		}
		fset := token.NewFileSet()
		f, perr := parser.ParseFile(fset, path, nil, 0)
		if perr != nil {
			t.Fatalf("parse %s: %v", path, perr)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.SelectorExpr:
				if x, ok := n.X.(*ast.Ident); ok && x.Name == "dns" &&
					strings.HasPrefix(n.Sel.Name, "ExtendedError") && n.Sel.Name != nonCodeIdentifier {
					if _, dup := found[n.Sel.Name]; !dup {
						found[n.Sel.Name] = path
					}
				}
			case *ast.Ident:
				if n.Name == privateFallbackName || n.Name == privateValidationLimitName {
					if _, dup := found[n.Name]; !dup {
						found[n.Name] = path
					}
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", root, err)
	}

	registered := map[string]bool{}
	for _, e := range Emissions {
		registered[e.Name] = true
	}
	var missing, stale []string
	for name := range found {
		if !registered[name] {
			missing = append(missing, name)
		}
	}
	for name := range registered {
		if _, ok := found[name]; !ok {
			stale = append(stale, name)
		}
	}
	slices.Sort(missing)
	slices.Sort(stale)
	for _, name := range missing {
		t.Errorf("EDE code %s is referenced at %s but not registered in internal/ede Emissions — register it (the RFC 9606 exterr advertisement derives from the registry)", name, found[name])
	}
	for _, name := range stale {
		t.Errorf("Emissions registers %s but no production source references it — delete the entry or emit it", name)
	}
}
