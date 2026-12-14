// Command detectorparity checks that changing how detectors are written doesn't change what they find.
//
// It has two steps. "corpus" collects inputs once from the test files in each detector package: each file's full text,
// each string literal, and all of a file's literals joined. "run" runs every default detector over the inputs from its
// own package, alone and after each of the detector's keywords, without verification, and writes the results as JSON. Run it before and after a change, against the same corpus, and diff the two outputs.
//
//	go run ./hack/detectorparity corpus -out /tmp/corpus.json
//	go run ./hack/detectorparity run -corpus /tmp/corpus.json -out /tmp/before.json
//	# make the change
//	go run ./hack/detectorparity run -corpus /tmp/corpus.json -out /tmp/after.json
//	diff /tmp/before.json /tmp/after.json
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/defaults"
)

const modulePrefix = "github.com/trufflesecurity/trufflehog/v3/"

// corpus maps a detector package directory to the inputs collected from it.
type corpus map[string][]string

// result is the part of a detectors.Result that detection decides.
type result struct {
	DetectorName      string            `json:"detector_name,omitempty"`
	Raw               string            `json:"raw"`
	RawV2             string            `json:"raw_v2,omitempty"`
	Redacted          string            `json:"redacted,omitempty"`
	ExtraData         map[string]string `json:"extra_data,omitempty"`
	SecretParts       map[string]string `json:"secret_parts,omitempty"`
	StructuredData    string            `json:"structured_data,omitempty"`
	PrimarySecret     string            `json:"primary_secret,omitempty"`
	Verified          bool              `json:"verified,omitempty"`
	VerificationError string            `json:"verification_error,omitempty"`
}

// output maps "<detector>[/v<version>]" to "<input index>.<keyword variant>" to the results for that input.
type output map[string]map[string][]result

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: detectorparity corpus|run [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "corpus":
		err = corpusCmd(os.Args[2:])
	case "run":
		err = runCmd(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func corpusCmd(args []string) error {
	fset := flag.NewFlagSet("corpus", flag.ExitOnError)
	root := fset.String("root", "pkg/detectors", "directory holding the detector packages")
	out := fset.String("out", "", "file to write the corpus to")
	_ = fset.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}

	c := corpus{}
	err := filepath.WalkDir(*root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, "_test.go") {
			return err
		}
		inputs, err := inputsFromFile(path)
		if err != nil {
			return err
		}
		dir := filepath.ToSlash(filepath.Dir(path))
		c[dir] = append(c[dir], inputs...)
		return nil
	})
	if err != nil {
		return err
	}
	return writeJSON(*out, c)
}

// inputsFromFile returns the file's full text, each of its string literals, and all of its literals joined by newlines.
func inputsFromFile(path string) ([]string, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	inputs := []string{string(src)}

	f, err := parser.ParseFile(token.NewFileSet(), path, src, parser.SkipObjectResolution)
	if err != nil {
		return nil, err
	}
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		if s, err := strconv.Unquote(lit.Value); err == nil && len(s) >= 8 {
			inputs = append(inputs, s)
		}
		return true
	})
	if len(inputs) > 2 {
		inputs = append(inputs, strings.Join(inputs[1:], "\n"))
	}
	return inputs, nil
}

func runCmd(args []string) error {
	fset := flag.NewFlagSet("run", flag.ExitOnError)
	corpusPath := fset.String("corpus", "", "corpus file written by the corpus command")
	out := fset.String("out", "", "file to write the results to")
	_ = fset.Parse(args)
	if *corpusPath == "" || *out == "" {
		return fmt.Errorf("-corpus and -out are required")
	}

	raw, err := os.ReadFile(*corpusPath)
	if err != nil {
		return err
	}
	var c corpus
	if err := json.Unmarshal(raw, &c); err != nil {
		return err
	}

	o := output{}
	for _, d := range defaults.DefaultDetectors() {
		dir := packageDir(d)
		inputs := c[dir]
		if len(inputs) == 0 {
			continue
		}
		name := d.Type().String()
		if v, ok := d.(detectors.Versioner); ok {
			name = fmt.Sprintf("%s/v%d", name, v.Version())
		}
		if _, dup := o[name]; dup {
			name += "@" + dir
		}

		// Many detectors need one of their keywords shortly before the secret, so also try each input with each
		// keyword in front of it.
		byInput := map[string][]result{}
		for i, input := range inputs {
			variants := []string{input}
			for _, kw := range d.Keywords() {
				variants = append(variants, kw+" = "+input)
			}
			for j, variant := range variants {
				key := fmt.Sprintf("%d.%d", i, j)
				results, err := fromData(d, []byte(variant))
				if err != nil {
					byInput[key] = []result{{VerificationError: "FromData error: " + err.Error()}}
					continue
				}
				if len(results) > 0 {
					byInput[key] = results
				}
			}
		}
		o[name] = byInput
	}
	return writeJSON(*out, o)
}

func fromData(d detectors.Detector, data []byte) ([]result, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	results, err := detectors.FromData(ctx, d, false, data)
	if err != nil {
		return nil, err
	}
	out := make([]result, 0, len(results))
	for _, r := range results {
		pr := result{
			DetectorName:  r.DetectorName,
			Raw:           string(r.Raw),
			RawV2:         string(r.RawV2),
			Redacted:      r.Redacted,
			ExtraData:     r.ExtraData,
			SecretParts:   r.SecretParts,
			PrimarySecret: r.GetPrimarySecretValue(),
			Verified:      r.Verified,
		}
		if r.StructuredData != nil {
			pr.StructuredData = r.StructuredData.String()
		}
		if err := r.VerificationError(); err != nil {
			pr.VerificationError = err.Error()
		}
		out = append(out, pr)
	}
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Raw+"\x00"+out[i].RawV2 < out[j].Raw+"\x00"+out[j].RawV2
	})
	return out, nil
}

// packageDir returns the detector's package directory relative to the module root.
func packageDir(d detectors.Detector) string {
	t := reflect.TypeOf(d)
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return strings.TrimPrefix(t.PkgPath(), modulePrefix)
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}
