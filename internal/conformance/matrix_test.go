// Package conformance_test checks that the documented v3 conformance matrix names
// tests that exist. It is a test-only package: nothing here is linked into the
// binary, and the checks run only under `go test`.
package conformance_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	matrixPath    = "../../docs/developer/conformance-matrix.md"
	checklistPath = "../../docs/developer/chisel-v3-compatibility.md"
)

// testSources are the packages whose tests the matrix may name.
var testSources = []string{
	"../distro",
	"../distro/slices",
	"../distro/deb",
	"../distro/debian",
	"../distro/ubuntu",
	"../mutation",
	"../vfs",
	"../verify",
	"../acquire",
	"../cache",
	"../locking",
	"../lockinput",
	"../snapshot",
	"../starter",
	"../artifact",
	"../synthesis",
	"../hardening",
	"../closure",
	"../schema",
}

// status is how much evidence a matrix row has.
type status string

const (
	covered     status = "covered"
	blocked     status = "blocked"
	unsupported status = "unsupported"
	resolved    status = "resolved"
)

// row is one line of the conformance matrix.
type row struct {
	id     string
	status status
	tests  []string
	// checklist is the row's description cell, used to match it against the row of
	// the same position in the checklist.
	checklist string
}

var (
	rowID       = regexp.MustCompile(`^(R\d{2}|P\d{2}|A\d{2}|D\d{2})$`)
	testPattern = regexp.MustCompile("`(Test[A-Za-z0-9_]+)`")
)

// parseMatrix reads the matrix rows from the documented markdown table. Only the
// designated columns count: the ID, the description, the status and the evidence
// column that names the tests, so a test name in prose elsewhere is not evidence.
func parseMatrix(data []byte) ([]row, error) {
	var rows []row
	seen := make(map[string]bool)
	for line := range strings.SplitSeq(string(data), "\n") {
		cells := tableCells(line)
		if len(cells) < 2 || !rowID.MatchString(cells[0]) {
			continue
		}
		id := cells[0]
		if seen[id] {
			return nil, fmt.Errorf("conformance matrix repeats row %s", id)
		}
		seen[id] = true
		state, ok := statusCell(cells)
		if !ok {
			return nil, fmt.Errorf("conformance matrix row %s has no status", id)
		}
		parsed := row{id: id, status: state, checklist: cells[1]}
		if len(cells) > 3 {
			for _, test := range testPattern.FindAllStringSubmatch(strings.Join(cells[3:], " | "), -1) {
				parsed.tests = append(parsed.tests, test[1])
			}
		}
		rows = append(rows, parsed)
	}
	if len(rows) == 0 {
		return nil, errors.New("conformance matrix has no rows")
	}
	return rows, nil
}

// tableCells splits a markdown table line into its trimmed cells.
func tableCells(line string) []string {
	if !strings.HasPrefix(strings.TrimSpace(line), "|") {
		return nil
	}
	fields := strings.Split(strings.Trim(strings.TrimSpace(line), "|"), "|")
	for i, field := range fields {
		fields[i] = strings.TrimSpace(field)
	}
	return fields
}

// statusCell returns the row's status, which must be the third column whole. Prose
// that happens to contain a status word is not a status.
func statusCell(cells []string) (status, bool) {
	if len(cells) < 3 {
		return "", false
	}
	switch state := status(cells[2]); state {
	case covered, blocked, unsupported, resolved:
		return state, true
	}
	return "", false
}

// verify reports every row whose named tests do not exist and every status that is
// not one of the documented four. known maps test names to the file declaring them,
// so a renamed or deleted test fails here instead of rotting.
func verify(rows []row, known map[string]string) error {
	var problems []error
	for _, r := range rows {
		switch r.status {
		case covered, blocked, unsupported, resolved:
		default:
			problems = append(problems, fmt.Errorf("row %s has unknown status %q", r.id, r.status))
		}
		if r.status == covered && len(r.tests) == 0 {
			problems = append(problems, fmt.Errorf("row %s is covered but names no test", r.id))
		}
		for _, test := range r.tests {
			if _, ok := known[test]; !ok {
				problems = append(problems, fmt.Errorf("row %s names missing test %s", r.id, test))
			}
		}
	}
	return errors.Join(problems...)
}

// knownTests collects the test functions declared in the named Go test files. It
// parses declarations rather than matching source text, because the matrix is about
// which tests go test would run: a function inside a comment is not one, and neither
// is a function whose signature go test does not recognize.
func knownTests(files []string) (map[string]string, error) {
	known := make(map[string]string)
	for _, file := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), file, nil, 0)
		if err != nil {
			return nil, fmt.Errorf("conformance matrix cannot parse %s: %w", file, err)
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if ok && isTestFunc(fn) {
				known[fn.Name.Name] = file
			}
		}
	}
	return known, nil
}

// isTestFunc reports whether go test would run fn: a top-level exported-like Test
// function with the one *testing.T parameter it requires.
func isTestFunc(fn *ast.FuncDecl) bool {
	// A method is never run as a test, however its name looks.
	if fn.Recv != nil {
		return false
	}
	name := fn.Name.Name
	if !strings.HasPrefix(name, "Test") || len(name) == 4 || (name[4] >= 'a' && name[4] <= 'z') {
		return false
	}
	params := fn.Type.Params.List
	if len(params) != 1 || len(params[0].Names) > 1 {
		return false
	}
	star, ok := params[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	sel, ok := star.X.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "testing" && sel.Sel.Name == "T"
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func matrixRows(t *testing.T) []row {
	t.Helper()
	rows, err := parseMatrix(readFile(t, matrixPath))
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

// discoveryContext returns the build configuration the running test binary was
// compiled with, so file discovery agrees with the suite the invoking go test
// command actually ran. That command's -tags and its -race/-msan/-asan flags
// (which become implicit build tags) are recorded in the binary's build
// settings; build.Default alone does not know them and could disagree with the
// compiled suite.
func discoveryContext() build.Context {
	ctxt := build.Default
	ctxt.GOOS = runtime.GOOS
	ctxt.GOARCH = runtime.GOARCH
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return ctxt
	}
	for _, setting := range info.Settings {
		switch setting.Key {
		case "GOOS":
			ctxt.GOOS = setting.Value
		case "GOARCH":
			ctxt.GOARCH = setting.Value
		case "CGO_ENABLED":
			ctxt.CgoEnabled = setting.Value == "1"
		case "-tags":
			for tag := range strings.SplitSeq(setting.Value, ",") {
				if tag != "" {
					ctxt.BuildTags = append(ctxt.BuildTags, tag)
				}
			}
		case "-race", "-msan", "-asan":
			if setting.Value == "true" {
				ctxt.BuildTags = append(ctxt.BuildTags, strings.TrimPrefix(setting.Key, "-"))
			}
		}
	}
	return ctxt
}

// collectTestFiles returns the *_test.go files in dirs that the invoking go test
// command would compile. A file excluded by build constraints or a GOOS/GOARCH
// filename suffix declares tests go test never runs, so it is not evidence.
func collectTestFiles(dirs []string) ([]string, error) {
	ctxt := discoveryContext()
	var files []string
	for _, dir := range dirs {
		matches, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
		if err != nil {
			return nil, err
		}
		for _, file := range matches {
			ok, err := ctxt.MatchFile(dir, filepath.Base(file))
			if err != nil {
				return nil, fmt.Errorf("cannot evaluate build constraints of %s: %w", file, err)
			}
			if ok {
				files = append(files, file)
			}
		}
	}
	return files, nil
}

func repoKnownTests(t *testing.T) map[string]string {
	t.Helper()
	files, err := collectTestFiles(testSources)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) == 0 {
		t.Fatal("no test sources found")
	}
	known, err := knownTests(files)
	if err != nil {
		t.Fatal(err)
	}
	return known
}

func TestConformanceMatrix(t *testing.T) {
	if err := verify(matrixRows(t), repoKnownTests(t)); err != nil {
		t.Fatalf("conformance matrix is stale:\n%v", err)
	}
}

// rowsIn returns how many matrix rows carry the given ID prefix.
func rowsIn(rows []row, prefix string) int {
	count := 0
	for _, r := range rows {
		if strings.HasPrefix(r.id, prefix) {
			count++
		}
	}
	return count
}

// tableRows counts the data rows of the markdown table inside section, skipping the
// header and separator.
func tableRows(section string) int {
	count := 0
	for line := range strings.SplitSeq(section, "\n") {
		if strings.HasPrefix(line, "| ") && !strings.HasPrefix(line, "| ---") {
			count++
		}
	}
	return count - 1
}

// The checklist is the source of truth for what must be covered. A new row there
// without a matrix row here is the failure these tests exist to catch.
func TestConformanceMatrixCoversEveryChecklistRow(t *testing.T) {
	_, section, ok := strings.Cut(string(readFile(t, checklistPath)),
		"## Fixture seed and feature-to-test checklist")
	if !ok {
		t.Fatal("checklist section missing")
	}
	section, _, ok = strings.Cut(section, "Before claiming full compatibility")
	if !ok {
		t.Fatal("checklist section end missing")
	}
	// Identity, not just count: a checklist row added in the middle would otherwise
	// keep the totals equal while shifting every row below it onto the wrong test.
	checklist := tableFirstCells(section)[1:] // the header row is not a feature
	matrix := matrixRows(t)
	var covered []string
	for _, r := range matrix {
		if strings.HasPrefix(r.id, "R") {
			covered = append(covered, r.checklist)
		}
	}
	if len(checklist) != len(covered) {
		t.Fatalf("checklist has %d feature rows, matrix covers %d", len(checklist), len(covered))
	}
	for i, want := range checklist {
		if got := covered[i]; !sameRow(want, got) {
			t.Fatalf("checklist row %d is %q but matrix row %s describes %q", i+1, want, matrix[i].id, got)
		}
	}
}

// sameRow compares two descriptions by their leading words, so a row may be
// reworded slightly while still being recognizably the same row.
func sameRow(want, got string) bool {
	return leadingWords(want, 5) == leadingWords(got, 5)
}

// leadingWords returns the first n lowercase alphanumeric words of a description.
func leadingWords(text string, n int) string {
	var words []string
	for _, field := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	}) {
		if field == "" {
			continue
		}
		words = append(words, field)
		if len(words) == n {
			break
		}
	}
	return strings.Join(words, " ")
}

// tableFirstCells returns the first cell of every data row in a markdown table.
func tableFirstCells(section string) []string {
	var cells []string
	for line := range strings.SplitSeq(section, "\n") {
		if !strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "| ---") {
			continue
		}
		fields := strings.Split(strings.Trim(line, "|"), "|")
		cells = append(cells, strings.TrimSpace(fields[0]))
	}
	return cells
}

// Debian provider coverage is a separate table from upstream conformance, so the
// check is that it exists rather than that it matches a checklist.
func TestConformanceMatrixRecordsDebianProviderCoverage(t *testing.T) {
	if got := rowsIn(matrixRows(t), "D"); got == 0 {
		t.Fatal("conformance matrix records no Debian provider coverage")
	}
}

// A checklist row inserted in the middle keeps the totals equal while shifting
// every row below it onto the wrong test, so the check compares row identity.
func TestConformanceMatrixMatchesChecklistRowIdentity(t *testing.T) {
	section := "| Feature |\n| --- |\n| alpha beta gamma delta epsilon zeta |\n| one two three four five six |\n"
	checklist := tableFirstCells(section)[1:]
	if len(checklist) != 2 {
		t.Fatalf("checklist = %v", checklist)
	}
	if !sameRow(checklist[0], "alpha beta gamma delta epsilon reworded") {
		t.Fatal("a reworded row should still match")
	}
	if sameRow(checklist[0], checklist[1]) {
		t.Fatal("different rows matched")
	}
}

func TestConformanceMatrixRecordsEveryPolicy(t *testing.T) {
	_, section, ok := strings.Cut(string(readFile(t, checklistPath)),
		"## Intentional Vapor policies versus upstream behavior")
	if !ok {
		t.Fatal("policy section missing")
	}
	section, _, ok = strings.Cut(section, "### Static observations needing executable decisions")
	if !ok {
		t.Fatal("policy section end missing")
	}
	if want, got := tableRows(section), rowsIn(matrixRows(t), "P"); want != got {
		t.Fatalf("checklist records %d policies, matrix covers %d", want, got)
	}
}

func TestConformanceMatrixRecordsEveryAmbiguity(t *testing.T) {
	_, section, ok := strings.Cut(string(readFile(t, checklistPath)),
		"### Static observations needing executable decisions")
	if !ok {
		t.Fatal("ambiguity section missing")
	}
	section, _, ok = strings.Cut(section, "## Fixture seed and feature-to-test checklist")
	if !ok {
		t.Fatal("ambiguity section end missing")
	}
	bullets := 0
	for line := range strings.SplitSeq(section, "\n") {
		if strings.HasPrefix(line, "- ") {
			bullets++
		}
	}
	if got := rowsIn(matrixRows(t), "A"); got < bullets {
		t.Fatalf("checklist records %d ambiguities, matrix covers %d", bullets, got)
	}
}

func TestParseMatrixRejectsBadRows(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{"no rows", "| nothing | here |\n", "no rows"},
		{"duplicate id", "| R01 | x | covered | `TestA` |\n| R01 | y | covered | `TestA` |\n", "repeats row R01"},
		{"missing status", "| R01 | x | `TestA` |\n", "no status"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseMatrix([]byte(tc.data))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
}

func TestVerifyRejectsStaleRows(t *testing.T) {
	known := map[string]string{"TestExists": "a_test.go"}
	tests := []struct {
		name string
		row  row
		want string
	}{
		{"missing test", row{id: "R01", status: covered, tests: []string{"TestGone"}}, "missing test TestGone"},
		{"unknown status", row{id: "R01", status: "maybe"}, "unknown status"},
		{"covered without tests", row{id: "R01", status: covered}, "names no test"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := verify([]row{tc.row}, known)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want %q", err, tc.want)
			}
		})
	}
	if err := verify([]row{
		{id: "R01", status: covered, tests: []string{"TestExists"}},
		{id: "R02", status: blocked},
		{id: "R03", status: unsupported, tests: []string{"TestExists"}},
		{id: "A01", status: resolved, tests: []string{"TestExists"}},
	}, known); err != nil {
		t.Fatalf("valid rows failed: %v", err)
	}
}

func TestKnownTestsReadsDeclarations(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "x_test.go")
	source := "package x\n\nfunc TestOne(t *testing.T) {}\n\nfunc TestTwo(t *testing.T) {}\n\nfunc helper() {}\n\n" +
		"// func TestCommented(t *testing.T) {}\n\n" +
		"func testlower(t *testing.T) {}\n\n" +
		"func TestNoParam() {}\n\n" +
		"type suite struct{}\n\nfunc (suite) TestMethod(t *testing.T) {}\n\n" +
		"func TestSub(t *testing.T) { t.Run(\"x\", func(t *testing.T) {}) }\n"
	if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
		t.Fatal(err)
	}
	known, err := knownTests([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	// The commented-out function, the lowercase name, the parameterless function,
	// the method and the subtest closure are not tests go test would run.
	if len(known) != 3 || known["TestOne"] != path || known["TestTwo"] != path || known["TestSub"] != path {
		t.Fatalf("known = %v", known)
	}
	if _, err := knownTests([]string{filepath.Join(dir, "missing_test.go")}); err == nil {
		t.Fatal("missing file accepted")
	}
}

// A file excluded by build constraints is not compiled into the test binary, so
// the tests it declares are not runnable and must not be collected.
func TestCollectTestFilesSkipsBuildConstrainedFiles(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"plain_test.go":   "package x\n\nfunc TestPlain(t *testing.T) {}\n",
		"tagged_test.go":  "//go:build !ignore\n\npackage x\n\nfunc TestTagged(t *testing.T) {}\n",
		"ignored_test.go": "//go:build ignore\n\npackage x\n\nfunc TestIgnored(t *testing.T) {}\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := collectTestFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || filepath.Base(got[0]) != "plain_test.go" || filepath.Base(got[1]) != "tagged_test.go" {
		t.Fatalf("files = %v", got)
	}
}

// taggedRunEnv marks the inner run of TestCollectTestFilesFollowsInvokingBuildTags
// that is compiled with a non-default tag.
const taggedRunEnv = "VAPOR_CONFORMANCE_TAGGED_RUN"

// taggedRaceEnv tells the inner run that the outer run compiled it with -race, so
// the expected file set comes from the invoking command line rather than from the
// discovery code under test.
const taggedRaceEnv = "VAPOR_CONFORMANCE_TAGGED_RACE"

// taggedRunDeadline bounds the nested go test rerun independently of the outer
// test's own deadline, so a hung rerun fails here instead of at the go test
// timeout.
const taggedRunDeadline = 5 * time.Minute

// taggedRunTag is the non-default build tag the regression run compiles with.
const taggedRunTag = "vaporconformance"

// TestCollectTestFilesFollowsInvokingBuildTags is the regression for discovery
// using build.Default, which ignores the -tags and -race of the invoking go test
// command and so could disagree with the suite that was compiled. The outer run
// re-invokes this test with a non-default tag and, when the race detector can be
// built, with -race; the inner run then verifies that the files gated on those
// flags are discovered.
func TestCollectTestFilesFollowsInvokingBuildTags(t *testing.T) {
	if os.Getenv(taggedRunEnv) != "1" {
		if _, err := exec.LookPath("go"); err != nil {
			t.Skip("go tool not in PATH; run via go test to exercise the tagged rerun")
		}
		args := []string{"test", "-run", "^" + t.Name() + "$", "-tags=" + taggedRunTag}
		env := append(os.Environ(), taggedRunEnv+"=1")
		if raceBuildable(t) {
			args = append(args, "-race")
			env = append(env, taggedRaceEnv+"=1")
		}
		ctx, cancel := context.WithTimeout(t.Context(), taggedRunDeadline)
		defer cancel()
		cmd := exec.CommandContext(ctx, "go", append(args, ".")...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			if ctx.Err() == context.DeadlineExceeded {
				t.Fatalf("tagged rerun exceeded its %s deadline:\n%s", taggedRunDeadline, out)
			}
			t.Fatalf("tagged rerun failed: %v\n%s", err, out)
		}
		return
	}
	dir := t.TempDir()
	files := map[string]string{
		"plain_test.go":  "package x\n\nfunc TestPlain(t *testing.T) {}\n",
		"tagged_test.go": "//go:build " + taggedRunTag + "\n\npackage x\n\nfunc TestTagged(t *testing.T) {}\n",
		"race_test.go":   "//go:build race\n\npackage x\n\nfunc TestRace(t *testing.T) {}\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := collectTestFiles([]string{dir})
	if err != nil {
		t.Fatal(err)
	}
	// The expected file set is fixed by how the outer run invoked this rerun, not
	// derived from discoveryContext: the plain and tag-gated files always, the
	// race-gated one only when the rerun was built with -race.
	want := []string{"plain_test.go", "tagged_test.go"}
	if os.Getenv(taggedRaceEnv) == "1" {
		want = append(want, "race_test.go")
	}
	names := make([]string, len(got))
	for i, file := range got {
		names[i] = filepath.Base(file)
	}
	slices.Sort(names)
	slices.Sort(want)
	if !slices.Equal(names, want) {
		t.Fatalf("files = %v, want exactly %v", names, want)
	}
}

// raceBuildable reports whether the go tool can build the race detector in this
// environment: -race needs cgo, so a CGO-disabled run drops the flag from the
// tagged rerun instead of failing before the inner discovery check.
func raceBuildable(t *testing.T) bool {
	t.Helper()
	out, err := exec.CommandContext(t.Context(), "go", "env", "CGO_ENABLED").Output()
	if err != nil {
		t.Fatalf("go env CGO_ENABLED: %v", err)
	}
	return strings.TrimSpace(string(out)) == "1"
}

// Only the designated columns count: a test or status word in the description cell
// must not be read as evidence.
func TestParseMatrixReadsOnlyDesignatedColumns(t *testing.T) {
	data := "| R01 | prose mentions `TestGhost` and covered | covered | `TestReal` |\n" +
		"| R02 | prose | blocked | none; needs an upstream run |\n"
	rows, err := parseMatrix([]byte(data))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %v", rows)
	}
	if got := rows[0].tests; len(got) != 1 || got[0] != "TestReal" {
		t.Fatalf("R01 tests = %v", got)
	}
	if rows[0].status != covered || rows[1].status != blocked {
		t.Fatalf("statuses = %q, %q", rows[0].status, rows[1].status)
	}
	if len(rows[1].tests) != 0 {
		t.Fatalf("R02 tests = %v", rows[1].tests)
	}
}

// Guard against a matrix that silently drops a section: the file must still explain
// what each status means and record both blockers.
func TestMatrixDocumentsStatusesAndBlockers(t *testing.T) {
	data := string(readFile(t, matrixPath))
	for _, want := range []string{"`covered`", "`blocked`", "`unsupported`", "9.3.1", "6.10.1"} {
		if !strings.Contains(data, want) {
			t.Fatalf("matrix does not mention %q", want)
		}
	}
	for _, heading := range []string{`^## Blockers$`, `^## Other external authorities$`} {
		if !regexp.MustCompile("(?m)" + heading).MatchString(data) {
			t.Fatalf("matrix has no %s section", heading)
		}
	}
}
