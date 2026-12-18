package sqlserver

import (
	"context"
	"fmt"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/microsoft/go-mssqldb/msdsn"

	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
)

func TestSQLServer_Pattern(t *testing.T) {
	if !pattern.Match([]byte(`builder.Services.AddDbContext<Database>(optionsBuilder => optionsBuilder.UseSqlServer("Server=localhost;Initial Catalog=master;User ID=sa;Password=P@ssw0rd!;Persist Security Info=true;MultipleActiveResultSets=true;"));`)) {
		t.Errorf("SQLServer.pattern: did not find connection string from Program.cs")
	}
	if !pattern.Match([]byte(`{"ConnectionStrings": {"Demo": "Server=localhost;Initial Catalog=master;User ID=sa;Password=P@ssw0rd!;Persist Security Info=true;MultipleActiveResultSets=true;"}}`)) {
		t.Errorf("SQLServer.pattern: did not find connection string from appsettings.json")
	}
	if !pattern.Match([]byte(`CONNECTION_STRING: Server=localhost;Initial Catalog=master;User ID=sa;Password=P@ssw0rd!;Persist Security Info=true;MultipleActiveResultSets=true`)) {
		t.Errorf("SQLServer.pattern: did not find connection string from .env")
	}
	if !pattern.Match([]byte(`<add name="Sample2" value="SERVER=server_name;DATABASE=database_name;user=user_name;pwd=plaintextpassword;encrypt=true;Timeout=120;MultipleActiveResultSets=True;" />`)) {
		t.Errorf("SQLServer.pattern: did not find connection string in xml format")
	}
}

const (
	validConnStr   = `builder.Services.AddDbContext<Database>(optionsBuilder => optionsBuilder.UseSqlServer("Server=localhost;Initial Catalog=master;User ID=sa;Password=P@ssw0rd!;Persist Security Info=true;MultipleActiveResultSets=true;"));`
	validParsedStr = `sqlserver://sa:P%40ssw0rd%21@localhost?database=master&dial+timeout=15&disableretry=false`
	invalidConnStr = `some random text without connection string`
)

func TestSqlServer_Pattern(t *testing.T) {
	d := Scanner{}
	ahoCorasickCore := ahocorasick.NewAhoCorasickCore([]detectors.Detector{d})
	tests := []struct {
		name  string
		input string
		want  []string
	}{
		{
			name:  "valid pattern - with keyword sql",
			input: fmt.Sprintf(`sql - %s`, validConnStr),
			want:  []string{validParsedStr},
		},
		{
			name:  "invalid pattern",
			input: fmt.Sprintf("sql=%s", invalidConnStr),
			want:  []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			matchedDetectors := ahoCorasickCore.FindDetectorMatches([]byte(test.input))
			if len(matchedDetectors) == 0 {
				t.Errorf("keywords '%v' not matched by: %s", d.Keywords(), test.input)
				return
			}

			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Errorf("error = %v", err)
				return
			}

			if len(results) != len(test.want) {
				if len(results) == 0 {
					t.Errorf("did not receive result")
				} else {
					t.Errorf("expected %d results, only received %d", len(test.want), len(results))
				}
				return
			}

			actual := make(map[string]struct{}, len(results))
			for _, r := range results {
				if len(r.RawV2) > 0 {
					actual[string(r.RawV2)] = struct{}{}
				} else {
					actual[string(r.Raw)] = struct{}{}
				}
			}
			expected := make(map[string]struct{}, len(test.want))
			for _, v := range test.want {
				expected[v] = struct{}{}
			}

			if diff := cmp.Diff(expected, actual); diff != "" {
				t.Errorf("%s diff: (-want +got)\n%s", test.name, diff)
			}
		})
	}
}

func TestSqlServer_FromDataMultiline(t *testing.T) {
	d := Scanner{}
	tests := []struct {
		name  string
		input string
		want  int
		// wantPairs, when set, asserts host -> password pairing per result.
		wantPairs map[string]string
	}{
		{
			name: "one field per line in triple-quoted string",
			input: "conn = pyodbc.connect(\"\"\"\n" +
				"    Driver={ODBC Driver 17 for SQL Server};\n" +
				"    Server=db.example.invalid,1444;\n" +
				"    UID=demo_user;\n" +
				"    Database=ExampleDB;\n" +
				"    PWD=FakeOnly7!x;\n" +
				"    Trusted_Connection=no;\n" +
				"\"\"\")",
			want: 1,
		},
		{
			name: "one field per line with CRLF line breaks",
			input: "conn = pyodbc.connect(\"\"\"\r\n" +
				"    Driver={ODBC Driver 17 for SQL Server};\r\n" +
				"    Server=db.example.invalid,1444;\r\n" +
				"    UID=demo_user;\r\n" +
				"    Database=ExampleDB;\r\n" +
				"    PWD=FakeOnly7!x;\r\n" +
				"    Trusted_Connection=no;\r\n" +
				"\"\"\")",
			want: 1,
		},
		{
			name: "adjacent quoted literals, one field each",
			input: "conn = pyodbc.connect(\n" +
				"    \"Driver={ODBC Driver 17 for SQL Server};\"\n" +
				"    \"Server=db.example.invalid,1444;\"\n" +
				"    \"UID=demo_user;\"\n" +
				"    \"Database=ExampleDB;\"\n" +
				"    \"PWD=FakeOnly7!x;\"\n" +
				"    \"Trusted_Connection=no;\"\n" +
				")",
			want: 1,
		},
		{
			name:  "adjacent quoted literals on one line",
			input: `conn = pyodbc.connect("Driver={ODBC Driver 17 for SQL Server};" "Server=db.example.invalid,1444;" "UID=demo_user;" "Database=ExampleDB;" "PWD=FakeOnly7!x;")`,
			want:  1,
		},
		{
			name:  "separate connection strings stay separate",
			input: `{"A": "Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;", "B": "Server=b.example.invalid;Database=DbB;UID=user_b;PWD=FakeOnly2!b;"}`,
			want:  2,
		},
		{
			name: "multiline without password",
			input: "conn = pyodbc.connect(\"\"\"\n" +
				"    Driver={ODBC Driver 17 for SQL Server};\n" +
				"    Server=db.example.invalid,1444;\n" +
				"    Database=ExampleDB;\n" +
				"    Trusted_Connection=yes;\n" +
				"\"\"\")",
			want: 0,
		},
		{
			name: "indented Server as first field",
			input: "conn = pyodbc.connect(\"\"\"\n" +
				"    Server=db.example.invalid,1444;\n" +
				"    UID=demo_user;\n" +
				"    Database=ExampleDB;\n" +
				"    PWD=FakeOnly7!x;\n" +
				"\"\"\")",
			want: 1,
		},
		{
			name: "indented PWD as first field",
			input: "conn = pyodbc.connect(\"\"\"\n" +
				"    PWD=FakeOnly7!x;\n" +
				"    Server=db.example.invalid,1444;\n" +
				"    UID=demo_user;\n" +
				"    Database=ExampleDB;\n" +
				"\"\"\")",
			want: 1,
		},
		{
			name: "adjacent complete connection strings on consecutive lines stay separate",
			input: "Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;\n" +
				"Server=b.example.invalid;Database=DbB;UID=user_b;PWD=FakeOnly2!b;\n",
			want: 2,
			wantPairs: map[string]string{
				"a.example.invalid": "FakeOnly1!a",
				"b.example.invalid": "FakeOnly2!b",
			},
		},
		{
			name: "adjacent complete connection strings in quoted literals stay separate",
			input: "\"Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;\"\n" +
				"\"Data Source=b.example.invalid;Initial Catalog=DbB;User ID=user_b;Password=FakeOnly2!b;\"\n",
			want: 2,
			wantPairs: map[string]string{
				"a.example.invalid": "FakeOnly1!a",
				"b.example.invalid": "FakeOnly2!b",
			},
		},
		{
			name: "adjacent one-line strings, second starting with Driver, stay separate",
			input: "Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;\n" +
				"Driver={ODBC Driver 17 for SQL Server};Server=b.example.invalid;Database=DbB;UID=user_b;PWD=FakeOnly2!b;\n",
			want: 2,
			wantPairs: map[string]string{
				"a.example.invalid": "FakeOnly1!a",
				"b.example.invalid": "FakeOnly2!b",
			},
		},
		{
			name: "adjacent one-line strings in quoted literals, second starting with Provider, stay separate",
			input: "\"Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;\"\n" +
				"\"Provider=SQLOLEDB;Data Source=b.example.invalid;Initial Catalog=DbB;User ID=user_b;Password=FakeOnly2!b;\"\n",
			want: 2,
			wantPairs: map[string]string{
				"a.example.invalid": "FakeOnly1!a",
				"b.example.invalid": "FakeOnly2!b",
			},
		},
		{
			name: "three adjacent one-line strings, later ones starting with unseen keys, stay separate",
			input: "Server=a.example.invalid;Database=DbA;UID=user_a;PWD=FakeOnly1!a;\n" +
				"Driver={ODBC Driver 17 for SQL Server};Server=b.example.invalid;Database=DbB;UID=user_b;PWD=FakeOnly2!b;\n" +
				"Provider=SQLOLEDB;Server=c.example.invalid;Database=DbC;UID=user_c;PWD=FakeOnly3!c;\n",
			want: 3,
			wantPairs: map[string]string{
				"a.example.invalid": "FakeOnly1!a",
				"b.example.invalid": "FakeOnly2!b",
				"c.example.invalid": "FakeOnly3!c",
			},
		},
		{
			name: "unrelated strings are not joined across code",
			input: "a = \"Server=db.example.invalid;Database=ExampleDB;\"\n" +
				"b = compute_something()\n" +
				"c = \"UID=demo_user;PWD=FakeOnly7!x;\"\n",
			want: 0,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			results, err := d.FromData(context.Background(), false, []byte(test.input))
			if err != nil {
				t.Fatalf("FromData() error = %v", err)
			}
			if len(results) != test.want {
				t.Fatalf("expected %d results, got %d: %+v", test.want, len(results), results)
			}
			if test.wantPairs != nil {
				gotPairs := make(map[string]string, len(results))
				for _, r := range results {
					gotPairs[r.SecretParts["host"]] = r.SecretParts["password"]
				}
				if diff := cmp.Diff(test.wantPairs, gotPairs); diff != "" {
					t.Errorf("host/password pairing diff: (-want +got)\n%s", diff)
				}
			}
			if test.want == 1 {
				parts := results[0].SecretParts
				if parts["host"] != "db.example.invalid" || parts["user"] != "demo_user" ||
					parts["database"] != "ExampleDB" || parts["password"] != "FakeOnly7!x" {
					t.Errorf("unexpected secret parts: %+v", parts)
				}
				// Same finding (including port) as the equivalent one-line string.
				wantRawV2 := `sqlserver://demo_user:FakeOnly7%21x@db.example.invalid:1444?database=ExampleDB&dial+timeout=15&disableretry=false`
				if string(results[0].RawV2) != wantRawV2 {
					t.Errorf("unexpected RawV2: got %q, want %q", results[0].RawV2, wantRawV2)
				}
			}
		})
	}
}

func TestSqlServer_FromDataWithIgnorePattern(t *testing.T) {
	s := New(
		WithIgnorePattern([]string{
			`^Server=localhost`,
		}))
	got, err := s.FromData(context.Background(), false, []byte("Server=localhost;Initial Catalog=master;User ID=sa;Password=P@ssw0rd!;Persist Security Info=true;MultipleActiveResultSets=true"))
	if err != nil {
		t.Errorf("FromData() error = %v", err)
		return
	}
	if len(got) != 0 {
		t.Errorf("expected no results, but got %d", len(got))
	}

	// An indented first field must not defeat an anchored ignore pattern:
	// the normalized connection string should not keep the leading indent.
	got, err = s.FromData(context.Background(), false, []byte("conn = pyodbc.connect(\"\"\"\n"+
		"    Server=localhost;\n"+
		"    Database=master;\n"+
		"    UID=sa;\n"+
		"    PWD=P@ssw0rd!;\n"+
		"\"\"\")"))
	if err != nil {
		t.Errorf("FromData() error = %v", err)
		return
	}
	if len(got) != 0 {
		t.Errorf("expected no results for indented ignored connection string, but got %d", len(got))
	}
}

func TestSqlServer_PreDialAddress(t *testing.T) {
	tests := []struct {
		name        string
		connStr     string
		wantAddress string
		wantOK      bool
	}{
		{
			name:        "server without port uses default port",
			connStr:     "Server=db01;Database=master;User ID=sa;Password=P@ssw0rd!;",
			wantAddress: "db01:1433",
			wantOK:      true,
		},
		{
			name:        "data source without port uses default port",
			connStr:     "Data Source=db01;Database=master;User ID=sa;Password=P@ssw0rd!;",
			wantAddress: "db01:1433",
			wantOK:      true,
		},
		{
			name:        "port in server value",
			connStr:     "Server=db01,1444;Database=master;User ID=sa;Password=P@ssw0rd!;",
			wantAddress: "db01:1444",
			wantOK:      true,
		},
		{
			name:        "port parameter",
			connStr:     "Server=db01;Port=1444;Database=master;User ID=sa;Password=P@ssw0rd!;",
			wantAddress: "db01:1444",
			wantOK:      true,
		},
		{
			name:    "named instance without port is resolved by the driver",
			connStr: `Server=db01\SALES;Database=master;User ID=sa;Password=P@ssw0rd!;`,
			wantOK:  false,
		},
		{
			name:        "named instance with port",
			connStr:     `Server=db01\SALES,1444;Database=master;User ID=sa;Password=P@ssw0rd!;`,
			wantAddress: "db01:1444",
			wantOK:      true,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			config, err := msdsn.Parse(test.connStr)
			if err != nil {
				t.Fatalf("msdsn.Parse() error = %v", err)
			}

			address, ok := preDialAddress(config)
			if ok != test.wantOK || address != test.wantAddress {
				t.Errorf("preDialAddress() = (%q, %v), want (%q, %v)", address, ok, test.wantAddress, test.wantOK)
			}
		})
	}
}
