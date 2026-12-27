package collect

import (
	"context"
	"encoding/json"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/exist-ty/fleet-drift/internal/domain"
)

func TestPostgresCollectorContainsNoForbiddenSQLTokens(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "postgres.go", nil, 0)
	if err != nil {
		t.Fatalf("parse postgres.go: %v", err)
	}
	forbidden := []string{
		"pg_authid",
		"pg_shadow",
		"rolpassword",
		"alter",
		"insert",
		"update",
		"delete",
		"drop",
		"grant",
		"revoke",
		"create",
		"truncate",
		"copy",
		"pg_reload_conf",
		"pg_ctl",
	}
	ast.Inspect(file, func(n ast.Node) bool {
		lit, ok := n.(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		val, err := strconv.Unquote(lit.Value)
		if err != nil {
			t.Errorf("unquote literal %s: %v", lit.Value, err)
			return true
		}
		for _, tok := range forbidden {
			pat := regexp.MustCompile(`(?i)(?:^|[^a-z0-9_])` + regexp.QuoteMeta(tok) + `(?:$|[^a-z0-9_])`)
			if pat.MatchString(val) {
				t.Errorf("postgres.go string literal contains forbidden SQL/mutation token %q: %q", tok, val)
			}
		}
		return true
	})
}

func TestPgBouncerCollectorMetadataOnlyAndNoSecretLeak(t *testing.T) {
	srcBytes, err := os.ReadFile("pgbouncer.go")
	if err != nil {
		t.Fatalf("read pgbouncer.go: %v", err)
	}
	src := string(srcBytes)
	forbiddenCmds := []string{`"cat"`, `"head"`, `"tail"`, `"sed"`, `"grep"`, `"less"`, `"more"`, `"openssl"`, `"server.key"`}
	for _, tok := range forbiddenCmds {
		if strings.Contains(strings.ToLower(src), tok) {
			t.Errorf("pgbouncer.go contains forbidden reader/secret token %s", tok)
		}
	}

	// Verify readSafePgBouncerConfig strictly refuses userlist.txt and server.key.
	dir := t.TempDir()
	ul := filepath.Join(dir, "userlist.txt")
	sk := filepath.Join(dir, "server.key")
	fakeVerifier := "SCRAM-SHA-256$" + "4096:fake-salt$fake-secret-verifier"
	if err := os.WriteFile(ul, []byte("# comment line\n\n\"app_rw\" \""+fakeVerifier+"\"\n"), 0o600); err != nil {
		t.Fatalf("write ul: %v", err)
	}
	if err := os.WriteFile(sk, []byte("PRIVATE"), 0o600); err != nil {
		t.Fatalf("write sk: %v", err)
	}
	fs := defaultPgBouncerFS()
	if _, err := readSafePgBouncerConfig(fs, ul); err == nil {
		t.Fatal("expected readSafePgBouncerConfig to refuse userlist.txt")
	}
	if _, err := readSafePgBouncerConfig(fs, sk); err == nil {
		t.Fatal("expected readSafePgBouncerConfig to refuse server.key")
	}

	// [B-1] Verify readUserlistMetadataOnly extracts count, role name, and SHA-256 ONLY.
	cnt, roles, sumHex, err := readUserlistMetadataOnly(ul)
	if err != nil {
		t.Fatalf("readUserlistMetadataOnly: %v", err)
	}
	if cnt != 1 || len(roles) != 1 || roles[0] != "app_rw" || len(sumHex) != 64 {
		t.Fatalf("unexpected userlist metadata: cnt=%d roles=%v sha256=%q", cnt, roles, sumHex)
	}

	// [B-1b] Wrapped/single-token verifier lines MUST NOT leak into UserlistRoles.
	wrappedULDir := t.TempDir()
	wrappedUL := filepath.Join(wrappedULDir, "userlist.txt")
	bareSecret := "WrappedBareSecret99"
	wrappedContent := "# comment\n\"app_rw\" \"" + fakeVerifier + "\"\n\"" + fakeVerifier + "\"\n" + bareSecret + "\n\"only_role_no_secret\"\n\"bad$role\" \"val\"\n"
	if err := os.WriteFile(wrappedUL, []byte(wrappedContent), 0o600); err != nil {
		t.Fatalf("write wrapped ul: %v", err)
	}
	_, wrappedRoles, _, err := readUserlistMetadataOnly(wrappedUL)
	if err != nil {
		t.Fatalf("readUserlistMetadataOnly wrapped: %v", err)
	}
	if len(wrappedRoles) != 1 || wrappedRoles[0] != "app_rw" {
		t.Fatalf("expected only valid 2-field role [app_rw], got %v", wrappedRoles)
	}
	wrappedJSON, err := json.Marshal(wrappedRoles)
	if err != nil {
		t.Fatalf("marshal wrapped roles: %v", err)
	}
	for _, leak := range []string{"SCRAM-SHA-256", "fake-secret-verifier", bareSecret, "only_role_no_secret", "bad$role"} {
		if strings.Contains(string(wrappedJSON), leak) {
			t.Fatalf("userlist roles leaked %q: %s", leak, string(wrappedJSON))
		}
	}

	// [N-12] Symlinked userlist.txt MUST be rejected via O_NOFOLLOW.
	symDir := t.TempDir()
	symUL := filepath.Join(symDir, "userlist.txt")
	if err := os.Symlink(ul, symUL); err != nil {
		t.Fatalf("symlink ul: %v", err)
	}
	if _, _, _, err := readUserlistMetadataOnly(symUL); err == nil {
		t.Fatal("expected readUserlistMetadataOnly to reject symlinked userlist.txt")
	}

	// Named pipe (FIFO) MUST fail immediately without blocking via O_NONBLOCK + regular-file check.
	fifoDir := t.TempDir()
	fifoUL := filepath.Join(fifoDir, "userlist.txt")
	if err := syscall.Mkfifo(fifoUL, 0o600); err != nil {
		t.Fatalf("mkfifo ul: %v", err)
	}
	if _, _, _, err := readUserlistMetadataOnly(fifoUL); err == nil {
		t.Fatal("expected readUserlistMetadataOnly to reject FIFO userlist.txt without blocking")
	}

	// Verify live collect populates UserlistLineCount, UserlistRoles, and UserlistSHA256 without leaking verifier.
	fx := &fakeExec{
		outputs: map[string]string{
			"/usr/bin/stat -c": "regular file|600|postgres|postgres|/etc/pgbouncer/userlist.txt\n",
			"/usr/bin/ls -1":   "pgbouncer.ini\npgbouncer_hba.conf\ntls\nuserlist.txt\n",
		},
	}
	prof := &Profile{
		PgBouncer: &PgBouncerProfile{
			EtcDir:   "/etc/pgbouncer",
			TLSDir:   "/etc/pgbouncer/tls",
			TLSFiles: []string{"/etc/pgbouncer/tls/server.key"},
		},
	}
	snap, err := collectPgBouncerWithFS(context.Background(), fx, prof, pgbouncerFS{
		readFile: func(p string) ([]byte, error) {
			if strings.HasSuffix(p, "userlist.txt") || strings.HasSuffix(p, ".key") {
				t.Fatalf("collector attempted to read secret file %q", p)
			}
			return []byte("[pgbouncer]\nauth_type = hba\n"), nil
		},
		readUserlistMeta: func(_ string) (int, []string, string, error) {
			return readUserlistMetadataOnly(ul)
		},
	})
	if err != nil {
		t.Fatalf("collectPgBouncerWithFS: %v", err)
	}
	if snap.UserlistLineCount == nil || *snap.UserlistLineCount != 1 {
		t.Fatalf("expected UserlistLineCount=1, got %v", snap.UserlistLineCount)
	}
	if len(snap.UserlistRoles) != 1 || snap.UserlistRoles[0] != "app_rw" {
		t.Fatalf("expected UserlistRoles=[app_rw], got %v", snap.UserlistRoles)
	}
	if snap.UserlistSHA256 != sumHex {
		t.Fatalf("expected UserlistSHA256=%q, got %q", sumHex, snap.UserlistSHA256)
	}
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if strings.Contains(string(rawJSON), "SCRAM-SHA-256") || strings.Contains(string(rawJSON), "fake-secret-verifier") {
		t.Fatalf("snapshot leaked userlist secret verifier: %s", string(rawJSON))
	}

	// [N-4] Non-ErrNotExist error on pgbouncer.ini or ls -1 must surface (not be silently dropped).
	if _, err := collectPgBouncerWithFS(context.Background(), fx, prof, pgbouncerFS{
		readFile: func(_ string) ([]byte, error) { return nil, os.ErrPermission },
	}); err == nil {
		t.Fatal("expected permission error reading pgbouncer.ini to surface")
	}
	lsErrFX := &fakeExec{
		outputs: map[string]string{"/usr/bin/stat -c": "regular file|600|postgres|postgres|/etc/pgbouncer/userlist.txt\n"},
		errs:    map[string]error{"/usr/bin/ls -1": errors.New("ls denied")},
	}
	if _, err := collectPgBouncerWithFS(context.Background(), lsErrFX, prof, defaultPgBouncerFS()); err == nil {
		t.Fatal("expected ls -1 error to surface")
	}
}

type statusFakeExec struct {
	fakeExec
	statusRC  int
	statusErr string
}

func (s *statusFakeExec) RunWithStatus(_ context.Context, name string, _ ...string) ([]byte, []byte, int, error) {
	if name == "/usr/sbin/nginx" {
		return nil, []byte(s.statusErr), s.statusRC, nil
	}
	return nil, nil, 0, nil
}

func TestNginxCollectorRegularFileGuardAndSyntaxFailure(t *testing.T) {
	fx := &statusFakeExec{
		fakeExec: fakeExec{
			outputs: map[string]string{
				"/usr/bin/ls -1":   "app.conf\ninternal-secret.inc\n",
				"/usr/bin/stat -c": "regular file|644|root|root|/etc/nginx/conf.d/app.conf\n",
			},
		},
		statusRC:  1,
		statusErr: "nginx: [emerg] syntax error",
	}
	prof := &Profile{
		Nginx: &NginxProfile{
			ConfDir:             "/etc/nginx/conf.d",
			MainConfig:          "/etc/nginx/nginx.conf",
			ManagedFiles:        []string{"/etc/nginx/conf.d/app.conf"},
			ExternalSecretFiles: []string{"/etc/nginx/conf.d/internal-secret.inc"},
		},
	}
	var hashedPaths []string
	mockHash := func(p string) (string, error) {
		hashedPaths = append(hashedPaths, p)
		return strings.Repeat("b", 64), nil
	}
	snap, err := collectNginxWithHasher(context.Background(), fx, prof, mockHash)
	if err != nil {
		t.Fatalf("collectNginx: %v", err)
	}
	if snap.NginxTRC == nil || *snap.NginxTRC != 1 {
		t.Fatalf("expected nginx -t rc=1 captured in snapshot, got %v", snap.NginxTRC)
	}
	if len(hashedPaths) != 1 || hashedPaths[0] != "/etc/nginx/conf.d/app.conf" {
		t.Fatalf("nginx collector MUST only hash managed files, got %v", hashedPaths)
	}
	for _, call := range fx.calls {
		if call[0] == "/usr/bin/sha256sum" {
			t.Fatalf("nginx collector MUST NOT invoke /usr/bin/sha256sum: %v", call)
		}
	}

	// [N-3] Refuse hash on non-regular files (e.g. symlink).
	symFX := &statusFakeExec{
		fakeExec: fakeExec{
			outputs: map[string]string{
				"/usr/bin/ls -1":   "app.conf\n",
				"/usr/bin/stat -c": "symbolic link|777|root|root|/etc/nginx/conf.d/app.conf\n",
			},
		},
	}
	if _, err := collectNginxWithHasher(context.Background(), symFX, prof, mockHash); err == nil {
		t.Fatal("expected collectNginx to refuse sha256 on symbolic link")
	}
}

type queryFakeExec struct {
	fakeExec
}

func (q *queryFakeExec) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if name == "/usr/bin/systemctl" {
		return []byte("active\n"), nil
	}
	if name == "/usr/sbin/runuser" {
		joined := strings.Join(args, " ")
		switch {
		case strings.Contains(joined, "pg_file_settings"):
			return []byte(
				"ssl_passphrase_command\techo SuperPassSecret\t/etc/postgresql/18/main/conf.d/20-tls.conf\t\n" +
					"ssl_key_file\t/etc/postgresql/18/main/tls/server.key\t/etc/postgresql/18/main/conf.d/20-tls.conf\t\n" +
					"archive_command\tpgbackrest --token=TokSecret\t/etc/postgresql/18/main/conf.d/50-prod.conf\tbad option password=ErrSecret\n",
			), nil
		case strings.Contains(joined, "pg_hba_file_rules"):
			return []byte("1\thostssl\tall\tall\t192.0.2.1\t255.255.255.255\tscram-sha-256\tinvalid line token=HbaErrSecret\n"), nil
		case strings.Contains(joined, "pg_roles"):
			return []byte("postgres\tt\t\n"), nil
		case strings.Contains(joined, "pg_auth_members"):
			return []byte(""), nil
		}
	}
	return nil, nil
}

func TestPostgresCollectorMasksFilesRedactsSQLRowsAndHandlesQueryError(t *testing.T) {
	tmp := t.TempDir()
	confDir := filepath.Join(tmp, "18", "main", "conf.d")
	if err := os.MkdirAll(confDir, 0o700); err != nil {
		t.Fatalf("mkdir conf.d: %v", err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "50-prod.conf"), []byte("shared_buffers = 16GB\narchive_command = 'pgbackrest token=SuperSecret'\nssl_passphrase_command = 'echo PassSecret'\n"), 0o600); err != nil {
		t.Fatalf("write conf: %v", err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "18", "main", "pg_hba.conf"), []byte("local all postgres peer\nhost all all 192.0.2.1/32 scram-sha-256 # password=HideMe\n"), 0o600); err != nil {
		t.Fatalf("write hba: %v", err)
	}

	prof := &Profile{
		PostgresClusters: []PostgresClusterProfile{{Name: "main", PGVersion: 18, Port: 5432, ServiceName: "postgresql@18-main.service"}},
	}
	// [B-2] Verify non-empty SQL rows (settings + errors) and conf.d lines are all redacted in JSON.
	snap, err := collectPostgresWithFS(context.Background(), &queryFakeExec{}, prof, pgFS{etcBase: tmp, readDir: os.ReadDir, readFile: os.ReadFile})
	if err != nil {
		t.Fatalf("collectPostgresWithFS: %v", err)
	}
	if len(snap.Clusters) != 1 || !snap.Clusters[0].Reachable {
		t.Fatalf("unexpected PG snapshot: %+v", snap)
	}
	if got := snap.Clusters[0].ConfFiles["50-prod.conf"]["archive_command"]; got != "<redacted>" {
		t.Fatalf("expected archive_command redacted, got %q", got)
	}
	if got := snap.Clusters[0].ConfFiles["50-prod.conf"]["ssl_passphrase_command"]; got != "<redacted>" {
		t.Fatalf("expected ssl_passphrase_command redacted, got %q", got)
	}
	if len(snap.Clusters[0].HBALines) != 1 {
		t.Fatalf("expected secret HBA line stripped/masked, got %v", snap.Clusters[0].HBALines)
	}
	rawJSON, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal PG snapshot: %v", err)
	}
	for _, secret := range []string{"SuperPassSecret", "TokSecret", "ErrSecret", "HbaErrSecret", "PassSecret", "SuperSecret", "HideMe", "server.key"} {
		if strings.Contains(string(rawJSON), secret) {
			t.Fatalf("PG snapshot JSON leaked %q: %s", secret, string(rawJSON))
		}
	}

	// Verify query error marks cluster unreachable without losing snapshot.
	errFx := &fakeExec{
		outputs: map[string]string{"/usr/bin/systemctl is-active": "inactive\n"},
		errs:    map[string]error{"/usr/sbin/runuser -u": os.ErrPermission},
	}
	downSnap, err := collectPostgresWithFS(context.Background(), errFx, prof, pgFS{etcBase: tmp, readDir: os.ReadDir, readFile: os.ReadFile})
	if err != nil {
		t.Fatalf("expected graceful unreachable cluster, got err: %v", err)
	}
	if downSnap.Clusters[0].Reachable || downSnap.Clusters[0].Error == "" {
		t.Fatalf("expected Reachable=false with Error, got %+v", downSnap.Clusters[0])
	}
	res := domain.ComparePostgres(&domain.PostgresTarget{Clusters: []domain.PostgresClusterTarget{{Name: "main"}}}, downSnap)
	if res.HealthStatus != domain.HealthDegraded {
		t.Fatalf("expected HealthDegraded, got %s", res.HealthStatus)
	}
}

func TestProfileGuardRejectsUnsafeWave2BFields(t *testing.T) {
	baseDir := t.TempDir()
	if err := os.Chmod(baseDir, 0o755); err != nil {
		t.Fatalf("chmod baseDir: %v", err)
	}
	myUID := uint32(os.Geteuid())

	badKey := filepath.Join(baseDir, "bad-nginx.yml")
	if err := os.WriteFile(badKey, []byte("nginx:\n  conf_dir: /etc/nginx/conf.d\n  managed_files:\n    - /etc/nginx/conf.d/server.key\n"), 0o644); err != nil {
		t.Fatalf("write bad-nginx: %v", err)
	}
	if _, err := loadProfileWithPolicy(badKey, baseDir, myUID); err == nil {
		t.Fatal("expected profile guard to reject .key in nginx.managed_files")
	}

	badPG := filepath.Join(baseDir, "bad-pg.yml")
	if err := os.WriteFile(badPG, []byte("postgres_clusters:\n  - name: \"main;id\"\n    pg_version: 18\n    port: 5432\n"), 0o644); err != nil {
		t.Fatalf("write bad-pg: %v", err)
	}
	if _, err := loadProfileWithPolicy(badPG, baseDir, myUID); err == nil {
		t.Fatal("expected profile guard to reject invalid PG cluster name")
	}

	badPB := filepath.Join(baseDir, "bad-pb.yml")
	if err := os.WriteFile(badPB, []byte("pgbouncer:\n  etc_dir: /etc/../etc/pgbouncer\n"), 0o644); err != nil {
		t.Fatalf("write bad-pb: %v", err)
	}
	if _, err := loadProfileWithPolicy(badPB, baseDir, myUID); err == nil {
		t.Fatal("expected profile guard to reject traversal in pgbouncer.etc_dir")
	}

	// [N-5] Reject newline, space, and pipe in canonical absolute paths.
	for _, bad := range []string{"/etc/pg bouncer", "/etc/pg|bouncer", "/etc/pg\nbouncer"} {
		if isCanonicalAbs(bad) {
			t.Errorf("expected isCanonicalAbs to reject %q", bad)
		}
	}
}
