// Package testmysql starts a MySQL 8.4 server for tests the way a project's
// MOCO cluster is set up for auth: TLS required, a server certificate from the
// project's own CA, and an auth_admin login granted only on the auth database.
// A server is reset (see reset for what) and handed to the next test, because starting one takes
// longer than most tests. Only test files import it.
package testmysql

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-sql-driver/mysql"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
)

const (
	image        = "mysql:8.4"
	rootPassword = "root-test-password"
	certDir      = "/etc/mysql/project-tls"
	// AuthDatabase and AuthUser are what provisioning creates on every MySQL
	// project (excalibase server-go internal/provisioner/mysql_users.go).
	AuthDatabase = "auth"
	AuthUser     = "auth_admin"
	// AuthGrants mirrors provisioning's grant to auth_admin on the auth database.
	AuthGrants = "SELECT, INSERT, UPDATE, DELETE, CREATE, ALTER, INDEX, DROP, REFERENCES"
	// unknownThread is MySQL's answer to a KILL of a session that has ended.
	unknownThread = 1094
)

// resetLimit bounds emptying a server; one that cannot be emptied is removed.
const resetLimit = 30 * time.Second

// Server is a running MySQL whose certificate is signed by CAPEM for Host.
type Server struct {
	Host      string
	Port      string
	CAPEM     string
	id        string
	container testcontainers.Container
	frozen    bool
}

// idle holds the emptied servers. The testcontainers reaper removes them when
// the test binary ends.
var idle struct {
	sync.Mutex
	servers []*Server
}

// Start gives the test a server with no auth database and no auth_admin. Two
// calls in one test give two servers.
func Start(t *testing.T) *Server {
	t.Helper()
	s := take()
	if s == nil {
		s = run(t)
	}
	// Registered first, so it runs after the test's own cleanups.
	t.Cleanup(func() { s.release(t) })
	return s
}

func take() *Server {
	idle.Lock()
	defer idle.Unlock()
	last := len(idle.servers) - 1
	if last < 0 {
		return nil
	}
	s := idle.servers[last]
	idle.servers = idle.servers[:last]
	return s
}

func (s *Server) release(t *testing.T) {
	if !s.frozen {
		err := s.reset()
		if err == nil {
			idle.Lock()
			defer idle.Unlock()
			idle.servers = append(idle.servers, s)
			return
		}
		t.Logf("mysql server removed, it could not be emptied: %v", err)
	}
	_ = s.container.Terminate(context.Background())
}

// reset undoes only what the tests here change: the settings offline_mode,
// read_only and super_read_only, the sessions of root and auth_admin, the auth
// database and the auth_admin login. Any other setting, database or login a
// test adds stays on a reused server.
func (s *Server) reset() error {
	ctx, cancel := context.WithTimeout(context.Background(), resetLimit)
	defer cancel()
	db, err := s.open()
	if err != nil {
		return err
	}
	defer db.Close()
	for _, statement := range []string{"SET GLOBAL offline_mode = OFF", "SET GLOBAL super_read_only = OFF", "SET GLOBAL read_only = OFF"} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}
	if err := endSessions(ctx, db); err != nil {
		return err
	}
	for _, statement := range []string{"DROP DATABASE IF EXISTS `" + AuthDatabase + "`", "DROP USER IF EXISTS '" + AuthUser + "'@'%'"} {
		if _, err := db.ExecContext(ctx, statement); err != nil {
			return fmt.Errorf("%s: %w", statement, err)
		}
	}
	return nil
}

// endSessions ends every session of root and auth_admin but its own, so that
// none of them holds a lock. A pool that was never closed can connect again,
// because the next test uses the same login.
func endSessions(ctx context.Context, db *sql.DB) error {
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	rows, err := conn.QueryContext(ctx, "SELECT id FROM information_schema.processlist WHERE user IN ('root', ?) AND id <> CONNECTION_ID()", AuthUser)
	if err != nil {
		return fmt.Errorf("list sessions: %w", err)
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return errors.Join(err, rows.Close())
		}
		ids = append(ids, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return fmt.Errorf("list sessions: %w", err)
	}
	for _, id := range ids {
		// A session can end between the list and the kill.
		var gone *mysql.MySQLError
		if _, err := conn.ExecContext(ctx, "KILL ?", id); err != nil && !(errors.As(err, &gone) && gone.Number == unknownThread) {
			return fmt.Errorf("end session %d: %w", id, err)
		}
	}
	return nil
}

// run starts one server.
func run(t *testing.T) *Server {
	t.Helper()
	ctx := context.Background()
	pki := newPKI(t)
	container, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        image,
			ExposedPorts: []string{"3306/tcp"},
			Env:          map[string]string{"MYSQL_ROOT_PASSWORD": rootPassword},
			Cmd: []string{
				"--ssl-ca=" + certDir + "/ca.pem", "--ssl-cert=" + certDir + "/server.pem",
				"--ssl-key=" + certDir + "/server-key.pem", "--require-secure-transport=ON",
				// MOCO runs every project at READ-COMMITTED.
				"--transaction-isolation=READ-COMMITTED",
				// A lenient server, so auth's own strict session mode is what is tested.
				"--sql-mode=",
				// A test machine full of MySQL servers runs out of the kernel's async I/O slots.
				"--innodb-use-native-aio=0",
			},
			Files: []testcontainers.ContainerFile{
				{Reader: strings.NewReader(pki.caPEM), ContainerFilePath: certDir + "/ca.pem", FileMode: 0o644},
				{Reader: strings.NewReader(pki.serverPEM), ContainerFilePath: certDir + "/server.pem", FileMode: 0o644},
				{Reader: strings.NewReader(pki.serverKeyPEM), ContainerFilePath: certDir + "/server-key.pem", FileMode: 0o644},
			},
			WaitingFor: wait.ForAll(
				// Each strategy gives up after a minute of its own, too little for a first start on a busy machine.
				wait.ForLog("port: 3306  MySQL Community Server").WithStartupTimeout(3*time.Minute),
				wait.ForListeningPort("3306/tcp").WithStartupTimeout(3*time.Minute),
			).WithDeadline(3 * time.Minute),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start mysql: %v", err)
	}
	host, err := container.Host(ctx)
	if err != nil {
		t.Fatal(err)
	}
	port, err := container.MappedPort(ctx, "3306/tcp")
	if err != nil {
		t.Fatal(err)
	}
	return &Server{Host: host, Port: port.Port(), CAPEM: pki.caPEM, id: container.GetContainerID(), container: container}
}

// Freeze pauses the server for the rest of the test: its connections stay
// open but nothing answers, as when a database pod is replaced under them.
func (s *Server) Freeze(t *testing.T) {
	t.Helper()
	if out, err := exec.Command("docker", "pause", s.id).CombinedOutput(); err != nil {
		t.Fatalf("docker pause: %v: %s", err, out)
	}
	s.frozen = true
	t.Cleanup(func() { _ = exec.Command("docker", "unpause", s.id).Run() })
}

// TLS verifies the server against the test CA and the host name.
func (s *Server) TLS(t *testing.T) *tls.Config {
	t.Helper()
	config, err := s.tlsConfig()
	if err != nil {
		t.Fatal(err)
	}
	return config
}

func (s *Server) tlsConfig() (*tls.Config, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(s.CAPEM)) {
		return nil, errors.New("test CA does not parse")
	}
	return &tls.Config{RootCAs: roots, ServerName: s.Host, MinVersion: tls.VersionTLS12}, nil
}

// Root opens the server as root over verified TLS.
func (s *Server) Root(t *testing.T) *sql.DB {
	t.Helper()
	db, err := s.open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func (s *Server) open() (*sql.DB, error) {
	verify, err := s.tlsConfig()
	if err != nil {
		return nil, err
	}
	config := mysql.NewConfig()
	config.User, config.Passwd = "root", rootPassword
	config.Net, config.Addr = "tcp", net.JoinHostPort(s.Host, s.Port)
	config.TLS = verify
	connector, err := mysql.NewConnector(config)
	if err != nil {
		return nil, err
	}
	return sql.OpenDB(connector), nil
}

// ProvisionAuth creates the auth database and auth_admin as provisioning does
// and returns the vault record provisioning files for it.
func (s *Server) ProvisionAuth(t *testing.T, password string) map[string]string {
	t.Helper()
	root := s.Root(t)
	statements := []string{
		"CREATE DATABASE IF NOT EXISTS `" + AuthDatabase + "`",
		"CREATE USER IF NOT EXISTS '" + AuthUser + "'@'%' IDENTIFIED BY '" + password + "' REQUIRE SSL",
		"GRANT " + AuthGrants + " ON `" + AuthDatabase + "`.* TO '" + AuthUser + "'@'%'",
	}
	for _, statement := range statements {
		if _, err := root.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("provision auth: %v", err)
		}
	}
	return map[string]string{
		"engine": "mysql", "tls": "required",
		"host": s.Host, "port": s.Port, "database": AuthDatabase,
		"username": AuthUser, "password": password, "sslrootcert": s.CAPEM,
	}
}

type pki struct {
	caPEM, serverPEM, serverKeyPEM string
}

func newPKI(t *testing.T) pki {
	t.Helper()
	caKey := newKey(t)
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test project CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, _ := x509.ParseCertificate(caDER)
	serverKey := newKey(t)
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		DNSNames:    []string{"localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.IPv6loopback},
		KeyUsage:    x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	return pki{
		caPEM:        encode("CERTIFICATE", caDER),
		serverPEM:    encode("CERTIFICATE", serverDER),
		serverKeyPEM: encode("PRIVATE KEY", keyDER),
	}
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func encode(blockType string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}))
}
