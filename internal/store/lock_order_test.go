package store_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// One rule for both engines: a transaction that touches an existing account
// takes the account's row FIRST, then its links, identities and sessions.
// Two that take them the other way round abort each other.
//
// lockOrder names every store function that opens a transaction, with what it
// locks in order. A new one fails this test until its order is written here.
// Whoever creates or moves an account to an address holds the address before
// any row.
var lockOrder = map[string]string{
	"InsertUser":              "address, one new account",
	"AddRecoveryCodesIfNone":  "account, recovery codes",
	"applyRoleChange":         "account, sessions, links",
	"ChangePassword":          "account, sessions, links",
	"CreateAPIKey":            "one new key, no account",
	"confirmEmailChange":      "address, account, change link, other accounts on the address, identities",
	"CreateFactor":            "account, factors",
	"DeleteUser":              "account, sessions",
	"CreateGuest":             "guest lock, new account",
	"DeleteFactor":            "account, factors",
	"linkIdentity":            "address, account, identities, other accounts on the address",
	"proveAddress":            "account, sessions, links",
	"RedeemEmailOTP":          "one code or link, no account",
	"RedeemRecoveryCode":      "account, recovery codes",
	"ReplaceRecoveryCodes":    "account, recovery codes",
	"replaceUnverified":       "account, sessions, links",
	"ResetMFA":                "account, factors, sessions",
	"resetPasswordByLink":     "account, reset link (spendLink), sessions, links",
	"RevokeRefreshFamily":     "account, sessions",
	"RevokeRefreshToken":      "account, sessions",
	"RevokeUserRefreshTokens": "account, sessions, links (endSessionsAndLinks)",
	"RevokeOtherSessions":     "account, sessions",
	"SaveEmailChange":         "account, guest lock, change links",
	"SaveEmailOTP":            "account if the link is to one, send lock, codes",
	"signInWithEmail":         "address, account, identities",
	"signInWithIdentity":      "address, then one identity alone, or account, identities",
	"InsertRefreshToken":      "account, new session",
	"UnlinkIdentity":          "account, identities",
	"UpdateProfile":           "account",
	"verifyByLink":            "account, verification link (spendLink), sessions, links",
	"VerifyFactor":            "account, factor, challenge",
	"rotate":                  "account, sessions",
	"ConsumeFlowState":        "one sign-in in flight, no account",
	"RedeemAuthCode":          "one code, no account",
	"linkedAccount":           "reads only",
}

// helpers open the transaction for the functions named above.
var helpers = []string{"inTx", "inAddressTx", "spendLink", "endHeld", "endSessionOf"}

func TestEveryTransactionNamesItsLockOrder(t *testing.T) {
	for _, dir := range []string{"pgstore", "mysqlstore"} {
		for _, name := range transactional(t, dir) {
			if _, named := lockOrder[name]; !named && !slices.Contains(helpers, name) {
				t.Errorf("%s.%s opens a transaction: name its lock order, the account first", dir, name)
			}
		}
	}
}

// transactional lists the functions of dir that begin a transaction.
func transactional(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, entry.Name()), nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, declaration := range file.Decls {
			if function, ok := declaration.(*ast.FuncDecl); ok && begins(function) {
				names = append(names, function.Name.Name)
			}
		}
	}
	return names
}

func begins(function *ast.FuncDecl) bool {
	found := false
	ast.Inspect(function, func(node ast.Node) bool {
		if call, ok := node.(*ast.CallExpr); ok {
			if selected, ok := call.Fun.(*ast.SelectorExpr); ok {
				name := selected.Sel.Name
				found = found || name == "Begin" || name == "BeginTx" || slices.Contains(helpers, name)
			}
		}
		return true
	})
	return found
}
