package store

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"unicode"
)

func TestPlainAddressKeepsEveryRealForm(t *testing.T) {
	for _, address := range []string{
		"a@b.co", "first.last@corp.test", "first+tag@corp.test", "o'brien@corp.test", "BOSS@Corp.TEST",
		"a_b-c=d!#$%&*/?^`|~@corp.test", "{team}@corp.test", "x@a-b.c-d.photography", "x@corp.xn--p1ai",
		"иван@почта.рф", "用户@例子.公司", "user@sub.例子.测试", "x@कंपनी.भारत", "x@نامه\u200cای.ایران", "x@l·l.cat", "x@中・村.jp",
		"x@[192.0.2.1]", "x@[IPv6:2001:db8::1]", "x@under_score.test", "x@localhost", "first\u3000last@corp.test",
	} {
		if !PlainAddress(address) {
			t.Errorf("%q is refused", address)
		}
	}
}

func TestPlainAddressRefusesWhatNoMailDomainHolds(t *testing.T) {
	refused := []string{"", "corp.test", "@corp.test", "{x@corp.test}",
		"x@corp.test\u3000", "x@corp.test\u00a0", "x@corp.test ", "x@corp.test\u001f", "x@corp.test\u0085",
		"x@corp.test\uff5d", "x@corp.test\ufe5c", "x@corp.test\ufe38"}
	for r := rune(1); r <= unicode.MaxRune; r++ {
		bracket := unicode.Is(unicode.Pe, r) || unicode.Is(unicode.Ps, r)
		if bracket && r != '[' && r != ']' || unicode.IsSpace(r) || unicode.IsControl(r) {
			refused = append(refused, "x@corp.test"+string(r))
		}
	}
	for _, address := range refused {
		if PlainAddress(address) {
			t.Errorf("%q is taken", address)
		}
	}
}

// reached counts the calls the guard lets through.
type reached struct {
	Store
	calls int
}

func (s *reached) InsertUser(context.Context, string, string, string) (int64, bool, error) {
	s.calls++
	return 1, true, nil
}

func (s *reached) SignInWithIdentity(context.Context, IdentityClaim, bool) (Account, IdentityOutcome, error) {
	s.calls++
	return Account{}, 0, nil
}

func (s *reached) SignInWithEmail(context.Context, string, string, bool) (Account, IdentityOutcome, error) {
	s.calls++
	return Account{}, 0, nil
}

func (s *reached) SaveEmailChange(context.Context, EmailChange, EmailChangeLimits) (EmailChangeMail, error) {
	s.calls++
	return EmailChangeMail{}, nil
}

func (s *reached) LinkIdentity(context.Context, int64, IdentityClaim) (LinkResult, error) {
	s.calls++
	return LinkResult{}, nil
}

func doors(db Store, address string) map[string]error {
	ctx := context.Background()
	_, _, insert := db.InsertUser(ctx, address, "", "")
	_, _, provider := db.SignInWithIdentity(ctx, IdentityClaim{Email: address}, true)
	_, _, mailed := db.SignInWithEmail(ctx, address, "", true)
	_, change := db.SaveEmailChange(ctx, EmailChange{NewEmail: address}, EmailChangeLimits{})
	_, link := db.LinkIdentity(ctx, 1, IdentityClaim{Email: address})
	return map[string]error{"InsertUser": insert, "SignInWithIdentity": provider, "SignInWithEmail": mailed, "SaveEmailChange": change, "LinkIdentity": link}
}

func TestEveryDoorRefusesANewAddressThatIsNotPlain(t *testing.T) {
	inner := &reached{}
	for door, err := range doors(GuardAddresses(inner), "{x@corp.test}") {
		if !errors.Is(err, ErrInvalidAddress) {
			t.Errorf("%s: %v", door, err)
		}
	}
	if inner.calls != 0 {
		t.Errorf("%d calls reached the store", inner.calls)
	}
}

func TestARealAddressAndAnAccountThatExistsPassEveryDoor(t *testing.T) {
	inner := &reached{}
	db := GuardAddresses(inner)
	for door, err := range doors(db, "o'brien+news@corp.test") {
		if err != nil {
			t.Errorf("%s: %v", door, err)
		}
	}
	old := "{x@corp.test}"
	_, _, provider := db.SignInWithIdentity(context.Background(), IdentityClaim{Email: old}, false)
	_, _, mailed := db.SignInWithEmail(context.Background(), old, "", false)
	if provider != nil || mailed != nil || inner.calls != 7 {
		t.Errorf("an account that exists: %v %v, %d calls", provider, mailed, inner.calls)
	}
}

// Every statement that gives an account an address, by the function it is in. A
// new one belongs behind AddressGuard, and then in this list.
func TestAnAddressIsWrittenOnlyBehindTheGuard(t *testing.T) {
	writes := regexp.MustCompile("(?i)INSERT INTO\\s+(auth\\.)?users\\b|UPDATE\\s+(auth\\.)?users\\s+SET\\s[^\"`]*\\bemail\\s*=")
	declared := regexp.MustCompile(`(?m)^(?:func (?:\([^)]*\) )?|const )(\w+)`)
	known := []string{"CreateGuest", "confirmEmailChange", "createProviderUser", "insertUser", "upgradeGuest"}
	for _, engine := range []string{"pgstore", "mysqlstore"} {
		var found []string
		files, _ := filepath.Glob(filepath.Join(engine, "*.go"))
		for _, file := range files {
			source, err := os.ReadFile(file)
			if err != nil || strings.HasSuffix(file, "_test.go") {
				continue
			}
			for _, at := range writes.FindAllIndex(source, -1) {
				names := declared.FindAllSubmatch(source[:at[0]], -1)
				found = append(found, string(names[len(names)-1][1]))
			}
		}
		slices.Sort(found)
		if !slices.Equal(found, known) {
			t.Errorf("%s writes an address in %v, known are %v", engine, found, known)
		}
	}
}
