package store

import (
	"context"
	"errors"
	"strings"
	"unicode"
)

// ErrInvalidAddress is a new address no mail could ever reach.
var ErrInvalidAddress = errors.New("invalid address")

// PlainAddress is whether the part after the last @ could be a mail domain:
// no space, no control character and no bracket but the [ ] of an IP address.
func PlainAddress(address string) bool {
	at := strings.LastIndexByte(address, '@')
	return at > 0 && !strings.ContainsFunc(address[at+1:], func(r rune) bool {
		bracket := unicode.In(r, unicode.Ps, unicode.Pe) && r != '[' && r != ']'
		return bracket || unicode.IsSpace(r) || unicode.IsControl(r)
	})
}

// AddressGuard refuses an address that is not plain wherever an account would
// take it. An account that has one already is read and signed in as before.
type AddressGuard struct{ Store }

// GuardAddresses is db with every new address checked.
func GuardAddresses(db Store) Store { return AddressGuard{db} }

func (g AddressGuard) InsertUser(ctx context.Context, email, passwordHash, fullName string) (int64, bool, error) {
	if !PlainAddress(email) {
		return 0, false, ErrInvalidAddress
	}
	return g.Store.InsertUser(ctx, email, passwordHash, fullName)
}

func (g AddressGuard) SignInWithIdentity(ctx context.Context, claim IdentityClaim, allowCreate bool) (Account, IdentityOutcome, error) {
	if allowCreate && !PlainAddress(claim.Email) {
		return Account{}, 0, ErrInvalidAddress
	}
	return g.Store.SignInWithIdentity(ctx, claim, allowCreate)
}

func (g AddressGuard) SignInWithEmail(ctx context.Context, email, fullName string, allowCreate bool) (Account, IdentityOutcome, error) {
	if allowCreate && !PlainAddress(email) {
		return Account{}, 0, ErrInvalidAddress
	}
	return g.Store.SignInWithEmail(ctx, email, fullName, allowCreate)
}

func (g AddressGuard) SaveEmailChange(ctx context.Context, change EmailChange, limits EmailChangeLimits) (EmailChangeMail, error) {
	if !PlainAddress(change.NewEmail) {
		return EmailChangeMail{}, ErrInvalidAddress
	}
	return g.Store.SaveEmailChange(ctx, change, limits)
}

func (g AddressGuard) LinkIdentity(ctx context.Context, userID int64, claim IdentityClaim) (LinkResult, error) {
	if !PlainAddress(claim.Email) {
		return LinkResult{}, ErrInvalidAddress
	}
	return g.Store.LinkIdentity(ctx, userID, claim)
}
