// calibration-polyglot/go/user_handler.go: idiomatic Go error handling (M4-N-GO-ERR-BOILERPLATE, with project_handler.go).
// Every step returns early on an error, so `if err != nil { return nil, err }` repeats in both files
// between calls that differ; the language's convention, not a copied block.
package billing

import (
	"context"
	"errors"
)

type User struct{ ID, Email string }

type UserStore interface {
	Find(ctx context.Context, id string) (*User, error)
	Touch(ctx context.Context, id string) error
}

func LoadUser(ctx context.Context, store UserStore, id string) (*User, error) {
	if id == "" {
		return nil, errors.New("user id is required")
	}
	user, err := store.Find(ctx, id)
	if err != nil {
		return nil, err
	}
	if err := store.Touch(ctx, user.ID); err != nil {
		return nil, err
	}
	if user.Email == "" {
		return nil, errors.New("user has no email")
	}
	return user, nil
}
