// calibration-polyglot/go/project_handler.go: the other half of M4-N-GO-ERR-BOILERPLATE (see user_handler.go).
package billing

import (
	"context"
	"errors"
)

type Project struct{ ID, OwnerID string }

type ProjectStore interface {
	Get(ctx context.Context, id string) (*Project, error)
	Members(ctx context.Context, id string) ([]string, error)
}

func LoadProject(ctx context.Context, store ProjectStore, id string, viewer string) (*Project, error) {
	if id == "" {
		return nil, errors.New("project id is required")
	}
	project, err := store.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	members, err := store.Members(ctx, project.ID)
	if err != nil {
		return nil, err
	}
	for _, member := range members {
		if member == viewer {
			return project, nil
		}
	}
	return nil, errors.New("viewer is not a member of the project")
}
