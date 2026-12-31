package scan

import (
	"context"
	"log/slog"
	"net/http"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"github.com/berite-dev/berite/internal/auth"
	"github.com/berite-dev/berite/internal/web"
)

// notYours is the one answer about a thing that isn't in a person's reach, whether it is there or not.
const notYours = "Not in one of your teams. Ask an Admin"

// mayUse reports whether the person in ctx may scan or import asset: Berite has a scan or repository of that name, or he
// has the role add. Ask it before the disk, Docker or the settings, whose answers tell what is on the server. web: the
// asset is a web app.
func mayUse(ctx context.Context, db interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, asset string, web bool, add auth.Role) (known bool, err error) {
	if auth.From(ctx).May(add) {
		return true, nil
	}
	if !utf8.ValidString(asset) || strings.ContainsRune(asset, 0) { // Postgres refuses either in text
		return false, nil
	}
	err = db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM scan WHERE asset_owner(path, target IS NOT NULL) = asset_owner($1, $2))
		OR EXISTS (SELECT 1 FROM repo WHERE asset_owner(url, false) = asset_owner($1, $2))`, asset, web).Scan(&known)
	return known, err
}

// refused answers for whoever may not use asset (mayUse) and returns true.
func (s *Service) refused(w http.ResponseWriter, r *http.Request, asset string, webApp bool, add auth.Role) bool {
	ok, err := mayUse(r.Context(), s.Pool, asset, webApp, add)
	if err != nil {
		slog.Error("new or known", "err", err)
		web.JSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
	} else if !ok {
		web.JSON(w, http.StatusForbidden, map[string]string{"error": notYours})
	}
	return err != nil || !ok
}

// typedPath is the path a scan of the folder p gets, without a look at p on the disk: a link stays a link, and no scan
// has its name.
func (s *Service) typedPath(p string) string {
	root := s.realRoot()
	if !filepath.IsAbs(p) {
		return filepath.Join("/", root, p)
	}
	p = filepath.Clean(p)
	if abs, err := filepath.Abs(s.Root); err == nil && s.Root != "" && within(abs, p) { // the root itself may be a link
		rel, _ := filepath.Rel(abs, p)
		return filepath.Join("/", root, rel)
	}
	return p
}
