package server

import "github.com/Autumn-27/artex/db"

// effectiveScopeAutoApprove resolves the scope expansion policy for one task:
// task override > project override > system global policy. Empty override means
// inherit; unknown stored values fall back to the global policy after
// NormalizeScopeAutoApprove's default (standard).
func effectiveScopeAutoApprove(pg *db.DB, taskID int64, globalDefault string) string {
	if pg != nil && taskID > 0 {
		var policy string
		err := pg.QueryRow(`
SELECT COALESCE(NULLIF(t.scope_auto_approve,''), NULLIF(p.scope_auto_approve,''), '')
FROM tasks t
LEFT JOIN projects p ON p.id=t.project_id
WHERE t.id=$1`, taskID).Scan(&policy)
		if err == nil && policy != "" {
			return db.NormalizeScopeAutoApprove(policy)
		}
	}
	return db.NormalizeScopeAutoApprove(globalDefault)
}
