package db

import (
	"time"
)

// AssetNetworkResolution records one DNS answer for a task asset host. It is
// part of the "allowed request scope" record and is deliberately NOT linked to
// extra IP assets (otherwise one hostname would inflate the asset count and be
// tested multiple times).
type AssetNetworkResolution struct {
	ID         int64     `json:"id"`
	AssetID    int64     `json:"asset_id"`
	TaskID     int64     `json:"task_id"`
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	IP         string    `json:"ip"`
	Source     string    `json:"source"` // local | public
	Resolver   string    `json:"resolver"`
	ResolvedAt time.Time `json:"resolved_at"`
	AssetType  string    `json:"asset_type,omitempty"`
	AssetValue string    `json:"asset_value,omitempty"`
	AssetLabel string    `json:"asset_label,omitempty"`
}

// ReplaceAssetNetworkResolutions atomically replaces the stored DNS answers for
// one (task, asset, host, port) tuple. Passing an empty rows slice clears stale
// records (e.g. when the host no longer resolves).
func (d *DB) ReplaceAssetNetworkResolutions(taskID, assetID int64, host string, port int, rows []AssetNetworkResolution) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`DELETE FROM asset_network_resolutions WHERE task_id=$1 AND asset_id=$2 AND host=$3 AND port=$4`, taskID, assetID, host, port); err != nil {
		return err
	}
	seen := map[string]bool{}
	now := time.Now()
	for _, r := range rows {
		if r.IP == "" || (r.Source != "local" && r.Source != "public") {
			continue
		}
		key := r.Source + "|" + r.IP
		if seen[key] {
			continue
		}
		seen[key] = true
		if _, err := tx.Exec(`INSERT INTO asset_network_resolutions
			(asset_id, task_id, host, port, ip, source, resolver, resolved_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
			ON CONFLICT (asset_id, task_id, host, port, ip, source)
			DO UPDATE SET resolver=EXCLUDED.resolver, resolved_at=EXCLUDED.resolved_at`,
			assetID, taskID, host, port, r.IP, r.Source, r.Resolver, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListTaskAssetResolutions returns all DNS records for a task, joined with the
// owning asset metadata for display in the task assets page.
func (d *DB) ListTaskAssetResolutions(taskID int64) ([]AssetNetworkResolution, error) {
	rows, err := d.Query(`
		SELECT r.id, r.asset_id, r.task_id, r.host, r.port, r.ip, r.source, COALESCE(r.resolver,''), r.resolved_at,
		       COALESCE(a.type,''),
		       COALESCE(NULLIF(a.url,''), NULLIF(a.domain,''), NULLIF(a.ip,''), ''),
		       COALESCE(NULLIF(a.service_name,''), NULLIF(a.page_title,''), NULLIF(a.app_name,''), '')
		FROM asset_network_resolutions r
		LEFT JOIN assets a ON a.id = r.asset_id
		WHERE r.task_id = $1
		ORDER BY r.asset_id, r.host, r.port, r.source, r.ip`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AssetNetworkResolution{}
	for rows.Next() {
		var r AssetNetworkResolution
		if err := rows.Scan(&r.ID, &r.AssetID, &r.TaskID, &r.Host, &r.Port, &r.IP, &r.Source, &r.Resolver, &r.ResolvedAt,
			&r.AssetType, &r.AssetValue, &r.AssetLabel); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// TaskNetworkResolutionRecord is one persisted host→IP DNS answer for a task
// (with the asset-side service port used for display only; egress port rules
// come from the scope policy / allowlist, not from this display port).
type TaskNetworkResolutionRecord struct {
	Host string
	Port int
	IP   string
}

// ListTaskNetworkResolutionRecords returns persisted host→IP answers for
// egress allowlist bootstrapping when fresh DNS is unavailable. Host is kept so
// the caller can apply the same restricted/unrestricted rule as the hostname.
func (d *DB) ListTaskNetworkResolutionRecords(taskID int64) ([]TaskNetworkResolutionRecord, error) {
	rows, err := d.Query(`SELECT DISTINCT COALESCE(host,''), COALESCE(port,0), COALESCE(ip,'') FROM asset_network_resolutions WHERE task_id=$1 AND COALESCE(ip,'') <> ''`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskNetworkResolutionRecord
	for rows.Next() {
		var r TaskNetworkResolutionRecord
		if err := rows.Scan(&r.Host, &r.Port, &r.IP); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ListTaskNetworkResolvedIPs returns a lightweight ip -> ports map for egress
// enforcement. port 0 means "any port" for that IP.
func (d *DB) ListTaskNetworkResolvedIPs(taskID int64) (map[string][]int, error) {
	rows, err := d.Query(`SELECT DISTINCT ip, port FROM asset_network_resolutions WHERE task_id=$1`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]int{}
	for rows.Next() {
		var ip string
		var port int
		if err := rows.Scan(&ip, &port); err != nil {
			return nil, err
		}
		exists := false
		for _, p := range out[ip] {
			if p == port {
				exists = true
				break
			}
		}
		if !exists {
			out[ip] = append(out[ip], port)
		}
	}
	return out, rows.Err()
}
