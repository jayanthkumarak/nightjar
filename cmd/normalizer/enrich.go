package main

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// pgEnricher reads device, user, group, policy and retention data from
// Postgres. Every lookup is read-only.
type pgEnricher struct {
	pool *pgxpool.Pool
}

func (e *pgEnricher) Lookup(ctx context.Context, deviceID, userRef string) (normalize.Enrichment, error) {
	var enr normalize.Enrichment
	enr.RetentionDays = normalize.DefaultRetentionDays

	var hostname, groupID *string
	err := e.pool.QueryRow(ctx,
		`SELECT hostname, group_id FROM devices WHERE id = $1`, deviceID).Scan(&hostname, &groupID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return normalize.Enrichment{}, err
	}
	if err == nil {
		if hostname != nil {
			enr.Hostname = *hostname
		}
		if groupID != nil {
			enr.DeviceGroupID = *groupID
		}
	}

	var displayName *string
	err = e.pool.QueryRow(ctx,
		`SELECT display_name FROM device_users WHERE device_id = $1 AND user_ref = $2`,
		deviceID, userRef).Scan(&displayName)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return normalize.Enrichment{}, err
	}
	if err == nil && displayName != nil {
		enr.DisplayName = *displayName
	}

	if enr.DeviceGroupID != "" {
		var policyID *string
		err = e.pool.QueryRow(ctx,
			`SELECT policy_id FROM device_groups WHERE id = $1`, enr.DeviceGroupID).Scan(&policyID)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return normalize.Enrichment{}, err
		}
		if err == nil && policyID != nil {
			var version int
			var policyJSON []byte
			err = e.pool.QueryRow(ctx,
				`SELECT version, "json" FROM policies WHERE id = $1`, *policyID).Scan(&version, &policyJSON)
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return normalize.Enrichment{}, err
			}
			if err == nil {
				enr.PolicyVersion = version
				enr.AllowDisplayName, enr.AllowProjectPath = normalize.ParsePolicyFlags(policyJSON)
			}
		}
	}

	var retention *int
	err = e.pool.QueryRow(ctx,
		`SELECT retention_days FROM deployment_settings WHERE id = 'default'`).Scan(&retention)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return normalize.Enrichment{}, err
	}
	if err == nil && retention != nil && *retention > 0 {
		enr.RetentionDays = *retention
	}
	// A missing device row is not an error: enrichment stays empty and
	// the pipeline continues. Pool failures surface so the cache does
	// not store them, but normalize.Service still continues.
	return enr, nil
}
