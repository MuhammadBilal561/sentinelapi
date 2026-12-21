package main

import (
	"errors"
	"log/slog"

	"github.com/MuhammadBilal561/sentinelapi/internal/persistence"
)

func logApprovalAuditStartupSuccess(logger *slog.Logger, report persistence.StartupReport) {
	logger.Info("approval/audit storage ready",
		"backend", "postgres",
		"schema_duration_ms", report.SchemaDuration.Milliseconds(),
		"verify_duration_ms", report.VerifyDuration.Milliseconds(),
		"verified_records", report.VerifiedRecords,
	)
}

func logApprovalAuditStartupFailure(logger *slog.Logger, err error) {
	var startup *persistence.StartupError
	if errors.As(err, &startup) {
		logger.Error("approval/audit startup phase failed",
			"backend", "postgres",
			"phase", string(startup.Phase),
			"result", string(startup.Result),
			"duration_ms", startup.Duration.Milliseconds(),
		)
		return
	}
	logger.Error("approval/audit startup failed", "backend", "postgres")
}
