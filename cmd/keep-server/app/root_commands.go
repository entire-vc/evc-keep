package app

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/entire-vc/evc-keep/internal/audit"
	"github.com/entire-vc/evc-keep/internal/builtin"
	"github.com/entire-vc/evc-keep/internal/config"
	"github.com/entire-vc/evc-keep/internal/store"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	purgeKEKsUsage     = "usage: keep-server purge-keks --org <uuid>"
	rotateRootKeyUsage = "usage: keep-server rotate-root-key --new-root-key-file <path> --new-root-key-id <id> [--org <uuid>]"
)

func runPurgeKEKs(ctx context.Context, logger *slog.Logger, args []string) int {
	fs := flag.NewFlagSet("purge-keks", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	orgArg := fs.String("org", "", "")
	if err := fs.Parse(args); err != nil || *orgArg == "" || fs.NArg() != 0 {
		fmt.Fprintln(os.Stderr, purgeKEKsUsage)
		return 2
	}
	orgID, err := uuid.Parse(*orgArg)
	if err != nil || orgID == uuid.Nil {
		fmt.Fprintln(os.Stderr, "purge-keks failed: --org must be a valid uuid")
		return 2
	}
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer pool.Close()
	return purgeKEKs(ctx, pool, logger, orgID, os.Stdout, os.Stderr)
}

func purgeKEKs(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, orgID uuid.UUID, stdout, stderr io.Writer) int {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	var events []builtin.KeyEvent
	n, purgeErr := builtin.PurgeOrgKEKs(ctx, pool, orgID.String(), "keep-server-purge-keks", func(e builtin.KeyEvent) {
		events = append(events, e)
	})
	journal := audit.NewJournal(pool).WithLogger(logger)
	for _, ev := range events {
		rec, ok := eventRecord(ev)
		if !ok {
			continue
		}
		rec.Actor = audit.Actor{Type: audit.ActorSystem, ID: "keep-server-purge-keks", Via: audit.ViaCLI}
		if _, err := journal.Append(ctx, rec); err != nil {
			logger.ErrorContext(ctx, "audit append failed", "op", "kek_purge", "outcome", "failed", "org_id", orgID.String())
			if purgeErr == nil {
				_, _ = fmt.Fprintln(stderr, "purge-keks failed: cannot write audit record")
				return 1
			}
		}
	}
	if purgeErr != nil {
		logger.ErrorContext(ctx, "kek purge failed", "op", "kek_purge", "outcome", "failed", "org_id", orgID.String())
		_, _ = fmt.Fprintf(stderr, "purge-keks failed: %v\n", purgeErr)
		return 1
	}
	logger.InfoContext(ctx, "kek purge complete", "op", "kek_purge", "outcome", "ok", "org_id", orgID.String(), "count", n)
	_, _ = fmt.Fprintf(stdout, "org_id=%s purged=%d\n", orgID, n)
	return 0
}

func runRotateRootKey(ctx context.Context, logger *slog.Logger, args []string) int {
	cfg, err := config.FromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return rotateRootKeyCommand(ctx, cfg, logger, args, os.Stdout, os.Stderr)
}

func rotateRootKeyCommand(ctx context.Context, cfg config.Config, logger *slog.Logger, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("rotate-root-key", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	newFile := fs.String("new-root-key-file", "", "")
	newID := fs.String("new-root-key-id", "", "")
	orgArg := fs.String("org", "", "")
	if err := fs.Parse(args); err != nil || *newFile == "" || *newID == "" || fs.NArg() != 0 {
		_, _ = fmt.Fprintln(stderr, rotateRootKeyUsage)
		return 2
	}
	var orgFilter string
	if *orgArg != "" {
		orgID, err := uuid.Parse(*orgArg)
		if err != nil || orgID == uuid.Nil {
			_, _ = fmt.Fprintln(stderr, "rotate-root-key failed: --org must be a valid uuid")
			return 2
		}
		orgFilter = orgID.String()
	}
	if cfg.RootKeyFile == "" || cfg.RootKeyID == "" {
		_, _ = fmt.Fprintln(stderr, "rotate-root-key failed: KEEP_ROOT_KEY_FILE and KEEP_ROOT_KEY_ID are required")
		return 1
	}
	if *newID == cfg.RootKeyID {
		_, _ = fmt.Fprintln(stderr, "rotate-root-key failed: --new-root-key-id must differ from KEEP_ROOT_KEY_ID")
		return 2
	}
	if _, err := builtin.OpenTransferRoot(cfg.RootKeyFile, cfg.RootKeyID); err != nil {
		_, _ = fmt.Fprintln(stderr, "rotate-root-key failed: cannot load current root key")
		return 1
	}
	if _, err := builtin.OpenTransferRoot(*newFile, *newID); err != nil {
		_, _ = fmt.Fprintln(stderr, "rotate-root-key failed: cannot load new root key")
		return 1
	}

	pool, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	defer pool.Close()

	return rotateRootKeyWithPool(ctx, pool, logger, cfg.RootKeyFile, cfg.RootKeyID, *newFile, *newID, orgFilter, stdout, stderr)
}

func rotateRootKeyWithPool(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, oldFile, oldID, newFile, newID, orgFilter string, stdout, stderr io.Writer) int {
	if logger == nil {
		logger = slog.New(slog.NewJSONHandler(io.Discard, nil))
	}
	res, err := builtin.RotateRootKey(ctx, pool, oldFile, oldID, newFile, newID, orgFilter)
	if err != nil {
		logger.ErrorContext(ctx, "root key rotation failed", "op", "rotate_root_key", "outcome", "failed")
		_, _ = fmt.Fprintf(stderr, "rotate-root-key failed: %v\n", err)
		return 1
	}
	attrs := []any{"op", "rotate_root_key", "outcome", "ok", "count", res.Rewrapped}
	if orgFilter != "" {
		attrs = append(attrs, "org_id", orgFilter)
	}
	logger.InfoContext(ctx, "root key rotation complete", attrs...)
	_, _ = fmt.Fprintf(stdout, "orgs=%d rewrapped=%d new_root_key_id=%s\n", res.Orgs, res.Rewrapped, newID)
	return 0
}
