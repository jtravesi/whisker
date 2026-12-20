package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"

	"github.com/jtravesi/whisker/backend/internal/auth"
	"github.com/jtravesi/whisker/backend/internal/config"
	"github.com/jtravesi/whisker/backend/internal/db"
)

const usersUsage = `usage: api users <command> [flags]

commands:
  create --username NAME --role admin|user [--display-name TEXT]
         Create an account. Prints a temporary password once; it must be
         changed at first sign-in. Admins must also set up MFA.
  reset-mfa --username NAME
         Remove the account's authenticator and sign it out everywhere, even
         for the last admin with MFA (recovery). MFA is set up again at the
         next sign-in.
`

// usersCommand manages accounts from the command line, e.g.
// docker compose exec api /usr/local/bin/api users create --username jose --role admin
func usersCommand(ctx context.Context, cfg config.Config, logger *slog.Logger, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "help" || args[0] == "-h" || args[0] == "--help" {
		_, _ = io.WriteString(out, usersUsage)
		return nil
	}
	switch args[0] {
	case "create":
		return usersCreate(ctx, cfg, logger, args[1:], out)
	case "reset-mfa":
		return usersResetMFA(ctx, cfg, logger, args[1:], out)
	default:
		return fmt.Errorf("unknown users command %q (see `api users help`)", args[0])
	}
}

func usersCreate(ctx context.Context, cfg config.Config, logger *slog.Logger, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("users create", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	username := fs.String("username", "", "username")
	role := fs.String("role", "", "admin or user")
	displayName := fs.String("display-name", "", "display name")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w (see `api users help`)", err)
	}
	if *username == "" || *role == "" {
		return errors.New("--username and --role are required (see `api users help`)")
	}

	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()
	svc, err := newAuthService(pool, cfg, logger)
	if err != nil {
		return err
	}
	u, temp, err := svc.CreateUser(ctx, nil, auth.NewUser{
		Username: *username, DisplayName: *displayName, Role: auth.Role(*role),
	}, "cli", auth.RequestMeta{})
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "Created %s (%s).\nTemporary password (shown once, must be changed at first sign-in): %s\n",
		u.Username, u.GlobalRole, temp)
	return err
}

func usersResetMFA(ctx context.Context, cfg config.Config, logger *slog.Logger, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("users reset-mfa", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	username := fs.String("username", "", "username")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("%w (see `api users help`)", err)
	}
	if *username == "" {
		return errors.New("--username is required (see `api users help`)")
	}

	pool, err := db.Connect(ctx, cfg.DB.ConnString())
	if err != nil {
		return err
	}
	defer pool.Close()
	svc, err := newAuthService(pool, cfg, logger)
	if err != nil {
		return err
	}
	u, err := svc.UserByUsername(ctx, *username)
	if err != nil {
		return err
	}
	if _, err := svc.ResetMFA(ctx, nil, u.ID, auth.RequestMeta{}); err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "MFA removed for %s; all their sessions were signed out. MFA is set up again at the next sign-in.\n", u.Username)
	return err
}
