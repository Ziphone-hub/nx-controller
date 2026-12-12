package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"

	"nx-controller/internal/backup"
)

func runBackup(ctx context.Context, args []string, out io.Writer) error {
	command := args[0]
	flags := flag.NewFlagSet(command, flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	e := json.NewEncoder(out)
	if command == "restore-phone-network" {
		member := flags.String("file", "", "staged authenticated phone network member")
		apply := flags.Bool("apply", false, "commit missing NX-owned phone sections")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if flags.NArg() != 0 || *member == "" {
			return errors.New("supply the staged phone network member with -file")
		}
		return backup.RestorePhone(ctx, *member, *apply)
	}

	if command == "backup-key" {
		output := flags.String("output", "", "new private backup key file")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *output == "" || flags.NArg() != 0 {
			return errors.New("supply -output PATH for the backup key")
		}
		if err := backup.CreateKey(*output); err != nil {
			return err
		}
		return e.Encode(struct {
			Status string `json:"status"`
		}{Status: "created"})
	}

	key := flags.String("key-file", "", "private key used for NX BPI backups")
	var info backup.Info
	var err error
	if command == "backup" {
		root := flags.String("root", "/", "BPI filesystem root")
		output := flags.String("output", "", "new encrypted backup archive")
		source := flags.String("standby-source", "", "fixed hexadecimal ID for the primary BPI")
		generation := flags.Uint64("generation", 0, "positive sequence for a standby snapshot")
		if err := flags.Parse(args[1:]); err != nil {
			return err
		}
		if *root == "" || *output == "" || *key == "" || flags.NArg() != 0 {
			return errors.New("supply -output PATH and -key-file PATH with optional -root ROOT")
		}
		if *source == "" && *generation == 0 {
			info, err = backup.Create(ctx, *root, *output, *key)
		} else {
			info, err = backup.ExportStandby(ctx, *root, *output, *key, backup.StandbyVersion{Source: *source, Generation: *generation})
		}
	} else {
		archive := flags.String("archive", "", "encrypted backup archive")
		switch command {
		case "restore":
			target := flags.String("target", "", "existing recovery directory without etc")
			confirm := flags.String("confirm", "", "backup ID from backup-verify")
			if err := flags.Parse(args[1:]); err != nil {
				return err
			}
			if *archive == "" || *key == "" || *target == "" || *confirm == "" || flags.NArg() != 0 {
				return errors.New("supply -archive PATH -key-file PATH -target DIRECTORY -confirm ID")
			}
			info, err = backup.Restore(ctx, *archive, *key, *target, *confirm)
		case "standby-import":
			store := flags.String("store", "", "private, dedicated standby storage directory")
			source := flags.String("source", "", "expected primary BPI ID")
			confirm := flags.String("confirm", "", "backup ID from backup-verify")
			if err := flags.Parse(args[1:]); err != nil {
				return err
			}
			if *archive == "" || *key == "" || *store == "" || *source == "" || *confirm == "" || flags.NArg() != 0 {
				return errors.New("supply -archive PATH -key-file PATH -store DIRECTORY -source ID -confirm ID")
			}
			info, err = backup.ImportStandby(ctx, *archive, *key, *store, *source, *confirm)
		default:
			if err := flags.Parse(args[1:]); err != nil {
				return err
			}
			if *archive == "" || *key == "" || flags.NArg() != 0 {
				return errors.New("supply -archive PATH and -key-file PATH")
			}
			info, err = backup.Verify(ctx, *archive, *key)
		}
	}
	if err != nil {
		return err
	}
	return e.Encode(info)
}
