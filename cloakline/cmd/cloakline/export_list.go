package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"cloakline/internal/export"
)

// runExportList reads back the findings the platform holds, one JSON object
// per line. It is used to check a setup.
func runExportList(out io.Writer) error {
	cfg, on, err := export.FromEnv()
	if err != nil {
		return err
	}
	if !on {
		return errors.New("export is not configured: set " + export.EnvURL)
	}
	client, err := export.NewClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	events, err := client.List(ctx, 100)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	for _, e := range events {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	return nil
}
