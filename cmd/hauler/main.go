package main

import (
	"context"
	"os"

	"hauler.dev/go/hauler/v2/cmd/hauler/cli"
	"hauler.dev/go/hauler/v2/internal/flags"
	"hauler.dev/go/hauler/v2/pkg/log"
)

func main() {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	logger := log.NewLogger(os.Stdout)
	ctx = logger.WithContext(ctx)

	if cmd, err := cli.New(ctx, &flags.CliRootOpts{}).ExecuteContextC(ctx); err != nil {
		if cmd.Context() != nil {
			logger = log.FromContext(cmd.Context())
		}
		logger.Errorf("%v", err)
		cancel()
		os.Exit(1)
	}
}
