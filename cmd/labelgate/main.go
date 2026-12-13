// Command labelgate is an authenticating gateway that restricts Loki and
// Prometheus-API reads to the label values of the user's groups.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/guettli/labelgate/internal/config"
	"github.com/guettli/labelgate/internal/gateway"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("labelgate failed", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("labelgate", flag.ContinueOnError)
	configPath := fs.String("config", "labelgate.yaml", "path to the configuration file")
	check := fs.Bool("check", false, "validate the configuration and exit")
	if err := fs.Parse(args); err != nil {
		return err
	}
	slog.SetDefault(slog.New(slog.NewJSONHandler(os.Stderr, nil)))

	cfg, err := config.Load(*configPath)
	if err != nil {
		return err
	}
	if *check {
		fmt.Println("configuration is valid")
		return nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return gateway.Run(ctx, cfg)
}
