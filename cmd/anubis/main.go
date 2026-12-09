package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"syscall"

	"anubis/internal/cli"
	"anubis/internal/config"
)

func main() {
	available := runtime.GOMAXPROCS(0)
	if err := configureCPU(); err != nil {
		fmt.Fprintln(os.Stderr, "anubis:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	standard := runtime.GOMAXPROCS(0)
	ctx = config.WithCPUCapacity(ctx, config.CPUCapacity{Standard: standard, Full: max(standard, available)})
	if err := cli.Run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "anubis:", err)
		os.Exit(1)
	}
}

func configureCPU() error {
	if raw := os.Getenv("ANUBIS_CPU_WORKERS"); raw != "" {
		workers, err := strconv.Atoi(raw)
		if err != nil || workers < 1 {
			return fmt.Errorf("ANUBIS_CPU_WORKERS must be a positive integer")
		}
		runtime.GOMAXPROCS(workers)
		return nil
	}
	if os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(halfWorkers(runtime.GOMAXPROCS(0)))
	}
	return nil
}

func halfWorkers(available int) int {
	if available < 2 {
		return 1
	}
	return available / 2
}
