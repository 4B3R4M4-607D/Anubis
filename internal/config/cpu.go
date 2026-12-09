package config

import (
	"context"
	"runtime"
)

// CPUCapacity records the configured and available Go worker counts at startup.
type CPUCapacity struct {
	Standard int
	Full     int
}

type cpuCapacityKey struct{}

func WithCPUCapacity(ctx context.Context, capacity CPUCapacity) context.Context {
	return context.WithValue(ctx, cpuCapacityKey{}, capacity)
}

func AppCPUCapacity(ctx context.Context) CPUCapacity {
	if capacity, ok := ctx.Value(cpuCapacityKey{}).(CPUCapacity); ok {
		return capacity
	}
	workers := runtime.GOMAXPROCS(0)
	return CPUCapacity{Standard: workers, Full: workers}
}
