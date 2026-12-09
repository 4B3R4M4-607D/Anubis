package webui

import (
	"context"
	"fmt"
	"testing"

	"anubis/internal/inventory"
)

// The fixture measures local scope filtering and preview assembly without
// provider traffic, HTTP probes, or a vulnerability scan.
func BenchmarkScopeInventoryPreview(b *testing.B) {
	for _, count := range []int{1000, 2500} {
		b.Run(fmt.Sprint(count), func(b *testing.B) {
			root := "*.fixture.example"
			includes := []string{root}
			hosts := make([]inventory.Host, count)
			for i := range hosts {
				name := fmt.Sprintf("host-%d.fixture.example", i)
				hosts[i] = inventory.Host{Name: name, Sources: []string{"fixture"}}
				if i%2 == 0 {
					includes = append(includes, "https://"+name)
				}
			}
			app := App{lookupSubdomains: func(context.Context, string, []string, string) ([]inventory.Host, error) {
				return hosts, nil
			}}
			ctx := context.Background()
			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				view, err := app.previewInventory(ctx, includes, nil)
				if err != nil || len(view.Rows) != count {
					b.Fatalf("rows=%d error=%v", len(view.Rows), err)
				}
			}
		})
	}
}
