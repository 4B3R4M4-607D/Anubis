package inventory

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strings"

	"anubis/internal/scope"
)

type DNSResult struct {
	Host    string   `json:"host"`
	Type    string   `json:"type"`
	Records []string `json:"records"`
}

func DNS(ctx context.Context, raw, recordType string) (DNSResult, error) {
	raw = strings.TrimSpace(raw)
	rule, err := scope.Parse(raw)
	if err != nil || rule.Wildcard || rule.Pattern || rule.Scheme != "" || net.ParseIP(rule.Host) != nil {
		return DNSResult{}, fmt.Errorf("provide one exact DNS hostname")
	}
	result := DNSResult{Host: rule.Host, Type: strings.ToUpper(recordType), Records: []string{}}
	resolver := net.DefaultResolver
	switch result.Type {
	case "IP", "A", "AAAA":
		network := "ip"
		switch result.Type {
		case "A":
			network = "ip4"
		case "AAAA":
			network = "ip6"
		}
		ips, lookupErr := resolver.LookupNetIP(ctx, network, raw)
		err = lookupErr
		for _, ip := range ips {
			result.Records = append(result.Records, ip.String())
		}
	case "CNAME":
		name, lookupErr := resolver.LookupCNAME(ctx, raw)
		err = lookupErr
		if name != "" {
			result.Records = append(result.Records, name)
		}
	case "TXT":
		var records []string
		records, err = resolver.LookupTXT(ctx, raw)
		result.Records = append(result.Records, records...)
	case "MX":
		records, lookupErr := resolver.LookupMX(ctx, raw)
		err = lookupErr
		for _, record := range records {
			result.Records = append(result.Records, fmt.Sprintf("%d %s", record.Pref, record.Host))
		}
	case "NS":
		records, lookupErr := resolver.LookupNS(ctx, raw)
		err = lookupErr
		for _, record := range records {
			result.Records = append(result.Records, record.Host)
		}
	case "CAA":
		records, lookupErr := lookupCAA(ctx, rule.Host)
		err = lookupErr
		result.Records = append(result.Records, records...)
	default:
		return DNSResult{}, fmt.Errorf("record type must be IP, A, AAAA, CNAME, TXT, MX, NS, or CAA")
	}
	slices.Sort(result.Records)
	result.Records = slices.Compact(result.Records)
	return result, err
}
