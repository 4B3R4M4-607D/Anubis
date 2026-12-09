package inventory

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

func lookupCAA(ctx context.Context, hostname string) ([]string, error) {
	config, err := dns.ClientConfigFromFile("/etc/resolv.conf")
	if err != nil {
		return nil, fmt.Errorf("read system DNS resolvers: %w", err)
	}
	var failures []error
	for _, server := range config.Servers {
		addr := net.JoinHostPort(server, config.Port)
		records, err := queryCAA(ctx, hostname, addr, time.Duration(config.Timeout)*time.Second)
		if err == nil {
			return records, nil
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, err
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		failures = append(failures, err)
	}
	if len(failures) == 0 {
		return nil, fmt.Errorf("no system DNS resolver configured")
	}
	return nil, errors.Join(failures...)
}

func queryCAA(ctx context.Context, hostname, server string, timeout time.Duration) ([]string, error) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(hostname), dns.TypeCAA)
	client := dns.Client{Timeout: timeout}
	reply, _, err := client.ExchangeContext(ctx, query, server)
	if err == nil && reply.Truncated {
		client.Net = "tcp"
		reply, _, err = client.ExchangeContext(ctx, query, server)
	}
	if err != nil {
		return nil, err
	}
	if reply.Truncated || len(reply.Question) != 1 || reply.Question[0].Qtype != dns.TypeCAA ||
		reply.Question[0].Qclass != dns.ClassINET || !strings.EqualFold(reply.Question[0].Name, query.Question[0].Name) {
		return nil, fmt.Errorf("invalid CAA response")
	}
	switch reply.Rcode {
	case dns.RcodeNameError:
		return nil, &net.DNSError{Name: hostname, Server: server, Err: "no such host", IsNotFound: true}
	case dns.RcodeSuccess:
	default:
		return nil, fmt.Errorf("CAA lookup failed with DNS response code %d", reply.Rcode)
	}

	var records []string
	owners := map[string]bool{}
	for owner := strings.ToLower(query.Question[0].Name); owner != "" && !owners[owner]; {
		owners[owner] = true
		next := ""
		for _, answer := range reply.Answer {
			if !strings.EqualFold(answer.Header().Name, owner) || answer.Header().Class != dns.ClassINET {
				continue
			}
			switch entry := answer.(type) {
			case *dns.CAA:
				records = append(records, fmt.Sprintf("%d %s %q", entry.Flag, entry.Tag, entry.Value))
			case *dns.CNAME:
				next = strings.ToLower(entry.Target)
			}
		}
		owner = next
	}
	return records, nil
}
