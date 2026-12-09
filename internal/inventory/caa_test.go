package inventory

import (
	"context"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func TestCAAUsesTCPWhenUDPIsTruncatedAndSelectsAliasRecords(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	addr := listener.Addr().String()
	packet, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer packet.Close()
	serve := func(server *dns.Server) {
		ready := make(chan struct{})
		server.NotifyStartedFunc = func() { close(ready) }
		go func() { _ = server.ActivateAndServe() }()
		<-ready
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	answer := func(w dns.ResponseWriter, req *dns.Msg) {
		reply := new(dns.Msg).SetReply(req)
		_, isUDP := w.LocalAddr().(*net.UDPAddr)
		if isUDP {
			reply.Truncated = true
		} else {
			for _, data := range []string{
				"example.test. 60 IN CNAME ca.example.test.",
				"ca.example.test. 60 IN CAA 0 issue \"ca.example\"",
				"other.example.test. 60 IN CAA 0 issue \"unrelated.example\"",
			} {
				record, err := dns.NewRR(data)
				if err != nil {
					t.Error(err)
					return
				}
				reply.Answer = append(reply.Answer, record)
			}
		}
		if err := w.WriteMsg(reply); err != nil {
			t.Error(err)
		}
	}
	serve(&dns.Server{Listener: listener, Handler: dns.HandlerFunc(answer)})
	serve(&dns.Server{PacketConn: packet, Handler: dns.HandlerFunc(answer)})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	records, err := queryCAA(ctx, "example.test", addr, time.Second)
	if err != nil || !slices.Equal(records, []string{`0 issue "ca.example"`}) {
		t.Fatalf("CAA records = %v, error = %v", records, err)
	}
}
