package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestDialPolicy_RechecksReboundDNSAtSocketConnect(t *testing.T) {
	// A real local DNS responder advertises public then loopback A records for
	// the same hostname with TTL zero. No public connection leaves this test.
	dns, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var rebound atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 4096)
		for {
			n, peer, readErr := dns.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			ip := [4]byte{8, 8, 8, 8}
			if rebound.Load() {
				ip = [4]byte{127, 0, 0, 1}
			}
			response := dnsAnswer(buffer[:n], ip)
			if response != nil {
				if _, writeErr := dns.WriteTo(response, peer); writeErr != nil {
					return
				}
			}
		}
	}()
	defer func() {
		_ = dns.Close()
		<-done
	}()
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, "udp", dns.LocalAddr().String())
	}}
	stoppedBeforeConnect := errors.New("test stopped an approved public connection")
	var checked atomic.Int64
	policy := upstreamAddressPolicy{}
	dialer := net.Dialer{Resolver: resolver, Timeout: time.Second, Control: func(network, address string, socket syscall.RawConn) error {
		checked.Add(1)
		if policyErr := policy.control(network, address, socket); policyErr != nil {
			return policyErr
		}
		return stoppedBeforeConnect
	}}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err = dialer.DialContext(ctx, "tcp", "rebinding.example.:443")
	if !errors.Is(err, stoppedBeforeConnect) {
		t.Fatalf("public DNS answer did not reach socket check: %v", err)
	}
	firstCount := checked.Load()
	rebound.Store(true)
	_, err = dialer.DialContext(ctx, "tcp", "rebinding.example.:443")
	if err == nil || !strings.Contains(err.Error(), "upstream socket address is not permitted") {
		t.Fatalf("rebound private answer not blocked: %v", err)
	}
	if checked.Load() <= firstCount {
		t.Fatal("new DNS result did not receive another socket check")
	}
}

// Answer the resolver's uncompressed single-question DNS packet, preserving its
// ID/question and omitting EDNS. AAAA requests receive an empty successful answer.
func dnsAnswer(query []byte, ip [4]byte) []byte {
	if len(query) < 12 || binary.BigEndian.Uint16(query[4:6]) != 1 {
		return nil
	}
	end := 12
	for end < len(query) && query[end] != 0 {
		length := int(query[end])
		if length > 63 || end+length+1 >= len(query) {
			return nil
		}
		end += length + 1
	}
	end++
	if end+4 > len(query) {
		return nil
	}
	isA := binary.BigEndian.Uint16(query[end:end+2]) == 1
	response := append([]byte(nil), query[:end+4]...)
	binary.BigEndian.PutUint16(response[2:4], 0x8180)
	for offset := 6; offset < 12; offset += 2 {
		binary.BigEndian.PutUint16(response[offset:offset+2], 0)
	}
	if isA {
		binary.BigEndian.PutUint16(response[6:8], 1)
		response = append(response, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		response = append(response, ip[:]...)
	}
	return response
}
