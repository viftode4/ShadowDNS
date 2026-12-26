package server

import (
	"fmt"
	"testing"

	"github.com/miekg/dns"
)

// Case 2 from maintainer review of #110: a CNAME chain longer than the
// follow limit whose last target has the queried type. BIND answers with the
// whole chain and the A record, not NOERROR with only the CNAMEs.
func TestCNAMEBind_LongChainReturnsFinalAnswer(t *testing.T) {
	rrs := []dns.RR{}
	for i := 1; i <= 9; i++ {
		rrs = append(rrs, makeCNAMERecord(fmt.Sprintf("c%d.example.com.", i), fmt.Sprintf("c%d.example.com.", i+1), 300))
	}
	rrs = append(rrs, makeARecord("c10.example.com.", "192.0.2.10", 60))
	udpAddr, cancel := newLegacyRootServer(t, rrs...)
	defer cancel()

	resp := query(t, "udp", udpAddr, "c1.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	hasA := false
	for _, rr := range resp.Answer {
		if _, ok := rr.(*dns.A); ok {
			hasA = true
		}
	}
	if !hasA {
		t.Fatalf("answers = %v, want the final A record after the 9-CNAME chain", resp.Answer)
	}
}

// Case 3 from maintainer review of #110: the CNAME target lies below a zone
// cut. BIND returns NOERROR with the SOA, not NXDOMAIN.
func TestCNAMEBind_TargetBelowDelegationIsNoErrorWithSOA(t *testing.T) {
	ns := &dns.NS{
		Hdr: dns.RR_Header{Name: "sub.example.com.", Rrtype: dns.TypeNS, Class: dns.ClassINET, Ttl: 300},
		Ns:  "ns.sub.example.com.",
	}
	udpAddr, cancel := newLegacyRootServer(t,
		ns,
		makeCNAMERecord("to-sub.example.com.", "www.sub.example.com.", 300),
	)
	defer cancel()

	resp := query(t, "udp", udpAddr, "to-sub.example.com.", dns.TypeA)
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("rcode = %s, want NOERROR", dns.RcodeToString[resp.Rcode])
	}
	if len(resp.Ns) != 1 {
		t.Fatalf("authority = %d records, want 1 SOA", len(resp.Ns))
	}
}
