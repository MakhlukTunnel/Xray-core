// A Go DNS client drives the Rust dispatcher/proxy over real TCP and UDP.
// The upstream answers correspond to staticHandler in Xray-core/proxy/dns/dns_test.go.
package main

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/miekg/dns"
)

func main() {
	socket, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	server := &dns.Server{PacketConn: socket, Handler: dns.HandlerFunc(func(writer dns.ResponseWriter, query *dns.Msg) {
		response := new(dns.Msg)
		response.SetReply(query)
		for _, question := range query.Question {
			if question.Name == "notexist.google.com." {
				response.Rcode = dns.RcodeNameError
				continue
			}
			if question.Name == "ipv4only.google.com." && question.Qtype == dns.TypeAAAA {
				continue
			}
			var record string
			if question.Qtype == dns.TypeA {
				record = question.Name + " 37 IN A 8.8.8.8"
			}
			if question.Qtype == dns.TypeAAAA {
				record = question.Name + " 37 IN AAAA 2001:4860:4860::8888"
			}
			if record != "" {
				answer, err := dns.NewRR(record)
				if err != nil {
					panic(err)
				}
				response.Answer = append(response.Answer, answer)
			}
		}
		if err := writer.WriteMsg(response); err != nil {
			panic(err)
		}
	})}
	go func() { _ = server.ActivateAndServe() }()
	defer server.Shutdown()
	if err := json.NewEncoder(os.Stdout).Encode(map[string]string{"upstream": "udp+local://" + socket.LocalAddr().String()}); err != nil {
		panic(err)
	}
	var frontends map[string]string
	if err := json.NewDecoder(os.Stdin).Decode(&frontends); err != nil {
		panic(err)
	}
	count := 0
	for _, network := range []string{"tcp", "udp"} {
		client := &dns.Client{Net: network, Timeout: 3 * time.Second}
		for _, row := range []struct {
			domain  string
			qtype   uint16
			rcode   int
			answers int
		}{
			{"ipv6.google.com.", dns.TypeAAAA, 0, 1}, {"google.com.", dns.TypeA, 0, 1},
			{"ipv4only.google.com.", dns.TypeAAAA, 0, 0}, {"notexist.google.com.", dns.TypeAAAA, dns.RcodeNameError, 0},
			{"example.test.", dns.TypeHTTPS, 0, 0},
		} {
			request := new(dns.Msg)
			request.Id = uint16(count + 1)
			request.Question = []dns.Question{{Name: row.domain, Qtype: row.qtype, Qclass: dns.ClassCHAOS}}
			response, _, err := client.Exchange(request, frontends[network])
			if err != nil {
				panic(fmt.Sprintf("%s %s: %v", network, row.domain, err))
			}
			if response.Id != request.Id || response.Rcode != row.rcode || len(response.Answer) != row.answers || !response.Response || !response.Authoritative || !response.RecursionAvailable || !response.RecursionDesired || len(response.Question) != 1 || response.Question[0].Qclass != dns.ClassINET {
				panic(fmt.Sprintf("%s %s bad response: %s", network, row.domain, response.String()))
			}
			for _, answer := range response.Answer {
				if answer.Header().Ttl != 37 {
					panic("wrong resolver TTL")
				}
			}
			count++
		}
	}
	if err := json.NewEncoder(os.Stdout).Encode(map[string]int{"queries": count}); err != nil {
		panic(err)
	}
}
