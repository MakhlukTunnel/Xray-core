// Exercise the unmodified primary listener, ReadUDPMsg and original-dest parser.
package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"strconv"
	"time"

	"github.com/xtls/xray-core/transport/internet"
	primary "github.com/xtls/xray-core/transport/internet/udp"
)

type testCase struct {
	Address       string
	Size, Control int
	Enabled       bool
}
type result struct {
	N, Noob, Flags        int
	Source, Local, Target string
	Payload, Oob          []byte
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

type parsed struct {
	Target string
	Panic  bool
}

func parse(oob []byte) (out parsed) {
	defer func() {
		if recover() != nil {
			out.Panic = true
		}
	}()
	d := primary.RetrieveOriginalDest(oob)
	if d.IsValid() {
		out.Target = d.NetAddr()
	}
	return
}
func main() {
	if len(os.Args) > 1 && os.Args[1] == "send" {
		target, err := net.ResolveUDPAddr("udp", os.Args[2])
		check(err)
		sender, err := net.DialUDP("udp", nil, target)
		check(err)
		size, err := strconv.Atoi(os.Args[3])
		check(err)
		data := make([]byte, size)
		for i := range data {
			data[i] = byte(i % 251)
		}
		_, err = sender.Write(data)
		check(err)
		check(json.NewEncoder(os.Stdout).Encode(map[string]string{"Source": sender.LocalAddr().String()}))
		check(sender.Close())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "receive" {
		addr, err := net.ResolveUDPAddr("udp", os.Args[2])
		check(err)
		var listener internet.DefaultListener
		packet, err := listener.ListenPacket(context.Background(), addr, &internet.SocketConfig{ReceiveOriginalDestAddress: true})
		check(err)
		conn := packet.(*net.UDPConn)
		check(conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
		encoder := json.NewEncoder(os.Stdout)
		check(encoder.Encode(map[string]string{"Local": conn.LocalAddr().String()}))
		payload, oob := make([]byte, 8192), make([]byte, 256)
		n, noob, flags, source, err := primary.ReadUDPMsg(conn, payload, oob)
		check(err)
		target := primary.RetrieveOriginalDest(oob[:noob])
		check(encoder.Encode(result{n, noob, flags, source.String(), conn.LocalAddr().String(), target.NetAddr(), payload[:n], oob[:noob]}))
		check(conn.Close())
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "parse" {
		var messages [][]byte
		check(json.NewDecoder(os.Stdin).Decode(&messages))
		results := []parsed{}
		for _, oob := range messages {
			results = append(results, parse(oob))
		}
		check(json.NewEncoder(os.Stdout).Encode(results))
		return
	}
	var cases []testCase
	check(json.NewDecoder(os.Stdin).Decode(&cases))
	results := []result{}
	for _, c := range cases {
		addr, err := net.ResolveUDPAddr("udp", c.Address)
		check(err)
		var listener internet.DefaultListener
		packet, err := listener.ListenPacket(context.Background(), addr, &internet.SocketConfig{ReceiveOriginalDestAddress: c.Enabled})
		check(err)
		conn := packet.(*net.UDPConn)
		check(conn.SetReadDeadline(time.Now().Add(5 * time.Second)))
		sender, err := net.ListenUDP("udp", &net.UDPAddr{IP: addr.IP})
		check(err)
		data := make([]byte, c.Size)
		for i := range data {
			data[i] = byte(i % 251)
		}
		_, err = sender.WriteToUDP(data, conn.LocalAddr().(*net.UDPAddr))
		check(err)
		payload, oob := make([]byte, 8192), make([]byte, c.Control)
		n, noob, flags, source, err := primary.ReadUDPMsg(conn, payload, oob)
		check(err)
		target := ""
		if noob > 0 {
			d := primary.RetrieveOriginalDest(oob[:noob])
			if d.IsValid() {
				target = d.NetAddr()
			}
		}
		results = append(results, result{n, noob, flags, source.String(), conn.LocalAddr().String(), target, payload[:n], oob[:noob]})
		check(sender.Close())
		check(conn.Close())
	}
	check(json.NewEncoder(os.Stdout).Encode(results))
}
