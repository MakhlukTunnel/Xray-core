// Independent TCP peer using Xray-core's actual Shadowsocks codec.
package main

import (
	"fmt"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	ss "github.com/xtls/xray-core/proxy/shadowsocks"
	"io"
	"net"
	"os"
	"time"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	if os.Args[1] == "instance" {
		config, err := os.ReadFile(os.Args[2])
		must(err)
		instance, err := core.StartInstance("json", config)
		must(err)
		defer instance.Close()
		fmt.Println("ready")
		io.Copy(io.Discard, os.Stdin)
		return
	}
	method := map[string]ss.CipherType{"aes-128-gcm": ss.CipherType_AES_128_GCM, "aes-256-gcm": ss.CipherType_AES_256_GCM, "chacha20-poly1305": ss.CipherType_CHACHA20_POLY1305, "xchacha20-poly1305": ss.CipherType_XCHACHA20_POLY1305}[os.Args[2]]
	account, err := (&ss.Account{CipherType: method, Password: "interop-password"}).AsAccount()
	must(err)
	user := &protocol.MemoryUser{Email: "interop@example.com", Account: account}
	if os.Args[1] == "udp" {
		address, err := net.ResolveUDPAddr("udp", "127.0.0.1:0")
		must(err)
		conn, err := net.ListenUDP("udp", address)
		must(err)
		defer conn.Close()
		fmt.Println(conn.LocalAddr().String())
		must(conn.SetDeadline(time.Now().Add(15 * time.Second)))
		validator := new(ss.Validator)
		must(validator.Add(user))
		for i := 0; i < 3; i++ {
			packet := buf.New()
			data := make([]byte, 8192)
			n, peer, err := conn.ReadFromUDP(data)
			must(err)
			packet.Write(data[:n])
			request, payload, err := ss.DecodeUDPPacket(validator, packet)
			must(err)
			if request.Port != 1234 || request.Address.String() != "example.com" {
				panic("wrong UDP target")
			}
			response, err := ss.EncodeUDPPacket(request, payload.Bytes())
			must(err)
			_, err = conn.WriteToUDP(response.Bytes(), peer)
			must(err)
			payload.Release()
			response.Release()
		}
		return
	}
	if os.Args[1] == "udpclient" {
		server, err := net.ResolveUDPAddr("udp", os.Args[3])
		must(err)
		conn, err := net.DialUDP("udp", nil, server)
		must(err)
		defer conn.Close()
		must(conn.SetDeadline(time.Now().Add(15 * time.Second)))
		validator := new(ss.Validator)
		must(validator.Add(user))
		for i := 0; i < 3; i++ {
			target, err := xnet.ParseDestination("udp:" + os.Args[4+i%(len(os.Args)-4)])
			must(err)
			payload := []byte(fmt.Sprintf("go udp packet %d", i))
			request := &protocol.RequestHeader{
				Version: 1, Command: protocol.RequestCommandUDP,
				Address: target.Address, Port: target.Port, User: user,
			}
			packet, err := ss.EncodeUDPPacket(request, payload)
			must(err)
			_, err = conn.Write(packet.Bytes())
			packet.Release()
			must(err)
			data := make([]byte, 65535)
			n, err := conn.Read(data)
			must(err)
			response := buf.New()
			response.Write(data[:n])
			decoded, received, err := ss.DecodeUDPPacket(validator, response)
			must(err)
			if decoded.Port != target.Port || decoded.Address.String() != target.Address.String() {
				panic("wrong UDP response target")
			}
			if string(received.Bytes()) != string(payload) {
				panic("wrong UDP response payload")
			}
			received.Release()
		}
		fmt.Println("Xray Shadowsocks UDP interop passed")
		return
	}
	if os.Args[1] == "server" {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		must(err)
		defer listener.Close()
		fmt.Println(listener.Addr().String())
		conn, err := listener.Accept()
		must(err)
		defer conn.Close()
		must(conn.SetDeadline(time.Now().Add(15 * time.Second)))
		validator := new(ss.Validator)
		must(validator.Add(user))
		request, reader, err := ss.ReadTCPSession(validator, conn)
		must(err)
		if request.Port != 1234 || request.Address.String() != "example.com" {
			panic("wrong target")
		}
		writer, err := ss.WriteTCPResponse(request, conn)
		must(err)
		must(buf.Copy(reader, writer))
		return
	}
	conn, err := net.Dial("tcp", os.Args[3])
	must(err)
	defer conn.Close()
	must(conn.SetDeadline(time.Now().Add(15 * time.Second)))
	request := &protocol.RequestHeader{Version: 1, Command: protocol.RequestCommandTCP, Address: xnet.LocalHostIP, Port: 1234, User: user}
	writer, err := ss.WriteTCPRequest(request, conn)
	must(err)
	payload := make([]byte, 150000)
	for i := range payload {
		payload[i] = byte(i)
	}
	must(writer.WriteMultiBuffer(buf.MergeBytes(nil, payload)))
	must(conn.(*net.TCPConn).CloseWrite())
	reader, err := ss.ReadTCPResponse(user, conn)
	must(err)
	var received []byte
	for {
		mb, err := reader.ReadMultiBuffer()
		for _, b := range mb {
			received = append(received, b.Bytes()...)
		}
		buf.ReleaseMulti(mb)
		if err == io.EOF {
			break
		}
		must(err)
	}
	if len(received) != len(payload) {
		panic(fmt.Sprintf("wrong length: %d", len(received)))
	}
	for i := range received {
		if received[i] != payload[i] {
			panic("wrong payload")
		}
	}
	fmt.Println("Xray Shadowsocks TCP interop passed")
}
