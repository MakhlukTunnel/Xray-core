// Independent peer: imports the read-only supplemental Xray transport itself.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/core"
	_ "github.com/xtls/xray-core/main/distro/all"
	"github.com/xtls/xray-core/transport/internet"
	hu "github.com/xtls/xray-core/transport/internet/httpupgrade"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	switch os.Args[1] {
	case "instance":
		data, err := os.ReadFile(os.Args[2])
		must(err)
		instance, err := core.StartInstance("json", data)
		must(err)
		defer instance.Close()
		fmt.Println("ready")
		_, err = io.Copy(io.Discard, os.Stdin)
		must(err)
	case "server":
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		must(err)
		defer listener.Close()
		fmt.Println(listener.Addr())
		conn, err := listener.Accept()
		must(err)
		defer conn.Close()
		conn, err = hu.AcceptRawConnection(conn, &hu.Config{Host: "server.example", Path: "/tunnel?x=1"})
		must(err)
		_, err = conn.Write([]byte("hello"))
		must(err)
		_, err = io.CopyN(conn, conn, 6)
		must(err)
	case "client":
		data, err := os.ReadFile(os.Args[3])
		must(err)
		var config hu.Config
		must(json.Unmarshal(data, &config))
		dest, err := xnet.ParseDestination("tcp:" + os.Args[2])
		must(err)
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		conn, err := hu.Dial(ctx, dest, &internet.MemoryStreamConfig{ProtocolName: "httpupgrade", ProtocolSettings: &config})
		must(err)
		defer conn.Close()
		var greeting [5]byte
		_, err = io.ReadFull(conn, greeting[:])
		must(err)
		if string(greeting[:]) != "hello" {
			panic("invalid greeting")
		}
	}
}
