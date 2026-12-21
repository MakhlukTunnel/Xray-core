// Run from an independent Xray-core checkout:
// go run /path/to/client.go 127.0.0.1:PORT
package main

import (
    "context"
    "fmt"
    "os"
    "time"

    "github.com/xtls/xray-core/app/proxyman/command"
    "google.golang.org/grpc"
    "google.golang.org/grpc/credentials/insecure"
    "google.golang.org/grpc/codes"
    "google.golang.org/grpc/status"
)

func main() {
    ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
    defer cancel()
    connection, err := grpc.NewClient(os.Args[1], grpc.WithTransportCredentials(insecure.NewCredentials()))
    must(err)
    defer connection.Close()
    client := command.NewHandlerServiceClient(connection)
    inbound, err := client.ListInbounds(ctx, &command.ListInboundsRequest{IsOnlyTags: true})
    must(err)
    if len(inbound.Inbounds) != 1 || inbound.Inbounds[0].Tag != "http" { panic(fmt.Sprintf("unexpected inbounds: %v", inbound)) }
    outbound, err := client.ListOutbounds(ctx, &command.ListOutboundsRequest{})
    must(err)
    if len(outbound.Outbounds) != 1 || outbound.Outbounds[0].Tag != "direct" { panic(fmt.Sprintf("unexpected outbounds: %v", outbound)) }
    // Also exercise Xray's compatibility service alias over the same connection.
    must(connection.Invoke(ctx, "/v2ray.core.app.proxyman.command.HandlerService/ListOutbounds", &command.ListOutboundsRequest{}, new(command.ListOutboundsResponse)))
    _, err = client.AddInbound(ctx, &command.AddInboundRequest{})
    if status.Code(err) != codes.Unknown { panic(fmt.Sprintf("expected missing inbound config error, got %v", err)) }
    _, err = client.RemoveInbound(ctx, &command.RemoveInboundRequest{Tag: "http"})
    must(err)
    _, err = client.RemoveInbound(ctx, &command.RemoveInboundRequest{Tag: "http"})
    if status.Code(err) != codes.Unknown { panic(fmt.Sprintf("expected missing inbound error, got %v", err)) }
    inbound, err = client.ListInbounds(ctx, &command.ListInboundsRequest{})
    must(err)
    if len(inbound.Inbounds) != 0 { panic("removed inbound still listed") }
    _, err = client.RemoveOutbound(ctx, &command.RemoveOutboundRequest{Tag: "direct"})
    must(err)
    // Xray outbound removal is idempotent for nonempty tags.
    _, err = client.RemoveOutbound(ctx, &command.RemoveOutboundRequest{Tag: "direct"})
    must(err)
    outbound, err = client.ListOutbounds(ctx, &command.ListOutboundsRequest{})
    must(err)
    if len(outbound.Outbounds) != 0 { panic("removed outbound still listed") }
    fmt.Println("Xray Go HandlerService client: list, remove, alias and error status passed")
}
func must(err error) { if err != nil { panic(err) } }
