// Run the production inbound manager with controlled start and close failures.
package main

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	"github.com/xtls/xray-core/app/proxyman"
	"github.com/xtls/xray-core/app/proxyman/inbound"
	"github.com/xtls/xray-core/common/serial"
)

type handler struct {
	tag    string
	events *[]string
}

func (h handler) Tag() string                            { return h.tag }
func (h handler) ReceiverSettings() *serial.TypedMessage { return nil }
func (h handler) ProxySettings() *serial.TypedMessage    { return nil }
func (h handler) Start() error {
	*h.events = append(*h.events, "start "+h.tag)
	if h.tag == "fail" {
		return errors.New("start failure")
	}
	return nil
}
func (h handler) Close() error {
	*h.events = append(*h.events, "close "+h.tag)
	return errors.New("stop(" + h.tag + ")")
}
func check(err error, expected string) {
	if fmt.Sprint(err) != expected {
		panic(fmt.Sprint(err))
	}
}
func main() {
	ctx := context.Background()
	m, err := inbound.New(ctx, &proxyman.InboundConfig{})
	check(err, "<nil>")
	var events []string
	check(m.AddHandler(ctx, handler{"", &events}), "<nil>")
	check(m.AddHandler(ctx, handler{"first", &events}), "<nil>")
	check(m.Start(), "<nil>")
	check(m.AddHandler(ctx, handler{"first", &events}), "app/proxyman/inbound: existing tag found: first")
	check(m.AddHandler(ctx, handler{"fail", &events}), "start failure")
	_, err = m.GetHandler(ctx, "fail")
	check(err, "app/proxyman/inbound: handler not found: fail")
	for _, tag := range []string{"", "missing"} {
		check(m.RemoveHandler(ctx, tag), "common: not enough information for making a decision")
	}
	list := m.ListHandlers(ctx)
	if len(list) != 2 || list[0].Tag() != "" || list[1].Tag() != "first" {
		panic("list order")
	}
	check(m.Close(), "app/proxyman/inbound: failed to close all handlers > app/proxyman/inbound: stop(first)stop()")
	check(m.RemoveHandler(ctx, "first"), "<nil>")
	if !reflect.DeepEqual(events, []string{"start first", "start ", "start fail", "close fail", "close first", "close ", "close first"}) {
		panic(fmt.Sprint(events))
	}
	fmt.Println("manager ordering, rollback and errors passed")
}
