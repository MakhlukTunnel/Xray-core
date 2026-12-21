// Independent Go peer for increment 185 app/geodata runtime.
// Build from the read-only baseline checkout:
//
//	cd ~/workspace/projects/baselines/Xray-core
//	go build -o /tmp/xray-geodata185-go \
//	  ~/workspace/projects/xray-rs/testing/interop/geodata/geodata.go
//
// Prints robfig/cron next-fire times (TZ from the environment) and
// app/geodata construction validation errors, compared against the
// Rust schedule parser and Instance::new in app/geodata.
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/xtls/xray-core/app/geodata"
	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/core"

	// Register the geodata app config constructor.
	_ "github.com/xtls/xray-core/app/dispatcher"
	_ "github.com/xtls/xray-core/app/geodata"
	_ "github.com/xtls/xray-core/app/proxyman/inbound"
	_ "github.com/xtls/xray-core/app/proxyman/outbound"
	_ "github.com/xtls/xray-core/app/router"
)

func next(spec string, after int64) {
	schedule, err := cron.ParseStandard(spec)
	if err != nil {
		fmt.Printf("next %q %d err=%v\n", spec, after, err)
		return
	}
	fmt.Printf("next %q %d = %d\n", spec, after,
		schedule.Next(time.Unix(after, 0).In(time.Local)).Unix())
}

func main() {
	// 2026-12-17T00:07:30Z, a Thursday.
	const base = 1797466050
	for _, spec := range []string{
		"*/15 * * * *",
		"0 4 * * *",
		"0 0 13 * fri",
		"0 0 * * fri",
		"0 0 13 * *",
		"30 1 * * *",
		"@daily",
		"@hourly",
		"@weekly",
		"@monthly",
		"@yearly",
		"@every 90s",
		"@every 1h30m",
		"0 0 29 2 *",
		"*/15 0-23/2 1,15 jan-mar mon-fri",
		"0 0 ? * sun",
	} {
		next(spec, base)
	}
	// Fall-back day in America/New_York: 2026-11-01T04:00Z and the
	// first 01:30 (EDT) at 05:30Z.
	next("30 1 * * *", 1793505600)
	next("30 1 * * *", 1793511000)
	// Spring-forward day: 2026-03-08T05:00Z (00:00 EST), cron 02:30
	// does not exist locally.
	next("30 2 * * *", 1772946000)
	// Leap day search from 2027-03-01T00:00Z.
	next("0 0 29 2 *", 1803859200)

	dir, err := os.MkdirTemp("", "geodata185")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	_ = os.Setenv("xray.location.asset", dir)
	for _, name := range []string{"asset.dat", "asset.DAT"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil {
			panic(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "directory.dat"), 0o700); err != nil {
		panic(err)
	}
	server, err := core.New(&core.Config{})
	if err != nil {
		panic(err)
	}
	defer server.Close()
	cases := []struct {
		name   string
		config *geodata.Config
	}{
		{"minutely cron", &geodata.Config{Cron: "* * * * *"}},
		{"minimum interval", &geodata.Config{Cron: "@every 1m"}},
		{"short interval", &geodata.Config{Cron: "@every 59s"}},
		{"fractional interval", &geodata.Config{Cron: "@every 59.999s"}},
		{"invalid cron", &geodata.Config{Cron: "invalid"}},
		{"dat extension", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "asset.dat"}}}},
		{"uppercase extension", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "asset.DAT"}}}},
		{"invalid extension", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "asset.lua"}}}},
		{"missing extension", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "asset"}}}},
		{"missing file", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "missing.dat"}}}},
		{"directory", &geodata.Config{Cron: "@daily", Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "directory.dat"}}}},
		{"empty cron with bad asset", &geodata.Config{Assets: []*geodata.Asset{{Url: "https://example.com/asset.dat", File: "asset.lua"}}}},
	}
	for _, tc := range cases {
		config, err := serial.ToTypedMessage(tc.config).GetInstance()
		if err != nil {
			panic(err)
		}
		_, err = core.CreateObject(server, config)
		fmt.Printf("validate %s err=%v\n", tc.name, err)
	}
}
