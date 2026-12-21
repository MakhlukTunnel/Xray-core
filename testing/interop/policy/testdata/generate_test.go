package policy

import (
	"encoding/json"
	"os"
	"runtime"
	"testing"

	"github.com/xtls/xray-core/common/platform"
)

func TestRustBufferFixture(t *testing.T) {
	values := []*string{nil}
	for _, value := range []string{"", "0", "1", "2", "-1", "-17", "-18", "+3", " 2", "2 ", "1_0", "0x10", "2147483647", "2147483648", "-2147483648", "-2147483649", "4096", "2048", "-0", "00", "3.5"} {
		v := value
		values = append(values, &v)
	}
	type row struct {
		Name     *string `json:"name"`
		Alt      *string `json:"alt"`
		Initial  int32   `json:"initial"`
		Cached   int32   `json:"cached"`
		Reloaded int32   `json:"reloaded"`
	}
	rows := []row{}
	probe := func(name, alt *string) {
		t.Setenv(platform.BufferSize, "")
		t.Setenv("XRAY_RAY_BUFFER_SIZE", "")
		os.Unsetenv(platform.BufferSize)
		os.Unsetenv("XRAY_RAY_BUFFER_SIZE")
		if name != nil {
			os.Setenv(platform.BufferSize, *name)
		}
		if alt != nil {
			os.Setenv("XRAY_RAY_BUFFER_SIZE", *alt)
		}
		if err := platform.ReloadEnvSettings(); err != nil {
			t.Fatal(err)
		}
		initial := SessionDefault().Buffer.PerConnection
		os.Setenv(platform.BufferSize, "7")
		cached := SessionDefault().Buffer.PerConnection
		if err := platform.ReloadEnvSettings(); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row{name, alt, initial, cached, SessionDefault().Buffer.PerConnection})
	}
	for _, v := range values {
		probe(v, nil)
		probe(nil, v)
	}
	empty, two, bad := "", "2", "bad"
	probe(&empty, &two)
	probe(&bad, &two)
	probe(&two, &bad)
	encoded, err := json.MarshalIndent(map[string]any{"goarch": runtime.GOARCH, "cases": rows}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_POLICY_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
