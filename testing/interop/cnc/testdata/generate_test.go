package cnc

import (
	"encoding/hex"
	"encoding/json"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport/pipe"
	"io"
	"os"
	"testing"
)

func TestXrayRustCNC(t *testing.T) {
	type result struct {
		Data   string `json:"data"`
		Error  string `json:"error"`
		Queued int32  `json:"queued"`
	}
	type row struct {
		Size       int      `json:"size"`
		Reads      []int    `json:"reads"`
		CloseAfter int      `json:"closeAfter"`
		Results    []result `json:"results"`
	}
	rows := []row{}
	for _, size := range []int{1, 7, 8191, 8192, 8193, 16385} {
		for _, reads := range [][]int{{1, 3, 8192, 8192, 8192, 1}, {8192, 2, 8192, 8192, 1}, {32768, 1}} {
			for _, closeAfter := range []int{-1, 1} {
				reader, writer := pipe.New(pipe.WithSizeLimit(0))
				c := NewConnection(ConnectionInputMulti(writer), ConnectionOutputMulti(reader))
				data := make([]byte, size)
				for i := range data {
					data[i] = byte(i % 251)
				}
				if err := writer.WriteMultiBuffer(buf.MergeBytes(nil, data)); err != nil {
					t.Fatal(err)
				}
				writer.Close()
				r := row{size, reads, closeAfter, []result{}}
				for i, length := range reads {
					if i == closeAfter {
						c.Close()
					}
					output := make([]byte, length)
					n, err := c.Read(output)
					e := ""
					if err == io.EOF {
						e = "eof"
					} else if err != nil {
						e = "closed"
					}
					r.Results = append(r.Results, result{hex.EncodeToString(output[:n]), e, writer.Len()})
				}
				c.Close()
				rows = append(rows, r)
			}
		}
	}
	output, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(os.Getenv("XRAY_CNC_FIXTURE"), append(output, '\n'), 0600); e != nil {
		t.Fatal(e)
	}
}
