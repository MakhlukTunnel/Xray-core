package base64_test

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	xbase64 "github.com/xtls/xray-core/common/base64"
)

func TestRustBase64Fixture(t *testing.T) {
	var input struct {
		Encodes []string `json:"encodes"`
		Decodes []string `json:"decodes"`
	}
	data, err := os.ReadFile(os.Getenv("XRAY_BASE64_CASES"))
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(data, &input); err != nil {
		t.Fatal(err)
	}
	encodes, decodes := []any{}, []any{}
	for _, text := range input.Encodes {
		data, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := xbase64.Encode(data, false)
		if err != nil {
			t.Fatal(err)
		}
		gzip, err := xbase64.Encode(data, true)
		if err != nil {
			t.Fatal(err)
		}
		encodes = append(encodes, map[string]any{"input_hex": text, "plain": plain, "gzip": gzip})
	}
	for _, text := range input.Decodes {
		data, err := hex.DecodeString(text)
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := xbase64.Decode(string(data))
		message := ""
		if err != nil {
			message = err.Error()
		}
		decodes = append(decodes, map[string]any{"input_hex": text, "output_hex": hex.EncodeToString(decoded), "error": message})
	}
	encoded, err := json.MarshalIndent(map[string]any{"encodes": encodes, "decodes": decodes}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(os.Getenv("XRAY_BASE64_FIXTURE"), append(encoded, '\n'), 0600); err != nil {
		t.Fatal(err)
	}
}
