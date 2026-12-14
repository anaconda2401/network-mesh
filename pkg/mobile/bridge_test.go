package mobile_test

import (
	"encoding/json"
	"testing"

	"network/pkg/mobile"
)

func TestBridgeNodeStartAndStop(t *testing.T) {
	cfg, _ := json.Marshal(map[string]any{
		"data_dir": t.TempDir(),
	})
	node := mobile.NewBridgeNode()
	infoJSON, err := node.Start(string(cfg), nil)
	if err != nil {
		t.Fatalf("BridgeNode.Start: %v", err)
	}
	var info map[string]string
	if err := json.Unmarshal([]byte(infoJSON), &info); err != nil {
		t.Fatalf("unmarshal start info: %v", err)
	}
	if info["control_url"] == "" || info["token"] == "" || info["local_id"] == "" {
		t.Fatalf("missing startup fields: %+v", info)
	}
	if err := node.Stop(); err != nil {
		t.Fatalf("BridgeNode.Stop: %v", err)
	}
}

