package adminops

import (
	"testing"

	"kvn/internal/model"
)

// An invite lists at most three active nodes with VLESS, by node ID
// (docs/M3.md, 5.1); excluded and retiring nodes are left out.
func TestInviteNodesAtMostThree(t *testing.T) {
	v := &model.View{Nodes: map[string]*model.Node{}}
	add := func(id, status string, vless bool) {
		n := &model.Node{Name: id, Address: "198.51.100." + id[1:], Status: status}
		if vless {
			n.VLESS = &model.VLESS{Port: 443, SNI: "www.example.com", PublicKey: "pk-" + id, ShortIDs: []string{"01"}}
		}
		v.Nodes[id] = n
	}
	add("n5", model.NodeActive, true)
	add("n1", model.NodeExcluded, true)
	add("n2", model.NodeActive, true)
	add("n3", model.NodeActive, false)
	add("n4", model.NodeRetiring, true)
	add("n6", model.NodeActive, true)
	add("n7", model.NodeActive, true)
	got := inviteNodes(v)
	var keys []string
	for _, n := range got {
		keys = append(keys, n.PublicKey)
	}
	if len(got) != InviteMaxNodes || keys[0] != "pk-n2" || keys[1] != "pk-n5" || keys[2] != "pk-n6" {
		t.Fatalf("invite nodes: %v", keys)
	}
}
