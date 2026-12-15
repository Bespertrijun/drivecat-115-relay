package api

// Tests for splitting group_auth_ack / group_register_ack frames by
// serialized size (Astra review 2.4).

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestSplitGroupAckOversizedRegisterAck(t *testing.T) {
	// 2000 rejections (the per-frame post limit) are far above 64 KiB as one frame.
	rejected := make([]groupRejected, 0, maxGroupPostsPerFrame)
	for i := range maxGroupPostsPerFrame {
		rejected = append(rejected, groupRejected{GroupID: fmt.Sprintf("Grp%09d", i%50),
			PostID: fmt.Sprintf("Pst%09d", i), Reason: "stale_revision"})
	}
	accepted := []groupPostRef{{GroupID: "GrpAccepted1", PostID: "PstAccepted1"}}
	if whole := mustMarshal(map[string]any{"type": "group_register_ack", "accepted": accepted,
		"rejected": rejected}); len(whole) <= 64<<10 {
		t.Fatalf("test batch too small to exercise splitting: %d bytes", len(whole))
	}

	frames := splitGroupAck("group_register_ack", accepted, rejected)
	if len(frames) < 2 {
		t.Fatalf("expected several frames, got %d", len(frames))
	}
	var gotAcc []groupPostRef
	var gotRej []groupRejected
	for i, f := range frames {
		b := mustMarshal(f)
		if len(b) > maxAckFrameBytes {
			t.Fatalf("frame %d is %d bytes (> %d)", i, len(b), maxAckFrameBytes)
		}
		var wire map[string]json.RawMessage
		if err := json.Unmarshal(b, &wire); err != nil {
			t.Fatal(err)
		}
		_, hasMore := wire["more"]
		if last := i == len(frames)-1; hasMore == last {
			t.Fatalf("frame %d/%d: more present = %v", i, len(frames), hasMore)
		}
		if string(wire["type"]) != `"group_register_ack"` {
			t.Fatalf("frame %d type = %s", i, wire["type"])
		}
		var acc []groupPostRef
		var rej []groupRejected
		if json.Unmarshal(wire["accepted"], &acc) != nil || json.Unmarshal(wire["rejected"], &rej) != nil {
			t.Fatalf("frame %d: accepted / rejected must be arrays", i)
		}
		if len(acc)+len(rej) == 0 {
			t.Fatalf("frame %d is empty", i)
		}
		gotAcc, gotRej = append(gotAcc, acc...), append(gotRej, rej...)
	}
	if fmt.Sprint(gotAcc) != fmt.Sprint(accepted) || fmt.Sprint(gotRej) != fmt.Sprint(rejected) {
		t.Fatalf("entries lost, duplicated or reordered: %d accepted, %d rejected", len(gotAcc), len(gotRej))
	}
}

func TestSplitGroupAckSmallAckUnchanged(t *testing.T) {
	accepted := []groupAuthAccepted{{GroupID: "Grp000000001", MemberID: "Mem000000001", Role: "member",
		PostsVer: 7, ProfileVersion: 2, LastEventID: 9}}
	rejected := []groupRejected{{GroupID: "Grp000000002", Reason: "kicked"}}
	frames := splitGroupAck("group_auth_ack", accepted, rejected)
	if len(frames) != 1 {
		t.Fatalf("frames = %d", len(frames))
	}
	want := mustMarshal(struct {
		Type     string              `json:"type"`
		Accepted []groupAuthAccepted `json:"accepted"`
		Rejected []groupRejected     `json:"rejected"`
	}{"group_auth_ack", accepted, rejected})
	if got := mustMarshal(frames[0]); string(got) != string(want) {
		t.Fatalf("single-frame ack changed:\n got  %s\n want %s", got, want)
	}
}

func TestSplitGroupAckEmpty(t *testing.T) {
	frames := splitGroupAck("group_register_ack", []groupPostRef{}, []groupRejected{})
	if len(frames) != 1 {
		t.Fatalf("frames = %d", len(frames))
	}
	if got := string(mustMarshal(frames[0])); got != `{"type":"group_register_ack","accepted":[],"rejected":[]}` {
		t.Fatalf("empty ack = %s", got)
	}
}
