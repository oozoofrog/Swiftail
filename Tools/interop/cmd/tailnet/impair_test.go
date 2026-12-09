package main

import (
	"math"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tailscale.com/envknob"
)

func TestLaneLossIsSeededAndIndependent(t *testing.T) {
	draw := func(seed uint64, name string) []bool {
		l := lane{rng: laneSeed(seed, name)}
		drops := make([]bool, 200000)
		for i := range drops {
			drops[i] = l.next() < 0.05
		}
		return drops
	}
	a, again, b := draw(7, "go-peer-a"), draw(7, "go-peer-a"), draw(7, "go-peer-b")
	if !slices.Equal(a, again) {
		t.Fatal("the same seed and lane must reproduce the same drops")
	}
	if slices.Equal(a, b) {
		t.Fatal("lanes toward different nodes must use independent sequences")
	}
	count := 0
	for _, drop := range a {
		if drop {
			count++
		}
	}
	if rate := float64(count) / float64(len(a)); math.Abs(rate-0.05) > 0.003 {
		t.Fatalf("observed loss %.4f is not close to 0.05", rate)
	}
}

func TestImpairmentValidation(t *testing.T) {
	n := &network{peers: map[string]*peer{}}
	if _, err := n.execute(command{Cmd: "impair"}); err == nil {
		t.Fatal("impair must require impairStart")
	}
	envknob.SetenvForTest(t, "TS_DEBUG_OMIT_LOCAL_ADDRS", "false")
	if _, err := n.execute(command{Cmd: "impairStart"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range []command{
		{Cmd: "impair", Loss: ptr(-0.1)}, {Cmd: "impair", Loss: ptr(1.0)}, {Cmd: "impair", Loss: ptr(math.NaN())},
		{Cmd: "impair", OneWayDelayMs: ptr(-1.0)}, {Cmd: "impair", OneWayDelayMs: ptr(1001.0)},
	} {
		if _, err := n.execute(c); err == nil {
			t.Fatalf("invalid impairment must be rejected: %+v", c)
		}
	}
	n.peers["peer-a"] = &peer{}
	if _, err := n.execute(command{Cmd: "impairStart"}); err == nil {
		t.Fatal("impairStart after addPeer must be rejected")
	}
	r, err := n.execute(command{Cmd: "procStats"})
	if err != nil || r["cpuSeconds"].(float64) <= 0 {
		t.Fatal(r, err)
	}
}

func ptr[T any](value T) *T { return &value }

// TestImpairedGoPeers checks that two Go peers advertise only proxy endpoints, take the direct path through the proxy,
// and see the configured loss and delay in both directions.
func TestImpairedGoPeers(t *testing.T) {
	envknob.SetenvForTest(t, "TS_DEBUG_OMIT_LOCAL_ADDRS", "false")
	n, err := newNetwork()
	if err != nil {
		t.Fatal(err)
	}
	defer n.close()
	if _, err := n.execute(command{Cmd: "impairStart"}); err != nil {
		t.Fatal(err)
	}
	addresses := map[string]netip.Addr{}
	for _, name := range []string{"peer-a", "peer-b"} {
		r, err := n.execute(command{Cmd: "addPeer", Name: name})
		if err != nil {
			t.Fatal(err)
		}
		addresses[name] = r["addresses"].([]netip.Addr)[0]
	}
	proxies := map[string]string{}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := n.execute(command{Cmd: "peerPing", Name: "peer-b", To: addresses["peer-a"].String(), Type: "TSMP"}); err != nil {
			t.Fatal(err)
		}
		status, err := n.execute(command{Cmd: "impairStatus"})
		if err != nil {
			t.Fatal(err)
		}
		for _, mapping := range status["mappings"].([]mappingStatus) {
			proxies[mapping.Name] = mapping.Proxy
		}
		direct := 0
		for self, other := range map[string]string{"peer-a": "peer-b", "peer-b": "peer-a"} {
			r, err := n.execute(command{Cmd: "peerStatus", Name: self})
			if err != nil {
				t.Fatal(err)
			}
			for _, addr := range r["selfAddrs"].([]string) {
				if addr != proxies[self] {
					t.Fatalf("%s advertises %s instead of only its proxy %s", self, addr, proxies[self])
				}
			}
			peers := r["peers"].([]any)
			if len(peers) == 1 && proxies[other] != "" && peers[0].(map[string]any)["curAddr"] == proxies[other] {
				direct++
			}
		}
		if direct == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("both peers did not settle on each other's proxy address: %v", proxies)
		}
		time.Sleep(100 * time.Millisecond)
	}
	timeout := 60
	if _, err := n.execute(command{Cmd: "peerServe", Name: "peer-a", Port: 9100, TimeoutSec: &timeout, Verify: "sha256"}); err != nil {
		t.Fatal(err)
	}
	transfer := func(loss, delayMs float64, size uint64) (transferStatus, map[string]laneStatus) {
		t.Helper()
		if _, err := n.execute(command{Cmd: "impair", Loss: &loss, OneWayDelayMs: &delayMs, Seed: ptr(uint64(3))}); err != nil {
			t.Fatal(err)
		}
		seed, zero := uint64(5), uint64(0)
		r, err := n.execute(command{Cmd: "peerDial", Name: "peer-b", To: addresses["peer-a"].String(), Port: 9100, Send: &size, Receive: &zero, Seed: &seed, TimeoutSec: &timeout, Verify: "sha256"})
		if err != nil {
			t.Fatal(err)
		}
		id := r["transferID"].(uint64)
		jobs := waitTransfers(t, n, int(id)+1)
		status, err := n.execute(command{Cmd: "impairStatus"})
		if err != nil {
			t.Fatal(err)
		}
		lanes := map[string]laneStatus{}
		for _, l := range status["lanes"].([]laneStatus) {
			lanes[l.Name] = l
		}
		for _, job := range jobs[id-1:] {
			want := patternHash(size, seed)
			if job.State != "complete" || job.Name == "peer-b" && job.SentSHA256 != want || job.Name == "peer-a" && job.ReceivedSHA256 != want {
				t.Fatalf("impaired transfer: %+v", job)
			}
		}
		return jobs[id-1], lanes
	}
	clean, lanes := transfer(0, 0, 8<<20)
	if lanes["peer-a"].Bytes < 8<<20 || lanes["peer-b"].Packets == 0 || lanes["peer-a"].Lost+lanes["peer-b"].Lost != 0 {
		t.Fatalf("the transfer did not cross the proxy cleanly: %+v", lanes)
	}
	impaired, lanes := transfer(0.05, 12.5, 1<<20)
	if lanes["peer-a"].Lost == 0 || lanes["peer-b"].Lost == 0 || lanes["peer-a"].Overflow+lanes["peer-b"].Overflow != 0 {
		t.Fatalf("both directions must lose packets without queue overflow: %+v", lanes)
	}
	if impaired.TransferUs < 50_000 {
		t.Fatalf("a 25ms RTT transfer finished in %dµs", impaired.TransferUs)
	}
	t.Logf("clean 8MiB %dµs, 1MiB at 5%% loss and 25ms RTT %dµs, lanes %+v", clean.TransferUs, impaired.TransferUs, lanes)
	r, err := n.execute(command{Cmd: "peerStatus", Name: "peer-b"})
	if err != nil || r["peers"].([]any)[0].(map[string]any)["curAddr"] != proxies["peer-a"] {
		t.Fatalf("the path left the proxy after the impaired transfer: %v %v", r, err)
	}
}
