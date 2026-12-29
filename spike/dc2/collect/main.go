// Command collect measures DD5 (CALLS-PLAN §14.4, DC2): how a desktop
// should collect its mailbox during a live session, the WebSocket collect
// (RELAY-PROTOCOL §6.4) or a 25 s long-poll (§6.3), against today's
// wait=0 every 5 s. It runs against a relay on this machine (never a
// shared one), through a TCP proxy that adds a one-way delay, with
// throwaway keys made for the run.
//
//	collect -relay http://127.0.0.1:18090 -scenario ring -delay 40ms -n 20
//
// Scenarios:
//
//	ring    deposits at random moments (0.5 to 27 s apart, so every phase of
//	        a 25 s long-poll is hit); latency from just before the deposit
//	        to the collector having it. All modes at once, one mailbox each.
//	ice     a trickle of 12 deposits 30 ms apart, n times: each one's
//	        latency, and the last one's.
//	drop    every connection of the collector cut, a deposit 100 ms later.
//	switch  the WebSocket comes back while a fallback long-poll is parked;
//	        a deposit at that moment (±50 ms): cancel vs drain.
//	devfront  no measurement: plays the dev stack's control port and TLS
//	        front for the desktop's own collect code (see devfront.go).
//	r429    against a relay that allows one WebSocket session: the upgrade
//	        refused 429; long-poll at once; deposits during the backoff; no
//	        upgrade before retry_after (DT17(f) at the collect level).
//
// Output: one JSON line per event or sample, then a summary line per mode.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	client "github.com/vettid/vettid-relay/relayclient"
)

var (
	relayURL = flag.String("relay", "http://127.0.0.1:18090", "the local relay (its RELAY_BASE_URL: the token audience)")
	scenario = flag.String("scenario", "ring", "ring, ice, drop, switch or r429")
	delay    = flag.Duration("delay", 0, "one-way delay added by the proxy (both directions)")
	n        = flag.Int("n", 20, "samples (rounds) per mode")
	modes    = flag.String("modes", "", "comma-separated modes (default per scenario)")
	ctl      = flag.String("ctl", "127.0.0.1:18182", "devfront: the control port's address (loopback)")
	edge     = flag.Bool("edge", false, "devfront: add the delay before TLS (each new connection pays its handshake), not between TLS and the relay")

	outMu sync.Mutex
)

func emit(v map[string]any) {
	outMu.Lock()
	defer outMu.Unlock()
	b, _ := json.Marshal(v)
	fmt.Println(string(b))
}

// party is one throwaway principal reaching the relay through a proxy.
type party struct {
	c *client.Client
	p *proxy
}

func newParty(ctx context.Context) (*party, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	target := strings.TrimPrefix(*relayURL, "http://")
	p, err := newProxy(target, *delay)
	if err != nil {
		return nil, err
	}
	c := client.New("http://"+p.addr(), key)
	c.HTTP = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 8}}
	c.MaxAttempts = 1 // every 429 shows; the sender retries itself and counts
	if _, err := c.Register(ctx); err != nil {
		return nil, fmt.Errorf("register: %w", err)
	}
	return &party{c, p}, nil
}

// pair is a desktop mailbox with its collector and a sender that may
// deposit into it, recording when each deposit started.
type pair struct {
	mode    string
	desk    *party
	send    *party
	token   string
	col     *collector
	sent    sync.Map // payload -> time.Time
	got     chan sample
	retries int
}

type sample struct {
	tag string
	lat time.Duration
	via string
}

func newPair(ctx context.Context, mode, policy string) (*pair, error) {
	d, err := newParty(ctx)
	if err != nil {
		return nil, err
	}
	s, err := newParty(ctx)
	if err != nil {
		return nil, err
	}
	tok, err := d.c.MintToken(s.c.PublicKeyB64(), *relayURL, client.TokenOptions{TTL: 2 * time.Hour})
	if err != nil {
		return nil, err
	}
	pr := &pair{mode: mode, desk: d, send: s, token: tok, got: make(chan sample, 4096)}
	pr.col = &collector{c: d.c, mode: mode, policy: policy,
		deliver: func(m client.Message, via string) {
			now := time.Now()
			if t0, ok := pr.sent.Load(string(m.Payload)); ok {
				pr.got <- sample{string(m.Payload), now.Sub(t0.(time.Time)), via}
			}
		},
		log: func(ev string, kv ...any) {
			v := map[string]any{"t": time.Now().Format("15:04:05.000"), "mode": mode, "event": ev}
			for i := 0; i+1 < len(kv); i += 2 {
				v[kv[i].(string)] = kv[i+1]
			}
			emit(v)
		}}
	return pr, nil
}

// deposit sends one message tagged tag, retrying a 429 after its
// retry_after (counted: a retry is part of the latency it causes).
func (pr *pair) deposit(ctx context.Context, tag string) error {
	pr.sent.Store(tag, time.Now())
	for i := 0; ; i++ {
		_, err := pr.send.c.Deposit(ctx, pr.desk.c.MailboxID(), pr.token, []byte(tag))
		if err == nil {
			return nil
		}
		var e *client.Error
		if i < 5 && asErr(err, &e) && e.Status == 429 {
			pr.retries++
			sleep(ctx, time.Duration(max(e.RetryAfter, 1))*time.Second)
			continue
		}
		return err
	}
}

// wait returns the sample for tag, or a miss after limit.
func (pr *pair) wait(tag string, limit time.Duration) (sample, bool) {
	t := time.NewTimer(limit)
	defer t.Stop()
	for {
		select {
		case s := <-pr.got:
			if s.tag == tag {
				return s, true
			}
		case <-t.C:
			return sample{tag: tag}, false
		}
	}
}

func main() {
	flag.Parse()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	emit(map[string]any{"run": *scenario, "delay_ms": delay.Milliseconds(), "n": *n, "relay": *relayURL, "start": time.Now().UTC().Format(time.RFC3339)})
	var err error
	switch *scenario {
	case "ring":
		err = ring(ctx, pick("poll5,lp,ws"))
	case "ice":
		err = ice(ctx, pick("lp,ws"))
	case "drop":
		err = drop(ctx, pick("lp,ws"))
	case "switch":
		err = switchRace(ctx, pick("cancel,drain"))
	case "r429":
		err = r429(ctx)
	case "devfront":
		err = devFront(*ctl)
	default:
		err = fmt.Errorf("unknown scenario %q", *scenario)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func pick(def string) []string {
	s := *modes
	if s == "" {
		s = def
	}
	return strings.Split(s, ",")
}

// eachMode runs f once per mode, all modes at once, and prints a summary each.
func eachMode(ctx context.Context, list []string, policy func(string) (mode, pol string), f func(ctx context.Context, pr *pair) ([]sample, int)) error {
	var wg sync.WaitGroup
	for _, m := range list {
		mode, pol := policy(m)
		pr, err := newPair(ctx, mode, pol)
		if err != nil {
			return err
		}
		cctx, stop := context.WithCancel(ctx)
		go pr.col.run(cctx)
		wg.Add(1)
		go func(label string) {
			defer wg.Done()
			defer stop()
			sleep(ctx, 1500*time.Millisecond) // the collector up first
			ss, misses := f(ctx, pr)
			summary(label, ss, misses, pr.retries)
		}(m)
	}
	wg.Wait()
	return nil
}

func same(m string) (string, string) { return m, "" }

func ring(ctx context.Context, list []string) error {
	return eachMode(ctx, list, same, func(ctx context.Context, pr *pair) ([]sample, int) {
		var ss []sample
		misses := 0
		for i := 0; i < *n; i++ {
			sleep(ctx, time.Duration(500+mrand.IntN(26500))*time.Millisecond)
			tag := fmt.Sprintf("ring-%s-%d", pr.mode, i)
			if err := pr.deposit(ctx, tag); err != nil {
				emit(map[string]any{"mode": pr.mode, "deposit_error": err.Error()})
				misses++
				continue
			}
			s, ok := pr.wait(tag, 70*time.Second)
			record(pr.mode, s, ok)
			if !ok {
				misses++
				continue
			}
			ss = append(ss, s)
		}
		return ss, misses
	})
}

func ice(ctx context.Context, list []string) error {
	return eachMode(ctx, list, same, func(ctx context.Context, pr *pair) ([]sample, int) {
		var ss []sample
		misses := 0
		for r := 0; r < *n; r++ {
			sleep(ctx, 4*time.Second)
			var tags []string
			for i := 0; i < 12; i++ {
				tag := fmt.Sprintf("ice-%s-%d-%d", pr.mode, r, i)
				tags = append(tags, tag)
				go pr.deposit(ctx, tag)
				sleep(ctx, 30*time.Millisecond)
			}
			var last time.Duration
			for range tags {
				select {
				case s := <-pr.got:
					ss = append(ss, s)
					record(pr.mode, s, true)
					last = max(last, s.lat)
				case <-time.After(70 * time.Second):
					misses++
				}
			}
			emit(map[string]any{"mode": pr.mode, "round": r, "slowest_of_12_ms": ms(last)})
		}
		return ss, misses
	})
}

func drop(ctx context.Context, list []string) error {
	return eachMode(ctx, list, same, func(ctx context.Context, pr *pair) ([]sample, int) {
		var ss []sample
		misses := 0
		for r := 0; r < *n; r++ {
			sleep(ctx, time.Duration(3000+mrand.IntN(4000))*time.Millisecond)
			cut := pr.desk.p.dropAll()
			sleep(ctx, 100*time.Millisecond)
			tag := fmt.Sprintf("drop-%s-%d", pr.mode, r)
			if err := pr.deposit(ctx, tag); err != nil {
				misses++
				continue
			}
			s, ok := pr.wait(tag, 70*time.Second)
			record(pr.mode, s, ok, "conns_cut", cut)
			if ok {
				ss = append(ss, s)
			} else {
				misses++
			}
		}
		return ss, misses
	})
}

func record(mode string, s sample, ok bool, kv ...any) {
	v := map[string]any{"mode": mode, "tag": s.tag, "ok": ok, "lat_ms": ms(s.lat), "via": s.via}
	for i := 0; i+1 < len(kv); i += 2 {
		v[kv[i].(string)] = kv[i+1]
	}
	emit(v)
}

func ms(d time.Duration) float64 { return math.Round(float64(d.Microseconds())/100) / 10 }

func summary(label string, ss []sample, misses, retries int) {
	if len(ss) == 0 {
		emit(map[string]any{"summary": label, "samples": 0, "misses": misses})
		return
	}
	l := make([]float64, len(ss))
	for i, s := range ss {
		l[i] = ms(s.lat)
	}
	sort.Float64s(l)
	q := func(p float64) float64 { return l[int(math.Ceil(p*float64(len(l))))-1] }
	over := func(t float64) int {
		c := 0
		for _, x := range l {
			if x > t {
				c++
			}
		}
		return c
	}
	emit(map[string]any{"summary": label, "delay_ms": delay.Milliseconds(), "samples": len(l), "misses": misses,
		"min_ms": l[0], "median_ms": q(0.5), "p90_ms": q(0.9), "max_ms": l[len(l)-1],
		"over_2s": over(2000), "over_5s": over(5000), "deposit_429_retries": retries})
}

func asErr(err error, e **client.Error) bool {
	x, ok := err.(*client.Error)
	if ok {
		*e = x
	}
	return ok
}
