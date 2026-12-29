package main

import (
	"context"
	"fmt"
	mrand "math/rand/v2"
	"sync"
	"sync/atomic"
	"time"
)

// switchRace: a fallback long-poll is parked when the WebSocket opens.
// "cancel" ends the long-poll at once (its request is cancelled);
// "drain" lets it end by itself and issues no new one. A deposit lands
// at the switch, -50..+50 ms around it. A message the relay leased to a
// cancelled long-poll stays hidden until its lease ends
// (RELAY_VISIBILITY_TIMEOUT, 60 s by default): the cost DD5 names.
func switchRace(ctx context.Context, list []string) error {
	var wg sync.WaitGroup
	for _, pol := range list {
		pr, err := newPair(ctx, "ws", pol)
		if err != nil {
			return err
		}
		pr.col.seen = map[string]bool{}
		wg.Add(1)
		go func(pol string) {
			defer wg.Done()
			var ss []sample
			misses := 0
			for r := 0; r < *n; r++ {
				lctx, lcancel := context.WithCancel(ctx)
				stop := &atomic.Bool{}
				done := make(chan struct{})
				go func() { defer close(done); pr.col.longPoll(lctx, stop) }()
				sleep(ctx, 1500*time.Millisecond) // parked

				wctx, wcancel := context.WithCancel(ctx)
				s, _, err := dialStream(wctx, pr.desk.c)
				if err != nil {
					emit(map[string]any{"policy": pol, "dial_error": err.Error()})
					wcancel()
					lcancel()
					<-done
					misses++
					continue
				}
				go pr.col.readStream(wctx, s)

				j := time.Duration(mrand.IntN(101)) * time.Millisecond // 0..100: deposit at switch-50..+50
				tag := fmt.Sprintf("switch-%s-%d", pol, r)
				go func() { sleep(ctx, j); pr.deposit(ctx, tag) }()
				sleep(ctx, 50*time.Millisecond)
				if pol == "cancel" {
					lcancel()
				} else {
					stop.Store(true)
				}
				sm, ok := pr.wait(tag, 90*time.Second)
				record("switch-"+pol, sm, ok, "deposit_offset_ms", (j - 50*time.Millisecond).Milliseconds())
				if ok {
					ss = append(ss, sm)
				} else {
					misses++
				}
				// Both collectors down before the next round: nothing
				// is in flight now, so cancelling here loses nothing.
				lcancel()
				<-done
				wcancel()
				sleep(ctx, 2*time.Second)
			}
			summary("switch-"+pol, ss, misses, pr.retries)
		}(pol)
	}
	wg.Wait()
	return nil
}

// r429 runs against a relay that allows one WebSocket session per
// network (RELAY_MAX_WS_SESSIONS{,_PER_NETWORK,_PER_NETWORK_HARD}=1). An
// occupier holds that session for 8 s; meanwhile the desktop's upgrade
// is refused 429, it long-polls at once, and four deposits made during
// the backoff must arrive over HTTPS. Checks: the long-poll started at
// once after the first refusal, and no upgrade was tried before the
// retry_after of the refusal before it.
func r429(ctx context.Context) error {
	for r := 0; r < *n; r++ {
		occ, err := newParty(ctx)
		if err != nil {
			return err
		}
		octx, ocancel := context.WithCancel(ctx)
		occS, _, err := dialStream(octx, occ.c)
		if err != nil {
			ocancel()
			return fmt.Errorf("occupier: %w", err)
		}
		go func() {
			for {
				if _, _, err := occS.Read(octx); err != nil {
					return
				}
			}
		}()

		pr, err := newPair(ctx, "ws", "drain")
		if err != nil {
			ocancel()
			return err
		}
		type ev struct {
			at   time.Time
			name string
			ra   int
		}
		var mu sync.Mutex
		var evs []ev
		inner := pr.col.log
		pr.col.log = func(e string, kv ...any) {
			ra := 0
			for i := 0; i+1 < len(kv); i += 2 {
				if kv[i] == "retry_after" {
					ra = kv[i+1].(int)
				}
			}
			mu.Lock()
			evs = append(evs, ev{time.Now(), e, ra})
			mu.Unlock()
			inner(e, kv...)
		}
		cctx, cstop := context.WithCancel(ctx)
		t0 := time.Now()
		go pr.col.run(cctx)
		go func() { sleep(ctx, 8*time.Second); ocancel(); occS.CloseNow() }()

		var ss []sample
		misses := 0
		for i, at := range []time.Duration{300, 1500, 3000, 4500, 12000} {
			sleep(ctx, time.Until(t0.Add(at*time.Millisecond)))
			tag := fmt.Sprintf("r429-%d-%d", r, i)
			if err := pr.deposit(ctx, tag); err != nil {
				misses++
				continue
			}
			s, ok := pr.wait(tag, 30*time.Second)
			record("r429", s, ok, "deposit_at_ms", int64(at))
			if ok {
				ss = append(ss, s)
			} else {
				misses++
			}
		}
		cstop()

		// The checks, from the collector's own events.
		mu.Lock()
		var lastRefusal time.Time
		lastRA := 0
		earlyDial, lpGap, refusals := false, time.Duration(-1), 0
		for i, e := range evs {
			switch e.name {
			case "ws_refused":
				refusals++
				lastRefusal, lastRA = e.at, e.ra
				if refusals == 1 && i+1 < len(evs) && evs[i+1].name == "lp_fallback_started" {
					lpGap = evs[i+1].at.Sub(e.at)
				}
			case "ws_dial":
				if !lastRefusal.IsZero() && e.at.Before(lastRefusal.Add(time.Duration(lastRA)*time.Second)) {
					earlyDial = true
				}
			}
		}
		mu.Unlock()
		emit(map[string]any{"check": "r429", "round": r, "refusals": refusals, "retry_after": lastRA,
			"lp_started_after_refusal_ms": ms(lpGap), "upgrade_before_retry_after": earlyDial})
		summary("r429", ss, misses, pr.retries)
		sleep(ctx, 2*time.Second)
	}
	return nil
}
