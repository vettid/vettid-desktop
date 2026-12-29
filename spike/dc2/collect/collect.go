package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	auth "github.com/vettid/vettid-relay/relayauth"
	client "github.com/vettid/vettid-relay/relayclient"
)

// A collector is the desktop's side of a mailbox: one of the ways DD5
// weighs, run until ctx ends. Every message it gets goes to deliver,
// which deduplicates by msg_id (delivery is at-least-once, §6.3).
type collector struct {
	c       *client.Client
	mode    string // "poll5" (today's), "lp", "ws"
	policy  string // ws only: "drain" or "cancel", how a fallback long-poll ends once the WebSocket is back
	deliver func(m client.Message, via string)
	log     func(event string, kv ...any)

	mu   sync.Mutex
	seen map[string]bool
}

func (k *collector) got(m client.Message, via string) {
	k.mu.Lock()
	dup := k.seen[m.MsgID]
	k.seen[m.MsgID] = true
	k.mu.Unlock()
	if !dup {
		k.deliver(m, via)
	}
}

func (k *collector) run(ctx context.Context) {
	k.seen = map[string]bool{}
	switch k.mode {
	case "poll5":
		k.poll5(ctx)
	case "lp":
		k.longPoll(ctx, nil)
	case "ws":
		k.ws(ctx)
	}
}

// poll5 is today's collect: wait=0 every 5 s, acking before the next.
func (k *collector) poll5(ctx context.Context) {
	for ctx.Err() == nil {
		msgs, err := k.c.Collect(ctx, 0, 32)
		if err == nil {
			for _, m := range msgs {
				k.got(m, "poll5")
				k.c.Ack(ctx, m.MsgID)
			}
		}
		sleep(ctx, 5*time.Second)
	}
}

// longPoll re-issues a 25 s collect at once after each answer, acking
// each message on its own goroutine so the next collect isn't held up.
// With stop set it issues no further collect once stop is true (the
// collect in flight still ends normally and delivers what it got).
func (k *collector) longPoll(ctx context.Context, stop *atomic.Bool) {
	backoff := time.Second
	for ctx.Err() == nil {
		if stop != nil && stop.Load() {
			return
		}
		msgs, err := k.c.Collect(ctx, 25*time.Second, 32)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			k.log("lp_error", "err", err.Error())
			sleep(ctx, backoff)
			backoff = min(2*backoff, 30*time.Second)
			continue
		}
		backoff = time.Second
		for _, m := range msgs {
			k.got(m, "lp")
			go k.c.Ack(context.Background(), m.MsgID)
		}
	}
}

// ws runs the WebSocket collect, falling back to the long-poll while it
// cannot be opened: at once after a refusal, until the refusal's
// retry_after (or a backoff after another failure) has passed.
func (k *collector) ws(ctx context.Context) {
	backoff := time.Second
	var fallback context.CancelFunc
	var fallbackStop *atomic.Bool
	for ctx.Err() == nil {
		k.log("ws_dial")
		s, retryAfter, err := dialStream(ctx, k.c)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			wait := backoff
			if retryAfter > 0 {
				wait = time.Duration(retryAfter) * time.Second
			}
			backoff = min(2*backoff, 30*time.Second)
			k.log("ws_refused", "err", err.Error(), "retry_after", retryAfter, "next_dial_in_ms", wait.Milliseconds())
			if fallback == nil {
				fctx, cancel := context.WithCancel(ctx)
				fallback, fallbackStop = cancel, &atomic.Bool{}
				go func(stop *atomic.Bool) { k.longPoll(fctx, stop); k.log("lp_fallback_ended") }(fallbackStop)
				k.log("lp_fallback_started")
			}
			sleep(ctx, wait)
			continue
		}
		backoff = time.Second
		k.log("ws_open")
		if fallback != nil {
			if k.policy == "cancel" {
				fallback()
				k.log("lp_fallback_cancelled")
			} else {
				// drain: the parked collect ends by itself (by its wait
				// at most), delivering what it was leased; no new one.
				fallbackStop.Store(true)
				k.log("lp_fallback_draining")
			}
			fallback, fallbackStop = nil, nil
		}
		k.readStream(ctx, s)
	}
	if fallback != nil {
		fallback()
	}
}

func (k *collector) readStream(ctx context.Context, s *websocket.Conn) {
	defer s.Close(websocket.StatusNormalClosure, "")
	for {
		_, data, err := s.Read(ctx)
		if err != nil {
			if ctx.Err() == nil {
				k.log("ws_closed", "err", err.Error())
			}
			return
		}
		var m client.Message
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		k.got(m, "ws")
		b, _ := json.Marshal(map[string]string{"ack": m.MsgID})
		s.Write(ctx, websocket.MessageText, b)
	}
}

// dialStream is relayclient's OpenStream, keeping the refusal's
// retry_after (OpenStream drops it).
func dialStream(ctx context.Context, c *client.Client) (*websocket.Conn, int, error) {
	const path = "/v1/mailbox/ws"
	h := http.Header{}
	auth.SetHeaders(h, c.Key, "GET", path, c.Now(), auth.BodyHash(nil))
	u := "ws://" + strings.TrimPrefix(c.BaseURL, "http://")
	conn, resp, err := websocket.Dial(ctx, u+path, &websocket.DialOptions{HTTPHeader: h, HTTPClient: c.HTTP})
	if err != nil {
		ra := 0
		if resp != nil {
			ra, _ = strconv.Atoi(resp.Header.Get("Retry-After"))
			err = errors.New("http_" + strconv.Itoa(resp.StatusCode))
		}
		return nil, ra, err
	}
	conn.SetReadLimit(1 << 20)
	return conn, 0, nil
}

func sleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}
