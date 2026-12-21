// Command baseline is a dependency-free stand-in for tests/load/auth.js on
// machines without k6: it signs in a few users, then drives
// GET /v1/users/me with N concurrent clients for a fixed time and reports
// throughput and latency percentiles, plus sign-in latency.
//
//	go run ./tests/load/baseline -base http://localhost:8080 -c 50 -d 60s
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"
)

func main() {
	base := flag.String("base", "http://localhost:8080", "API base URL")
	conc := flag.Int("c", 50, "concurrent clients")
	dur := flag.Duration("d", 60*time.Second, "duration of the read phase")
	users := flag.Int("users", 5, "accounts to create and sign in")
	flag.Parse()

	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: *conc}}
	run := time.Now().UnixNano()
	const password = "Load-test-password-2026"
	var tokens []string
	var signinLat []time.Duration
	for i := 0; i < *users; i++ {
		email := fmt.Sprintf("load-%d-%d@load-test.example", run, i)
		post(client, *base+"/v1/auth/signup", map[string]string{"email": email, "password": password, "full_name": "Load"})
		start := time.Now()
		body, status := post(client, *base+"/v1/auth/signin", map[string]string{"email": email, "password": password, "client_type": "mobile"})
		signinLat = append(signinLat, time.Since(start))
		var r struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.Unmarshal(body, &r)
		if status != 200 || r.AccessToken == "" {
			fmt.Fprintf(os.Stderr, "sign-in %d failed: %d %s\n", i, status, body)
			os.Exit(1)
		}
		tokens = append(tokens, r.AccessToken)
	}

	var (
		mu       sync.Mutex
		lat      []time.Duration
		failures atomic.Int64
		wg       sync.WaitGroup
	)
	deadline := time.Now().Add(*dur)
	for w := 0; w < *conc; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			var local []time.Duration
			for time.Now().Before(deadline) {
				req, _ := http.NewRequest("GET", *base+"/v1/users/me", nil)
				req.Header.Set("Authorization", "Bearer "+tokens[w%len(tokens)])
				start := time.Now()
				resp, err := client.Do(req)
				d := time.Since(start)
				if err != nil {
					failures.Add(1)
					continue
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 200 {
					failures.Add(1)
				}
				local = append(local, d)
			}
			mu.Lock()
			lat = append(lat, local...)
			mu.Unlock()
		}(w)
	}
	wg.Wait()

	slices.Sort(lat)
	slices.Sort(signinLat)
	pct := func(s []time.Duration, p float64) time.Duration {
		if len(s) == 0 {
			return 0
		}
		return s[int(float64(len(s)-1)*p)]
	}
	n := len(lat)
	fmt.Printf("GET /v1/users/me: %d requests in %s with %d clients = %.0f req/s, failures %d (%.2f%%)\n",
		n, *dur, *conc, float64(n)/dur.Seconds(), failures.Load(), 100*float64(failures.Load())/float64(max(n, 1)))
	fmt.Printf("  latency p50 %s  p95 %s  p99 %s  max %s\n",
		pct(lat, .50).Round(time.Microsecond*100), pct(lat, .95).Round(time.Microsecond*100),
		pct(lat, .99).Round(time.Microsecond*100), pct(lat, 1).Round(time.Microsecond*100))
	fmt.Printf("POST /v1/auth/signin (%d): p50 %s  max %s\n", len(signinLat),
		pct(signinLat, .5).Round(time.Millisecond), pct(signinLat, 1).Round(time.Millisecond))
}

func post(c *http.Client, url string, body any) ([]byte, int) {
	b, _ := json.Marshal(body)
	resp, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		return nil, 0
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return out, resp.StatusCode
}
