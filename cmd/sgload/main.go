// Command sgload is a small load generator for a running SkillGuard registry.
// It sends concurrent read requests and reports throughput and latency
// percentiles. It never publishes or changes data.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type report struct {
	URL         string  `json:"url"`
	Mode        string  `json:"mode"`
	Concurrency int     `json:"concurrency"`
	DurationSec float64 `json:"durationSec"`
	Requests    int64   `json:"requests"`
	Errors      int64   `json:"errors"`
	ErrorRate   float64 `json:"errorRate"`
	RPS         float64 `json:"rps"`
	P50MS       float64 `json:"p50Ms"`
	P90MS       float64 `json:"p90Ms"`
	P99MS       float64 `json:"p99Ms"`
	MaxMS       float64 `json:"maxMs"`
	MeanMS      float64 `json:"meanMs"`
	BytesRead   int64   `json:"bytesRead"`
	Targets     int     `json:"targets"`
}

type target struct {
	name string
	path string
}

func main() {
	base := flag.String("url", "http://127.0.0.1:8080", "registry base URL")
	token := flag.String("token", os.Getenv("SKILLGUARD_TOKEN"), "optional bearer token")
	concurrency := flag.Int("concurrency", 32, "number of concurrent workers")
	duration := flag.Duration("duration", 5*time.Second, "test duration")
	mode := flag.String("mode", "mixed", "request mix: mixed, list, detail, bundle, health, api")
	asJSON := flag.Bool("json", false, "print the report as JSON")
	flag.Parse()

	if *concurrency < 1 || *concurrency > 4096 {
		fmt.Fprintln(os.Stderr, "error: -concurrency must be between 1 and 4096")
		os.Exit(1)
	}
	if *duration < 100*time.Millisecond || *duration > 10*time.Minute {
		fmt.Fprintln(os.Stderr, "error: -duration must be between 100ms and 10m")
		os.Exit(1)
	}
	modes := map[string]bool{"mixed": true, "list": true, "detail": true, "bundle": true, "health": true, "api": true}
	if !modes[*mode] {
		fmt.Fprintln(os.Stderr, "error: -mode must be mixed, list, detail, bundle, health or api")
		os.Exit(1)
	}
	baseURL := strings.TrimRight(*base, "/")
	if _, err := url.Parse(baseURL); err != nil {
		fmt.Fprintf(os.Stderr, "error: invalid -url: %v\n", err)
		os.Exit(1)
	}
	client := &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			MaxIdleConns:        *concurrency * 2,
			MaxIdleConnsPerHost: *concurrency * 2,
			IdleConnTimeout:     90 * time.Second,
		},
	}
	rep, err := run(client, baseURL, *token, *mode, *concurrency, *duration)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
		return
	}
	fmt.Printf("SkillGuard load test\n")
	fmt.Printf("  URL          %s\n", rep.URL)
	fmt.Printf("  Mode         %s (%d targets)\n", rep.Mode, rep.Targets)
	fmt.Printf("  Concurrency  %d for %.2fs\n", rep.Concurrency, rep.DurationSec)
	fmt.Printf("  Requests     %d total, %d errors (%.4f%%)\n", rep.Requests, rep.Errors, rep.ErrorRate*100)
	fmt.Printf("  Throughput   %.1f req/s, %.2f MB/s\n", rep.RPS, float64(rep.BytesRead)/(1024*1024)/rep.DurationSec)
	fmt.Printf("  Latency      p50 %.3f ms · p90 %.3f ms · p99 %.3f ms · max %.3f ms · mean %.3f ms\n", rep.P50MS, rep.P90MS, rep.P99MS, rep.MaxMS, rep.MeanMS)
}

func get(ctx context.Context, client *http.Client, rawURL, token string) (int, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "skillguard-sgload")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	n, rerr := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if rerr != nil {
		return resp.StatusCode, n, rerr
	}
	return resp.StatusCode, n, nil
}

// discover finds published skills so detail and bundle requests hit real data.
func discover(ctx context.Context, client *http.Client, base, token string) []target {
	var out []struct {
		Name   string `json:"name"`
		Latest string `json:"latest"`
	}
	code, _, err := getJSON(ctx, client, base+"/api/v1/skills?limit=100", token, &out)
	if err != nil || code != http.StatusOK {
		return nil
	}
	var targets []target
	for _, s := range out {
		if s.Name == "" {
			continue
		}
		targets = append(targets, target{name: s.Name, path: "/api/v1/skills/" + url.PathEscape(s.Name)})
		if s.Latest != "" {
			targets = append(targets, target{name: s.Name, path: "/api/v1/skills/" + url.PathEscape(s.Name) + "/versions/" + url.PathEscape(s.Latest) + "/bundle"})
		}
	}
	return targets
}

func getJSON(ctx context.Context, client *http.Client, rawURL, token string, out any) (int, int64, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("User-Agent", "skillguard-sgload")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, int64(len(data)), err
	}
	if out != nil && resp.StatusCode == http.StatusOK {
		_ = json.Unmarshal(data, out)
	}
	return resp.StatusCode, int64(len(data)), nil
}

func run(client *http.Client, base, token, mode string, concurrency int, duration time.Duration) (report, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	healthCode, _, err := getJSON(ctx, client, base+"/api/v1/health", token, nil)
	cancel()
	if err != nil {
		return report{}, fmt.Errorf("registry health check failed: %w", err)
	}
	if healthCode != http.StatusOK {
		return report{}, fmt.Errorf("registry health check returned HTTP %d", healthCode)
	}

	var skills []struct {
		Name   string `json:"name"`
		Latest string `json:"latest"`
	}
	dctx, dcancel := context.WithTimeout(context.Background(), 10*time.Second)
	_, _, _ = getJSON(dctx, client, base+"/api/v1/skills?limit=100", token, &skills)
	dcancel()
	var detailT, bundleT []target
	for _, s := range skills {
		if s.Name == "" {
			continue
		}
		detailT = append(detailT, target{name: s.Name, path: "/api/v1/skills/" + url.PathEscape(s.Name)})
		if s.Latest != "" {
			bundleT = append(bundleT, target{name: s.Name, path: "/api/v1/skills/" + url.PathEscape(s.Name) + "/versions/" + url.PathEscape(s.Latest) + "/bundle"})
		}
	}
	listPaths := []string{"/api/v1/skills", "/api/v1/skills?limit=20", "/api/v1/skills?sort=risk", "/api/v1/skills?permission=shell", "/api/v1/skills?q=a", "/api/v1/stats"}
	healthPaths := []string{"/api/v1/health"}

	makeTargets := func(kind string) []target {
		var ts []target
		add := func(paths []string) {
			for _, p := range paths {
				ts = append(ts, target{path: p})
			}
		}
		switch kind {
		case "health":
			add(healthPaths)
		case "list":
			add(listPaths)
		case "detail":
			for _, t := range detailT {
				ts = append(ts, target{name: t.name, path: t.path})
			}
			if len(ts) == 0 {
				add(listPaths)
			}
		case "bundle":
			for _, t := range bundleT {
				ts = append(ts, target{name: t.name, path: t.path})
			}
			if len(ts) == 0 {
				add(listPaths)
			}
		case "api":
			add(listPaths)
			add(healthPaths)
			for _, t := range detailT {
				ts = append(ts, t)
			}
		}
		return ts
	}
	var all []target
	switch mode {
	case "mixed":
		all = append(all, makeTargets("health")...)
		all = append(all, makeTargets("list")...)
		all = append(all, makeTargets("detail")...)
		all = append(all, makeTargets("bundle")...)
		all = append(all, makeTargets("api")...)
	default:
		all = makeTargets(mode)
	}
	if len(all) == 0 {
		all = makeTargets("list")
	}

	start := time.Now()
	deadline := start.Add(duration)
	var requests, errs, bytesRead atomic.Int64
	latencies := make([][]time.Duration, concurrency)
	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(time.Now().UnixNano() + int64(worker)*7919))
			local := make([]time.Duration, 0, 1024)
			for time.Now().Before(deadline) {
				t := all[rng.Intn(len(all))]
				reqStart := time.Now()
				cctx, ccancel := context.WithDeadline(context.Background(), deadline.Add(5*time.Second))
				code, n, gerr := get(cctx, client, base+t.path, token)
				ccancel()
				elapsed := time.Since(reqStart)
				local = append(local, elapsed)
				requests.Add(1)
				if gerr != nil || code < 200 || code >= 300 {
					errs.Add(1)
				}
				bytesRead.Add(n)
			}
			latencies[worker] = local
		}(w)
	}
	wg.Wait()
	total := time.Since(start)
	var allLat []time.Duration
	for _, l := range latencies {
		allLat = append(allLat, l...)
	}
	rep := report{
		URL: base, Mode: mode, Concurrency: concurrency, DurationSec: total.Seconds(),
		Requests: requests.Load(), Errors: errs.Load(), BytesRead: bytesRead.Load(), Targets: len(all),
	}
	if rep.Requests > 0 {
		rep.ErrorRate = float64(rep.Errors) / float64(rep.Requests)
		rep.RPS = float64(rep.Requests) / total.Seconds()
	}
	if len(allLat) > 0 {
		sort.Slice(allLat, func(i, j int) bool { return allLat[i] < allLat[j] })
		pct := func(p float64) float64 {
			idx := int(p * float64(len(allLat)-1))
			if idx < 0 {
				idx = 0
			}
			return float64(allLat[idx]) / float64(time.Millisecond)
		}
		rep.P50MS, rep.P90MS, rep.P99MS = pct(0.50), pct(0.90), pct(0.99)
		rep.MaxMS = float64(allLat[len(allLat)-1]) / float64(time.Millisecond)
		var sum time.Duration
		for _, d := range allLat {
			sum += d
		}
		rep.MeanMS = float64(sum) / float64(len(allLat)) / float64(time.Millisecond)
	}
	return rep, nil
}
