/*
 * argus/polyglot/go/port_scanner.go
 * ------------------------------------------------------------
 * Go / Rust role in cybersecurity:
 *   - Building modern security tools, CLI tools,
 *     secure systems programming
 *
 * A fast, concurrent TCP port scanner written in Go.
 * Authorized labs only.
 *
 * Build:   go build port_scanner.go
 * Run:     ./port_scanner 127.0.0.1 1-1024
 * ------------------------------------------------------------
 */
package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintf(os.Stderr, "Usage: %s <host> <port-range>\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Example: %s 127.0.0.1 1-1024\n", os.Args[0])
		os.Exit(1)
	}

	host := os.Args[1]
	ports := parseRange(os.Args[2])

	var wg sync.WaitGroup
	results := make(chan string, len(ports))

	for _, port := range ports {
		wg.Add(1)
		go func(p int) {
			defer wg.Done()
			addr := net.JoinHostPort(host, strconv.Itoa(p))
			conn, err := net.DialTimeout("tcp", addr, 2*time.Second)
			if err == nil {
				conn.Close()
				results <- fmt.Sprintf("open	tcp/%d", p)
			}
		}(port)
	}

	go func() {
		wg.Wait()
		close(results)
	}()

	for r := range results {
		fmt.Println(r)
	}
}

func parseRange(s string) []int {
	var ports []int
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		p, _ := strconv.Atoi(parts[0])
		ports = append(ports, p)
		return ports
	}
	start, _ := strconv.Atoi(parts[0])
	end, _ := strconv.Atoi(parts[1])
	for i := start; i <= end; i++ {
		ports = append(ports, i)
	}
	return ports
}
