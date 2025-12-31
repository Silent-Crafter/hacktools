package main

import (
	"bufio"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type Result struct {
	Ports   []int
	Banners map[int]string
}

var (
	results = make(map[string]*Result)
	mu      sync.Mutex
)

var defaultPorts = []int{
	22, 23, 25, 80, 443, 110, 53, 389, 464, 3389, 514, 1080, 1025,
}

func parsePorts(s string) []int {
	if s == "" {
		return defaultPorts
	}
	var ports []int
	for _, p := range strings.Split(s, ",") {
		if v, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			if v > 0 && v <= 65535 {
				ports = append(ports, v)
			}
		}
	}
	return ports
}

func ipToUint32(ip net.IP) uint32 {
	return uint32(ip[0])<<24 |
		uint32(ip[1])<<16 |
		uint32(ip[2])<<8 |
		uint32(ip[3])
}

func parseTargets(target string) ([]string, error) {
	// ---- CIDR support ----
	if strings.Contains(target, "/") {
		ip, ipnet, err := net.ParseCIDR(target)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR: %v", err)
		}

		var ips []string
		for ip := ip.Mask(ipnet.Mask); ipnet.Contains(ip); incIP(ip) {
			ips = append(ips, ip.String())
		}

		// drop network & broadcast if possible
		if len(ips) > 2 {
			return ips[1 : len(ips)-1], nil
		}
		return ips, nil
	}

	// ---- Full-IP dash range support ----
	if strings.Contains(target, "-") {
		parts := strings.Split(target, "-")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid dash range format")
		}

		startIP := net.ParseIP(strings.TrimSpace(parts[0])).To4()
		endIP := net.ParseIP(strings.TrimSpace(parts[1])).To4()

		if startIP == nil || endIP == nil {
			return nil, fmt.Errorf("dash range must use full IPv4 addresses")
		}

		if ipToUint32(startIP) > ipToUint32(endIP) {
			return nil, fmt.Errorf("start IP must be <= end IP")
		}

		var ips []string
		for ip := startIP; ; incIP(ip) {
			ips = append(ips, ip.String())
			if ip.Equal(endIP) {
				break
			}
		}
		return ips, nil
	}

	return nil, fmt.Errorf("invalid target format")
}

func incIP(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}

func grabBanner(conn net.Conn, timeout time.Duration) string {
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	reader := bufio.NewReader(conn)
	data, _ := reader.ReadString('\n')
	return strings.TrimSpace(data)
}

func scanWorker(
	jobs <-chan string,
	ports []int,
	banner bool,
	connTimeout time.Duration,
	bannerTimeout time.Duration,
	retries int,
	wg *sync.WaitGroup,
) {
	defer wg.Done()

	for ip := range jobs {
		for _, port := range ports {
			addr := fmt.Sprintf("%s:%d", ip, port)

			var conn net.Conn
			var err error

			for i := 0; i <= retries; i++ {
				conn, err = net.DialTimeout("tcp", addr, connTimeout)
				if err == nil {
					break
				}
			}

			if err != nil {
				continue
			}

			mu.Lock()
			if results[ip] == nil {
				results[ip] = &Result{
					Banners: make(map[int]string),
				}
			}
			results[ip].Ports = append(results[ip].Ports, port)
			mu.Unlock()

			if banner {
				b := grabBanner(conn, bannerTimeout)
				if b != "" {
					mu.Lock()
					results[ip].Banners[port] = b
					mu.Unlock()
				}
			}
			conn.Close()
		}
	}
}

func main() {
	target := flag.String("target", "", "CIDR or dash range (e.g. 10.0.0.0/24 or 10.0.0.1-50)")
	portsStr := flag.String("ports", "", "Comma-separated ports (optional)")
	workers := flag.Int("threads", 32, "Worker count")
	banner := flag.Bool("banner", false, "Enable banner grabbing")
	connTimeout := flag.Duration("conn-timeout", 2*time.Second, "Connection timeout")
	bannerTimeout := flag.Duration("banner-timeout", 1*time.Second, "Banner read timeout")
	retries := flag.Int("retries", 1, "Connection retries")

	flag.Parse()

	if *target == "" {
		fmt.Println("[-] Target required")
		os.Exit(1)
	}

	ips, err := parseTargets(*target)
	if err != nil {
		fmt.Println("[-]", err)
		os.Exit(1)
	}

	ports := parsePorts(*portsStr)

	start := time.Now()

	jobs := make(chan string, len(ips))
	var wg sync.WaitGroup

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go scanWorker(jobs, ports, *banner, *connTimeout, *bannerTimeout, *retries, &wg)
	}

	for _, ip := range ips {
		jobs <- ip
	}
	close(jobs)

	wg.Wait()

	duration := time.Since(start)

	// ===== Summary =====
	fmt.Println("\nScan Summary")
	fmt.Println(strings.Repeat("=", 80))

	totalPorts := 0
	for host, res := range results {
		fmt.Printf("%s\n", host)
		fmt.Printf("  Open Ports: %v\n", res.Ports)
		totalPorts += len(res.Ports)

		if *banner && len(res.Banners) > 0 {
			fmt.Println("  Banners:")
			for p, b := range res.Banners {
				fmt.Printf("    %d → %s\n", p, b)
			}
		}
		fmt.Println()
	}

	fmt.Println(strings.Repeat("=", 80))
	fmt.Printf("Hosts scanned : %d\n", len(ips))
	fmt.Printf("Hosts up      : %d\n", len(results))
	fmt.Printf("Open ports    : %d\n", totalPorts)
	fmt.Printf("Scan time     : %s\n", duration)
	fmt.Println(strings.Repeat("=", 80))
}

