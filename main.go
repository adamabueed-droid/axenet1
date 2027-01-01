package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"embed"
	"flag"
	"fmt"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"syscall"
	"time"

	"axenet/internal/monitor"
	"axenet/internal/netinfo"
	"axenet/internal/server"
)

//go:embed web/*
var embeddedWeb embed.FS

func main() {
	host := flag.String("host", "127.0.0.1", "Bind host (use 0.0.0.0 with --lan for remote Android access)")
	port := flag.Int("port", 8741, "HTTP port (0 picks a free port)")
	noOpen := flag.Bool("no-open", false, "Do not auto-open browser/app window on launch")
	lan := flag.Bool("lan", false, "Allow LAN access and CORS for companion mobile devices")
	autoMonitor := flag.Bool("monitor", false, "Start Watchdog network & port monitor immediately on startup")
	cidr := flag.String("cidr", "", "Default subnet CIDR for scanner and Watchdog monitor")
	interval := flag.Int("interval", 20, "Watchdog monitor sweep interval in seconds")
	flag.Parse()

	bindHost := *host
	if *lan && bindHost == "127.0.0.1" {
		bindHost = "0.0.0.0"
	}

	// Ensure Go has a working DNS fallback and root CA certs on environments without /etc/resolv.conf (e.g., Android).
	configureDNSFallback()
	configureAndroidTLS()

	webSub, err := fs.Sub(embeddedWeb, "web")
	if err != nil {
		log.Fatalf("embed error: %v", err)
	}

	ni := netinfo.Collect(context.Background(), false)
	defaultCIDR := *cidr
	if defaultCIDR == "" {
		defaultCIDR = netinfo.PrimaryCIDR(ni)
	}

	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, *port))
	if err != nil {
		// Fall back to OS-assigned free port if default port is already busy.
		ln, err = net.Listen("tcp", fmt.Sprintf("%s:0", bindHost))
		if err != nil {
			log.Fatalf("failed to bind server socket: %v", err)
		}
	}
	actualAddr := ln.Addr().String()
	displayHost := bindHost
	if displayHost == "0.0.0.0" {
		displayHost = "127.0.0.1"
	}
	_, actualPort, _ := net.SplitHostPort(actualAddr)
	url := fmt.Sprintf("http://%s:%s", displayHost, actualPort)

	srv := server.New(actualAddr, webSub, defaultCIDR, *lan)
	if *autoMonitor {
		srv.Monitor.Start(&monitor.Config{
			Enabled:         true,
			CIDR:            defaultCIDR,
			IntervalSec:     *interval,
			WatchPorts:      []int{21, 22, 23, 53, 80, 135, 139, 443, 445, 1433, 3306, 3389, 5060, 5432, 5900, 6379, 8080, 8443},
			CriticalPorts:   []int{53, 80, 443, 22},
			LatencyWarnMs:   100,
			LatencyCritMs:   250,
			LossWarnPct:     15,
			AlertNewDevices: true,
		})
	}

	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	fmt.Println("=======================================================")
	fmt.Println("  AXENET — Network Diagnostics & Intelligence (v1.2)")
	fmt.Println("  Discover. Diagnose. Resolve.")
	fmt.Println("-------------------------------------------------------")
	fmt.Printf("  UI & API   : %s\n", url)
	fmt.Printf("  Listen     : %s (%s/%s)\n", actualAddr, runtime.GOOS, runtime.GOARCH)
	fmt.Printf("  Subnet     : %s\n", defaultCIDR)
	if *lan {
		fmt.Println("  LAN Mode   : ENABLED (reachable from Android companion)")
	}
	if *autoMonitor {
		fmt.Printf("  Watchdog   : RUNNING every %ds\n", *interval)
	}
	fmt.Println("=======================================================")

	if !*noOpen {
		go func() {
			time.Sleep(400 * time.Millisecond)
			openAppWindow(url)
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-stop
		srv.Monitor.Stop()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		httpServer.Shutdown(ctx)
	}()

	if err := httpServer.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server stopped: %v", err)
	}
}

func configureDNSFallback() {
	if runtime.GOOS == "windows" {
		return
	}
	if _, err := os.Stat("/etc/resolv.conf"); err == nil {
		return
	}
	netinfo.ApplyNativeDNS(nil)
}

func configureAndroidTLS() {
	if runtime.GOOS == "windows" {
		return
	}
	certDirs := []string{
		"/apex/com.android.conscrypt/cacerts",
		"/system/etc/security/cacerts",
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	loaded := 0
	for _, dir := range certDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name()))
			if err != nil {
				continue
			}
			if pool.AppendCertsFromPEM(b) {
				loaded++
			}
		}
	}
	if loaded > 0 {
		if tr, ok := http.DefaultTransport.(*http.Transport); ok {
			cloned := tr.Clone()
			cloned.TLSClientConfig = &tls.Config{RootCAs: pool}
			http.DefaultTransport = cloned
		}
	}
}

func openAppWindow(url string) {
	switch runtime.GOOS {
	case "windows":
		// Prefer dedicated Edge/Chrome app window for a native desktop feel.
		if err := exec.Command("cmd", "/c", "start", "", "msedge", "--app="+url).Start(); err == nil {
			return
		}
		if err := exec.Command("cmd", "/c", "start", "", "chrome", "--app="+url).Start(); err == nil {
			return
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	case "darwin":
		_ = exec.Command("open", url).Start()
	default:
		_ = exec.Command("xdg-open", url).Start()
	}
}
