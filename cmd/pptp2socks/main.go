package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"

	"pptp2socks/internal/androidnet"
	"pptp2socks/internal/config"
	"pptp2socks/internal/dnsx"
	"pptp2socks/internal/ppp"
	"pptp2socks/internal/pptp"
	"pptp2socks/internal/socks"
	"pptp2socks/internal/tunnel"
)

type ipcpEvent struct {
	Type    string   `json:"type"`
	LocalIP string   `json:"local_ip"`
	PeerIP  string   `json:"peer_ip"`
	DNS     []string `json:"dns"`
	MTU     int      `json:"mtu"`
}

type statsEvent struct {
	Type string `json:"type"`
	RX   uint64 `json:"rx"`
	TX   uint64 `json:"tx"`
}

func emitEvent(v any) {
	b, err := json.Marshal(v)
	if err == nil {
		log.Printf("EVENT %s", string(b))
	}
}

func main() {
	cfgPath := flag.String("config", "config.json", "path to JSON config file")
	modeFlag := flag.String("mode", "", "override mode: proxy or tun")
	ctrlSock := flag.String("control-sock", "", "unix socket path for receiving TUN fd in tun mode")
	verbose := flag.Bool("v", false, "verbose logging")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmicroseconds)

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("fatal: %v", err)
	}
	if *modeFlag == "tun" || *modeFlag == "proxy" {
		cfg.Mode = *modeFlag
	}
	if cfg.Mode == "tun" && *ctrlSock == "" {
		log.Fatalf("fatal: -control-sock is required in tun mode")
	}

	logf := func(format string, args ...any) {
		log.Printf(format, args...)
	}
	vlogf := func(format string, args ...any) {
		if *verbose {
			log.Printf(format, args...)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var active atomic.Pointer[tunnel.Stack]
	getSession := func() tunnel.Session {
		st := active.Load()
		if st == nil {
			return nil
		}
		return st
	}

	resolver := dnsx.New(cfg.DNS)
	if cfg.Mode == "proxy" {
		socksSrv := socks.NewServer(cfg.Listen, cfg.SocksUser, cfg.SocksPass, getSession, resolver, logf)
		socksErrCh := make(chan error, 1)
		go func() {
			socksErrCh <- socksSrv.ListenAndServe(ctx)
		}()
		go func() {
			if err := <-socksErrCh; err != nil && ctx.Err() == nil {
				log.Fatalf("socks5 server failed: %v", err)
			}
		}()
	}

	var rxBytes, txBytes atomic.Uint64
	go func() {
		ticker := time.NewTicker(1 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				emitEvent(statsEvent{
					Type: "stats",
					RX:   rxBytes.Load(),
					TX:   txBytes.Load(),
				})
			}
		}
	}()

	backoff := 2 * time.Second
	authRetries := 0
	for ctx.Err() == nil {
		started := time.Now()
		err := runSession(ctx, cfg, *ctrlSock, &active, resolver, &rxBytes, &txBytes, logf, vlogf)
		active.Store(nil)
		if ctx.Err() != nil {
			break
		}
		if time.Since(started) > 10*time.Second {
			backoff = 2 * time.Second
			authRetries = 0
		}
		var authErr *ppp.AuthError
		if errors.As(err, &authErr) {
			authRetries++
			if authRetries <= 2 {
				// Quick retry for RADIUS cooldown after rapid reconnect / mode switch
				backoff = 4 * time.Second
			} else {
				backoff = 30 * time.Second
			}
		}
		logf("session ended: %v; reconnecting in %s", err, backoff)
		select {
		case <-ctx.Done():
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}

	logf("shutdown complete")
}

func runSession(
	ctx context.Context,
	cfg *config.Config,
	ctrlSock string,
	active *atomic.Pointer[tunnel.Stack],
	resolver *dnsx.Resolver,
	rxBytes, txBytes *atomic.Uint64,
	logf, vlogf func(string, ...any),
) error {
	mark, detectedIface, err := androidnet.ResolveMark(cfg.Fwmark, cfg.Interface)
	if err != nil {
		return err
	}
	bindIface := cfg.Interface
	if bindIface == "auto" {
		bindIface = ""
	}
	logf("net: using fwmark=0x%x iface=%q (detected=%q)", mark, cfg.Interface, detectedIface)

	var serverIP net.IP
	if cfg.ServerIP != "" {
		ip := net.ParseIP(cfg.ServerIP)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("invalid server_ip %q", cfg.ServerIP)
		}
		serverIP = ip.To4()
	} else {
		rctx, rcancel := context.WithTimeout(ctx, 10*time.Second)
		serverIP, err = androidnet.ResolveServerHost(rctx, cfg.Server, mark, detectedIface)
		rcancel()
		if err != nil {
			return err
		}
	}
	vlogf("pptp: connecting to %s:1723", serverIP)

	tcpConn, err := androidnet.DialTCP(ctx, net.JoinHostPort(serverIP.String(), "1723"), mark, bindIface)
	if err != nil {
		return fmt.Errorf("dial pptp control: %w", err)
	}

	ctrl, err := pptp.DialControl(ctx, tcpConn, logf)
	if err != nil {
		_ = tcpConn.Close()
		return err
	}
	defer ctrl.Shutdown()

	rawGRE, err := androidnet.OpenRawGRE(serverIP, mark, bindIface)
	if err != nil {
		return err
	}
	greConn := pptp.NewGREConn(rawGRE, ctrl.LocalCallID, ctrl.PeerCallID)
	defer greConn.Close()

	var localStack atomic.Pointer[tunnel.Stack]
	var tunFile atomic.Pointer[os.File]

	onIP := func(pkt []byte) {
		rxBytes.Add(uint64(len(pkt)))
		if st := localStack.Load(); st != nil {
			st.InjectInbound(pkt)
		}
		if tf := tunFile.Load(); tf != nil {
			_, _ = tf.Write(pkt)
		}
	}

	lnk := ppp.NewLink(greConn, cfg.Username, cfg.Password, cfg.MRU, onIP, logf)
	defer lnk.Close()

	sessCtx, sessCancel := context.WithCancel(ctx)
	defer sessCancel()

	ctrlErrCh := make(chan error, 1)
	go func() {
		ctrlErrCh <- ctrl.Serve(sessCtx)
	}()

	startCtx, startCancel := context.WithTimeout(sessCtx, 30*time.Second)
	ready, err := lnk.Start(startCtx)
	startCancel()
	if err != nil {
		select {
		case cerr := <-ctrlErrCh:
			if cerr != nil {
				return fmt.Errorf("%w (control: %v)", err, cerr)
			}
		default:
		}
		return err
	}

	dnsStrings := make([]string, 0, len(ready.DNS))
	for _, d := range ready.DNS {
		dnsStrings = append(dnsStrings, d.String())
	}
	emitEvent(ipcpEvent{
		Type:    "ipcp",
		LocalIP: ready.LocalIP.String(),
		PeerIP:  ready.PeerIP.String(),
		DNS:     dnsStrings,
		MTU:     ready.MTU,
	})

	sendIP := func(pkt []byte) error {
		txBytes.Add(uint64(len(pkt)))
		return lnk.SendIP(pkt)
	}

	if cfg.Mode == "tun" {
		// In TUN mode, wait for Android VpnService to establish TUN and pass its FD
		fdCtx, fdCancel := context.WithTimeout(sessCtx, 15*time.Second)
		tf, err := tunnel.ReceiveTunFD(fdCtx, ctrlSock)
		fdCancel()
		if err != nil {
			return fmt.Errorf("receive tun fd: %w", err)
		}
		defer tf.Close()
		tunFile.Store(tf)
		logf("tunnel: ready (mode=tun local_ip=%s mtu=%d)", ready.LocalIP, ready.MTU)

		go func() {
			buf := make([]byte, 4096)
			for {
				n, err := tf.Read(buf)
				if err != nil {
					sessCancel()
					return
				}
				if n < 20 || buf[0]>>4 != 4 {
					continue // IPv4 only
				}
				pkt := make([]byte, n)
				copy(pkt, buf[:n])
				if err := sendIP(pkt); err != nil {
					sessCancel()
					return
				}
			}
		}()
	} else {
		st, err := tunnel.New(ready.LocalIP, ready.DNS, ready.MTU, sendIP)
		if err != nil {
			return err
		}
		defer st.Close()

		resolver.ClearCache()
		localStack.Store(st)
		active.Store(st)
		logf("tunnel: ready (mode=proxy local_ip=%s mtu=%d)", ready.LocalIP, ready.MTU)
	}

	pppErrCh := make(chan error, 1)
	go func() {
		pppErrCh <- lnk.Wait(sessCtx)
	}()

	select {
	case err := <-pppErrCh:
		sessCancel()
		return err
	case err := <-ctrlErrCh:
		sessCancel()
		return fmt.Errorf("pptp control: %w", err)
	case <-sessCtx.Done():
		return sessCtx.Err()
	}
}
