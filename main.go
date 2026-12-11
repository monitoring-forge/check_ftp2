package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/monitoring-forge/flagrun"
)

var version string

const replacement = "\\n"

var replacer = strings.NewReplacer(
	"\r\n", replacement,
	"\r", replacement,
	"\n", replacement,
)

func replaceReplacer(s string) string {
	s = strings.TrimRight(s, "\n")
	s = strings.TrimRight(s, "\r")
	return replacer.Replace(s)
}

type Opt struct {
	Timeout   time.Duration `long:"timeout" default:"10s" description:"Timeout to wait for connection"`
	Hostname  string        `short:"H" long:"hostname" description:"IP address or Host name" default:"127.0.0.1"`
	Port      int           `short:"p" long:"port" description:"Port number" default:"21"`
	SSL       bool          `short:"S" long:"ssl" description:"use TLS"`
	SNI       string        `long:"sni" description:"specify hostname for SNI"`
	Explicit  bool          `long:"explicit" description:"Use Explicit TLS mode"`
	TCP4      bool          `short:"4" description:"use tcp4 only"`
	TCP6      bool          `short:"6" description:"use tcp6 only"`
	VerifySSL bool          `long:"verify-ssl" description:"Verify SSL certificate, --sni must be specified"`
	Paranoid  bool          `long:"paranoid" description:"reject local and private connection addresses"`
	Version   bool          `short:"v" long:"version" description:"Show version"`
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("fec0::/10"),
}

// localIPs returns the IP addresses assigned to the host's own interfaces,
// like getifaddrs(3), so a connection back to the host itself is rejected even
// when the address is globally routable.
var localIPs = sync.OnceValues(loadLocalIPs)

func loadLocalIPs() (map[netip.Addr]struct{}, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("failed to list network interfaces: %w", err)
	}
	ips := make(map[netip.Addr]struct{})
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("failed to list addresses of %s: %w", iface.Name, err)
		}
		for _, addr := range addrs {
			ipnet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipnet.IP)
			if !ok {
				continue
			}
			ips[ip.Unmap()] = struct{}{}
		}
	}
	return ips, nil
}

// checkPublicAddress is used as net.Dialer.ControlContext to reject
// connections to non-public IPs after name resolution and before connecting.
func checkPublicAddress(_ context.Context, _, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid connection address %q: %w", address, err)
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("invalid connection IP %q: %w", host, err)
	}
	local, err := localIPs()
	if err != nil {
		return fmt.Errorf("paranoid mode: failed to list local interface addresses: %w", err)
	}
	return checkAddress(ip.WithZone("").Unmap(), local)
}

func checkAddress(ip netip.Addr, local map[netip.Addr]struct{}) error {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return fmt.Errorf("paranoid mode: connection to non-public IP %s is forbidden", ip)
	}
	for _, prefix := range nonPublicPrefixes {
		if prefix.Contains(ip) {
			return fmt.Errorf("paranoid mode: connection to non-public IP %s is forbidden", ip)
		}
	}
	if _, ok := local[ip]; ok {
		return fmt.Errorf("paranoid mode: connection to local interface IP %s is forbidden", ip)
	}
	return nil
}

func (o *Opt) dialer() *net.Dialer {
	dialer := &net.Dialer{
		Timeout:   o.Timeout,
		KeepAlive: 30 * time.Second,
	}
	if o.Paranoid {
		dialer.ControlContext = checkPublicAddress
	}
	return dialer
}

func (o *Opt) dialOptions() []ftp.DialOption {
	options := []ftp.DialOption{}

	options = append(options, ftp.DialWithTimeout(o.Timeout))

	tlsConfig := &tls.Config{
		InsecureSkipVerify: !o.VerifySSL,
	}
	if o.SNI != "" {
		tlsConfig.ServerName = o.SNI
	}

	if o.Explicit {
		options = append(options, ftp.DialWithExplicitTLS(tlsConfig))
	}

	// The FTP control and data connections share this dial function, so
	// paranoid mode also rejects client-requested data connections (PORT/PASV)
	// to non-public addresses.
	dialFunc := func(_, _ string) (net.Conn, error) {
		dialer := o.dialer()
		tcpMode := "tcp"
		if o.TCP4 {
			tcpMode = "tcp4"
		}
		if o.TCP6 {
			tcpMode = "tcp6"
		}
		conn, err := dialer.Dial(tcpMode, net.JoinHostPort(o.Hostname, fmt.Sprintf("%d", o.Port)))
		if err != nil {
			return nil, err
		}
		if o.SSL && !o.Explicit {
			tlsconn := tls.Client(conn, tlsConfig)
			err = tlsconn.Handshake()
			if err != nil {
				return nil, err
			}
			return tlsconn, nil
		}
		return conn, nil
	}
	options = append(options, ftp.DialWithDialFunc(dialFunc))

	return options
}

type ftpConnectResult struct {
	out string
	err error
}

func (o *Opt) doConnect() (string, error) {

	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout)
	defer cancel()
	ch := make(chan ftpConnectResult, 1)
	start := time.Now()

	go func() {
		dialopts := o.dialOptions()
		b := new(bytes.Buffer)
		dialopts = append(dialopts, ftp.DialWithDebugOutput(b))

		c, e := ftp.Dial(
			net.JoinHostPort(o.Hostname, fmt.Sprintf("%d", o.Port)),
			dialopts...,
		)
		if e != nil {
			ch <- ftpConnectResult{"", e}
			return
		}
		defer func() {
			if c == nil {
				return
			}
			quitErr := c.Quit()
			if quitErr != nil {
				fmt.Fprintf(os.Stderr, "error in quitting FTP connection: %v\n", quitErr) // Log the error but don't fail
			}
		}()
		ch <- ftpConnectResult{b.String(), nil}
	}()

	var res ftpConnectResult
	select {
	case res = <-ch:
		// nothing
	case <-ctx.Done():
		res = ftpConnectResult{
			out: "",
			err: fmt.Errorf("connection or tls handshake timeout"),
		}
	}
	duration := time.Since(start)

	res.out = replaceReplacer(res.out)

	if res.err != nil {
		return "", fmt.Errorf("connection failed: %w on %s port %d [%s]", res.err, o.Hostname, o.Port, res.out)
	}

	okMsg := fmt.Sprintf(`FTP OK - %.3f second response time on %s port %d [%s]|time=%fs;;;0.000000;%f`, duration.Seconds(), o.Hostname, o.Port, res.out, duration.Seconds(), o.Timeout.Seconds())

	return okMsg, nil
}

func (o *Opt) verifyOptions(_ []string) error {
	if o.VerifySSL && o.SNI == "" {
		return fmt.Errorf("verify-ssl is specified but sni is not specified")
	}
	if o.TCP4 && o.TCP6 {
		return fmt.Errorf("both tcp4 and tcp6 are specified")
	}
	return nil
}

func (opt *Opt) Run(_ []string) (any, int) {
	msg, err := opt.doConnect()
	if err != nil {
		fmt.Printf("FTP CRITICAL: %v\n", err)
		return nil, flagrun.CRITICAL
	}

	fmt.Println(msg)
	return nil, flagrun.OK
}

func main() {
	o := &Opt{}
	os.Exit(flagrun.Go(o, flagrun.Version(version), flagrun.Validator(o.verifyOptions)))
}
