package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jlaffaye/ftp"
	"github.com/monitoring-forge/egressguard"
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

// paranoidGuard lazily builds the SSRF guard used by paranoid mode. The guard
// snapshots the host's own interface addresses on creation, so it is created
// only once per process.
var paranoidGuard = sync.OnceValues(newParanoidGuard)

func newParanoidGuard() (*egressguard.Guard, error) {
	return egressguard.New(egressguard.WithInterfaceAddresses())
}

func (o *Opt) dialer() (*net.Dialer, error) {
	dialer := &net.Dialer{
		Timeout:   o.Timeout,
		KeepAlive: 30 * time.Second,
	}
	if !o.Paranoid {
		return dialer, nil
	}
	guard, err := paranoidGuard()
	if err != nil {
		return nil, fmt.Errorf("paranoid mode: failed to prepare address policy: %w", err)
	}
	// The hook runs after name resolution and before connecting, so it checks
	// the IP address actually used and is not bypassed by DNS rebinding.
	dialer.ControlContext = guard.ControlContext
	return dialer, nil
}

func (o *Opt) dialOptions() []ftp.DialOption {
	tlsConfig := &tls.Config{
		InsecureSkipVerify: !o.VerifySSL,
	}
	if o.SNI != "" {
		tlsConfig.ServerName = o.SNI
	}

	options := []ftp.DialOption{
		ftp.DialWithTimeout(o.Timeout),
		ftp.DialWithDialFunc(o.dialFunc(tlsConfig)),
	}
	if o.Explicit {
		options = append(options, ftp.DialWithExplicitTLS(tlsConfig))
	}
	return options
}

// dialFunc ignores the address requested by the FTP library and always dials
// the configured host and port. Both the control and data connections use it,
// so paranoid mode also rejects data connections (PASV/PORT) to non-public
// addresses.
func (o *Opt) dialFunc(tlsConfig *tls.Config) func(network, address string) (net.Conn, error) {
	return func(_, _ string) (net.Conn, error) {
		dialer, err := o.dialer()
		if err != nil {
			return nil, err
		}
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
			if err := tlsconn.Handshake(); err != nil {
				return nil, err
			}
			return tlsconn, nil
		}
		return conn, nil
	}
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
