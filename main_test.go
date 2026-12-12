package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ftpserver "github.com/fclairamb/ftpserverlib"
	"github.com/monitoring-forge/egressguard"
)

func Test_replaceReplacer(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"foo\nbar", "foo\\nbar"},
		{"foo\rbar", "foo\\nbar"},
		{"foo\r\nbar", "foo\\nbar"},
		{"foo", "foo"},
	}
	for _, c := range cases {
		got := replaceReplacer(c.in)
		if got != c.want {
			t.Errorf("replaceReplacer(%q) == %q, want %q", c.in, got, c.want)
		}
	}
}

func Test_Opt_dialOptions_basic(t *testing.T) {
	opts := &Opt{Timeout: 1 * time.Second, Hostname: "localhost", Port: 21}
	options := opts.dialOptions()
	if len(options) == 0 {
		t.Error("dialOptions should return options")
	}
}

func Test_Opt_doConnect_timeout(t *testing.T) {
	// タイムアウトを極端に短くして必ず失敗させる
	opts := &Opt{Timeout: 1 * time.Nanosecond, Hostname: "localhost", Port: 21}
	msg, err := opts.doConnect()
	if err == nil {
		t.Error("doConnect should fail on timeout")
	}
	if !errors.Is(err, err) && msg != "" {
		t.Error("doConnect should return error and empty msg")
	}
}

func Test_opt_verifyOptions(t *testing.T) {
	tests := []struct {
		name    string
		opt     *Opt
		wantErr bool
	}{
		{
			name:    "base",
			opt:     &Opt{},
			wantErr: false,
		},
		{
			name:    "only tcp4",
			opt:     &Opt{TCP4: true},
			wantErr: false,
		},
		{
			name:    "only tcp6",
			opt:     &Opt{TCP6: true},
			wantErr: false,
		},
		{
			name:    "valid options",
			opt:     &Opt{VerifySSL: true, SNI: "example.com"},
			wantErr: false,
		},
		{
			name:    "missing sni",
			opt:     &Opt{VerifySSL: true, SNI: ""},
			wantErr: true,
		},
		{
			name:    "both tcp4 and tcp6",
			opt:     &Opt{TCP4: true, TCP6: true},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.opt.verifyOptions([]string{})
			if (err != nil) != tt.wantErr {
				t.Errorf("verifyOptions() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_Opt_dialer(t *testing.T) {
	t.Run("paranoid disabled", func(t *testing.T) {
		dialer, err := (&Opt{Timeout: time.Second}).dialer()
		if err != nil {
			t.Fatalf("dialer() error = %v", err)
		}
		if dialer.ControlContext != nil {
			t.Fatal("ControlContext should be nil when paranoid mode is disabled")
		}
	})

	t.Run("paranoid enabled", func(t *testing.T) {
		dialer, err := (&Opt{Timeout: time.Second, Paranoid: true}).dialer()
		if err != nil {
			t.Fatalf("dialer() error = %v", err)
		}
		if dialer.ControlContext == nil {
			t.Fatal("ControlContext should be set when paranoid mode is enabled")
		}
		if err := dialer.ControlContext(context.Background(), "tcp4", "8.8.8.8:21", nil); err != nil {
			t.Errorf("public address should be allowed: %v", err)
		}
		err = dialer.ControlContext(context.Background(), "tcp4", "127.0.0.1:21", nil)
		if !errors.Is(err, egressguard.ErrBlocked) {
			t.Errorf("ControlContext(127.0.0.1) = %v, want ErrBlocked", err)
		}
	})

	t.Run("guard setup failure", func(t *testing.T) {
		orig := paranoidGuard
		t.Cleanup(func() { paranoidGuard = orig })
		paranoidGuard = func() (*egressguard.Guard, error) {
			return nil, errors.New("getifaddrs failed")
		}

		// 判定できない場合は接続させない (fail closed)
		_, err := (&Opt{Timeout: time.Second, Paranoid: true}).dialer()
		if err == nil || !strings.Contains(err.Error(), "getifaddrs failed") {
			t.Fatalf("dialer() = %v, want guard setup error", err)
		}
	})
}

func TestDoConnect_paranoid(t *testing.T) {
	driver := newFtpTestDriver(t, false, ftpserver.ClearOrEncrypted)
	server := startTestFTPServer(t, driver)

	host, port := parseServerAddr(t, server.Addr())

	t.Run("disabled by default", func(t *testing.T) {
		opts := &Opt{Timeout: 5 * time.Second, Hostname: host, Port: port}
		if _, err := opts.doConnect(); err != nil {
			t.Fatalf("doConnect failed: %v", err)
		}
	})

	for _, h := range []string{"127.0.0.1", "localhost"} {
		t.Run("rejects "+h, func(t *testing.T) {
			opts := &Opt{Timeout: 5 * time.Second, Hostname: h, Port: port, Paranoid: true}
			_, err := opts.doConnect()
			if !errors.Is(err, egressguard.ErrBlocked) {
				t.Fatalf("doConnect() = %v, want ErrBlocked", err)
			}
		})
	}
}
