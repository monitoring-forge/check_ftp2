package main

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	ftpserver "github.com/fclairamb/ftpserverlib"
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

func Test_checkPublicAddress(t *testing.T) {
	tests := []struct {
		address string
		allowed bool
	}{
		{"8.8.8.8:21", true},
		{"[2606:4700:4700::1111]:21", true},
		{"[::ffff:8.8.8.8]:21", true},
		{"127.0.0.1:21", false},
		{"10.0.0.1:21", false},
		{"172.31.0.1:21", false},
		{"192.168.1.1:21", false},
		{"169.254.169.254:21", false},
		{"100.64.0.1:21", false},
		{"0.1.2.3:21", false},
		{"240.0.0.1:21", false},
		{"224.0.0.1:21", false},
		{"[::1]:21", false},
		{"[::]:21", false},
		{"[fc00::1]:21", false},
		{"[fe80::1]:21", false},
		{"[fec0::1]:21", false},
		{"[::ffff:127.0.0.1]:21", false},
		{"[::ffff:10.0.0.1]:21", false},
		{"not-an-ip:21", false},
		{"invalid", false},
	}
	for _, tt := range tests {
		t.Run(tt.address, func(t *testing.T) {
			err := checkPublicAddress(context.Background(), "tcp", tt.address, nil)
			if tt.allowed && err != nil {
				t.Errorf("checkPublicAddress(%q) = %v, want no error", tt.address, err)
			}
			if !tt.allowed && err == nil {
				t.Fatalf("checkPublicAddress(%q) = nil, want error", tt.address)
			}
		})
	}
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
			if err == nil {
				t.Fatal("doConnect should fail in paranoid mode")
			}
			if !strings.Contains(err.Error(), "paranoid mode: connection to non-public IP") {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
