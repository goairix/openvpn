package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var safeFileToken = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func runSyncCmd(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(stderr)
	common := bindCommonFlags(fs)
	outDir := fs.String("out-dir", ".", "Directory where synced .ovpn and .conf files are written (0600)")
	protocol := fs.String("protocol", "all", "Protocol to sync: all, openvpn, or wireguard")
	deviceName := fs.String("device-name", "", "Optional device name when issuing a new credential")
	includeDNS := fs.Bool("include-dns", false, "Include WireGuard Split DNS when authorized")
	interval := fs.Duration("interval", 0, "Polling interval for continuous daemon sync (0 = run once)")
	force := fs.Bool("force", false, "Always download and overwrite local profiles even if unchanged")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	proto := strings.ToLower(strings.TrimSpace(*protocol))
	if proto != "all" && proto != "openvpn" && proto != "wireguard" {
		fmt.Fprintf(stderr, "invalid -protocol %q (expected all, openvpn, or wireguard)\n", *protocol)
		return 2
	}
	client, err := common.loadClient()
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 2
	}
	if err := os.MkdirAll(*outDir, 0700); err != nil {
		fmt.Fprintf(stderr, "error creating -out-dir: %v\n", err)
		return 1
	}

	opts := syncOptions{
		outDir:     *outDir,
		protocol:   proto,
		deviceName: strings.TrimSpace(*deviceName),
		includeDNS: *includeDNS,
		force:      *force,
	}
	if err := syncOnce(ctx, client, opts, stdout); err != nil {
		fmt.Fprintf(stderr, "sync failed: %v\n", err)
		return 1
	}
	if *interval <= 0 {
		return 0
	}
	if *interval < 30*time.Second {
		*interval = 30 * time.Second
	}
	ticker := time.NewTicker(*interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return 0
		case <-ticker.C:
			if err := syncOnce(ctx, client, opts, stdout); err != nil {
				fmt.Fprintf(stderr, "[%s] sync error: %v\n", time.Now().Format(time.RFC3339), err)
			}
		}
	}
}

type syncOptions struct {
	outDir     string
	protocol   string
	deviceName string
	includeDNS bool
	force      bool
}

func syncOnce(ctx context.Context, client *apiClient, opts syncOptions, stdout io.Writer) error {
	var me myVPNResponse
	if err := client.doJSON(ctx, "GET", "/api/me", nil, &me); err != nil {
		return err
	}
	if len(me.Resources) == 0 {
		fmt.Fprintf(stdout, "user %s has no authorized VPN resources; nothing to sync\n", me.User.Username)
		return nil
	}
	if opts.protocol == "all" || opts.protocol == "openvpn" {
		if me.VPNConfigured {
			if err := syncProtocol(ctx, client, me, "openvpn", opts, stdout); err != nil {
				return err
			}
		}
	}
	if opts.protocol == "all" || opts.protocol == "wireguard" {
		if me.WireGuard != nil && me.WireGuard.Configured {
			if err := syncProtocol(ctx, client, me, "wireguard", opts, stdout); err != nil {
				return err
			}
		}
	}
	return nil
}

func syncProtocol(ctx context.Context, client *apiClient, me myVPNResponse, proto string, opts syncOptions, stdout io.Writer) error {
	ext := ".ovpn"
	if proto == "wireguard" {
		ext = ".conf"
	}
	var matched []deviceView
	for _, d := range me.Devices {
		if d.Protocol == proto {
			matched = append(matched, d)
		}
	}
	// If no device exists yet for this protocol, issue one via POST /api/me/devices.
	if len(matched) == 0 {
		req := map[string]any{
			"Protocol":   proto,
			"Name":       opts.deviceName,
			"IncludeDNS": opts.includeDNS && proto == "wireguard" && me.WireGuard != nil && me.WireGuard.CanIncludeDNS,
		}
		var delivery profileDelivery
		if err := client.doJSON(ctx, "POST", "/api/me/devices", req, &delivery); err != nil {
			return fmt.Errorf("issue %s device: %w", proto, err)
		}
		target := filepath.Join(opts.outDir, sanitizeFileName(proto+"-"+delivery.DeviceID)+ext)
		if err := writeAtomic0600(target, []byte(delivery.Profile)); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "[synced] %s new device %s -> %s\n", proto, delivery.DeviceID, target)
		return nil
	}

	for _, dev := range matched {
		if opts.deviceName != "" && dev.Name != opts.deviceName {
			continue
		}
		target := filepath.Join(opts.outDir, sanitizeFileName(proto+"-"+dev.ID)+ext)
		_, statErr := os.Stat(target)
		missing := os.IsNotExist(statErr)
		needsSync := opts.force || missing ||
			(proto == "wireguard" && dev.RoutesNeedUpdate) ||
			(proto == "openvpn" && dev.ExpiringSoon)
		if !needsSync {
			fmt.Fprintf(stdout, "[up-to-date] %s device %s (%s)\n", proto, dev.ID, target)
			continue
		}
		req := map[string]any{
			"Protocol":   proto,
			"DeviceID":   dev.ID,
			"IncludeDNS": opts.includeDNS && proto == "wireguard" && me.WireGuard != nil && me.WireGuard.CanIncludeDNS,
		}
		var delivery profileDelivery
		if err := client.doJSON(ctx, "POST", "/api/me/devices", req, &delivery); err != nil {
			return fmt.Errorf("sync %s device %s: %w", proto, dev.ID, err)
		}
		if err := writeAtomic0600(target, []byte(delivery.Profile)); err != nil {
			return err
		}
		reason := "updated"
		switch {
		case missing:
			reason = "downloaded"
		case proto == "wireguard" && dev.RoutesNeedUpdate:
			reason = "routes-refreshed"
		case proto == "openvpn" && dev.ExpiringSoon:
			reason = "cert-renewed"
		}
		fmt.Fprintf(stdout, "[synced:%s] %s device %s -> %s\n", reason, proto, dev.ID, target)
	}
	return nil
}

func sanitizeFileName(name string) string {
	clean := safeFileToken.ReplaceAllString(name, "_")
	clean = strings.Trim(clean, "._-")
	if clean == "" {
		return "vpn"
	}
	return clean
}

func writeAtomic0600(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".openvpn-sync-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}
