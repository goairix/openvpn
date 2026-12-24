package ipsec

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"net/netip"
	"strings"
)

// ProfileRenderInput supplies non-secret connection & split-tunnel route parameters for OS-native IKEv2 profiles.
type ProfileRenderInput struct {
	Username   string
	PublicHost string
	ServerID   string
	CACertPEM  string
	Routes     []netip.Prefix
	DNS        []netip.Addr
	DNSDomains []string
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func deterministicUUID(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	h := hex.EncodeToString(sum[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32])
}

// RenderAppleMobileConfig generates an Apple iOS/macOS .mobileconfig IKEv2 split-tunnel profile with embedded CA cert.
func RenderAppleMobileConfig(in ProfileRenderInput) string {
	serverID := in.ServerID
	if serverID == "" {
		serverID = in.PublicHost
	}
	caB64 := ""
	if block, _ := pem.Decode([]byte(in.CACertPEM)); block != nil {
		caB64 = base64.StdEncoding.EncodeToString(block.Bytes)
	}
	rootUUID := deterministicUUID("profile:" + in.PublicHost + ":" + in.Username)
	caUUID := deterministicUUID("ca:" + in.PublicHost)
	vpnUUID := deterministicUUID("vpn:" + in.PublicHost + ":" + in.Username)

	var b strings.Builder
	b.WriteString(`<?xml version="1.0" encoding="UTF-8"?>` + "\n")
	b.WriteString(`<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">` + "\n")
	b.WriteString(`<plist version="1.0">` + "\n<dict>\n")
	b.WriteString("  <key>PayloadContent</key>\n  <array>\n")
	if caB64 != "" {
		b.WriteString("    <dict>\n")
		b.WriteString("      <key>PayloadCertificateFileName</key><string>vpn-ikev2-ca.cer</string>\n")
		fmt.Fprintf(&b, "      <key>PayloadContent</key><data>%s</data>\n", caB64)
		b.WriteString("      <key>PayloadDisplayName</key><string>Enterprise VPN IKEv2 Root CA</string>\n")
		b.WriteString("      <key>PayloadIdentifier</key><string>com.openvpn-management.ikev2.ca</string>\n")
		b.WriteString("      <key>PayloadType</key><string>com.apple.security.root</string>\n")
		fmt.Fprintf(&b, "      <key>PayloadUUID</key><string>%s</string>\n", caUUID)
		b.WriteString("      <key>PayloadVersion</key><integer>1</integer>\n")
		b.WriteString("    </dict>\n")
	}
	b.WriteString("    <dict>\n")
	b.WriteString("      <key>IKEv2</key>\n      <dict>\n")
	b.WriteString("        <key>AuthenticationMethod</key><string>Certificate</string>\n")
	fmt.Fprintf(&b, "        <key>RemoteAddress</key><string>%s</string>\n", xmlEscape(in.PublicHost))
	fmt.Fprintf(&b, "        <key>RemoteIdentifier</key><string>%s</string>\n", xmlEscape(serverID))
	fmt.Fprintf(&b, "        <key>LocalIdentifier</key><string>%s</string>\n", xmlEscape(in.Username))
	b.WriteString("        <key>EnablePFS</key><true/>\n")
	b.WriteString("        <key>IncludeAllNetworks</key><false/>\n")
	b.WriteString("        <key>IKESecurityAssociationParameters</key>\n        <dict>\n")
	b.WriteString("          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>\n")
	b.WriteString("          <key>IntegrityAlgorithm</key><string>SHA2-384</string>\n")
	b.WriteString("          <key>DiffieHellmanGroup</key><integer>20</integer>\n")
	b.WriteString("        </dict>\n")
	b.WriteString("        <key>ChildSecurityAssociationParameters</key>\n        <dict>\n")
	b.WriteString("          <key>EncryptionAlgorithm</key><string>AES-256-GCM</string>\n")
	b.WriteString("          <key>IntegrityAlgorithm</key><string>SHA2-384</string>\n")
	b.WriteString("          <key>DiffieHellmanGroup</key><integer>20</integer>\n")
	b.WriteString("        </dict>\n")
	b.WriteString("      </dict>\n")
	if len(in.DNS) > 0 || len(in.DNSDomains) > 0 {
		b.WriteString("      <key>DNS</key>\n      <dict>\n")
		if len(in.DNS) > 0 {
			b.WriteString("        <key>ServerAddresses</key>\n        <array>\n")
			for _, ip := range in.DNS {
				fmt.Fprintf(&b, "          <string>%s</string>\n", xmlEscape(ip.String()))
			}
			b.WriteString("        </array>\n")
		}
		if len(in.DNSDomains) > 0 {
			b.WriteString("        <key>SupplementalMatchDomains</key>\n        <array>\n")
			for _, d := range in.DNSDomains {
				fmt.Fprintf(&b, "          <string>%s</string>\n", xmlEscape(d))
			}
			b.WriteString("        </array>\n")
		}
		b.WriteString("      </dict>\n")
	}
	b.WriteString("      <key>IPv4</key>\n      <dict>\n        <key>OverridePrimary</key><integer>0</integer>\n      </dict>\n")
	b.WriteString("      <key>PayloadDisplayName</key><string>Enterprise IKEv2 VPN</string>\n")
	b.WriteString("      <key>PayloadIdentifier</key><string>com.openvpn-management.ikev2.vpn</string>\n")
	b.WriteString("      <key>PayloadType</key><string>com.apple.vpn.managed</string>\n")
	fmt.Fprintf(&b, "      <key>PayloadUUID</key><string>%s</string>\n", vpnUUID)
	b.WriteString("      <key>PayloadVersion</key><integer>1</integer>\n")
	fmt.Fprintf(&b, "      <key>UserDefinedName</key><string>Enterprise IKEv2 (%s)</string>\n", xmlEscape(in.PublicHost))
	b.WriteString("      <key>VPNType</key><string>IKEv2</string>\n")
	b.WriteString("    </dict>\n")
	b.WriteString("  </array>\n")
	b.WriteString("  <key>PayloadDisplayName</key><string>Enterprise Native IKEv2 VPN</string>\n")
	b.WriteString("  <key>PayloadIdentifier</key><string>com.openvpn-management.ikev2.profile</string>\n")
	b.WriteString("  <key>PayloadType</key><string>Configuration</string>\n")
	fmt.Fprintf(&b, "  <key>PayloadUUID</key><string>%s</string>\n", rootUUID)
	b.WriteString("  <key>PayloadVersion</key><integer>1</integer>\n")
	b.WriteString("</dict>\n</plist>\n")
	return b.String()
}

// RenderWindowsPowerShell generates a Windows 10/11 PowerShell script configuring native split-tunnel IKEv2.
func RenderWindowsPowerShell(in ProfileRenderInput) string {
	connName := "Enterprise-IKEv2-VPN"
	var b strings.Builder
	b.WriteString("# Enterprise Native IKEv2 Split-Tunnel Setup Script (Windows 10/11)\n")
	b.WriteString("# Run in an elevated PowerShell session.\n")
	b.WriteString("$ErrorActionPreference = 'Stop'\n\n")
	fmt.Fprintf(&b, "$ConnName = '%s'\n", connName)
	fmt.Fprintf(&b, "$Server = '%s'\n\n", strings.ReplaceAll(in.PublicHost, "'", "''"))
	if strings.TrimSpace(in.CACertPEM) != "" {
		b.WriteString("$CaPem = @'\n")
		b.WriteString(strings.TrimSpace(in.CACertPEM) + "\n")
		b.WriteString("'@\n")
		b.WriteString("$CaFile = Join-Path $env:TEMP 'enterprise-ikev2-ca.cer'\n")
		b.WriteString("Set-Content -Path $CaFile -Value $CaPem -Encoding Ascii\n")
		b.WriteString("Import-Certificate -FilePath $CaFile -CertStoreLocation 'Cert:\\LocalMachine\\Root' | Out-Null\n")
		b.WriteString("Remove-Item -Path $CaFile -Force\n\n")
	}
	b.WriteString("Remove-VpnConnection -Name $ConnName -Force -ErrorAction SilentlyContinue\n")
	b.WriteString("Add-VpnConnection -Name $ConnName -ServerAddress $Server -TunnelType IKEv2 -AuthenticationMethod MachineCertificate -SplitTunneling -EncryptionLevel Required -PassThru | Out-Null\n")
	b.WriteString("Set-VpnConnectionIPsecConfiguration -ConnectionName $ConnName -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 -EncryptionMethod GCMAES256 -IntegrityCheckMethod SHA384 -DHGroup ECP384 -PfsGroup ECP384 -Force\n\n")
	for _, prefix := range in.Routes {
		if !prefix.IsValid() {
			continue
		}
		fmt.Fprintf(&b, "Add-VpnConnectionRoute -ConnectionName $ConnName -DestinationPrefix '%s' -PassThru | Out-Null\n", prefix.Masked().String())
	}
	b.WriteString("\nWrite-Host 'Enterprise IKEv2 VPN configured successfully (split-tunnel).' -ForegroundColor Green\n")
	return b.String()
}
