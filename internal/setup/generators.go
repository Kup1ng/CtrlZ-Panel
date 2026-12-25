package setup

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Generator is one artifact the panel gives a user for one kind of client
// (P3 8.2). Run reads only the ResolverView, so every host, URL and address in
// the output is one the view holds and the order and strict settings of
// SC 8a.8 live in the generators and nowhere else.
//
// The Apple profile is the registry's one member that is not here: it is built
// by internal/mobileconfig from the same view. The in-panel guide (T-452) joins
// in P7. The Linux script itself is a static file; its two entries here are the
// setup codes it asks for (linux.go).
type Generator struct {
	ID       string
	Platform string
	Run      func(ResolverView) (string, error)
}

// Generators returns the registry, built fresh on each call. Check E7 walks it.
func Generators() []Generator {
	return []Generator{
		{ID: "windows-doh", Platform: "windows", Run: WindowsCommands},
		{ID: "firefox-policy", Platform: "firefox", Run: FirefoxPolicy},
		{ID: "chromium-policy", Platform: "chrome edge brave", Run: ChromiumPolicy},
		{ID: "android-private-dns", Platform: "android", Run: AndroidPrivateDNS},
		{ID: "address-list", Platform: "router apple-tv android-tv fire-tv samsung-tv", Run: AddressList},
		{ID: "linux-dot", Platform: "linux", Run: LinuxDoTCode},
		{ID: "linux-doh", Platform: "linux", Run: LinuxDoHCode},
	}
}

// WindowsCommands is R31: Set-DnsClientServerAddress with the primary first, and
// one DoH template per address, each with -AllowFallbackToUdp $False and
// -AutoUpgrade $True. Without the first, Windows would fall back to plaintext
// when the server fails; with it, a failure gives no DNS for that minute, which
// is the outage the owner accepted (SC 8a.8). The DoH template is the Endpoint's
// URL, which carries the DoH token; the person pastes it into their own
// PowerShell.
//
// Each template is removed before it is added. The two addresses are the same
// for every Endpoint of the pair, so a device that was set up before already has
// an entry for them, and Add- is not the cmdlet that changes one (not yet tried on
// Windows): without the removal the device could keep the old Endpoint's URL,
// which answers nothing after a new DoH token.
//
// Set-DnsClientServerAddress replaces only the list of the address family it is
// given. With a pair of one family the network's DNS of the other family stays
// in use, so the text says so first. Turning that family off is never a default:
// it takes the connectivity with it, not only DNS.
func WindowsCommands(v ResolverView) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	p, f := v.Legacy.DNS1.String(), v.Legacy.DNS2.String()
	only4 := v.Legacy.DNS1.Is4() && v.Legacy.DNS2.Is4()
	only6 := v.Legacy.DNS1.Is6() && v.Legacy.DNS2.Is6()
	var b strings.Builder
	switch {
	case only4:
		b.WriteString(windowsLeft("IPv4", "IPv6"))
	case only6:
		b.WriteString(windowsLeft("IPv6", "IPv4"))
	}
	// The loop sets every adapter that is up, so the person names no interface.
	b.WriteString("Get-NetAdapter -Physical | Where-Object Status -eq 'Up' | ForEach-Object {\n")
	b.WriteString("  Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('" + p + "','" + f + "')\n")
	b.WriteString("}\n")
	for _, a := range []string{p, f} {
		// Silent, because on a first setup there is no entry to remove.
		b.WriteString("Remove-DnsClientDohServerAddress -ServerAddress '" + a + "' -ErrorAction SilentlyContinue\n")
		b.WriteString("Add-DnsClientDohServerAddress -ServerAddress '" + a + "' -DohTemplate '" + v.DoHURL +
			"' -AllowFallbackToUdp $False -AutoUpgrade $True\n")
	}
	// Only IPv6 can be offered: turning IPv4 off would cut most of the internet.
	if only4 {
		b.WriteString(windowsIPv6Off)
	}
	return b.String(), nil
}

// windowsLeft is the warning at the head of the Windows commands. It is a
// PowerShell comment, so pasting the whole text runs it as nothing, and ASCII,
// so a copy saved as a script reads the same in every code page. The Persian
// form of the warning stands beside the block in the panel and in the guide.
func windowsLeft(set, left string) string {
	return "# WARNING: these commands set only the " + set + " DNS servers. If your network also hands out " + left + " DNS,\n" +
		"# Windows keeps using it, unencrypted and outside this Endpoint, unless you change it too.\n"
}

// windowsIPv6Off is the opt-in way to close the IPv6 side, left commented out,
// with the line that undoes it.
const windowsIPv6Off = "# Optional, and only if you remove the \"# \" yourself. Turning IPv6 off stops all IPv6 traffic of these\n" +
	"# adapters, not only DNS, so use it only if your network works without IPv6. To turn IPv6 off:\n" +
	"# Get-NetAdapter -Physical | ForEach-Object { Disable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 }\n" +
	"# To turn IPv6 on again:\n" +
	"# Get-NetAdapter -Physical | ForEach-Object { Enable-NetAdapterBinding -Name $_.Name -ComponentID ms_tcpip6 }\n"

func policyJSON(v any) (string, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return "", err
	}
	return buf.String(), nil
}

// FirefoxPolicy is the enterprise policy DNSOverHTTPS with Fallback false: the
// same as network.trr.mode 3 (Max Protection), and never mode 2. There is no
// bootstrap address, so Firefox resolves the hostname itself and follows the
// failover of SC 8a.3.
func FirefoxPolicy(v ResolverView) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	type doh struct {
		Enabled     bool   `json:"Enabled"`
		ProviderURL string `json:"ProviderURL"`
		Locked      bool   `json:"Locked"`
		Fallback    bool   `json:"Fallback"`
	}
	return policyJSON(map[string]map[string]doh{"policies": {"DNSOverHTTPS": {
		Enabled: true, ProviderURL: v.DoHURL, Locked: true, Fallback: false,
	}}})
}

// ChromiumPolicy is the policy pair Chrome, Edge and Brave all read: mode
// "secure" (never "automatic", which falls back to plaintext) with the
// Endpoint's URL as the template. The URL holds the hostname and no address.
func ChromiumPolicy(v ResolverView) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	return policyJSON(struct {
		Mode      string `json:"DnsOverHttpsMode"`
		Templates string `json:"DnsOverHttpsTemplates"`
	}{"secure", v.DoHURL})
}

// AndroidPrivateDNS is the "Private DNS provider hostname" value, which is the
// Endpoint hostname. "Automatic" is never offered: it falls back to plaintext.
func AndroidPrivateDNS(v ResolverView) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	return v.Host + "\n", nil
}

// AddressList is what routers and TVs take, which are set by address: DNS1 the
// primary and DNS2 the fallback. Plain DNS identity is the claim of the
// network (SC 3.3), which the wizard step explains.
func AddressList(v ResolverView) (string, error) {
	if !v.Ready {
		return "", ErrNotReady
	}
	return "DNS1 " + v.Legacy.DNS1.String() + "\nDNS2 " + v.Legacy.DNS2.String() + "\n", nil
}
