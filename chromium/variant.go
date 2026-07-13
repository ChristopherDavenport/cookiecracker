package chromium

// Variant describes a Chromium-family browser: where its profile data lives on
// each OS, and the label/attribute under which it stores its cookie-encryption
// password in the OS credential store ("<Browser> Safe Storage").
type Variant struct {
	// Name is the stable identifier used for registration, e.g. "chrome".
	Name string

	// linuxDir/macDir/winDir are the "User Data" directory (the one holding
	// the profile subdirectories and the Local State file) relative to the
	// per-OS application-data root:
	//   linux: $XDG_CONFIG_HOME (or ~/.config)
	//   macOS: ~/Library/Application Support
	//   win:   %LOCALAPPDATA%  (also used for the WSL /mnt scan)
	linuxDir string
	macDir   string
	winDir   string

	// safeStorageLabel is the credential-store label/service holding the
	// AES password (Linux Secret Service and macOS Keychain).
	safeStorageLabel string
	// keyringApp is the Secret Service "application" attribute value used to
	// find the item on Linux (e.g. "chrome", "chromium", "brave").
	keyringApp string
}

// Known Chromium-family variants.
var (
	Chrome = Variant{
		Name:             "chrome",
		linuxDir:         "google-chrome",
		macDir:           "Google/Chrome",
		winDir:           "Google/Chrome/User Data",
		safeStorageLabel: "Chrome Safe Storage",
		keyringApp:       "chrome",
	}
	Chromium = Variant{
		Name:             "chromium",
		linuxDir:         "chromium",
		macDir:           "Chromium",
		winDir:           "Chromium/User Data",
		safeStorageLabel: "Chromium Safe Storage",
		keyringApp:       "chromium",
	}
	Edge = Variant{
		Name:             "edge",
		linuxDir:         "microsoft-edge",
		macDir:           "Microsoft Edge",
		winDir:           "Microsoft/Edge/User Data",
		safeStorageLabel: "Microsoft Edge Safe Storage",
		keyringApp:       "chrome", // Edge on Linux uses the Chromium keyring app tag
	}
	Brave = Variant{
		Name:             "brave",
		linuxDir:         "BraveSoftware/Brave-Browser",
		macDir:           "BraveSoftware/Brave-Browser",
		winDir:           "BraveSoftware/Brave-Browser/User Data",
		safeStorageLabel: "Brave Safe Storage",
		keyringApp:       "brave",
	}
)

// variants is the set registered with cookiecracker and resolvable by name.
var variants = []Variant{Chrome, Chromium, Edge, Brave}
