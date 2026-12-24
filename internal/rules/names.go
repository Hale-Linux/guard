package rules

// Tag says what a name in a path means. The numbers are those of enum tag in
// internal/kernel/bpf/guard.h, which also has the logic.
type Tag uint32

// The tags.
const (
	TagEtc Tag = iota + 1
	TagVar
	TagLib
	TagHale
	TagAccount
	TagApprove
	TagSSH
	TagPublic
	TagBrowser
	TagSecret
	TagWallet
	TagBSG
	TagTrust
	TagHostKey
)

// Names are the names with a meaning. A name counts only in its place: `shadow`
// in a folder `etc` that belongs to root, `Login Data` somewhere below a folder
// `chromium`. At most 31 bytes.
var Names = map[Tag][]string{
	TagEtc: {"etc"},
	TagVar: {"var"},
	TagLib: {"lib"},
	// /etc/hale, /var/lib/hale, /run/hale
	TagHale:    {"hale"},
	TagApprove: {"approve.sock"},
	TagAccount: {"shadow", "shadow-", "gshadow", "gshadow-", "shadow.lock", "gshadow.lock", "nshadow", "sudoers", "sudoers.d", "sudoers.tmp"},
	TagTrust:   {"passwd", "passwd-", "group", "group-", "subuid", "subgid", "pam.d", "polkit-1", "security", "sudo.conf"},
	TagBSG:     {"bsg"},

	// Every file in it is taken for a private key but these, *.pub, known_hosts* and sockets.
	TagSSH:     {".ssh", "private-keys-v1.d"},
	TagPublic:  {"config", "authorized_keys", "authorized_keys2", "allowed_signers", "environment", "rc", "agent.env"},
	TagHostKey: {"ssh_host_ed25519_key", "ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_mldsa44_key", "ssh_host_mldsa65_key"},

	// The folders in which browsers keep their profiles, on their own and as Flatpaks.
	TagBrowser: {
		".mozilla", "mozilla", "firefox", "org.mozilla.firefox", ".librewolf", "librewolf", "io.gitlab.librewolf-community",
		".waterfox", "net.waterfox.waterfox", ".zen", "app.zen_browser.zen", ".floorp", "one.ablaze.floorp", ".thunderbird", "thunderbird",
		"org.mozilla.Thunderbird", "org.mozilla.thunderbird", ".tor-browser",
		"chromium", "org.chromium.Chromium", "google-chrome", "google-chrome-beta", "google-chrome-unstable", "com.google.Chrome",
		"BraveSoftware", "com.brave.Browser", "microsoft-edge", "microsoft-edge-dev", "com.microsoft.Edge", "vivaldi", "com.vivaldi.Vivaldi",
		"opera", "com.opera.Opera", "ungoogled-chromium", "falkon", "org.kde.falkon", "epiphany", "org.gnome.Epiphany",
	},
	// The files in them that hold passwords, or sessions, which are as good.
	TagSecret: {
		"logins.json", "logins-backup.json", "logins.db", "signons.sqlite", "key3.db", "key4.db", "key4.db-wal", "key4.db-journal",
		"cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite.bak", "sessionstore.jsonlz4", "recovery.jsonlz4", "recovery.baklz4", "previous.jsonlz4",
		"Login Data", "Login Data-journal", "Login Data For Account", "Login Data For Account-journal", "Cookies", "Cookies-journal", "Web Data", "Web Data-journal",
		"Local State", "autofillpasswords.db", "cookies.dat",
	},
	// KDE and GNOME. A folder of public keys can have the same name: there everybody can read the files.
	TagWallet: {"kwalletd", "keyrings"},
}

// Trees are the folders that are known by their place and not by their name: what
// is mounted there, or the folder itself.
var Trees = map[string]uint8{
	"/boot":     Boot,
	"/boot/efi": Boot,
	"/efi":      Boot,
}
