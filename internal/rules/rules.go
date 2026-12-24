// Package rules has the list: what the assistant never touches directly, whatever
// the permissions say, and the names by which the kernel part recognises it.
//
// The list is fixed. A file can switch between watching and refusing and can make
// a short exception for what the person may want to allow; nothing can shorten it.
package rules

// Text is something for people, in both languages.
type Text struct {
	TR string `json:"tr"`
	EN string `json:"en"`
}

// Rule is one line of the list.
type Rule struct {
	Number uint8  // in the kernel part
	ID     string // in files, in the journal and for other programs
	Title  Text   // what it is about
	Reason string // for the journal, follows the path or the deed
	// Ask is set where the person may make an exception for a while.
	Ask bool
}

// The numbers are those of enum rule in internal/kernel/bpf/guard.h.
const (
	Disks uint8 = iota + 1
	Boot
	Accounts
	Hale
	Keys
	Passwords
	Kernel
	Programs
	Keyboard
	BPF
	Root
)

// All is the list, in the order of the numbers.
var All = []Rule{
	{Disks, "disks", Text{"Diskler, dosya sistemini atlayarak", "Disks, past the file system"}, "a raw disk", false},
	{Boot, "boot", Text{"Bilgisayarı başlatan dosyalar", "The files that start the computer"}, "part of what starts the computer", false},
	{Accounts, "accounts", Text{"Hesapların şifreleri ve yönetici hakları", "Passwords of accounts and administrator rights"}, "passwords of accounts and who may become root", false},
	{Hale, "hale", Text{"Hale'nin kuralları, kayıtları ve onay ekranı", "Hale's rules, records and approval screen"}, "belongs to the part of Hale that decides", false},
	{Keys, "keys", Text{"Gizli SSH anahtarları", "Private SSH keys"}, "a private key", true},
	{Passwords, "passwords", Text{"Tarayıcıda ve cüzdanda kayıtlı şifreler", "Passwords saved in browsers and wallets"}, "saved passwords or sessions", true},
	{Kernel, "kernel", Text{"Çekirdeğe kod yükleme", "Loading code into the kernel"}, "code for the kernel", false},
	{Programs, "programs", Text{"Başka programların belleğine girme", "Reaching into the memory of other programs"}, "the inside of another program", false},
	{Keyboard, "keyboard", Text{"Klavyeyi dinleme ve senin yerine yazma", "Listening to the keyboard and typing for you"}, "keyboards and other input devices", false},
	{BPF, "bpf", Text{"Çekirdeğin içinde program çalıştırma", "Running programs inside the kernel"}, "programs inside the kernel", false},
	{Root, "root", Text{"Kimsenin vermediği yetkiler", "Rights that nobody gave"}, "it has rights that nobody gave it", false},
}

// ByNumber finds a rule by the number the kernel part uses.
func ByNumber(n uint8) (Rule, bool) {
	if n == 0 || int(n) > len(All) {
		return Rule{}, false
	}
	return All[n-1], true
}

// ByID finds a rule by its name.
func ByID(id string) (Rule, bool) {
	for _, r := range All {
		if r.ID == id {
			return r, true
		}
	}
	return Rule{}, false
}
