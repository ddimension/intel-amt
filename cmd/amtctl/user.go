package main

import (
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"amtctl/internal/wsman"
)

const authClass = "AMT_AuthorizationService"

var realmNames = []string{"", "", "Redirection", "PT Administration", "Hardware Asset", "Remote Control", "Storage", "Event Manager",
	"Storage Admin", "Agent Presence Local", "Agent Presence Remote", "Circuit Breaker", "Network Time", "General Information",
	"Firmware Update", "EIT", "LocalUN", "Endpoint Access Control", "Endpoint Access Control Admin", "Event Log Reader", "Audit Log",
	"ACL Realm", "", "", "Local System"}

var realmPresets = map[string][]int{
	"admin":  {2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21},
	"kvm":    {2, 5, 13},
	"viewer": {4, 13, 19},
}

var accessNames = []string{"local", "network", "any"}

func realmName(n int) string {
	if n >= 0 && n < len(realmNames) && realmNames[n] != "" {
		return realmNames[n]
	}
	return "realm " + strconv.Itoa(n)
}

// parseRealms accepts a preset name or a comma-separated list of numbers/names.
func parseRealms(s string) ([]int, error) {
	if p, ok := realmPresets[strings.ToLower(s)]; ok {
		return append([]int(nil), p...), nil
	}
	var out []int
	for _, part := range strings.Split(s, ",") {
		part = strings.TrimSpace(part)
		if n, err := strconv.Atoi(part); err == nil {
			if n < 2 || n > 24 {
				return nil, fmt.Errorf("invalid realm %d", n)
			}
			out = append(out, n)
			continue
		}
		found := -1
		for i, nm := range realmNames {
			if nm != "" && strings.EqualFold(nm, part) {
				found = i
			}
		}
		if found < 0 {
			return nil, fmt.Errorf("unknown realm %q (presets: admin, kvm, viewer; or numbers/names, see 'user list')", part)
		}
		out = append(out, found)
	}
	if len(out) == 0 {
		return nil, errors.New("no realms given")
	}
	return out, nil
}

// strongPassword checks AMT's rules: 8..32 characters with upper, lower, digit and special.
func strongPassword(p string) error {
	if len(p) < 8 || len(p) > 32 {
		return errors.New("AMT passwords must have 8..32 characters")
	}
	var up, lo, dg, sp bool
	for _, r := range p {
		switch {
		case r > 127:
			return errors.New("AMT passwords must be ASCII")
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			dg = true
		default:
			sp = true
		}
	}
	if !up || !lo || !dg || !sp {
		return errors.New("AMT passwords need an upper-case letter, a lower-case letter, a digit and a special character")
	}
	return nil
}

// digestPassword = base64(md5(user:realm:password)) as AMT expects it.
func digestPassword(user, realm, pass string) string {
	h := md5.Sum([]byte(user + ":" + realm + ":" + pass))
	return base64.StdEncoding.EncodeToString(h[:])
}

type aclUser struct {
	Handle   string   `json:"handle,omitempty"`
	Name     string   `json:"name"`
	Admin    bool     `json:"admin,omitempty"`
	Access   string   `json:"access,omitempty"`
	AccessN  int      `json:"-"`
	Realms   []int    `json:"realms,omitempty"`
	Names    []string `json:"realm_names,omitempty"`
	Kerberos string   `json:"kerberos_sid,omitempty"`
}

func readACL(c *wsman.Client) ([]aclUser, error) {
	var users []aclUser
	if x, err := c.Invoke(authClass, "GetAdminAclEntry", nil, ""); err == nil {
		users = append(users, aclUser{Name: wsman.FindText(x, "Username"), Admin: true, Access: "any", AccessN: 2})
	} else {
		return nil, fmt.Errorf("GetAdminAclEntry: %w", err)
	}
	var handles []string
	for start := 1; start < 1000; {
		x, err := c.Invoke(authClass, "EnumerateUserAclEntries", nil, fmt.Sprintf("<h:StartIndex>%d</h:StartIndex>", start))
		if err != nil {
			return nil, fmt.Errorf("EnumerateUserAclEntries: %w", err)
		}
		_, insts := wsman.Instances(x)
		n := 0
		total := 0
		for _, in := range insts {
			for _, f := range in {
				switch f.Name {
				case "Handles":
					handles = append(handles, f.Value)
					n++
				case "TotalCount":
					total, _ = strconv.Atoi(f.Value)
				}
			}
		}
		start += n
		if n == 0 || len(handles) >= total {
			break
		}
	}
	for _, h := range handles {
		x, err := c.Invoke(authClass, "GetUserAclEntryEx", nil, "<h:Handle>"+h+"</h:Handle>")
		if err != nil {
			return nil, fmt.Errorf("GetUserAclEntryEx %s: %w", h, err)
		}
		u := aclUser{Handle: h, Name: wsman.FindText(x, "DigestUsername"), Kerberos: wsman.FindText(x, "KerberosUserSid")}
		if u.Name == "" && u.Kerberos != "" {
			u.Name = "(kerberos)"
		}
		u.AccessN, _ = strconv.Atoi(wsman.FindText(x, "AccessPermission"))
		if u.AccessN >= 0 && u.AccessN < len(accessNames) {
			u.Access = accessNames[u.AccessN]
		}
		_, insts := wsman.Instances(x)
		for _, in := range insts {
			for _, f := range in {
				if f.Name == "Realms" {
					if n, err := strconv.Atoi(f.Value); err == nil {
						u.Realms = append(u.Realms, n)
					}
				}
			}
		}
		sort.Ints(u.Realms)
		for _, r := range u.Realms {
			u.Names = append(u.Names, realmName(r))
		}
		users = append(users, u)
	}
	return users, nil
}

func newPassword(dry bool) (string, error) {
	p, ok := os.LookupEnv("AMT_NEW_PASSWORD")
	if !ok {
		if dry {
			return "", nil
		}
		var err error
		if p, err = readPassword("New AMT password: "); err != nil {
			return "", err
		}
		p2, err := readPassword("Repeat: ")
		if err != nil {
			return "", err
		}
		if p != p2 {
			return "", errors.New("passwords do not match")
		}
	}
	if p == "" && dry {
		return "", nil
	}
	return p, strongPassword(p)
}

func validUserName(n string) error {
	if n == "" || len(n) > 16 {
		return errors.New("user name must have 1..16 characters")
	}
	for _, r := range n {
		if r < 33 || r > 126 || r == '<' || r == '>' || r == '&' || r == '"' || r == '\'' || r == ':' {
			return errors.New("user name must be printable 7-bit ASCII without : < > & quotes")
		}
	}
	return nil
}

func realmsXML(rs []int) string {
	var b strings.Builder
	for _, r := range rs {
		fmt.Fprintf(&b, "<h:Realms>%d</h:Realms>", r)
	}
	return b.String()
}

// cmdUser: user list | add | del | passwd
func cmdUser(o opts, args []string) error {
	usage := usageError("user list | user add <name> <realms|admin|kvm|viewer> [access=local|network|any] [-n] | user del <name> [-n] | user passwd <name> [-n]")
	if len(args) == 0 {
		return usage
	}
	var pos []string
	dry, access := false, 2
	for _, a := range args[1:] {
		switch {
		case a == "-n" || a == "--dry-run":
			dry = true
		case strings.HasPrefix(a, "access="):
			access = -1
			for i, n := range accessNames {
				if n == strings.TrimPrefix(a, "access=") {
					access = i
				}
			}
			if access < 0 {
				return usage
			}
		case strings.HasPrefix(a, "-"):
			return usage
		default:
			pos = append(pos, a)
		}
	}
	want := map[string]int{"list": 0, "add": 2, "del": 1, "passwd": 1}
	if n, ok := want[args[0]]; !ok || len(pos) != n {
		return usage
	}
	c, err := wsmanClient(o)
	if err != nil {
		return err
	}
	users, err := readACL(c)
	if err != nil {
		return err
	}
	find := func(n string) *aclUser {
		for i := range users {
			if users[i].Name == n {
				return &users[i]
			}
		}
		return nil
	}
	switch args[0] {
	case "list":
		if o.json {
			return printJSON(users)
		}
		t := table()
		fmt.Fprintln(t, "HANDLE\tNAME\tACCESS\tREALMS")
		for _, u := range users {
			h, name := u.Handle, u.Name
			if u.Admin {
				h, name = "-", name+" (admin)"
			}
			realms := strings.Join(u.Names, ", ")
			if u.Admin {
				realms = "all"
			}
			fmt.Fprintf(t, "%s\t%s\t%s\t%s\n", h, name, dash(u.Access), dash(realms))
		}
		return t.Flush()
	case "add":
		if err := validUserName(pos[0]); err != nil {
			return err
		}
		if find(pos[0]) != nil {
			return fmt.Errorf("user %q already exists", pos[0])
		}
		realms, err := parseRealms(pos[1])
		if err != nil {
			return err
		}
		pw, err := newPassword(dry)
		if err != nil {
			return err
		}
		var names []string
		for _, r := range realms {
			names = append(names, realmName(r))
		}
		t := table()
		row(t, "Add user", pos[0])
		row(t, "Access", accessNames[access])
		row(t, "Realms", strings.Join(names, ", "))
		t.Flush()
		if dry {
			fmt.Println("dry run, nothing changed")
			return nil
		}
		realm, err := digestRealm(c)
		if err != nil {
			return err
		}
		x, err := c.Invoke(authClass, "AddUserAclEntryEx", nil, fmt.Sprintf("<h:DigestUsername>%s</h:DigestUsername><h:DigestPassword>%s</h:DigestPassword><h:AccessPermission>%d</h:AccessPermission>%s",
			xmlEsc(pos[0]), digestPassword(pos[0], realm, pw), access, realmsXML(realms)))
		if err != nil {
			return fmt.Errorf("AddUserAclEntryEx: %w", err)
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return fmt.Errorf("AddUserAclEntryEx: ReturnValue %d", rv)
		}
		fmt.Println("user added")
		return nil
	case "del":
		u := find(pos[0])
		switch {
		case u == nil:
			return fmt.Errorf("no user %q", pos[0])
		case u.Admin:
			return errors.New("the admin account cannot be removed")
		case strings.EqualFold(u.Name, o.user) && o.host != "":
			return errors.New("refusing to delete the account used for this connection")
		}
		fmt.Printf("remove user %s (handle %s)\n", u.Name, u.Handle)
		if dry {
			fmt.Println("dry run, nothing changed")
			return nil
		}
		x, err := c.Invoke(authClass, "RemoveUserAclEntry", nil, "<h:Handle>"+u.Handle+"</h:Handle>")
		if err != nil {
			return fmt.Errorf("RemoveUserAclEntry: %w", err)
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return fmt.Errorf("RemoveUserAclEntry: ReturnValue %d", rv)
		}
		fmt.Println("user removed")
		return nil
	case "passwd":
		u := find(pos[0])
		if u == nil {
			return fmt.Errorf("no user %q", pos[0])
		}
		pw, err := newPassword(dry)
		if err != nil {
			return err
		}
		fmt.Printf("change password of %s\n", u.Name)
		if dry {
			fmt.Println("dry run, nothing changed")
			return nil
		}
		realm, err := digestRealm(c)
		if err != nil {
			return err
		}
		dp := digestPassword(u.Name, realm, pw)
		var x []byte
		if u.Admin {
			x, err = c.Invoke(authClass, "SetAdminAclEntryEx", nil, fmt.Sprintf("<h:Username>%s</h:Username><h:DigestPassword>%s</h:DigestPassword>", xmlEsc(u.Name), dp))
		} else {
			x, err = c.Invoke(authClass, "UpdateUserAclEntryEx", nil, fmt.Sprintf("<h:Handle>%s</h:Handle><h:DigestUsername>%s</h:DigestUsername><h:DigestPassword>%s</h:DigestPassword><h:AccessPermission>%d</h:AccessPermission>%s",
				u.Handle, xmlEsc(u.Name), dp, u.AccessN, realmsXML(u.Realms)))
		}
		if err != nil {
			return fmt.Errorf("set password: %w", err)
		}
		if rv := wsman.ReturnValue(x); rv != 0 {
			return fmt.Errorf("set password: ReturnValue %d", rv)
		}
		fmt.Println("password changed")
		return nil
	}
	return usage
}

// digestRealm reads the AMT digest realm (AMT_GeneralSettings.DigestRealm).
func digestRealm(c *wsman.Client) (string, error) {
	gs, err := one(c, gsClass)
	if err != nil {
		return "", err
	}
	r := wsman.FieldValue(gs, "DigestRealm")
	if r == "" {
		return "", errors.New("AMT_GeneralSettings has no DigestRealm")
	}
	return r, nil
}
