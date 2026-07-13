// Command dump prints the cookies cookiecracker extracts from a local browser
// profile, optionally filtered to a URL, and shows the Cookie header a request
// to that URL would carry.
//
// Usage:
//
//	go run ./examples/dump                                  # all Firefox cookies
//	go run ./examples/dump -browser chrome -url https://github.com
//	go run ./examples/dump -url https://github.com          # Firefox, URL-filtered
//	go run ./examples/dump -browser chrome -list-profiles   # list Chrome profiles
//	go run ./examples/dump -browser chrome -profile "Profile 3" -url https://meet.google.com
//	COOKIECRACKER_FIREFOX_ROOT=/path go run ./examples/dump -url https://github.com
//
// With no -profile, chromium browsers auto-select the most-recently-active
// profile (the one you're currently browsing in); -list-profiles shows the
// choices, most-recent first.
//
// Note: modern Windows Chrome/Edge use App-Bound Encryption (v20); -browser
// chrome will report that it needs a Windows-side helper (not yet supported).
package main

import (
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"time"

	"github.com/ChristopherDavenport/cookiecracker"
	"github.com/ChristopherDavenport/cookiecracker/chromium"
	"github.com/ChristopherDavenport/cookiecracker/firefox"
)

func main() {
	browser := flag.String("browser", "firefox", "browser: firefox|chrome|edge|chromium|brave")
	target := flag.String("url", "", "only show cookies applicable to this URL")
	root := flag.String("root", "", "profile root dir (overrides auto-detect and env)")
	profile := flag.String("profile", "", `profile name (e.g. "Profile 3"); default = most-recently-active`)
	list := flag.Bool("list-profiles", false, "list available profiles for the browser and exit")
	showValues := flag.Bool("values", false, "print cookie values (sensitive!)")
	flag.Parse()

	if *list {
		if err := listProfiles(*browser, *root); err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			os.Exit(1)
		}
		return
	}

	b, label, err := open(*browser, *root, *profile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
	fmt.Fprintf(os.Stderr, "browser: %s (%s)\n", *browser, label)

	var (
		cookies []cookiecracker.Cookie
		u       *url.URL
	)
	if *target != "" {
		u, err = url.Parse(*target)
		if err != nil {
			fmt.Fprintln(os.Stderr, "bad -url:", err)
			os.Exit(1)
		}
		cookies, err = b.CookiesForURL(u)
	} else {
		cookies, err = b.Cookies()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}

	sort.Slice(cookies, func(i, j int) bool {
		if cookies[i].Domain != cookies[j].Domain {
			return cookies[i].Domain < cookies[j].Domain
		}
		return cookies[i].Name < cookies[j].Name
	})

	for _, c := range cookies {
		val := ""
		if *showValues {
			val = " = " + c.Value
		}
		fmt.Printf("%-40s %-30s%s\n", c.Domain, c.Name, val)
	}
	fmt.Fprintf(os.Stderr, "\n%d cookie(s)\n", len(cookies))

	if u != nil {
		fmt.Fprintln(os.Stderr, "\nCookie header:")
		fmt.Println(cookiecracker.Header(cookies, u))
	}
}

// open constructs the requested browser and returns it plus a human-readable
// label describing the resolved profile.
func open(browser, root, profile string) (cookiecracker.Browser, string, error) {
	if browser == "firefox" {
		var opts []firefox.Option
		if root != "" {
			opts = append(opts, firefox.WithRoot(root))
		}
		if profile != "" {
			p, err := firefoxProfileByName(profile, opts)
			if err != nil {
				return nil, "", err
			}
			return firefox.FromProfile(p), p.Path, nil
		}
		ff, err := firefox.New(opts...)
		if err != nil {
			return nil, "", err
		}
		return ff, ff.Profile().Path, nil
	}

	v, ok := chromium.VariantByName(browser)
	if !ok {
		return nil, "", fmt.Errorf("unknown browser %q (want firefox|chrome|edge|chromium|brave)", browser)
	}
	var opts []chromium.Option
	if root != "" {
		opts = append(opts, chromium.WithRoot(root))
	}
	if profile != "" {
		opts = append(opts, chromium.WithProfile(profile))
	}
	ch, err := chromium.New(v, opts...)
	if err != nil {
		return nil, "", err
	}
	return ch, fmt.Sprintf("%s: %s", ch.Profile().Name, ch.Profile().Path), nil
}

// firefoxProfileByName finds a Firefox profile by its profiles.ini name.
func firefoxProfileByName(name string, opts []firefox.Option) (firefox.Profile, error) {
	profiles, err := firefox.Profiles(opts...)
	if err != nil {
		return firefox.Profile{}, err
	}
	for _, p := range profiles {
		if p.Name == name {
			return p, nil
		}
	}
	return firefox.Profile{}, fmt.Errorf("firefox profile %q not found", name)
}

// listProfiles prints the profiles available for the browser, most-recently
// active first (chromium) or in profiles.ini order (firefox).
func listProfiles(browser, root string) error {
	if browser == "firefox" {
		var opts []firefox.Option
		if root != "" {
			opts = append(opts, firefox.WithRoot(root))
		}
		profiles, err := firefox.Profiles(opts...)
		if err != nil {
			return err
		}
		for _, p := range profiles {
			marker := ""
			if p.IsDefault {
				marker = " (default)"
			}
			fmt.Printf("%-28s last active %s%s\n    %s\n", p.Name, modTime(p.CookieDB()), marker, p.Path)
		}
		return nil
	}

	v, ok := chromium.VariantByName(browser)
	if !ok {
		return fmt.Errorf("unknown browser %q (want firefox|chrome|edge|chromium|brave)", browser)
	}
	var opts []chromium.Option
	if root != "" {
		opts = append(opts, chromium.WithRoot(root))
	}
	profiles, err := chromium.Profiles(v, opts...)
	if err != nil {
		return err
	}
	for i, p := range profiles {
		when := "unknown"
		if t, ok := p.CookieDBModTime(); ok {
			when = t.Format("2006-01-02 15:04:05")
		}
		marker := ""
		if i == 0 {
			marker = " <- default (most recent)"
		}
		fmt.Printf("%-28s last active %s%s\n    %s\n", p.Name, when, marker, p.Path)
	}
	return nil
}

// modTime formats the modification time of path, or "unknown".
func modTime(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "unknown"
	}
	return info.ModTime().Format(time.DateTime)
}
