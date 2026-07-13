// Command dump prints the cookies cookiecracker extracts from a local browser
// profile, optionally filtered to a URL, and shows the Cookie header a request
// to that URL would carry.
//
// Usage:
//
//	go run ./examples/dump                                  # all Firefox cookies
//	go run ./examples/dump -browser chrome -url https://github.com
//	go run ./examples/dump -url https://github.com          # Firefox, URL-filtered
//	COOKIECRACKER_FIREFOX_ROOT=/path go run ./examples/dump -url https://github.com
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

	"github.com/ChristopherDavenport/cookiecracker"
	"github.com/ChristopherDavenport/cookiecracker/chromium"
	"github.com/ChristopherDavenport/cookiecracker/firefox"
)

func main() {
	browser := flag.String("browser", "firefox", "browser: firefox|chrome|edge|chromium|brave")
	target := flag.String("url", "", "only show cookies applicable to this URL")
	root := flag.String("root", "", "profile root dir (overrides auto-detect and env)")
	showValues := flag.Bool("values", false, "print cookie values (sensitive!)")
	flag.Parse()

	b, label, err := open(*browser, *root)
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
func open(browser, root string) (cookiecracker.Browser, string, error) {
	if browser == "firefox" {
		var opts []firefox.Option
		if root != "" {
			opts = append(opts, firefox.WithRoot(root))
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
	ch, err := chromium.New(v, opts...)
	if err != nil {
		return nil, "", err
	}
	return ch, ch.Profile().Path, nil
}
