package cookiecracker

import (
	"fmt"
	"net/url"
	"sort"
	"sync"
)

// Browser is a source of cookies for a single installed browser. Implementations
// live in subpackages (e.g. the firefox package) and register themselves so
// AllCookies can fan out across every available browser.
type Browser interface {
	// Name is a stable identifier, e.g. "firefox".
	Name() string
	// Cookies returns all cookies the browser exposes.
	Cookies() ([]Cookie, error)
	// CookiesForURL returns the cookies that apply to u.
	CookiesForURL(u *url.URL) ([]Cookie, error)
}

var (
	registryMu sync.RWMutex
	registry   = map[string]func() (Browser, error){}
)

// Register makes a browser implementation available to AllCookies and Open.
// factory is called lazily so that constructing a Browser (which may touch the
// filesystem) only happens on demand. It is intended to be called from a
// subpackage's init.
func Register(name string, factory func() (Browser, error)) {
	registryMu.Lock()
	defer registryMu.Unlock()
	registry[name] = factory
}

// Registered returns the names of all registered browsers, sorted.
func Registered() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	names := make([]string, 0, len(registry))
	for name := range registry {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Open constructs the registered browser with the given name.
func Open(name string) (Browser, error) {
	registryMu.RLock()
	factory, ok := registry[name]
	registryMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("cookiecracker: no browser registered as %q", name)
	}
	return factory()
}

// AllCookies gathers cookies from every registered browser that can be opened.
// Browsers that fail to open or read are skipped; the first such error is
// returned alongside whatever cookies were collected, so callers can choose to
// treat partial results as success.
func AllCookies() ([]Cookie, error) {
	var (
		all      []Cookie
		firstErr error
	)
	for _, name := range Registered() {
		b, err := Open(name)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		cs, err := b.Cookies()
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		all = append(all, cs...)
	}
	return all, firstErr
}
