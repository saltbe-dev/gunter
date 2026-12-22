package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/intel"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
)

func cmdIntel(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: gunter intel status|update|install|check|trust|keygen|sign|free-channel")
	}
	st := theIntel(home)
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("intel "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	switch sub {
	case "status":
		in := st.Status()
		switch {
		case in.Error != "":
			fmt.Fprintf(out, "Gunter Intel: REJECTED local copy, not used: %s\n", termsafe.Clean(in.Error, 300))
		case !in.Installed:
			fmt.Fprintln(out, "Gunter Intel: no list installed (run gunter intel update)")
		default:
			fmt.Fprintf(out, "Gunter Intel: version %d, channel %s, %d entries, generated %s, installed %s\n",
				in.Version, in.Channel, in.Entries, in.Generated.Format(time.RFC3339), in.Since.Format(time.RFC3339))
			if in.Source != "" {
				fmt.Fprintf(out, "source: %s\n", termsafe.Clean(in.Source, 300))
			}
		}
		return nil
	case "update":
		u := fs.String("url", envOr("GUNTER_INTEL_URL", intel.DefaultURL), "list URL (signature at URL.minisig)")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		l, changed, err := st.Update(ctx, nil, *u)
		if err != nil {
			if in := st.Status(); in.Installed {
				fmt.Fprintf(out, "Update failed; keeping local version %d.\n", in.Version)
			}
			return err
		}
		reportInstall(out, l, changed)
		return nil
	case "install":
		if len(rest) != 2 {
			return errors.New("usage: gunter intel install LIST SIG")
		}
		list, err := fsutil.ReadFileLimit(rest[0], intel.MaxListBytes)
		if err != nil {
			return err
		}
		sig, err := fsutil.ReadFileLimit(rest[1], 4096)
		if err != nil {
			return err
		}
		l, changed, err := st.Install(list, string(sig), "file:"+rest[0])
		if err != nil {
			return err
		}
		reportInstall(out, l, changed)
		return nil
	case "check":
		name := fs.String("name", "", "server name (serverInfo.name)")
		u := fs.String("url", "", "server URL")
		pkg := fs.String("package", "", "ECOSYSTEM:NAME[@VERSION]")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		ix, err := st.Index()
		if err != nil {
			return err
		}
		if ix == nil {
			return errors.New("no Gunter Intel list installed")
		}
		var hits []intel.Entry
		if *pkg != "" {
			eco, nv, ok := strings.Cut(*pkg, ":")
			if !ok {
				return errors.New("--package must be ECOSYSTEM:NAME[@VERSION]")
			}
			n, v := nv, ""
			if i := strings.LastIndex(nv, "@"); i > 0 {
				n, v = nv[:i], nv[i+1:]
			}
			hits = append(hits, ix.MatchPackage(eco, n, v)...)
		}
		if *name != "" || *u != "" || fs.NArg() > 0 {
			hits = append(hits, ix.MatchServer(intel.Identity{Name: *name, URL: *u, Command: fs.Args()})...)
		}
		if len(hits) == 0 {
			fmt.Fprintln(out, "Not listed.")
			return nil
		}
		for _, h := range hits {
			fmt.Fprintf(out, "LISTED %s %s %s: %s (evidence: %s)\n", h.ID, h.Severity, h.Type, termsafe.Clean(h.Description, 200), termsafe.Clean(h.Source, 200))
		}
		return errors.New("listed in Gunter Intel")
	case "trust":
		if len(rest) != 1 {
			return errors.New("usage: gunter intel trust KEY.pub")
		}
		b, err := fsutil.ReadFileLimit(rest[0], 4096)
		if err != nil {
			return err
		}
		k, err := intel.ParsePublicKey(string(b))
		if err != nil {
			return err
		}
		old, _ := fsutil.ReadFileLimit(st.KeysPath(), 64<<10)
		line := "untrusted comment: minisign public key " + k.IDString() + "\n" + lastLine(string(b)) + "\n"
		if strings.Contains(string(old), lastLine(string(b))) {
			fmt.Fprintf(out, "Key %s already trusted.\n", k.IDString())
			return nil
		}
		if err := fsutil.WriteFileAtomic(st.KeysPath(), append(old, line...)); err != nil {
			return err
		}
		fmt.Fprintf(out, "Trusting Gunter Intel key %s.\n", k.IDString())
		return nil
	case "keygen":
		prefix := fs.String("out", "", "write PREFIX.pub and PREFIX.key")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *prefix == "" {
			return errors.New("usage: gunter intel keygen --out PREFIX")
		}
		for _, p := range []string{*prefix + ".pub", *prefix + ".key"} {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("%s exists", p)
			}
		}
		pub, sec, err := intel.GenerateKey()
		if err != nil {
			return err
		}
		if err := fsutil.WriteFileAtomic(*prefix+".key", []byte(sec)); err != nil {
			return err
		}
		if err := os.WriteFile(*prefix+".pub", []byte(pub), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "Wrote %s.pub and %s.key (keep the .key offline).\n", *prefix, *prefix)
		return nil
	case "sign":
		key := fs.String("key", "", "secret key file")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if *key == "" || fs.NArg() != 1 {
			return errors.New("usage: gunter intel sign --key KEY LIST")
		}
		kb, err := fsutil.ReadFileLimit(*key, 4096)
		if err != nil {
			return err
		}
		if err := fsutil.CheckPrivate(*key); err != nil {
			return err
		}
		k, err := intel.ParseSecretKey(string(kb))
		if err != nil {
			return err
		}
		list, err := fsutil.ReadFileLimit(fs.Arg(0), intel.MaxListBytes)
		if err != nil {
			return err
		}
		l, err := intel.Parse(list)
		if err != nil {
			return err
		}
		sig := intel.Sign(k, list, intel.TrustedCommentFor(l, fs.Arg(0)))
		if err := os.WriteFile(fs.Arg(0)+".minisig", []byte(sig), 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "Signed %s (version %d, %d entries).\n", fs.Arg(0), l.Version, len(l.Entries))
		return nil
	case "free-channel":
		in := fs.String("in", "", "full list")
		outPath := fs.String("out", "", "free channel list to write")
		if err := fs.Parse(rest); err != nil {
			return err
		}
		b, err := fsutil.ReadFileLimit(*in, intel.MaxListBytes)
		if err != nil {
			return err
		}
		full, err := intel.Parse(b)
		if err != nil {
			return err
		}
		free := intel.FreeChannel(full, time.Now().UTC())
		data, err := intel.Marshal(free)
		if err != nil {
			return err
		}
		if err := os.WriteFile(*outPath, data, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(out, "Free channel: %d of %d entries.\n", len(free.Entries), len(full.Entries))
		return nil
	}
	return fmt.Errorf("unknown intel command %q", termsafe.Clean(sub, 40))
}

func reportInstall(out io.Writer, l *intel.List, changed bool) {
	if changed {
		fmt.Fprintf(out, "Installed Gunter Intel version %d (%s, %d entries).\n", l.Version, l.Channel, len(l.Entries))
	} else {
		fmt.Fprintf(out, "Gunter Intel version %d is already installed.\n", l.Version)
	}
}

func lastLine(s string) string {
	ls := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(ls[len(ls)-1])
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
