package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/saltbe-dev/gunter/internal/fsutil"
	"github.com/saltbe-dev/gunter/internal/state"
	"github.com/saltbe-dev/gunter/internal/termsafe"
	"github.com/saltbe-dev/gunter/internal/vendor"
	"github.com/saltbe-dev/gunter/knowledge"
)

const vendorUsage = `usage:
  gunter vendor new NAME --domain DOMAIN
  gunter vendor list
  gunter vendor prompt ID            knowledge pack + items still to check, for the CLI session
  gunter vendor set ID ITEM STATUS [--url URL --quote TEXT] [--summary TEXT]
  gunter vendor import ID FILE       merge the session's findings (gunter-vendor/1)
  gunter vendor report ID [--format md|json] [--out FILE]`

func cmdVendor(home state.Home, args []string, out, stderr io.Writer) error {
	if len(args) == 0 {
		return errors.New(vendorUsage)
	}
	st := vendor.Store{Dir: home.VendorsDir()}
	now := time.Now().UTC()
	switch args[0] {
	case "new":
		fs := flag.NewFlagSet("vendor new", flag.ContinueOnError)
		fs.SetOutput(stderr)
		domain := fs.String("domain", "", "the vendor's main domain")
		name, rest := "", args[1:]
		if len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
			name, rest = rest[0], rest[1:]
		}
		if err := fs.Parse(rest); err != nil {
			return err
		}
		if name == "" && fs.NArg() > 0 {
			name = fs.Arg(0)
		}
		a, err := vendor.New(name, *domain, now)
		if err != nil {
			return err
		}
		if _, err := st.Load(a.Slug); err == nil {
			return fmt.Errorf("assessment %s already exists", a.Slug)
		}
		if err := home.Init(); err != nil {
			return err
		}
		if err := st.Save(a); err != nil {
			return err
		}
		fmt.Fprintf(out, "Assessment %s created: %d items, all not verified.\nNext: gunter vendor prompt %s (give it to your CLI session).\n", a.Slug, len(a.Items), a.Slug)
		return nil
	case "list":
		all, err := st.List()
		if err != nil {
			return err
		}
		if len(all) == 0 {
			fmt.Fprintln(out, "No vendor assessments. Start one with: gunter vendor new NAME --domain DOMAIN")
		}
		for _, a := range all {
			s := a.Summarize()
			fmt.Fprintf(out, "%-24s %-28s evidence %3.0f%%  concerns %d  updated %s\n", a.Slug, termsafe.Clean(a.Domain, 28), s.Coverage, len(s.Concerns), a.Updated.Format("2006-01-02"))
		}
		return nil
	}
	if len(args) < 2 {
		return errors.New(vendorUsage)
	}
	a, err := st.Load(args[1])
	if err != nil {
		return err
	}
	switch args[0] {
	case "prompt":
		pack, _ := knowledge.Get("vendor-due-diligence")
		fmt.Fprint(out, a.Prompt(pack))
		return nil
	case "set":
		fs := flag.NewFlagSet("vendor set", flag.ContinueOnError)
		fs.SetOutput(stderr)
		u := fs.String("url", "", "public https link")
		q := fs.String("quote", "", "what the page says")
		sum := fs.String("summary", "", "short summary")
		if len(args) < 4 {
			return errors.New(vendorUsage)
		}
		if err := fs.Parse(args[4:]); err != nil {
			return err
		}
		item := map[string]any{"id": args[2], "status": args[3], "summary": *sum}
		if *u != "" {
			item["evidence"] = []map[string]string{{"url": *u, "quote": *q, "accessed": now.Format("2006-01-02")}}
		}
		b, _ := json.Marshal(map[string]any{"format": vendor.Format, "items": []any{item}})
		return vendorImport(st, a, b, now, out)
	case "import":
		if len(args) != 3 {
			return errors.New(vendorUsage)
		}
		b, err := fsutil.ReadFileLimit(args[2], 4<<20)
		if err != nil {
			return err
		}
		return vendorImport(st, a, b, now, out)
	case "report":
		fs := flag.NewFlagSet("vendor report", flag.ContinueOnError)
		fs.SetOutput(stderr)
		format := fs.String("format", "md", "md or json")
		file := fs.String("out", "", "write to FILE instead of stdout")
		if err := fs.Parse(args[2:]); err != nil {
			return err
		}
		var b []byte
		switch *format {
		case "md":
			b = []byte(a.Markdown())
		case "json":
			b, _ = json.MarshalIndent(struct {
				*vendor.Assessment
				Summary vendor.Summary `json:"summary"`
			}{a, a.Summarize()}, "", "  ")
			b = append(b, '\n')
		default:
			return errors.New("--format must be md or json")
		}
		if *file != "" {
			if err := os.WriteFile(*file, b, 0o644); err != nil {
				return err
			}
			fmt.Fprintf(out, "Report written to %s\n", *file)
			return nil
		}
		_, err := out.Write(b)
		return err
	}
	return errors.New(vendorUsage)
}

func vendorImport(st vendor.Store, a *vendor.Assessment, b []byte, now time.Time, out io.Writer) error {
	warnings, err := a.Import(b, now)
	if err != nil {
		return err
	}
	if err := st.Save(a); err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(out, "warning:", termsafe.Clean(w, 200))
	}
	s := a.Summarize()
	fmt.Fprintf(out, "Saved. Evidence for %.0f%% of the applicable items, %d concerns, %d not verified.\n", s.Coverage, len(s.Concerns), len(s.Missing))
	return nil
}
