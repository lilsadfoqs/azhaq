package main

import (
	"fmt"
	"os"
	"text/tabwriter"
)

func reportWrite(_ int, err error) { must(err) }

func printReport() {
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	defer func() {
		n := 0
		for _, r := range rec.Runs {
			if r.Cached {
				n++
			}
		}
		if n > 0 {
			fmt.Printf("\n%d reference runs replayed from today's (their times are that run's); -fresh runs them again\n", n)
		}
	}()
	printSet(w, "default flags", &rec.profileSet)
	if rec.Polite != nil {
		printSet(w, fmt.Sprintf("polite (HTTP %s/s, DNS %s/s, ports %s/s)", politeHTTP, politeDNS, politePort), rec.Polite)
	}
	if d := rec.Dropin; d != nil {
		reportWrite(fmt.Fprintf(w, "\ndrop-in and exports\tresult\n"))
		reportWrite(fmt.Fprintf(w, "azhaq crawl, Juice Shop routes its pages and scripts name\t%d/%d (+%d of %d only the full map reaches)\n", d.CrawlKnown, d.CrawlOf, d.CrawlMapFound, d.CrawlMapOnly))
		reportWrite(fmt.Fprintf(w, "azhaq probe -json on stdin\t%d of 2, httpx fields %v\n", d.ProbeRows, d.ProbeFields))
		reportWrite(fmt.Fprintf(w, "OpenAPI export, VAmPI / crAPI paths\t%d/12, %d/40\n", d.OpenAPIVampi, d.OpenAPICrapi))
		reportWrite(fmt.Fprintf(w, "targets, HTML report\t%d, %d bytes\n", d.Targets, d.HTMLBytes))
	}
	if x := rec.Exposure; x != nil {
		printExposure(w, x)
	}
	if s := rec.Scale; s != nil {
		reportWrite(fmt.Fprintf(w, "\nscale (juice-shop, %d URLs in one run)\tURLs as one run\tdetail\n", s.URLs))
		reportWrite(fmt.Fprintf(w, "-max-requests %d, resumed\t%v\t%d processes, at most %d requests received from one, %d in all (one run %d)\n", s.Budget, s.BudgetSame, s.Processes, s.MostReceived, s.AllReceived, s.OneReceived))
		reportWrite(fmt.Fprintf(w, "kill -9, resumed\t%v\tkilled after %.1fs\n", s.KilledSame, s.KilledAfter))
		reportWrite(fmt.Fprintf(w, "two workers\t%v\t%d tasks on the workers, %.1fs (one process %.1fs)\n", s.WorkersSame, s.WorkerTasks, s.Seconds, s.OneSeconds))
	}
	if cl := rec.Claims; cl != nil {
		reportWrite(fmt.Fprintf(w, "\nclaims (%.0fs)\tpace\tsummary\tledger\tcounter\tpass\n", cl.Seconds))
		for _, r := range cl.Rows {
			reportWrite(fmt.Fprintf(w, "%s\t%s\t%d\t%d\t%d\t%v\n", r.Case, r.Pace, r.Summary, r.Ledger, r.Counter, r.Pass))
		}
	}
	if l := rec.Lab; l != nil && l.NotRun != "" {
		reportWrite(fmt.Fprintf(w, "\nDNS lab (%s)\t%s\n", labDomain, l.NotRun))
	}
	if t := rec.Tenants; t != nil {
		reportWrite(fmt.Fprintln(w, "\nroles (multi-tenant fixture)\trows as expected\twrong\textra\tsigned-in logouts\ttime"))
		reportWrite(fmt.Fprintf(w, "anon → member → owner\t%d/%d\t%d\t%d\t%d\t%.1fs\n", t.Matched, t.Expected, len(t.Wrong), len(t.Extra), t.Logouts, t.Seconds))
	}
	must(w.Flush())
	for _, ps := range []*profileSet{&rec.profileSet, rec.Polite} {
		if ps != nil && ps.Probe != nil && len(ps.Probe.Disagree) > 0 {
			fmt.Printf("\nprobe differences (azhaq/httpx), %s\n", ps.Probe.Profile)
			for _, d := range ps.Probe.Disagree {
				fmt.Printf("  %s\n", d)
			}
		}
	}
	fmt.Println("\nchecks")
	pass, skipped := 0, 0
	for _, c := range rec.Checks {
		mark := "PASS"
		if c.Skipped {
			mark = "SKIP"
			skipped++
		} else if !c.Pass {
			mark = "FAIL"
		} else {
			pass++
		}
		fmt.Printf("  %s  %s  (%s)\n", mark, c.Name, c.Detail)
	}
	fmt.Printf("\n%d of %d checks pass\n", pass, len(rec.Checks))
	if skipped > 0 {
		fmt.Printf("%d not run\n", skipped)
	}
	for _, r := range rec.Runs {
		if r.Error != "" {
			fmt.Printf("  note: %s on %s (%s): %s\n", r.Tool, r.Target, r.Profile, r.Error)
		}
	}
}

// printSet prints the comparison rows of one profile.
func printSet(w *tabwriter.Writer, title string, ps *profileSet) {
	if len(ps.Apps) > 0 {
		reportWrite(fmt.Fprintf(w, "\n== %s ==\napps\tazhaq routes\tknown\tshell\ttime\tRSS\tkatana routes\tknown\tshell\ttime\tRSS\n", title))
		for _, a := range ps.Apps {
			if a.Crawl != nil && a.CrawlKatana != nil {
				reportWrite(fmt.Fprintf(w, "%s (crawl)\t%d\t%s\t%d\t%.1fs\t%.0fMB\t%d\t%s\t%d\t%.1fs\t%.0fMB\n", a.Name,
					a.Crawl.Routes, known(*a.Crawl), a.Crawl.Shell, a.Crawl.Seconds, a.Crawl.RSSMB,
					a.CrawlKatana.Routes, known(*a.CrawlKatana), a.CrawlKatana.Shell, a.CrawlKatana.Seconds, a.CrawlKatana.RSSMB))
			}
			if a.Azhaq.TruthOf > 0 {
				reportWrite(fmt.Fprintf(w, "%s (run)\t%d\t%s\t%d\t%.1fs\t%.0fMB\t%d\t%s\t%d\t%.1fs\t%.0fMB\n", a.Name,
					a.Azhaq.Routes, known(a.Azhaq), a.Azhaq.Shell, a.Azhaq.Seconds, a.Azhaq.RSSMB,
					a.Katana.Routes, known(a.Katana), a.Katana.Shell, a.Katana.Seconds, a.Katana.RSSMB))
			}
		}
		for _, a := range ps.Apps {
			if c := a.RunCPU; c != nil && c.Runs > 0 {
				reportWrite(fmt.Fprintf(w, "\nrun, CPU (%s)\tazhaq\tkatana -jc -jsl\n", a.Name))
				reportWrite(fmt.Fprintf(w, "CPU seconds\t%.2f\t%.2f\n", c.AzhaqCPU, c.KatanaCPU))
				reportWrite(fmt.Fprintf(w, "time\t%.1fs\t%.1fs\n", c.AzhaqWall, c.KatanaWall))
				for _, b := range c.Also {
					if b.Ref == c.Before {
						reportWrite(fmt.Fprintf(w, "time at %s\t%.1fs\t\n", b.Ref, b.Wall))
					}
				}
			}
			if c := a.RunCPU; c != nil && len(c.Stages) > 0 {
				reportWrite(fmt.Fprintf(w, "\nrun, where the time goes (%s)\trequests\ttime\n", a.Name))
				reportWrite(fmt.Fprintf(w, "azhaq, the whole run\t%d\t%.1fs\n", c.Requests, c.AzhaqWall))
				for _, st := range c.Stages {
					reportWrite(fmt.Fprintf(w, "azhaq, %s (first to last)\t%d\t%.1fs\n", st.Collector, st.Requests, st.Seconds))
				}
				for _, r := range c.Replay {
					reportWrite(fmt.Fprintf(w, "the app alone, the run's GETs %d at a time\t%d\t%.1fs\n", r.Flight, r.Answered, r.Seconds))
				}
			}
			if c := a.RunCPU; c != nil && len(c.Parts) > 0 {
				reportWrite(fmt.Fprintf(w, "\nrun, what the checks add (%s)\trequests\ttime\tresults\tfindings\tidentifications\tleads\n", a.Name))
				for _, p := range c.Parts {
					reportWrite(fmt.Fprintf(w, "%s\t%d\t%.1fs\t%d\t%d\t%d\t%d\n", partName(p), p.Requests, p.Seconds, p.Results, p.Findings, p.Identifications, p.Leads))
				}
			}
			if h := a.SlowHost; h != nil && h.Wall > 0 {
				reportWrite(fmt.Fprintf(w, "\nrun, a host that answers in %d ms\ttime\trequests\n", h.AnswerMS))
				reportWrite(fmt.Fprintf(w, "azhaq\t%.1fs\t%d\n", h.Wall, h.Requests))
				for _, b := range h.Also {
					reportWrite(fmt.Fprintf(w, "azhaq at %s\t%.1fs\t%d\n", b.Ref, b.Wall, b.Requests))
				}
			}
			if d := a.Planted; d != nil && len(d.Runs) > 0 {
				printPlanted(w, d)
			}
			if b := a.Browser; b != nil {
				reportWrite(fmt.Fprintf(w, "\nwith a browser (%s)\troutes\tknown\tshell\ttime\tRSS\n", a.Name))
				reportWrite(fmt.Fprintf(w, "azhaq -browser\t%d\t%s\t%d\t%.1fs\t%.0fMB\n", b.Azhaq.Routes, known(b.Azhaq), b.Azhaq.Shell, b.Azhaq.Seconds, b.Azhaq.RSSMB))
				stopped := ""
				if b.KatanaStopped {
					stopped = " (stopped)"
				}
				reportWrite(fmt.Fprintf(w, "katana -headless\t%d\t%s\t%d\t%.1fs%s\t%.0fMB\n", b.Katana.Routes, known(b.Katana), b.Katana.Shell, b.Katana.Seconds, stopped, b.Katana.RSSMB))
			}
			if r := a.Roles; r != nil {
				reportWrite(fmt.Fprintf(w, "\nroles (%s)\tendpoints that differ\texpected 401 → 200\ttime\n", a.Name))
				reportWrite(fmt.Fprintf(w, "anon → user (token)\t%d\t%d/%d\t%.1fs\n", r.Rows, len(r.Found), len(r.Expected), r.Seconds))
				reportWrite(fmt.Fprintf(w, "anon → user (-role-login)\t%d\t%d/%d\t%.1fs\n", r.ChromeRows, len(r.ChromeFound), len(r.Expected), r.ChromeSecs))
			}
			if f := a.Ffuf; f != nil {
				reportWrite(fmt.Fprintf(w, "\nwordlist (%d words)\tazhaq hits\tshell\tffuf -ac hits\tshell\tshared\tffuf time\n", f.Words))
				reportWrite(fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%d\t%.1fs\n", a.Name, f.AzhaqHits, f.AzhaqShell, f.FfufHits, f.FfufShell, f.Shared, f.Seconds))
			}
		}
	}
	if len(ps.Domains) > 0 {
		reportWrite(fmt.Fprintf(w, "\n%s: subs -live\tazhaq live (confirmed)\tazhaq s\tsubfinder | dnsx live (confirmed)\ttime s\tboth\tgaps\n", title))
		for _, d := range ps.Domains {
			reportWrite(fmt.Fprintf(w, "%s\t%d\t%.0f%s\t%d\t%.0f%s\t%d\t%d\n", d.Domain, d.AzhaqLive, d.AzhaqSeconds, mem(d.AzhaqRSS), d.SubfinderLive, d.RefSeconds, mem(d.RefRSS), d.SharedLive, len(d.Gaps)))
		}
		reportWrite(fmt.Fprintln(w, "sources\tsubdomain sources"))
		for _, d := range ps.Domains {
			reportWrite(fmt.Fprintf(w, "%s\t%s\n", d.Domain, d.CT))
		}
	}
	if u := ps.URLs; u != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: urls (%s)\tazhaq\tgau\tgau's in azhaq\tazhaq s\tgau s\n", title, u.Domain))
		reportWrite(fmt.Fprintf(w, "URLs\t%d\t%d\t%d\t%.0f%s\t%.0f%s\n", u.Azhaq, u.Gau, u.Shared, u.AzhaqSecs, mem(u.AzhaqRSS), u.GauSecs, mem(u.RefRSS)))
	}
	if b := ps.Brute; b != nil {
		if b.NotRun != "" {
			reportWrite(fmt.Fprintf(w, "\n%s: DNS brute force (%s)\t%s\n", title, b.Domain, b.NotRun))
		} else {
			reportWrite(fmt.Fprintf(w, "\n%s: DNS brute force (%s)\tazhaq\tdnsx\tshared\tazhaq time\tdnsx time\n", title, b.Domain))
			reportWrite(fmt.Fprintf(w, "%d words\t%d\t%d\t%d\t%.1fs%s\t%.1fs%s\n", b.Words, b.AzhaqFound, b.DnsxFound, b.Shared, b.AzhaqSeconds, mem(b.AzhaqRSS), b.DnsxSeconds, mem(b.RefRSS)))
		}
		if b.WildcardWords > 0 {
			reportWrite(fmt.Fprintf(w, "wildcard zone, %d words, %d real\t%d found, %d fake\t%d unfiltered\t\t\t\n", b.WildcardWords, b.WildcardReal, b.WildcardAzhaq, b.WildcardFake, b.WildcardNoWild))
		}
	}
	if d := ps.DNS; d != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: dns record types\tazhaq\tdnsx\tazhaq time\tdnsx time\tqueries azhaq/dnsx\n", title))
		reportWrite(fmt.Fprintf(w, "%d names\t%d\t%d\t%.1fs%s\t%.1fs%s\t%d / %d\n", d.Names, d.AzhaqOK, d.DnsxOK, d.AzhaqSecs, mem(d.AzhaqRSS), d.DnsxSecs, mem(d.RefRSS), d.AzhaqQ, d.DnsxQ))
	}
	if p := ps.Probe; p != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: probe (%d hosts)\tanswered (confirmed)\tshared\tstatus\ttitle\ttech\tall\tfavicon\tcdn\ttime\n", title, p.Hosts))
		reportWrite(fmt.Fprintf(w, "azhaq\t%d (%d)\t%d\t%d\t%d\t%d\t%d\t%d/%d\t%d/%d\t%.1fs%s\n", p.AzhaqAnswered, p.AzhaqOK, p.Shared, p.Status, p.Title, p.Tech, p.All, p.FaviconAgree, p.FaviconBoth, p.CDNAgree, p.CDNHttpx, p.AzhaqSeconds, mem(p.AzhaqRSS)))
		reportWrite(fmt.Fprintf(w, "httpx\t%d (%d)\t\t\t\t\t\t\t\t%.1fs%s\n", p.HttpxAnswered, p.HttpxOK, p.HttpxSeconds, mem(p.RefRSS)))
	}
	if d := ps.Dirs; d != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: paths (%d words, %d apps)\tazhaq\tffuf -ac\tshared\tfalse positives\ttime\n", title, d.Words, len(d.Apps)))
		reportWrite(fmt.Fprintf(w, "hits\t%d\t%d\t%d\t%d / %d\t%.1fs%s / %.1fs%s\n", d.AzhaqHits, d.FfufHits, d.Shared, d.AzhaqFalse, d.FfufFalse, d.AzhaqSecs, mem(d.AzhaqRSS), d.FfufSecs, mem(d.RefRSS)))
	}
	if f := ps.Fuzz; f != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: fuzz (%d words)\tazhaq hits (confirmed)\tffuf hits (confirmed)\tshared\tazhaq s\tffuf s\tJSON report equal\n", title, f.Words))
		for _, l := range f.Legs {
			eq := "-"
			if l.ReportEqual != nil {
				eq = fmt.Sprint(*l.ReportEqual)
			}
			reportWrite(fmt.Fprintf(w, "%s %s\t%d (%d)\t%d (%d)\t%d\t%.1f%s\t%.1f%s\t%s\n", l.App, l.Variant, l.AzhaqHits, l.AzhaqOK, l.FfufHits, l.FfufOK, l.Shared, l.AzhaqSecs, mem(l.AzhaqRSS), l.FfufSecs, mem(l.RefRSS), eq))
		}
	}
	if p := ps.Params; p != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: parameters (%d pages, %d names)\tazhaq\tarjun\tshared\ttime\n", title, len(p.Pages), p.Words))
		reportWrite(fmt.Fprintf(w, "found\t%d\t%d\t%d\t%.1fs%s / %.1fs%s\n", len(p.Azhaq), len(p.Arjun), p.Shared, p.AzhaqSecs, mem(p.AzhaqRSS), p.ArjunSecs, mem(p.RefRSS)))
		reportWrite(fmt.Fprintf(w, "planted truth (%d)\t%d right, %d wrong\t%d right, %d wrong\t\t\n", p.PlantedTruth, p.AzhaqPlanted, p.AzhaqWrong, p.ArjunPlanted, p.ArjunWrong))
	}
	if p := ps.Ports; p != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: ports (connect)\tazhaq\tnaabu\tconfirmed azhaq / naabu\tazhaq time\tnaabu time\n", title))
		for _, l := range p.Legs {
			reportWrite(fmt.Fprintf(w, "%s %s\t%d\t%d\t%d / %d\t%.1fs%s\t%.1fs%s\n", l.Target, l.Ports, l.Azhaq, l.Naabu, l.AzhaqOK, l.NaabuOK, l.AzhaqSecs, mem(l.AzhaqRSS), l.NaabuSecs, mem(l.RefRSS)))
		}
	}
	if c := ps.Ports; c != nil && c.CPU != nil && !c.CPU.NmapMissing {
		c := c.CPU
		reportWrite(fmt.Fprintf(w, "\n%s: ports, CPU (%s %s, -rate %s)\tazhaq\tnmap -sT\n", title, c.Target, c.Ports, c.Rate))
		reportWrite(fmt.Fprintf(w, "CPU seconds\t%.2f\t%.2f\n", c.AzhaqCPU, c.NmapCPU))
		reportWrite(fmt.Fprintf(w, "time\t%.1fs\t%.1fs\n", c.AzhaqWall, c.NmapWall))
		reportWrite(fmt.Fprintf(w, "open ports\t%d\t%d\n", c.AzhaqOpen, c.NmapOpen))
	}
	if s := ps.Services; s != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: services (%d lab ports)\tazhaq\tnmap -sV\tazhaq time\tnmap time\n", title, s.Ports))
		reportWrite(fmt.Fprintf(w, "named right\t%d\t%d\t%.1fs%s\t%.1fs%s\n", s.AzhaqNamed, s.NmapNamed, s.AzhaqSecs, mem(s.AzhaqRSS), s.NmapSecs, mem(s.RefRSS)))
		reportWrite(fmt.Fprintf(w, "with product and version\t%d\t%d\t\t\n", s.AzhaqVer, s.NmapVer))
	}
	if s := ps.Shots; s != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: screenshots (%d targets)\tazhaq\tgowitness\tazhaq time\tgowitness time\n", title, s.Targets))
		reportWrite(fmt.Fprintf(w, "not blank\t%d\t%d\t%.1fs%s\t%.1fs%s\n", s.AzhaqOK, s.GowitnessOK, s.AzhaqSeconds, mem(s.AzhaqRSS), s.GowitnessSecs, mem(s.RefRSS)))
		if s.GowitnessRequests > 0 {
			reportWrite(fmt.Fprintf(w, "requests to the pages\t%d\t%d\t\t\n", s.AzhaqRequests, s.GowitnessRequests))
		}
	}
	if n := ps.Notify; n != nil {
		reportWrite(fmt.Fprintf(w, "\n%s: notify (%d messages, 2 providers)\tazhaq\tnotify\tazhaq time\tnotify time\n", title, n.Messages))
		reportWrite(fmt.Fprintf(w, "received at the stub\t%d\t%d\t%.1fs%s\t%.1fs%s\n", n.AzhaqOK, n.NotifyOK, n.AzhaqSecs, mem(n.AzhaqRSS), n.NotifySecs, mem(n.RefRSS)))
	}
	must(w.Flush())
}

// mem is a peak for a report cell, " 80MB", or nothing when it was not measured.
func mem(v float64) string {
	if v <= 0 {
		return ""
	}
	return fmt.Sprintf(" %.0fMB", v)
}

func known(s toolScore) string {
	if s.TruthOf == 0 {
		return "-"
	}
	return fmt.Sprintf("%d/%d", s.Truth, s.TruthOf)
}

// partName names a run of runParts by its binary and what its flag turns off.
func partName(p runPart) string {
	switch {
	case p.Ref != "":
		return "azhaq at " + p.Ref + " run"
	case p.Flags == "":
		return "azhaq run"
	case p.Flags == "-no-tech":
		return "azhaq run -no-tech (no product checks)"
	case p.Flags == "-no-paths":
		return "azhaq run -no-paths (no path, product or exposure checks)"
	}
	return "azhaq run " + p.Flags
}
