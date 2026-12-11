package advisory

import (
	"fmt"
	"slices"
)

// A detection template names a product by its own title ("Nginx Default
// Test", "Jenkins API"), which is not the name a header or a technology gives
// it. The template states the vendor:product it detects (Service.NVD, from its
// cpe or its metadata); when a service of the same listener is that product
// (the advisory index's product map gives its vendor:product), the template's
// name is evidence on that service, not a row of its own. A template that
// states none stays a row of its own.

// productCPEs are the vendor:product keys the index's product map gives a name
// azhaq reports.
func productCPEs(product string) []string {
	ix, err := Builtin()
	if err != nil || ix == nil {
		return nil
	}
	return ix.CPEs(product)
}

// isProduct says svc is the product the vendor:product nvd names: by the
// product map, or by the vendor:product a template of its own stated.
func isProduct(svc Service, nvd string) bool {
	if svc.NVD != "" {
		return svc.NVD == nvd
	}
	for _, c := range productCPEs(svc.Product) {
		if c == nvd {
			return true
		}
	}
	return false
}

// templateLine is a template's name as evidence on another row: what it is
// called, the template, and the version it states when it states one, said
// outright when that is not the row's.
func templateLine(t Service, rowVersion string) string {
	s := fmt.Sprintf("%s (%s)", t.Product, t.Banner)
	switch {
	case t.Version == "":
	case rowVersion == "" || refines(rowVersion, t.Version) || refines(t.Version, rowVersion):
		s += " states version " + t.Version
	default:
		s += fmt.Sprintf(" states version %s, which differs from the row's %s", t.Version, rowVersion)
	}
	return s
}

// noteTemplate adds what lose, a service a detection template named, says to
// win, the service of the same product that stays: the template's name as
// evidence, and what the template stated as the version, kept apart when it is
// another one. It does nothing for a row no template named, and for the row of
// the same template.
func noteTemplate(win *Service, lose Service) {
	for _, l := range lose.Templates {
		if !slices.Contains(win.Templates, l) {
			win.Templates = append(win.Templates, l)
		}
	}
	if lose.Template == "" || lose.Template == win.Template {
		return
	}
	if line := templateLine(lose, win.Version); !slices.Contains(win.Templates, line) {
		win.Templates = append(win.Templates, line)
	}
	if lose.Version != "" && win.Version != "" && !refines(win.Version, lose.Version) && !refines(lose.Version, win.Version) &&
		!slices.Contains(win.AlsoSeen, lose.Version) {
		win.AlsoSeen = append(win.AlsoSeen, lose.Version)
	}
}

// foldTemplates puts each service a detection template named into the service
// of its listener that is the product the template states, when there is one:
// that service stays, with the template's name as evidence, and the version the
// template stated if it had none. Where several are that product, a service no
// template named comes first.
func foldTemplates(all []Service, addrs map[string]string) []Service {
	any := false
	for _, s := range all {
		any = any || s.Template != "" && s.NVD != ""
	}
	if !any {
		return all
	}
	listenerOf := listenerFn(addrs)
	drop := make([]bool, len(all))
	for i, t := range all {
		if t.Template == "" || t.NVD == "" {
			continue
		}
		at := -1
		for j, e := range all {
			if j == i || drop[j] || listenerOf(e) != listenerOf(t) || !isProduct(e, t.NVD) || identity(e.Product) == identity(t.Product) {
				continue
			}
			if at < 0 || all[at].Template != "" && e.Template == "" {
				at = j
			}
		}
		if at < 0 {
			continue
		}
		e := &all[at]
		noteTemplate(e, t)
		if e.Version == "" && t.Version != "" {
			// What the template stated is the version, and its answer the proof.
			e.Version, e.Banner, e.Source, e.From, e.ObservedAt = t.Version, t.Banner, SourceDetect, t.From, t.ObservedAt
		} else if t.Version != "" && refines(t.Version, e.Version) && !refines(e.Version, t.Version) {
			e.Version, e.Banner, e.Source, e.From, e.ObservedAt = t.Version, t.Banner, SourceDetect, t.From, t.ObservedAt
		}
		e.Origin = firstNonEmpty(e.Origin, t.Origin)
		drop[i] = true
	}
	var out []Service
	for i, s := range all {
		if !drop[i] {
			out = append(out, s)
		}
	}
	return out
}
