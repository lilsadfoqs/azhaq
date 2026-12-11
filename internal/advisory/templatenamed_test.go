package advisory

import (
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/types"
)

// byProduct is the services of a listener whose product holds word.
func byProduct(svcs []Service, word string) []Service {
	var out []Service
	for _, s := range svcs {
		if strings.Contains(strings.ToLower(s.Product), word) {
			out = append(out, s)
		}
	}
	return out
}

func jenkinsObs(template map[string]string) []types.StoredObservation {
	return []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://ci.test:8080/", "ip": "10.0.0.5", "tech": []string{"Jenkins:2.138"}}),
		obsOf("azhaq-paths", "detected", map[string]any{"url": "http://ci.test:8080/", "path": "/api/xml", "detected": []map[string]string{template}}),
	}
}

// A template whose own vendor:product is the one the product map gives the
// listener's Jenkins is evidence on that service: its name, its template and
// the version it stated, not a service called "Jenkins API" beside it.
func TestTemplateNamedProductIsEvidenceOnTheListenersService(t *testing.T) {
	obs := jenkinsObs(map[string]string{"product": "Jenkins API", "template": "jenkins-api-panel", "nvd": "jenkins:jenkins", "version": "2.138"})
	for name, list := range map[string][]Service{"any version": ServicesAnyVersion(obs), "with a version": Services(obs)} {
		got := byProduct(list, "jenkins")
		if len(got) != 1 {
			t.Fatalf("%s: %d services for Jenkins, want 1: %+v", name, len(got), got)
		}
		s := got[0]
		if s.Product != "Jenkins" || s.Version != "2.138" || s.Source != SourceTech {
			t.Errorf("%s: the row is %s %s by %s, want Jenkins 2.138 by technology", name, s.Product, s.Version, s.Source)
		}
		if len(s.Templates) != 1 || !strings.Contains(s.Templates[0], "Jenkins API (detection template: jenkins-api-panel) states version 2.138") {
			t.Errorf("%s: evidence %q", name, s.Templates)
		}
	}
}

// A template with no version gives the row the version it has, and its answer
// is the proof of it: the technology that named the product says none.
func TestTemplateNamedVersionFillsARowWithNone(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://ci.test:8080/", "ip": "10.0.0.5", "tech": []string{"Jenkins"}}),
		obsOf("azhaq-paths", "detected", map[string]any{"url": "http://ci.test:8080/", "path": "/login", "detected": []map[string]string{
			{"product": "Jenkins Login", "template": "jenkins-login-page", "nvd": "jenkins:jenkins", "version": "2.138"}}}),
	}
	got := byProduct(ServicesAnyVersion(obs), "jenkins")
	if len(got) != 1 || got[0].Product != "Jenkins" || got[0].Version != "2.138" || got[0].Source != SourceDetect || got[0].From != "http://ci.test:8080/login" {
		t.Fatalf("%+v, want one Jenkins 2.138 read from /login by its template", got)
	}
}

// Two versions that disagree are both kept, and the row says so; neither is
// silently the one.
func TestTemplateNamedVersionThatDiffersIsSaidNotPicked(t *testing.T) {
	obs := jenkinsObs(map[string]string{"product": "Jenkins API", "template": "jenkins-api-panel", "nvd": "jenkins:jenkins", "version": "2.150"})
	got := byProduct(ServicesAnyVersion(obs), "jenkins")
	if len(got) != 1 {
		t.Fatalf("%d services, want 1: %+v", len(got), got)
	}
	s := got[0]
	if s.Version != "2.138" || len(s.AlsoSeen) != 1 || s.AlsoSeen[0] != "2.150" {
		t.Errorf("version %q, also seen %v, want 2.138 and 2.150 as the other", s.Version, s.AlsoSeen)
	}
	if len(s.Templates) != 1 || !strings.Contains(s.Templates[0], "states version 2.150, which differs from the row's 2.138") {
		t.Errorf("evidence %q does not say the versions differ", s.Templates)
	}
}

// A template that states no vendor and product stays a service of its own,
// whatever its name looks like; so does one whose vendor:product the product
// map does not give the listener's product.
func TestTemplateNamedWithoutProductDataStaysItsOwnService(t *testing.T) {
	for name, tmpl := range map[string]map[string]string{
		"no product data": {"product": "Jenkins API", "template": "jenkins-api-panel"},
		"another product": {"product": "Jenkins API", "template": "jenkins-api-panel", "nvd": "acme:jenkins_helper"},
	} {
		got := byProduct(ServicesAnyVersion(jenkinsObs(tmpl)), "jenkins")
		if len(got) != 2 {
			t.Errorf("%s: %d services for Jenkins, want its own and the template's: %+v", name, len(got), got)
			continue
		}
		for _, s := range got {
			if len(s.Templates) > 0 {
				t.Errorf("%s: %s carries evidence %q", name, s.Product, s.Templates)
			}
		}
	}
}

// The same template on another listener does not reach this one.
func TestTemplateNamedFoldsOnlyOnItsOwnListener(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://ci.test:8080/", "ip": "10.0.0.5", "tech": []string{"Jenkins:2.138"}}),
		obsOf("azhaq-paths", "detected", map[string]any{"url": "http://ci.test:9090/", "ip": "10.0.0.5", "path": "/api/xml", "detected": []map[string]string{
			{"product": "Jenkins API", "template": "jenkins-api-panel", "nvd": "jenkins:jenkins"}}}),
	}
	if got := byProduct(ServicesAnyVersion(obs), "jenkins"); len(got) != 2 {
		t.Errorf("%d services, want one on each port: %+v", len(got), got)
	}
}
