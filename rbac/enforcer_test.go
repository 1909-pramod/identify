package rbac

import (
	"strings"
	"testing"

	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

func testDB(t *testing.T) *gorm.DB {
	t.Helper()
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	return db
}

func TestBuildModel_Exact(t *testing.T) {
	for _, mode := range []MatchMode{MatchExact, ""} {
		m, err := buildModel(mode)
		if err != nil {
			t.Errorf("buildModel(%q): unexpected error %v", mode, err)
		}
		if !strings.Contains(m, "r.obj == p.obj") {
			t.Errorf("exact model missing exact matcher: %s", m)
		}
		if strings.Contains(m, "keyMatch") {
			t.Errorf("exact model should not contain keyMatch")
		}
		if strings.Contains(m, "g2") {
			t.Errorf("exact model should not contain g2")
		}
	}
}

func TestBuildModel_Glob(t *testing.T) {
	m, err := buildModel(MatchGlob)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(m, "keyMatch") {
		t.Errorf("glob model should contain keyMatch")
	}
}

func TestBuildModel_Hierarchy(t *testing.T) {
	m, err := buildModel(MatchHierarchy)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(m, "g2") {
		t.Errorf("hierarchy model should contain g2")
	}
}

func TestBuildModel_InvalidMode(t *testing.T) {
	if _, err := buildModel("unknown"); err == nil {
		t.Error("expected error for unknown match mode")
	}
}

func TestNewEnforcer_Exact(t *testing.T) {
	db := testDB(t)
	enforcer, err := NewEnforcer(db, MatchExact)
	if err != nil {
		t.Fatalf("NewEnforcer(exact): %v", err)
	}

	// Assign a role and a policy, then check enforcement.
	_, _ = enforcer.AddPolicy("admin", "acme", "/resource", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("alice", "admin", "acme")

	allowed, err := enforcer.Enforce("alice", "acme", "/resource", "GET")
	if err != nil {
		t.Fatalf("Enforce: %v", err)
	}
	if !allowed {
		t.Error("alice should be allowed GET /resource in acme")
	}

	denied, _ := enforcer.Enforce("alice", "acme", "/other", "GET")
	if denied {
		t.Error("alice should not access /other — no policy")
	}
}

func TestNewEnforcer_WildcardAction(t *testing.T) {
	db := testDB(t)
	enforcer, _ := NewEnforcer(db, MatchExact)

	_, _ = enforcer.AddPolicy("admin", "acme", "*", "*")
	_, _ = enforcer.AddRoleForUserInDomain("alice", "admin", "acme")

	for _, method := range []string{"GET", "POST", "DELETE"} {
		allowed, _ := enforcer.Enforce("alice", "acme", "/anything", method)
		if !allowed {
			t.Errorf("wildcard policy: alice should be allowed %s /anything", method)
		}
	}
}

func TestNewEnforcer_Glob(t *testing.T) {
	db := testDB(t)
	enforcer, err := NewEnforcer(db, MatchGlob)
	if err != nil {
		t.Fatalf("NewEnforcer(glob): %v", err)
	}

	_, _ = enforcer.AddPolicy("viewer", "acme", "/projects/*", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("bob", "viewer", "acme")

	cases := []struct {
		resource string
		want     bool
	}{
		{"/projects/alpha", true},
		{"/projects/alpha/tasks", true},
		{"/other", false},
	}
	for _, tc := range cases {
		got, _ := enforcer.Enforce("bob", "acme", tc.resource, "GET")
		if got != tc.want {
			t.Errorf("glob Enforce(bob, acme, %q, GET) = %v, want %v", tc.resource, got, tc.want)
		}
	}
}

func TestNewEnforcer_Hierarchy(t *testing.T) {
	db := testDB(t)
	enforcer, err := NewEnforcer(db, MatchHierarchy)
	if err != nil {
		t.Fatalf("NewEnforcer(hierarchy): %v", err)
	}

	// Build resource tree: /child → /parent
	_, _ = enforcer.AddNamedGroupingPolicy("g2", "/child", "/parent")

	// Grant access to parent — should cascade to child.
	_, _ = enforcer.AddPolicy("viewer", "acme", "/parent", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("carol", "viewer", "acme")

	allowed, _ := enforcer.Enforce("carol", "acme", "/child", "GET")
	if !allowed {
		t.Error("carol should inherit access to /child via /parent hierarchy")
	}

	// Direct access to parent still works.
	allowed, _ = enforcer.Enforce("carol", "acme", "/parent", "GET")
	if !allowed {
		t.Error("carol should have direct access to /parent")
	}
}

func TestNewEnforcer_DomainIsolation(t *testing.T) {
	db := testDB(t)
	enforcer, _ := NewEnforcer(db, MatchExact)

	_, _ = enforcer.AddPolicy("viewer", "acme", "/me", "GET")
	_, _ = enforcer.AddRoleForUserInDomain("dan", "viewer", "acme")

	// dan is in acme — should NOT have access in other domain.
	denied, _ := enforcer.Enforce("dan", "other", "/me", "GET")
	if denied {
		t.Error("domain isolation failed: dan should not access acme resources from other domain")
	}
}

func TestNewEnforcer_InvalidMode(t *testing.T) {
	db := testDB(t)
	if _, err := NewEnforcer(db, "badmode"); err == nil {
		t.Error("expected error for invalid match mode")
	}
}
