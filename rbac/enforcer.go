package rbac

import (
	"fmt"

	"github.com/casbin/casbin/v2"
	"github.com/casbin/casbin/v2/model"
	gormadapter "github.com/casbin/gorm-adapter/v3"
	"gorm.io/gorm"
)

// MatchMode controls how the resource (obj) field is matched in RBAC policies.
// Selected via RBAC_MATCH_MODE env var.
type MatchMode string

const (
	// MatchExact requires the requested resource to equal the policy resource exactly.
	// Use "*" in a policy row to match any resource.
	// Example policy: {"role":"admin","domain":"acme","resource":"/me","action":"GET"}
	MatchExact MatchMode = "exact"

	// MatchGlob uses keyMatch so policy resources can contain glob wildcards.
	// Example policy: {"role":"admin","domain":"acme","resource":"/projects/*","action":"*"}
	// This matches /projects/acme, /projects/acme/tasks, etc.
	MatchGlob MatchMode = "glob"

	// MatchHierarchy uses a second role graph (g2) to model parent→child resource trees.
	// Grant permission on a parent resource; it cascades to all children registered via
	// POST /rbac/resources {child, parent}.
	// Example: grant access to /projects → automatically covers /projects/acme/tasks/42
	// if the hierarchy chain is seeded.
	MatchHierarchy MatchMode = "hierarchy"
)

// modelBase is the shared header for all three Casbin models.
const modelBase = `
[request_definition]
r = sub, dom, obj, act

[policy_definition]
p = sub, dom, obj, act

[policy_effect]
e = some(where (p.eft == allow))
`

// roleDefSimple is used by exact and glob modes (only user→role hierarchy).
const roleDefSimple = `
[role_definition]
g = _, _, _
`

// roleDefHierarchy adds a second role graph for resource parent→child inheritance.
const roleDefHierarchy = `
[role_definition]
g  = _, _, _
g2 = _, _
`

// matchers for each mode.
const (
	matcherExact = `
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && (r.obj == p.obj || p.obj == "*") && (r.act == p.act || p.act == "*")
`
	matcherGlob = `
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && keyMatch(r.obj, p.obj) && (r.act == p.act || p.act == "*")
`
	// r.obj == p.obj handles exact matches on leaf nodes without needing g2 self-entries.
	// g2(r.obj, p.obj) handles inherited access from a parent node.
	matcherHierarchy = `
[matchers]
m = g(r.sub, p.sub, r.dom) && r.dom == p.dom && (r.obj == p.obj || g2(r.obj, p.obj)) && (r.act == p.act || p.act == "*")
`
)

// buildModel assembles the complete Casbin model string for the given mode.
func buildModel(mode MatchMode) (string, error) {
	switch mode {
	case MatchExact, "":
		return modelBase + roleDefSimple + matcherExact, nil
	case MatchGlob:
		return modelBase + roleDefSimple + matcherGlob, nil
	case MatchHierarchy:
		return modelBase + roleDefHierarchy + matcherHierarchy, nil
	default:
		return "", fmt.Errorf("unknown RBAC_MATCH_MODE %q: valid values are exact, glob, hierarchy", mode)
	}
}

// NewEnforcer creates a Casbin enforcer backed by the existing GORM database.
// The gorm-adapter auto-creates the "casbin_rule" table if it does not exist.
// mode is read from config.RBACMatchMode (RBAC_MATCH_MODE env var).
func NewEnforcer(db *gorm.DB, mode MatchMode) (*casbin.Enforcer, error) {
	modelStr, err := buildModel(mode)
	if err != nil {
		return nil, err
	}

	m, err := model.NewModelFromString(modelStr)
	if err != nil {
		return nil, err
	}

	adapter, err := gormadapter.NewAdapterByDB(db)
	if err != nil {
		return nil, err
	}

	enforcer, err := casbin.NewEnforcer(m, adapter)
	if err != nil {
		return nil, err
	}

	if err := enforcer.LoadPolicy(); err != nil {
		return nil, err
	}

	return enforcer, nil
}
